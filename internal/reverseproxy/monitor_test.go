// SPDX-License-Identifier: AGPL-3.0-or-later

package reverseproxy

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type monitorRig struct {
	t      *testing.T
	mu     sync.Mutex
	hosts  []Host
	broken map[string]bool
	events []string
	logs   []string
	path   string
	m      *Monitor
}

func newMonitorRig(t *testing.T, domains ...string) *monitorRig {
	r := &monitorRig{t: t, broken: map[string]bool{}, path: filepath.Join(t.TempDir(), "services.json")}
	for _, d := range domains {
		r.hosts = append(r.hosts, Host{Domain: d, TargetScheme: "http", TargetHost: "192.0.2.1", TargetPort: 80, Enabled: true})
	}
	r.start()
	return r
}

// start makes a Monitor over the rig's saved state, as a restart does.
func (r *monitorRig) start() {
	r.m = NewMonitor(MonitorOptions{
		Hosts: func() []Host { return slices.Clone(r.hosts) }, StatePath: r.path, DownAfter: 3, UpAfter: 2,
		Logf: func(f string, a ...any) { r.logs = append(r.logs, fmt.Sprintf(f, a...)) },
		Probe: func(_ context.Context, h Host) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.broken[h.Domain] {
				return errors.New("refused")
			}
			return nil
		},
		Down: func(o Outage, why map[string]string) string {
			r.events = append(r.events, "down "+strings.Join(o.Domains, ",")+" "+why[o.Domains[0]])
			return "ref-" + o.Domains[0]
		},
		Recovered: func(o Outage, d []string, over bool) {
			r.events = append(r.events, fmt.Sprintf("up %s over=%t %s", strings.Join(d, ","), over, o.Ref))
		},
		Dropped: func(o Outage) { r.events = append(r.events, "dropped "+o.Ref) },
	})
}

func (r *monitorRig) check(n int) {
	for range n {
		r.m.Check(context.Background())
	}
}

func (r *monitorRig) want(events ...string) {
	r.t.Helper()
	if !slices.Equal(r.events, events) {
		r.t.Fatalf("events = %q, want %q", r.events, events)
	}
	r.events = nil
}

func TestOneAlertPerOutageAndOneWhenItEnds(t *testing.T) {
	r := newMonitorRig(t, "a.example.com", "b.example.com")
	r.check(1)
	r.broken["a.example.com"], r.broken["b.example.com"] = true, true
	r.check(2)
	r.want() // not enough failures yet
	r.check(10)
	r.want("down a.example.com,b.example.com refused")
	r.broken["a.example.com"] = false
	r.check(1)
	r.broken["a.example.com"] = true // one good answer in a restart loop is not a recovery
	r.check(5)
	r.want()
	r.broken["a.example.com"] = false
	r.check(2)
	r.want("up a.example.com over=false ref-a.example.com")
	r.broken["b.example.com"] = false
	r.check(5)
	r.want("up b.example.com over=true ref-a.example.com")
	// A second outage is told about again.
	r.broken["a.example.com"] = true
	r.check(3)
	r.want("down a.example.com refused")
}

func TestAShortFailureAndAServiceAlreadyDownSayNothing(t *testing.T) {
	r := newMonitorRig(t, "up.example.com", "dead.example.com")
	r.broken["dead.example.com"] = true
	r.check(20)
	r.broken["up.example.com"] = true
	r.check(2)
	r.broken["up.example.com"] = false
	r.check(5)
	r.want()
	// Once it has answered it is watched like any other.
	r.broken["dead.example.com"] = false
	r.check(1)
	r.broken["dead.example.com"] = true
	r.check(3)
	r.want("down dead.example.com refused")
}

func TestARestartNeitherRepeatsNorForgets(t *testing.T) {
	r := newMonitorRig(t, "a.example.com", "b.example.com")
	r.check(1)
	r.broken["a.example.com"] = true
	r.check(3)
	r.want("down a.example.com refused")
	r.broken["b.example.com"] = true // goes down while Shepherd is restarting
	r.start()
	r.check(3)
	r.want("down b.example.com refused")
	r.broken["a.example.com"] = false
	r.check(2)
	r.want("up a.example.com over=true ref-a.example.com")
}

func TestRemovingSwitchingOffOrRepointingAHostEndsItsOutageQuietly(t *testing.T) {
	for name, change := range map[string]func(r *monitorRig){
		"removed":      func(r *monitorRig) { r.hosts = nil },
		"switched off": func(r *monitorRig) { r.hosts[0].Enabled = false },
		"repointed":    func(r *monitorRig) { r.hosts[0].TargetPort = 81 },
	} {
		t.Run(name, func(t *testing.T) {
			r := newMonitorRig(t, "a.example.com")
			r.check(1)
			r.broken["a.example.com"] = true
			r.check(3)
			r.events = nil
			change(r)
			r.check(5)
			r.want("dropped ref-a.example.com")
		})
	}
}

func TestACancelledCheckAndBadStateAndAFullDiskAreHarmless(t *testing.T) {
	r := newMonitorRig(t, "a.example.com")
	r.check(1)
	r.broken["a.example.com"] = true
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 5 {
		r.m.Check(ctx)
	}
	r.want()
	os.WriteFile(r.path, []byte("{"), 0o600)
	r.start()
	if len(r.logs) != 1 {
		t.Fatalf("logs = %q", r.logs)
	}
	r.path = filepath.Join(r.path, "no", "such")
	r.logs = nil
	r.start()
	r.check(1)
	if len(r.logs) == 0 {
		t.Fatal("a state file that cannot be kept must be logged")
	}
	// No callbacks, no state file, default thresholds.
	n := 0
	m := NewMonitor(MonitorOptions{Hosts: func() []Host { return []Host{{Domain: "a.example.com", Enabled: true}} },
		Probe: func(context.Context, Host) error {
			n++
			if n == 1 || n > 1+DefaultDownAfter {
				return nil
			}
			return errors.New("no")
		}})
	for range 1 + DefaultDownAfter + DefaultUpAfter {
		m.Check(context.Background())
	}
	if len(m.st.Outages) != 0 {
		t.Fatalf("outages = %v", m.st.Outages)
	}
}

func TestRunStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var once sync.Once
	checked := make(chan struct{})
	m := NewMonitor(MonitorOptions{Hosts: func() []Host { once.Do(func() { close(checked) }); return nil }})
	done := make(chan struct{})
	go func() { m.Run(ctx, time.Millisecond); close(done) }()
	<-checked
	time.Sleep(5 * time.Millisecond)
	cancel()
	<-done
}

func TestTheProbeTellsAServiceThatAnswersFromOneThatDoesNot(t *testing.T) {
	var status int
	var host string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host = r.Host
		if status == 302 {
			w.Header().Set("Location", "http://192.0.2.1/elsewhere")
		}
		w.WriteHeader(status)
	})
	plain, secure := httptest.NewServer(handler), httptest.NewTLSServer(handler)
	defer plain.Close()
	defer secure.Close()
	at := func(s *httptest.Server) Host {
		u, _ := url.Parse(s.URL)
		h, p, _ := net.SplitHostPort(u.Host)
		n, _ := strconv.Atoi(p)
		return Host{Domain: "a.example.com", TargetScheme: u.Scheme, TargetHost: h, TargetPort: n}
	}
	probe := newProber(nil)
	ctx := context.Background()
	for code, up := range map[int]bool{200: true, 302: true, 401: true, 404: true, 500: true, 502: false, 503: false, 504: false} {
		status = code
		if err := probe(ctx, at(plain)); (err == nil) != up {
			t.Errorf("%d: %v", code, err)
		}
	}
	if host != "a.example.com" {
		t.Errorf("asked as %q, want the public name, as the proxy asks", host)
	}
	status = 200
	h := at(secure)
	if err := probe(ctx, h); err == nil {
		t.Error("an unknown certificate must fail a host that verifies")
	}
	h.SkipTLSVerify = true
	if err := probe(ctx, h); err != nil {
		t.Errorf("skip verify: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(secure.Certificate())
	h.SkipTLSVerify = false
	if err := newProber(roots)(ctx, h); err != nil {
		t.Errorf("trusted root: %v", err)
	}
	if err := probe(ctx, Host{TargetScheme: "http", TargetHost: "bad host", TargetPort: 1}); err == nil {
		t.Error("an unusable target must fail")
	}
}
