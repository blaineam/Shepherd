// SPDX-License-Identifier: AGPL-3.0-or-later

package reverseproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"
)

// Service monitoring (docs/REVERSEPROXY.md, "Service alerts"). The monitor
// asks each enabled host's backend for "/" and reports when one that was
// answering stops, and when it starts again. A backend that has never
// answered is not reported: it was not working when the monitor met it,
// so nothing has changed.
const (
	DefaultCheckEvery = time.Minute
	// DefaultDownAfter checks in a row must fail before a service is
	// reported down, so that a restart or an update passes unremarked.
	DefaultDownAfter = 5
	// DefaultUpAfter checks in a row must succeed before it is reported
	// back, so that a service restarting in a loop is one outage.
	DefaultUpAfter = 2
	probeTimeout   = 10 * time.Second
)

// Outage is a set of services that went down together: a machine that
// stops takes all of its services with it, and that is one event.
type Outage struct {
	ID      string    `json:"id"`
	Since   time.Time `json:"since"`
	Domains []string  `json:"domains"`
	// Ref is whatever the caller wants back when the outage ends, such as
	// the ID of the alarm it raised.
	Ref string `json:"ref,omitempty"`
}

type service struct {
	Target string `json:"target"`
	// Answered is set by the first success; only such a service is watched.
	Answered bool      `json:"answered"`
	Fails    int       `json:"fails,omitempty"`
	Passes   int       `json:"passes,omitempty"`
	FailedAt time.Time `json:"failed_at,omitzero"`
	Why      string    `json:"why,omitempty"`
	Outage   string    `json:"outage,omitempty"` // "" while up
}

type monitorState struct {
	Services map[string]*service `json:"services"`
	Outages  map[string]*Outage  `json:"outages"`
}

// MonitorOptions configures a Monitor. Hosts is required.
type MonitorOptions struct {
	Hosts func() []Host
	// StatePath keeps what is watched and what is down across restarts, so
	// a restart neither repeats an alert nor forgets that a service used
	// to work. Empty keeps it in memory.
	StatePath          string
	DownAfter, UpAfter int
	Now                func() time.Time
	// Probe replaces the real request, for tests.
	Probe   func(context.Context, Host) error
	RootCAs *x509.CertPool
	Logf    func(string, ...any)
	// Down reports a new outage and returns its Ref. why says, per domain,
	// what the last check found.
	Down func(o Outage, why map[string]string) string
	// Recovered reports services answering again. over is true when that
	// ends the outage.
	Recovered func(o Outage, domains []string, over bool)
	// Dropped reports an outage that ended because its hosts were removed,
	// switched off or pointed elsewhere, which is not a recovery.
	Dropped func(o Outage)
}

// Monitor watches the proxy's backends.
type Monitor struct {
	o  MonitorOptions
	mu sync.Mutex // one check at a time
	st monitorState
}

// NewMonitor loads any saved state.
func NewMonitor(o MonitorOptions) *Monitor {
	if o.DownAfter <= 0 {
		o.DownAfter = DefaultDownAfter
	}
	if o.UpAfter <= 0 {
		o.UpAfter = DefaultUpAfter
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if o.Probe == nil {
		o.Probe = newProber(o.RootCAs)
	}
	m := &Monitor{o: o}
	if o.StatePath != "" {
		b, err := os.ReadFile(o.StatePath)
		if err == nil {
			err = json.Unmarshal(b, &m.st)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			o.Logf("services: starting again, %s is unreadable: %v", o.StatePath, err)
			m.st = monitorState{}
		}
	}
	if m.st.Services == nil {
		m.st.Services = map[string]*service{}
	}
	if m.st.Outages == nil {
		m.st.Outages = map[string]*Outage{}
	}
	return m
}

// newProber asks a backend for "/" the way the proxy would reach it. Any
// answer means the service is there, a sign-in page or "not found"
// included. No answer, or a gateway saying the thing behind it gave none,
// does not.
func newProber(roots *x509.CertPool) func(context.Context, Host) error {
	client := func(tc *tls.Config) *http.Client {
		t := newTransport(tc)
		t.DisableKeepAlives = true // each check proves a new connection works
		return &http.Client{Transport: t, Timeout: probeTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	verify := client(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})
	insecure := client(&tls.Config{InsecureSkipVerify: true}) //nolint:gosec // per-host opt-in, see Host.SkipTLSVerify
	return func(ctx context.Context, h Host) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.Target().String()+"/", nil)
		if err != nil {
			return err
		}
		req.Host = h.Domain
		c := verify
		if h.SkipTLSVerify {
			c = insecure
		}
		res, err := c.Do(req)
		if err != nil {
			return err
		}
		res.Body.Close()
		switch res.StatusCode {
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return errors.New("it answered " + res.Status)
		}
		return nil
	}
}

// Run checks every interval until ctx ends.
func (m *Monitor) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		m.Check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Check probes every enabled host once and reports what changed.
func (m *Monitor) Check(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var hosts []Host
	for _, h := range m.o.Hosts() {
		if h.Enabled {
			hosts = append(hosts, h)
		}
	}
	results := make([]error, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func() { defer wg.Done(); results[i] = m.o.Probe(ctx, h) }()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return // stopping: a cancelled request says nothing about a service
	}
	now := m.o.Now()

	// Forget hosts that are gone, off or pointed somewhere else.
	current := map[string]string{}
	for _, h := range hosts {
		current[h.Domain] = h.Target().String()
	}
	for domain, s := range m.st.Services {
		if current[domain] == s.Target {
			continue
		}
		if o := m.leave(domain, s); o != nil && len(o.Domains) == 0 && m.o.Dropped != nil {
			m.o.Dropped(*o)
		}
		delete(m.st.Services, domain)
	}

	var down []string
	why := map[string]string{}
	back := map[string][]string{} // outage ID to the domains back now
	var since time.Time
	for i, h := range hosts {
		s := m.st.Services[h.Domain]
		if s == nil {
			s = &service{Target: current[h.Domain]}
			m.st.Services[h.Domain] = s
		}
		if err := results[i]; err != nil {
			s.Passes = 0
			if !s.Answered || s.Outage != "" {
				continue
			}
			if s.Fails == 0 {
				s.FailedAt = now
			}
			s.Fails++
			s.Why = err.Error()
			if s.Fails >= m.o.DownAfter {
				down = append(down, h.Domain)
				why[h.Domain] = s.Why
				if since.IsZero() || s.FailedAt.Before(since) {
					since = s.FailedAt
				}
			}
			continue
		}
		s.Answered, s.Fails, s.Why = true, 0, ""
		if s.Outage == "" {
			continue
		}
		if s.Passes++; s.Passes >= m.o.UpAfter {
			back[s.Outage] = append(back[s.Outage], h.Domain)
		}
	}

	for id, domains := range back {
		var o *Outage
		for _, d := range domains {
			s := m.st.Services[d]
			o = m.leave(d, s)
			s.Outage, s.Passes = "", 0
		}
		if o != nil && m.o.Recovered != nil {
			slices.Sort(domains)
			_, open := m.st.Outages[id]
			m.o.Recovered(*o, domains, !open)
		}
	}

	if len(down) > 0 {
		slices.Sort(down)
		o := &Outage{ID: newID(), Since: since, Domains: down}
		if m.o.Down != nil {
			o.Ref = m.o.Down(Outage{ID: o.ID, Since: since, Domains: slices.Clone(down)}, why)
		}
		m.st.Outages[o.ID] = o
		for _, d := range down {
			s := m.st.Services[d]
			s.Outage, s.Fails = o.ID, 0
		}
	}
	m.save()
}

// leave takes domain out of the outage it is in and returns that outage,
// removing it once empty; nil when domain is in none.
func (m *Monitor) leave(domain string, s *service) *Outage {
	o := m.st.Outages[s.Outage]
	if o == nil {
		return nil
	}
	o.Domains = slices.DeleteFunc(o.Domains, func(d string) bool { return d == domain })
	if len(o.Domains) == 0 {
		delete(m.st.Outages, o.ID)
	}
	return o
}

func (m *Monitor) save() {
	if m.o.StatePath == "" {
		return
	}
	b, err := json.Marshal(m.st)
	if err == nil {
		tmp := m.o.StatePath + ".tmp"
		if err = os.WriteFile(tmp, b, 0o600); err == nil {
			err = os.Rename(tmp, m.o.StatePath)
		}
	}
	if err != nil {
		m.o.Logf("services: keeping state: %v", err)
	}
}
