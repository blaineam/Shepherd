// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"shepherd/internal/alarms"
	"shepherd/internal/reverseproxy"
	"shepherd/internal/tlscert"
)

// Alerts about what Shepherd itself serves (docs/REVERSEPROXY.md,
// "Service alerts"): a proxied service that stops or starts answering, and
// a certificate that is not being renewed.

// serviceCheckEvery is how often services and certificates are looked at;
// a test seam.
var serviceCheckEvery = reverseproxy.DefaultCheckEvery

// A certificate is renewed from 30 days before it expires, tried twice a
// day. One that gets this close has been failing for over a week.
const (
	certWarnWithin   = 21 * 24 * time.Hour
	certUrgentWithin = 7 * 24 * time.Hour
)

// servedCert is a certificate Shepherd serves, by the name it is for.
type servedCert struct {
	name string
	mgr  *tlscert.Manager
}

// startServiceAlerts watches the proxy's backends (hosts is nil when the
// proxy is off) and the certificates. The returned func stops it and waits,
// so nothing is raised on an alarm engine that is closing.
func startServiceAlerts(ctx context.Context, dataDir string, hosts func() []reverseproxy.Host, certs []servedCert, eng *alarms.Engine) func() {
	if eng == nil || (hosts == nil && len(certs) == 0) {
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	every := serviceCheckEvery
	if hosts != nil {
		m := reverseproxy.NewMonitor(serviceMonitorOptions(eng, hosts, filepath.Join(dataDir, "services.json")))
		wg.Add(1)
		go func() { defer wg.Done(); m.Run(ctx, every) }()
	}
	if len(certs) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				for _, c := range certs {
					// None yet is a first start still asking for one.
					if cert := c.mgr.Certificate(); cert != nil && cert.Leaf != nil {
						checkCertificate(eng, c.name, cert.Leaf.NotAfter, time.Now())
					}
				}
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}
	return func() { cancel(); wg.Wait() }
}

func serviceMonitorOptions(eng *alarms.Engine, hosts func() []reverseproxy.Host, statePath string) reverseproxy.MonitorOptions {
	resolve := func(id string) {
		if id == "" {
			return
		}
		if _, err := eng.Resolve(alarms.Selector{IDs: []string{id}}); err != nil {
			log.Printf("services: resolving an alarm: %v", err)
		}
	}
	named := func(domains []string) string {
		if len(domains) == 1 {
			return domains[0] + " is"
		}
		return fmt.Sprintf("%d services are", len(domains))
	}
	return reverseproxy.MonitorOptions{
		Hosts: hosts, StatePath: statePath, Logf: log.Printf,
		Down: func(o reverseproxy.Outage, why map[string]string) string {
			ev := alarms.Event{
				Type: alarms.TypeServiceDown, Source: "reverseproxy", Key: "service-down|" + o.ID,
				Title: named(o.Domains) + " down",
				Body:  "Not answering since " + o.Since.Local().Format("Jan 2 15:04") + ": " + strings.Join(o.Domains, ", "),
			}
			for _, d := range o.Domains {
				ev.Evidence = append(ev.Evidence, alarms.Evidence{Label: d, Value: why[d]})
			}
			log.Printf("services: down: %s", strings.Join(o.Domains, ", "))
			a, err := eng.RaiseSync(ev)
			if err != nil {
				log.Printf("services: raising an alarm: %v", err)
			}
			return a.ID
		},
		Recovered: func(o reverseproxy.Outage, domains []string, over bool) {
			log.Printf("services: back: %s", strings.Join(domains, ", "))
			eng.Raise(alarms.Event{
				Type: alarms.TypeServiceRecovered, Source: "reverseproxy", Key: "service-recovered|" + o.ID + "|" + strings.Join(domains, ","),
				Title: named(domains) + " back",
				Body: "Answering again after " + max(time.Since(o.Since), 0).Round(time.Minute).String() + ": " +
					strings.Join(domains, ", "),
			})
			if over {
				resolve(o.Ref)
			}
		},
		Dropped: func(o reverseproxy.Outage) { resolve(o.Ref) },
	}
}

// checkCertificate raises one alarm for a certificate that is close to
// expiring, one more if it gets urgent, and resolves them once it has been
// renewed. What it has already said is read from the alarms themselves, so
// a restart does not say it again.
func checkCertificate(eng *alarms.Engine, name string, notAfter, now time.Time) {
	prefix := "certificate|" + name + "|"
	said := func(f alarms.Filter) []alarms.Alarm {
		f.Types = []string{alarms.TypeCertExpiring}
		// An alarm the owner has put away has still been said.
		f.IncludeArchived, f.IncludeChildren = true, true
		var out []alarms.Alarm
		for _, a := range eng.List(alarms.Query{Filter: f, Limit: 500}).Alarms {
			if strings.HasPrefix(a.Key, prefix) {
				out = append(out, a)
			}
		}
		return out
	}
	left := notAfter.Sub(now)
	if left >= certWarnWithin {
		var ids []string
		for _, a := range said(alarms.Filter{States: []alarms.State{alarms.StateNew, alarms.StateAcknowledged}}) {
			ids = append(ids, a.ID)
		}
		if len(ids) > 0 {
			if _, err := eng.Resolve(alarms.Selector{IDs: ids}); err != nil {
				log.Printf("certificates: resolving an alarm: %v", err)
			}
		}
		return
	}
	sev, step := alarms.SeverityHigh, "warning"
	if left < certUrgentWithin {
		sev, step = alarms.SeverityCritical, "urgent"
	}
	key := prefix + notAfter.UTC().Format(time.RFC3339) + "|" + step
	for _, a := range said(alarms.Filter{}) {
		if a.Key == key {
			return
		}
	}
	title := fmt.Sprintf("The certificate for %s is not being renewed", name)
	body := fmt.Sprintf("It expires %s. Shepherd's log says why renewal fails.", notAfter.Local().Format("Jan 2 15:04"))
	if left <= 0 {
		title = fmt.Sprintf("The certificate for %s has expired", name)
	}
	if _, err := eng.RaiseSync(alarms.Event{Type: alarms.TypeCertExpiring, Severity: sev, Source: "certificates", Key: key, Title: title, Body: body}); err != nil {
		log.Printf("certificates: raising an alarm: %v", err)
	}
}
