// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"shepherd/internal/alarms"
	"shepherd/internal/reverseproxy"
)

func testAlarms(t *testing.T) *alarms.Engine {
	t.Helper()
	eng, err := alarms.New(alarms.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { eng.Close() })
	return eng
}

func ofType(eng *alarms.Engine, typ string) []alarms.Alarm {
	eng.Drain()
	return eng.List(alarms.Query{Filter: alarms.Filter{Types: []string{typ}}}).Alarms
}

func TestAnOutageRaisesAnAlarmAndItsEndResolvesIt(t *testing.T) {
	eng := testAlarms(t)
	o := serviceMonitorOptions(eng, nil, "")
	out := reverseproxy.Outage{ID: "1", Since: time.Now().Add(-7 * time.Minute), Domains: []string{"a.example.com", "b.example.com"}}
	out.Ref = o.Down(out, map[string]string{"a.example.com": "refused", "b.example.com": "timed out"})
	down := ofType(eng, alarms.TypeServiceDown)
	if len(down) != 1 || down[0].ID != out.Ref || down[0].Title != "2 services are down" ||
		down[0].Severity != alarms.SeverityHigh || len(down[0].Evidence) != 2 {
		t.Fatalf("down = %+v", down)
	}
	o.Recovered(out, []string{"a.example.com"}, false)
	if got, _ := eng.Get(out.Ref); got.State != alarms.StateNew {
		t.Fatalf("resolved while a service is still down: %q", got.State)
	}
	o.Recovered(out, []string{"b.example.com"}, true)
	if got, _ := eng.Get(out.Ref); got.State != alarms.StateResolved {
		t.Fatalf("state = %q", got.State)
	}
	back := ofType(eng, alarms.TypeServiceRecovered)
	if len(back) == 0 || !strings.Contains(back[0].Title, "b.example.com is back") || !strings.Contains(back[0].Body, "7m") {
		t.Fatalf("back = %+v", back)
	}
	o.Dropped(reverseproxy.Outage{}) // an outage with no alarm
}

func TestACertificateIsReportedOnceEachStepAndResolvedByRenewal(t *testing.T) {
	eng := testAlarms(t)
	now := time.Now()
	day := 24 * time.Hour
	expiry := now.Add(25 * day)
	check := func(daysLater int) []alarms.Alarm {
		checkCertificate(eng, "*.example.com", expiry, now.Add(time.Duration(daysLater)*day))
		return ofType(eng, alarms.TypeCertExpiring)
	}
	if got := check(0); len(got) != 0 {
		t.Fatalf("25 days out = %+v", got)
	}
	for range 3 {
		if got := check(6); len(got) != 1 || got[0].Count != 1 || got[0].Severity != alarms.SeverityHigh {
			t.Fatalf("19 days out = %+v", got)
		}
	}
	if _, err := eng.Archive(alarms.Selector{All: true}); err != nil {
		t.Fatal(err)
	}
	check(6)
	all := eng.List(alarms.Query{Filter: alarms.Filter{IncludeArchived: true}}).Alarms
	if len(all) != 1 || all[0].Count != 1 || !all[0].Archived {
		t.Fatalf("an archived alarm must not be raised again: %+v", all)
	}
	if _, err := eng.Unarchive(alarms.Selector{IDs: []string{all[0].ID}}); err != nil {
		t.Fatal(err)
	}
	check(19)
	got := check(19)
	if len(got) != 2 {
		t.Fatalf("6 days out = %+v", got)
	}
	// Another certificate's alarm is not this one's to resolve.
	checkCertificate(eng, "other.example.com", now.Add(2*day), now)
	expiry = now.Add(90 * day)
	check(19)
	open := 0
	for _, a := range check(20) {
		if a.State != alarms.StateResolved {
			open++
			if !strings.Contains(a.Title, "other.example.com") {
				t.Errorf("still open: %+v", a)
			}
		}
	}
	if open != 1 {
		t.Fatalf("open = %d", open)
	}
	expiry = now.Add(-day)
	expired := false
	for _, a := range check(0) {
		expired = expired || strings.Contains(a.Title, "has expired") && a.Severity == alarms.SeverityCritical
	}
	if !expired {
		t.Fatal("an expired certificate must say so")
	}
}

func TestServiceAlertsStartOnlyWithSomethingToWatchAndStop(t *testing.T) {
	startServiceAlerts(context.Background(), t.TempDir(), nil, nil, testAlarms(t))()
	startServiceAlerts(context.Background(), t.TempDir(), func() []reverseproxy.Host { return nil }, nil, nil)()
	asked := make(chan struct{}, 1)
	stop := startServiceAlerts(context.Background(), t.TempDir(), func() []reverseproxy.Host {
		select {
		case asked <- struct{}{}:
		default:
		}
		return nil
	}, nil, testAlarms(t))
	<-asked
	stop()
}
