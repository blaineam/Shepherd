// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"

	"shepherd/internal/alarms"
	"shepherd/internal/config"
	"shepherd/internal/dnsengine"
)

func TestDashboardModeRaisesNoDNSAlarmsAndRetiresOldOnes(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = tempDir(t)
	off := false
	cfg.DNS.Enabled = &off
	pool, err := dnsengine.NewPool([]string{"192.0.2.53"})
	if err != nil {
		t.Fatal(err)
	}
	eng, _, _, stop, err := startAlarms(context.Background(), cfg, pool, memSecrets(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	if pool.OnHealthChange != nil {
		t.Fatal("upstream health must raise nothing when Shepherd answers no DNS")
	}
	old, err := eng.RaiseSync(alarms.Event{Type: alarms.TypeUpstreamDown, Title: "down"})
	if err != nil {
		t.Fatal(err)
	}
	router, err := eng.RaiseSync(alarms.Event{Type: alarms.TypeBackendAlarm, Title: "router"})
	if err != nil {
		t.Fatal(err)
	}
	retireDNSAlarms(eng)
	retireDNSAlarms(eng) // a second start finds nothing to do
	if got, _ := eng.Get(old.ID); got.State != alarms.StateResolved {
		t.Fatalf("old DNS alarm is %q", got.State)
	}
	if got, _ := eng.Get(router.ID); got.State != alarms.StateNew {
		t.Fatalf("a router alarm must be left alone, is %q", got.State)
	}
}

func TestRouterAlarmsDoNotNotifyByDefault(t *testing.T) {
	eng, err := alarms.New(alarms.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	typ, ok := eng.Type(alarms.TypeBackendAlarm)
	if !ok || len(typ.Channels) != 1 || typ.Channels[0] != alarms.ChannelPortal {
		t.Fatalf("router alarms must be listed in the portal only: %+v", typ.Channels)
	}
}
