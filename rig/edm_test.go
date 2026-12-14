/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package rig

import (
	"net/http/httptest"
	"testing"
	"time"

	"dnstapir-pop/edmfeed/fake"
)

func eventually(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", timeout, what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// pop tells EDM why it filters a name, and EDM can answer for a time in the
// past after the name has gone.
func TestEdmLearnsWhyANameIsFiltered(t *testing.T) {
	requireEtc(t)

	store := fake.NewStore(nil)
	edm := httptest.NewServer(store.Handler())
	defer edm.Close()

	feed := newFeedT(t, "deny.rig.test.")
	feed.Set("bad.example.", NXDOMAIN)
	p := startPop(t, PopConfig{
		Sources: []Source{XfrSource("upstream", Denylist, feed)},
		EdmURL:  edm.URL,
	})
	if _, err := p.WaitForRule("bad.example."+p.ZoneName, NXDOMAIN, 30*time.Second); err != nil {
		t.Fatalf("initial rule: %v", err)
	}
	eventually(t, "EDM to hear of bad.example", 30*time.Second, func() bool {
		return store.Why("bad.example.", time.Now()).Filtered
	})
	w := store.Why("bad.example.", time.Now())
	if w.Policy == nil || w.Policy.Stage != "denylist" || len(w.Sources) != 1 || w.Sources[0].Source != "upstream" {
		t.Fatalf("why bad.example: %+v; want the denylist, from upstream", w)
	}
	whileFiltered := time.Now()

	feed.Remove("bad.example.")
	if err := p.WaitForAbsent("bad.example."+p.ZoneName, 30*time.Second); err != nil {
		t.Fatalf("removed rule never went away: %v", err)
	}
	eventually(t, "EDM to hear bad.example is gone", 30*time.Second, func() bool {
		w := store.Why("bad.example.", time.Now())
		return w.Known && !w.Filtered
	})
	if w := store.Why("bad.example.", whileFiltered); !w.Filtered {
		t.Errorf("asked about a time it was filtered, EDM says %+v", w)
	}
}

// Upstream changes that reach pop in separate transfers, faster than the
// cadence, are published together: a few deltas, not one per change.
//
// The rig's feeds have no NOTIFY: pop polls their SOA every second. So the
// changes are spaced a little over a second apart, to land in transfers of
// their own -- without a cadence, each would be a publish.
func TestCadenceHoldsABurstTogether(t *testing.T) {
	requireEtc(t)

	feed := newFeedT(t, "deny.rig.test.")
	feed.Set("first.example.", NXDOMAIN)
	p := startPop(t, PopConfig{
		Sources:        []Source{XfrSource("upstream", Denylist, feed)},
		PublishCadence: "3s",
	})
	if _, err := p.WaitForRule("first.example."+p.ZoneName, NXDOMAIN, 30*time.Second); err != nil {
		t.Fatalf("initial rule: %v", err)
	}
	before, err := p.Serial()
	if err != nil {
		t.Fatalf("Serial: %v", err)
	}

	const changes = 8
	names := make([]string, changes)
	for i := range changes {
		names[i] = string(rune('a'+i)) + ".burst.example."
		feed.Set(names[i], NXDOMAIN)
		time.Sleep(1200 * time.Millisecond)
	}
	for _, n := range names {
		if _, err := p.WaitForRule(n+p.ZoneName, NXDOMAIN, 30*time.Second); err != nil {
			t.Fatalf("%s never arrived: %v", n, err)
		}
	}
	after, err := p.Serial()
	if err != nil {
		t.Fatalf("Serial: %v", err)
	}
	// About 10 s of changes at one publish per 3 s: four, give or take one
	// at either end.
	t.Logf("%d upstream changes over %v: %d publishes (serial %d -> %d)",
		changes, changes*1200*time.Millisecond, after-before, before, after)
	if d := after - before; d == 0 || d > 5 {
		t.Errorf("%d publishes; want 1 to 5", d)
	}
}
