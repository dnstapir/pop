/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/dnstapir/tapir"
	"github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
	"github.com/spf13/viper"
)

// seamLists are the lists of a seam test: one of each kind, all "map".
type seamLists struct {
	allow, deny, doubt *tapir.WBGlist
}

// newSeamTestPopData is a pop with empty lists and a published, empty RPZ at
// serial 1. A doubtlisted name is NXDOMAIN, a denylisted one DROP.
func newSeamTestPopData(cadence time.Duration) (*PopData, seamLists) {
	pd := newSnapshotTestPopData()
	pd.gate = newPublishGate(cadence)
	pd.Policy = PopPolicy{
		Logger:          discardLogger(),
		AllowlistAction: tapir.ALLOWLIST,
		DenylistAction:  tapir.DROP,
		Doubtlist:       DoubtlistPolicy{NumSources: 1, NumSourcesAction: tapir.NXDOMAIN},
	}
	mk := func(name, typ string) *tapir.WBGlist {
		return &tapir.WBGlist{Name: name, Type: typ, Format: "map", Names: map[string]tapir.TapirName{}}
	}
	l := seamLists{allow: mk("allow", "allowlist"), deny: mk("deny", "denylist"), doubt: mk("feed", "doubtlist")}
	pd.Lists = map[string]map[string]*tapir.WBGlist{
		"allowlist": {"allow": l.allow},
		"denylist":  {"deny": l.deny},
		"doubtlist": {"feed": l.doubt},
	}
	mustServe(pd, &ZoneSnapshot{ZoneName: "rpz.zone.", Serial: 1, SOA: mustSOA("rpz.zone.", 1),
		Data: map[string]*tapir.RpzName{}})
	return pd, l
}

// lastDelta is the newest delta of the IXFR history xfr serves.
func lastDelta(t *testing.T, pd *PopData) xfr.Ixfr {
	t.Helper()
	chain := pd.rpzOut.zone.Snapshot().IxfrChain
	if len(chain) == 0 {
		t.Fatal("xfr holds no IXFR history")
	}
	return chain[len(chain)-1]
}

// targets is the CNAME targets in rrsets: what each rule does.
func targets(rrsets []core.RRset) []string {
	var out []string
	for _, rs := range rrsets {
		for _, rr := range rs.RRs {
			out = append(out, rr.(*dns.CNAME).Target)
		}
	}
	return out
}

func list(l *tapir.WBGlist, names ...string) {
	for _, n := range names {
		l.Names[dns.Fqdn(n)] = tapir.TapirName{Name: dns.Fqdn(n)}
	}
}

func unlist(l *tapir.WBGlist, names ...string) {
	for _, n := range names {
		delete(l.Names, dns.Fqdn(n))
	}
}

// served is the action the RPZ serves for name, and whether it serves one.
func served(pd *PopData, name string) (tapir.Action, bool) {
	r, ok := pd.snapshot.Load().Data[pd.rpzKey(dns.Fqdn(name))]
	if !ok {
		return 0, false
	}
	return r.Action, true
}

func TestGateWait(t *testing.T) {
	now := time.Now()
	g := newPublishGate(5 * time.Second)
	if w := g.wait(now, false); w != 0 {
		t.Errorf("never published: wait %v, want 0", w)
	}
	g.lastPublish = now.Add(-2 * time.Second)
	if w := g.wait(now, false); w != 3*time.Second {
		t.Errorf("published 2s ago with a 5s cadence: wait %v, want 3s", w)
	}
	if w := g.wait(now, true); w != 0 {
		t.Errorf("urgent: wait %v, want 0", w)
	}
	g.lastPublish = now.Add(-6 * time.Second)
	if w := g.wait(now, false); w != 0 {
		t.Errorf("idle for longer than the cadence: wait %v, want 0", w)
	}
	g0 := newPublishGate(0)
	g0.lastPublish = now
	if w := g0.wait(now, false); w != 0 {
		t.Errorf("no cadence: wait %v, want 0", w)
	}
}

// A burst of updates is one publish, not one per update.
func TestBurstIsOnePublish(t *testing.T) {
	pd, l := newSeamTestPopData(time.Hour)
	defer pd.gate.disarm()

	// Idle: the first update is published at once.
	list(l.doubt, "first.example")
	pd.touch("first.example")
	pd.publishSoon(false)
	if s := pd.snapshot.Load().Serial; s != 2 {
		t.Fatalf("serial %d after the first update, want 2: an idle pop publishes at once", s)
	}

	// Within the cadence: ten updates wait.
	for i := range 10 {
		n := "burst" + string(rune('a'+i)) + ".example"
		list(l.doubt, n)
		pd.touch(n)
		pd.publishSoon(false)
	}
	if s := pd.snapshot.Load().Serial; s != 2 {
		t.Fatalf("serial %d within the cadence, want 2: nothing may be published yet", s)
	}
	if pd.publishTimer() == nil {
		t.Fatal("updates are waiting and no publish is scheduled")
	}
	if n := len(pd.gate.pending); n != 10 {
		t.Fatalf("%d names pending, want 10", n)
	}

	// The cadence runs out (the engine's timer case): one publish, one delta.
	if err := pd.publishPending(); err != nil {
		t.Fatalf("publishPending: %v", err)
	}
	snap := pd.snapshot.Load()
	if snap.Serial != 3 {
		t.Errorf("serial %d after the burst, want 3", snap.Serial)
	}
	last := lastDelta(t, pd)
	if last.FromSerial != 2 || last.ToSerial != 3 || len(targets(last.Added)) != 10 || len(last.Removed) != 0 {
		t.Errorf("the burst's delta is %d->%d with %d added, %d removed; want 2->3 with 10 added",
			last.FromSerial, last.ToSerial, len(targets(last.Added)), len(targets(last.Removed)))
	}
	if pd.publishTimer() != nil {
		t.Error("a publish is still scheduled with nothing pending")
	}
}

// A name added and removed again within a cadence changes nothing.
func TestAddThenRemoveNetsOut(t *testing.T) {
	pd, l := newSeamTestPopData(time.Hour)
	defer pd.gate.disarm()
	pd.gate.lastPublish = time.Now() // not idle: everything waits

	list(l.doubt, "flap.example")
	pd.touch("flap.example")
	pd.publishSoon(false)
	unlist(l.doubt, "flap.example")
	pd.touch("flap.example")
	pd.publishSoon(false)

	if err := pd.publishPending(); err != nil {
		t.Fatalf("publishPending: %v", err)
	}
	served := pd.rpzOut.zone.Snapshot()
	if s := pd.snapshot.Load().Serial; s != 1 || served.Serial != 1 || len(served.IxfrChain) != 0 {
		t.Errorf("serial %d (xfr %d) with %d deltas; want serial 1 and no delta: the name came and went",
			s, served.Serial, len(served.IxfrChain))
	}
}

// A name whose action changes is deleted and added in one delta.
func TestActionChangeIsDeleteAndAdd(t *testing.T) {
	pd, l := newSeamTestPopData(0)

	list(l.doubt, "moves.example")
	pd.touch("moves.example")
	pd.publishSoon(false)
	if a, ok := served(pd, "moves.example"); !ok || a != tapir.NXDOMAIN {
		t.Fatalf("doubtlisted: served %v (%v), want NXDOMAIN", tapir.ActionToString[a], ok)
	}

	list(l.deny, "moves.example")
	pd.touch("moves.example")
	pd.publishSoon(false)
	if a, ok := served(pd, "moves.example"); !ok || a != tapir.DROP {
		t.Fatalf("denylisted too: served %v (%v), want DROP", tapir.ActionToString[a], ok)
	}
	last := lastDelta(t, pd)
	removed, added := targets(last.Removed), targets(last.Added)
	if len(removed) != 1 || len(added) != 1 ||
		removed[0] != tapir.ActionToCNAMETarget[tapir.NXDOMAIN] || added[0] != tapir.ActionToCNAMETarget[tapir.DROP] {
		t.Errorf("the change is not one delete of NXDOMAIN and one add of DROP: removed %v, added %v", removed, added)
	}
}

// #175: the full rebuild must not serve a name an allowlist lists, however
// many denylists list it too.
func TestFullRebuildHonoursAllowlist(t *testing.T) {
	pd, l := newSeamTestPopData(0)
	list(l.deny, "both.example", "denied.example")
	list(l.allow, "both.example")

	if err := pd.GenerateRpzAxfr(); err != nil {
		t.Fatalf("GenerateRpzAxfr: %v", err)
	}
	if a, ok := served(pd, "both.example"); ok {
		t.Errorf("an allowlisted name is served as %s by the full rebuild (#175)", tapir.ActionToString[a])
	}
	if a, ok := served(pd, "denied.example"); !ok || a != tapir.DROP {
		t.Errorf("a denylisted name: served %v (%v), want DROP", tapir.ActionToString[a], ok)
	}
}

// A full rebuild covers whatever was pending.
func TestFullRebuildClearsPending(t *testing.T) {
	pd, l := newSeamTestPopData(time.Hour)
	defer pd.gate.disarm()
	pd.gate.lastPublish = time.Now()
	list(l.doubt, "waiting.example")
	pd.touch("waiting.example")
	pd.publishSoon(false)

	if err := pd.GenerateRpzAxfr(); err != nil {
		t.Fatalf("GenerateRpzAxfr: %v", err)
	}
	if _, ok := served(pd, "waiting.example"); !ok {
		t.Error("the full rebuild left out a pending name")
	}
	if n := len(pd.gate.pending); n != 0 {
		t.Errorf("%d names pending after a full rebuild, want 0", n)
	}
}

// A name that cannot be an owner in the RPZ is left out, and does not hold up
// the others.
func TestImpossibleNameIsLeftOut(t *testing.T) {
	pd, l := newSeamTestPopData(0)
	long := strings.Repeat("a", 64) + ".example" // a label over 63 octets
	list(l.doubt, long, "fine.example")
	pd.touch(long, "fine.example")
	if _, pending := pd.gate.pending[dns.Fqdn(long)]; pending {
		t.Errorf("an impossible owner name is pending")
	}
	pd.publishSoon(false)
	if _, ok := served(pd, "fine.example"); !ok {
		t.Error("a good name was held up by an impossible one")
	}

	if err := pd.GenerateRpzAxfr(); err != nil {
		t.Fatalf("GenerateRpzAxfr: %v", err)
	}
	if _, ok := served(pd, long); ok {
		t.Error("the full rebuild serves an impossible owner name")
	}
}

func TestPublishCadenceConfig(t *testing.T) {
	t.Cleanup(viper.Reset)
	const key = "services.rpz.publishcadence"
	viper.Reset()
	if d, err := publishCadence(); err != nil || d != DefaultPublishCadence {
		t.Errorf("unset: %v, %v; want %v", d, err, DefaultPublishCadence)
	}
	for _, c := range []struct {
		val  string
		want time.Duration
		bad  bool
	}{
		{"0s", 0, false},
		{"250ms", 250 * time.Millisecond, false},
		{"1m", time.Minute, false},
		{"5", 0, true}, // no unit
		{"-1s", 0, true},
		{"soon", 0, true},
	} {
		viper.Set(key, c.val)
		d, err := publishCadence()
		if (err != nil) != c.bad || (!c.bad && d != c.want) {
			t.Errorf("%q: %v, %v; want %v (error %v)", c.val, d, err, c.want, c.bad)
		}
	}
}
