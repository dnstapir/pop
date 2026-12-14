/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dnstapir/tapir"
	"github.com/miekg/dns"

	"dnstapir-pop/edmfeed"
	"dnstapir-pop/edmfeed/fake"
)

// queuedFeed is a feed whose updates stay in its queue, for the test to read.
func queuedFeed() *edmFeed {
	return &edmFeed{logger: discardLogger(), zone: "rpz.zone.", epoch: "test-epoch",
		sent: map[string]uint64{}, queue: make(chan edmfeed.Update, 64)}
}

// drain returns what f has queued so far.
func drain(f *edmFeed) []edmfeed.Update {
	var out []edmfeed.Update
	for {
		select {
		case u := <-f.queue:
			out = append(out, u)
		default:
			return out
		}
	}
}

func publishNow(t *testing.T, pd *PopData, names ...string) {
	t.Helper()
	pd.touch(names...)
	if err := pd.publishPending(); err != nil {
		t.Fatalf("publishPending: %v", err)
	}
}

func byName(u edmfeed.Update) map[string]edmfeed.Name {
	m := map[string]edmfeed.Name{}
	for _, n := range u.Names {
		m[n.Name] = n
	}
	return m
}

// EDM hears about a name only when its decision changes, and then only
// about that name.
func TestEdmOnlyChangedDecisions(t *testing.T) {
	pd, l := newSeamTestPopData(0)
	f := queuedFeed()
	pd.edm = f
	a, b := dns.Fqdn("a.example"), dns.Fqdn("b.example")
	list(l.deny, a)
	list(l.doubt, b)

	// Startup: everything, as a full update.
	if err := pd.GenerateRpzAxfr(); err != nil {
		t.Fatalf("GenerateRpzAxfr: %v", err)
	}
	us := drain(f)
	if len(us) != 1 || !us[0].Full || us[0].Seq != 1 || len(us[0].Names) != 2 {
		t.Fatalf("startup sent %+v; want one full update with 2 names", us)
	}
	if n := byName(us[0])[a]; n.Policy.Action != "DROP" || n.Policy.Stage != "denylist" ||
		len(n.Sources) != 1 || n.Sources[0].Source != "deny" {
		t.Errorf("a.example: %+v", n)
	}
	if n := byName(us[0])[b]; n.Policy.Action != "NXDOMAIN" || n.Policy.Rule != "numsources" {
		t.Errorf("b.example: %+v", n)
	}

	// The same decision again: nothing.
	publishNow(t, pd, b)
	if us := drain(f); len(us) != 0 {
		t.Errorf("an unchanged decision was sent: %+v", us)
	}

	// Only the time a source added the name changed: nothing.
	l.doubt.Names[b] = tapir.TapirName{Name: b, TimeAdded: time.Now(), TTL: time.Hour}
	publishNow(t, pd, b)
	if us := drain(f); len(us) != 0 {
		t.Errorf("a refreshed, unchanged decision was sent: %+v", us)
	}

	// A second source lists b: the RPZ does not change, the reason does.
	serial := pd.snapshot.Load().Serial
	pd.Lists["doubtlist"]["feed2"] = &tapir.WBGlist{Name: "feed2", Type: "doubtlist", Format: "map",
		Names: map[string]tapir.TapirName{b: {Name: b}}}
	publishNow(t, pd, b)
	us = drain(f)
	if len(us) != 1 || us[0].Full || us[0].PrevSeq != 1 || us[0].Seq != 2 || len(us[0].Names) != 1 {
		t.Fatalf("a new source: sent %+v; want one delta 1->2 with one name", us)
	}
	if n := us[0].Names[0]; n.Name != b || len(n.Sources) != 2 || us[0].Serial != serial {
		t.Errorf("a new source: %+v at serial %d; want b.example with 2 sources at serial %d", n, us[0].Serial, serial)
	}

	// An allowlist takes a out: EDM is told it is no longer filtered, and why.
	list(l.allow, a)
	publishNow(t, pd, a, b)
	us = drain(f)
	if len(us) != 1 || len(us[0].Names) != 1 {
		t.Fatalf("allowlisting a.example: sent %+v; want one delta with one name", us)
	}
	if n := us[0].Names[0]; n.Name != a || n.Filtered || n.Policy.Stage != "allowlist" || n.Policy.Action != "PASSTHRU" {
		t.Errorf("allowlisting a.example: %+v", n)
	}
	if us[0].Serial != pd.snapshot.Load().Serial {
		t.Errorf("the delta names serial %d, the RPZ is at %d", us[0].Serial, pd.snapshot.Load().Serial)
	}
}

// A full rebuild after EDM is in step sends only what changed, including the
// names that are no longer candidates at all.
func TestEdmFullRebuildSendsTheDiff(t *testing.T) {
	pd, l := newSeamTestPopData(0)
	f := queuedFeed()
	pd.edm = f
	list(l.deny, "stays.example", "goes.example")
	if err := pd.GenerateRpzAxfr(); err != nil {
		t.Fatalf("GenerateRpzAxfr: %v", err)
	}
	drain(f)

	unlist(l.deny, "goes.example")
	if err := pd.GenerateRpzAxfr(); err != nil {
		t.Fatalf("GenerateRpzAxfr: %v", err)
	}
	us := drain(f)
	if len(us) != 1 || us[0].Full || len(us[0].Names) != 1 {
		t.Fatalf("rebuild: sent %+v; want one delta with one name", us)
	}
	if n := us[0].Names[0]; n.Name != dns.Fqdn("goes.example") || n.Filtered {
		t.Errorf("rebuild: %+v; want goes.example, not filtered", n)
	}

	// Nothing changed: no update at all.
	if err := pd.GenerateRpzAxfr(); err != nil {
		t.Fatalf("GenerateRpzAxfr: %v", err)
	}
	if us := drain(f); len(us) != 0 {
		t.Errorf("an identical rebuild sent %+v", us)
	}
}

func TestDecisionHash(t *testing.T) {
	entry := func(tags tapir.TagMask, added time.Time, ttl time.Duration) *tapir.TapirName {
		return &tapir.TapirName{Name: "x.example.", TagMask: tags, TimeAdded: added, TTL: ttl}
	}
	d := func(e *tapir.TapirName) decision {
		return decision{Name: "x.example.", Action: tapir.NXDOMAIN, Reason: Reason{
			Action: tapir.NXDOMAIN, Stage: StageDoubtlist,
			Sources: []ListHit{{Source: "feed", Entry: e}},
			Fired:   []RuleResult{{Rule: "numsources", Fired: true, Action: tapir.NXDOMAIN, Detail: "1 source"}},
		}}
	}
	base := decisionHash(d(entry(1, time.Unix(1, 0), time.Hour)))
	if h := decisionHash(d(entry(1, time.Unix(99, 0), 2*time.Hour))); h != base {
		t.Error("the time added or the TTL changes the hash")
	}
	if h := decisionHash(d(entry(3, time.Unix(1, 0), time.Hour))); h == base {
		t.Error("the tags do not change the hash")
	}
	other := d(entry(1, time.Unix(1, 0), time.Hour))
	other.Reason.Sources = append(other.Reason.Sources, ListHit{Source: "feed2"})
	if decisionHash(other) == base {
		t.Error("another source does not change the hash")
	}
}

// With EDM away long enough to fill the queue, pop neither builds full updates
// it cannot queue nor forgets that it owes one.
func TestEdmQueueFullDefersTheFullUpdate(t *testing.T) {
	pd, l := newSeamTestPopData(0)
	f := queuedFeed()
	f.queue = make(chan edmfeed.Update, 1)
	pd.edm = f
	list(l.deny, "a.example")
	if err := pd.GenerateRpzAxfr(); err != nil { // the full update fills the queue
		t.Fatalf("GenerateRpzAxfr: %v", err)
	}
	list(l.deny, "b.example")
	publishNow(t, pd, "b.example") // its delta does not fit
	if !f.wantFull.Load() || !f.dropToFull.Load() {
		t.Fatal("a dropped delta did not make pop owe a full update")
	}
	var logged bytes.Buffer
	f.logger = log.New(&logged, "", 0)
	pd.edmResync()
	if logged.Len() != 0 || len(f.queue) != 1 {
		t.Errorf("with the queue full, a full update was built and dropped: %q", logged.String())
	}

	<-f.queue // EDM is back; the sender takes the update
	pd.edmResync()
	us := drain(f)
	if len(us) != 1 || !us[0].Full || len(us[0].Names) != 2 {
		t.Fatalf("with room again: %+v; want one full update with both names", us)
	}
	if f.wantFull.Load() {
		t.Error("pop still owes a full update after queuing one")
	}
}

// swapHandler lets a test replace the fake EDM, as if it had restarted.
type swapHandler struct{ h atomic.Pointer[http.Handler] }

func (s *swapHandler) set(h http.Handler) { s.h.Store(&h) }
func (s *swapHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	(*s.h.Load()).ServeHTTP(w, r)
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Over HTTP to the fake: the startup full update, a delta, and the resync
// after EDM loses what it held.
func TestEdmFeedToFake(t *testing.T) {
	var sw swapHandler
	store := fake.NewStore(nil)
	sw.set(store.Handler())
	srv := httptest.NewServer(&sw)
	defer srv.Close()

	pd, l := newSeamTestPopData(0)
	f, err := newEdmFeed(srv.URL, "", "", "", "rpz.zone.", discardLogger())
	if err != nil {
		t.Fatalf("newEdmFeed: %v", err)
	}
	pd.edm = f
	list(l.deny, "early.example")
	if err := pd.GenerateRpzAxfr(); err != nil {
		t.Fatalf("GenerateRpzAxfr: %v", err)
	}
	eventually(t, "the full update", func() bool { return store.Why("early.example", time.Now()).Filtered })

	list(l.doubt, "late.example")
	publishNow(t, pd, "late.example")
	eventually(t, "the delta", func() bool { return store.Why("late.example", time.Now()).Filtered })
	w := store.Why("late.example", time.Now())
	if w.Policy.Action != "NXDOMAIN" || w.Policy.Rule != "numsources" || len(w.Sources) != 1 || w.Sources[0].Source != "feed" {
		t.Errorf("why late.example: %+v", w)
	}
	if before := store.Why("late.example", w.Since.Add(-time.Second)); before.Known {
		t.Errorf("late.example is known before it was listed: %+v", before)
	}

	// EDM restarts empty. The next delta is refused, and pop resyncs.
	fresh := fake.NewStore(nil)
	sw.set(fresh.Handler())
	list(l.doubt, "after.example")
	publishNow(t, pd, "after.example")
	eventually(t, "pop to see the 409", f.wantFull.Load)
	pd.edmResync() // the engine's one-second tick
	eventually(t, "the full resync", func() bool {
		now := time.Now()
		return fresh.Why("early.example", now).Filtered && fresh.Why("late.example", now).Filtered &&
			fresh.Why("after.example", now).Filtered
	})
	if f.wantFull.Load() {
		t.Error("pop still wants a full update after sending one")
	}
}
