/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

// Tests for the immutable-snapshot concurrency model (#149):
//   - snapshot immutability,
//   - concurrency stress tests that MUST be run under `go test -race` -- the
//     regression tests for the concurrent map read/write panic the snapshot
//     model removes (they would have panicked against the old in-place code),
//   - the reaper's retry when a publish fails.
//
// Serving the zone is xfr's; rpzout_test.go tests pop's use of it.

import (
	"errors"
	"fmt"
	"io"
	"log"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dnstapir/tapir"
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

func discardLogger() *log.Logger { return log.New(io.Discard, "", 0) }

// --- snapshot immutability -------------------------------------------------

func TestSnapshotImmutability(t *testing.T) {
	pd := newSnapshotTestPopData()

	// Publish an initial snapshot with one name.
	rr := mustCNAME("evil.example.rpz.zone.", ".")
	pd.snapshot.Store(&ZoneSnapshot{
		ZoneName: "rpz.zone.",
		Serial:   2,
		Data: map[string]*tapir.RpzName{
			"evil.example.rpz.zone.": {Name: "evil.example.", RR: &rr, Action: tapir.NXDOMAIN},
		},
	})

	snap := pd.snapshot.Load()

	// Publishing a new snapshot must not mutate the one a reader already holds.
	pd.snapshot.Store(&ZoneSnapshot{ZoneName: "rpz.zone.", Serial: 3, Data: map[string]*tapir.RpzName{}})

	if snap.Serial != 2 {
		t.Errorf("held snapshot serial mutated: got %d, want 2", snap.Serial)
	}
	if _, ok := snap.Data["evil.example.rpz.zone."]; !ok {
		t.Errorf("held snapshot Data mutated: entry disappeared")
	}
	if cur := pd.snapshot.Load(); cur.Serial != 3 {
		t.Errorf("current snapshot serial = %d, want 3", cur.Serial)
	}
}

// --- concurrent serve + update (the -race regression test) -----------------
//
// Spawns readers that iterate the published snapshot's Data map while the
// "engine" repeatedly publishes new snapshots. Under the OLD in-place code
// this pattern (map iteration vs map write) is a hard runtime panic; under
// the snapshot model each reader holds an immutable map. Run with -race.

func TestConcurrentServeAndUpdate(t *testing.T) {
	pd := newSnapshotTestPopData()
	pd.snapshot.Store(&ZoneSnapshot{ZoneName: "rpz.zone.", Serial: 1, Data: map[string]*tapir.RpzName{}})

	const readers = 8
	const rounds = 200
	stop := make(chan struct{})
	var wg sync.WaitGroup

	// Readers: continuously Load() and iterate the immutable Data map.
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					snap := pd.snapshot.Load()
					n := 0
					for range snap.Data {
						n++
					}
					_ = n
				}
			}
		}()
	}

	// Engine: publish a fresh snapshot each round (fresh map, never mutated
	// after Store).
	for r := 0; r < rounds; r++ {
		data := make(map[string]*tapir.RpzName, r)
		for j := 0; j <= r%20; j++ {
			name := dns.Fqdn("n"+strconv.Itoa(j)+".example") + "rpz.zone."
			rr := mustCNAME(name, ".")
			data[name] = &tapir.RpzName{Name: name, RR: &rr, Action: tapir.NXDOMAIN}
		}
		pd.snapshot.Store(&ZoneSnapshot{ZoneName: "rpz.zone.", Serial: uint32(r + 2), Data: data})
	}
	close(stop)
	wg.Wait()
}

// --- real engine publish path under -race ----------------------------------
//
// Closes the gap that TestConcurrentServeAndUpdate left: that test published
// synthetic snapshots via Store(). This one drives the REAL GenerateRpzIxfr
// (the engine's incremental publish path -- copies snap.Data, applies the
// delta, hands it to xfr, Stores) on a single "engine" goroutine while readers
// iterate pop's snapshot and the version xfr serves. Under -race this
// exercises the actual production publish code against concurrent serving.

func TestGenerateRpzIxfrConcurrentWithReaders(t *testing.T) {
	pd := newSnapshotTestPopData()
	pd.Policy = PopPolicy{
		Logger:          discardLogger(),
		AllowlistAction: tapir.ALLOWLIST,
		DenylistAction:  tapir.NODATA,
		Doubtlist:       DoubtlistPolicy{NumSources: 1, NumSourcesAction: tapir.NXDOMAIN},
	}
	pd.Lists = map[string]map[string]*tapir.WBGlist{
		"allowlist": {},
		"denylist":  {},
		"doubtlist": {"feed": {Name: "feed", Type: "doubtlist", Format: "map", Names: map[string]tapir.TapirName{}}},
	}
	mustServe(pd, &ZoneSnapshot{ZoneName: "rpz.zone.", Serial: 1, SOA: mustSOA("rpz.zone.", 1), Data: map[string]*tapir.RpzName{}})

	const readers = 6
	const rounds = 150
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					snap := pd.snapshot.Load()
					for range snap.Data {
					}
					served := pd.rpzOut.zone.Snapshot()
					for range served.Data {
					}
					for range served.IxfrChain {
					}
				}
			}
		}()
	}

	// "Engine" goroutine: add then remove a name each round via the real
	// GenerateRpzIxfr publish path. (decide() with NumSources:1 makes a single
	// doubtlist hit NXDOMAIN, so adds produce output.)
	feed := pd.Lists["doubtlist"]["feed"]
	for r := 0; r < rounds; r++ {
		name := dns.Fqdn("n" + strconv.Itoa(r%32) + ".example")
		feed.Names[name] = tapir.TapirName{Name: name}
		if _, err := pd.GenerateRpzIxfr([]string{name}); err != nil {
			t.Fatalf("GenerateRpzIxfr add: %v", err)
		}
		delete(feed.Names, name)
		if _, err := pd.GenerateRpzIxfr([]string{name}); err != nil {
			t.Fatalf("GenerateRpzIxfr remove: %v", err)
		}
	}
	close(stop)
	wg.Wait()

	// Sanity: every round published twice, and the IXFR history stayed
	// within its bound.
	served := pd.rpzOut.zone.Snapshot()
	if want := uint32(1 + 2*rounds); served.Serial != want || pd.snapshot.Load().Serial != want {
		t.Errorf("xfr serves serial %d and pop holds %d, want both %d", served.Serial, pd.snapshot.Load().Serial, want)
	}
	if n := len(served.IxfrChain); n == 0 || n > maxIxfrDeltas {
		t.Errorf("the IXFR history holds %d deltas, want 1..%d", n, maxIxfrDeltas)
	}
}

// --- reaper retry (CodeRabbit reaper.go finding) ------------------------------
//
// If the publish fails, the expired names must still leave the served zone
// later. The reaper hands them to the publication seam, which keeps them
// pending until a publish succeeds; the ReaperData bucket is no longer the
// retry source.

func TestReaperRemovalSurvivesAFailedPublish(t *testing.T) {
	pd := newSnapshotTestPopData()
	serials := &flakySerials{}
	pd.rpzOut = mustRpzOut(serials)
	pd.Policy = PopPolicy{Logger: discardLogger(), AllowlistAction: tapir.ALLOWLIST, DenylistAction: tapir.NODATA,
		Doubtlist: DoubtlistPolicy{NumSources: 1, NumSourcesAction: tapir.NXDOMAIN}}
	pd.ReaperInterval = time.Minute

	// A doubtlist entry due for reaping in the current time slot, served.
	timekey := timeNowTrunc(pd.ReaperInterval)
	name := dns.Fqdn("expired.example")
	feed := &tapir.WBGlist{
		Name: "feed", Type: "doubtlist", Format: "map",
		Names:      map[string]tapir.TapirName{name: {Name: name}},
		ReaperData: map[time.Time]map[string]bool{timekey: {name: true}},
	}
	pd.Lists = map[string]map[string]*tapir.WBGlist{
		"allowlist": {}, "denylist": {}, "doubtlist": {"feed": feed},
	}
	mustServe(pd, &ZoneSnapshot{ZoneName: "rpz.zone.", Serial: 1, SOA: mustSOA("rpz.zone.", 1),
		Data: map[string]*tapir.RpzName{pd.rpzKey(name): pd.rpzName(name, tapir.NXDOMAIN)}})

	// The publish fails: the serial cannot be saved, so xfr will not serve it.
	serials.fail.Store(true)
	if err := pd.Reaper(false); err != nil {
		t.Fatalf("Reaper: %v", err)
	}
	if _, still := feed.Names[name]; still {
		t.Errorf("name should have been removed from Names")
	}
	if _, pending := pd.gate.pending[name]; !pending {
		t.Fatalf("the publish failed and %q is no longer pending: the removal is lost", name)
	}
	if pd.publishTimer() == nil {
		t.Errorf("the publish failed and no retry is scheduled")
	}
	if snap := pd.rpzOut.zone.Snapshot(); snap.Serial != 1 {
		t.Errorf("xfr serves serial %d after a failed publish, want 1", snap.Serial)
	}

	// Once the serial can be saved again, the retry removes it.
	serials.fail.Store(false)
	if err := pd.publishPending(); err != nil {
		t.Fatalf("publishPending: %v", err)
	}
	snap := pd.snapshot.Load()
	if _, still := snap.Data[pd.rpzKey(name)]; still {
		t.Errorf("%q is still served after the retry", name)
	}
	if snap.Serial != 2 || pd.rpzOut.zone.Snapshot().Serial != 2 {
		t.Errorf("serial %d (xfr %d) after the retry, want 2", snap.Serial, pd.rpzOut.zone.Snapshot().Serial)
	}
	if len(pd.gate.pending) != 0 {
		t.Errorf("names still pending after a successful publish: %v", pd.gate.pending)
	}
}

func timeNowTrunc(d time.Duration) time.Time { return time.Now().Truncate(d) }

// --- helpers ---------------------------------------------------------------

func newSnapshotTestPopData() *PopData {
	pd := &PopData{}
	pd.Logger = discardLogger()
	pd.Rpz = RpzData{ZoneName: "rpz.zone.", CurrentSerial: 1}
	pd.gate = newPublishGate(0)
	pd.rpzOut = mustRpzOut(nil)
	return pd
}

// mustRpzOut is the RPZ rpz.zone. in xfr, which 127.0.0.1 may transfer: with
// nobody allowed to, xfr keeps no IXFR history.
func mustRpzOut(serials xfr.SerialStore) *rpzOut {
	out, err := newRpzOut("rpz.zone.", nil, []string{"127.0.0.1/32"}, serials, xfr.Timing{}, discardLogger())
	if err != nil {
		panic(err)
	}
	return out
}

// mustServe makes snap pop's snapshot and xfr's first version of the RPZ, as
// the first full rebuild does.
func mustServe(pd *PopData, snap *ZoneSnapshot) {
	pd.publishMu.Lock()
	defer pd.publishMu.Unlock()
	pd.Rpz.CurrentSerial = snap.Serial
	serial, err := pd.publishRpz(snap, snap.Data, nil, nil)
	if err != nil {
		panic(err)
	}
	if serial != snap.Serial {
		panic(fmt.Sprintf("xfr published serial %d, want %d", serial, snap.Serial))
	}
	pd.snapshot.Store(snap)
}

// flakySerials is a serial store whose saves fail while fail is set.
type flakySerials struct{ fail atomic.Bool }

func (*flakySerials) Load(string) (uint32, bool, error) { return 0, false, nil }

func (f *flakySerials) Save(string, uint32) error {
	if f.fail.Load() {
		return errors.New("no space left on device")
	}
	return nil
}

func mustCNAME(owner, target string) dns.RR {
	rr := new(dns.CNAME)
	rr.Hdr = dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 3600}
	rr.Target = target
	return dns.RR(rr)
}

func mustSOA(zone string, serial uint32) dns.SOA {
	return dns.SOA{
		Hdr:     dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
		Ns:      "mname.",
		Mbox:    "hostmaster.",
		Serial:  serial,
		Refresh: 60, Retry: 60, Expire: 86400, Minttl: 60,
	}
}
