package main

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"dnstapir-pop/rig"

	"github.com/dnstapir/tapir"
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
	"github.com/spf13/viper"
)

// newFeedTestPopData is newSeamTestPopData with the feeds side, xfr running
// until the test ends. minRefresh bounds a feed's SOA REFRESH from below; the
// rig's feeds ask for 1 s.
func newFeedTestPopData(t *testing.T, minRefresh uint32) *PopData {
	t.Helper()
	pd, _ := newSeamTestPopData(0)
	out, err := newRpzOut("rpz.zone.", nil, []string{"127.0.0.1/32"}, nil,
		xfr.Timing{MinRefresh: minRefresh}, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	pd.rpzOut = out
	mustServe(pd, pd.snapshot.Load())
	pd.rpzIn = newRpzFeeds(out.server)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = out.server.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return pd
}

// feedSource is the source config of an RPZ feed at addr, as ParseSourcesNG
// builds it.
func feedSource(t *testing.T, id, typ, zone, addr string) *tapir.WBGlist {
	t.Helper()
	key := "sources." + id + ".upstream"
	viper.Set(key, addr)
	t.Cleanup(func() { viper.Set(key, "") })
	return &tapir.WBGlist{Name: id, Type: typ, RpzZoneName: zone, RpzUpstream: addr}
}

func mustFeed(t *testing.T, zone string) *rig.Feed {
	t.Helper()
	f, err := rig.NewFeed(zone)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	return f
}

// pump is the engine's part for the feeds and the seam, until cond holds.
func pump(t *testing.T, pd *PopData, within time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.After(within)
	for !cond() {
		select {
		case <-pd.rpzIn.wakeup():
			pd.refreshFeeds()
		case <-pd.publishTimer():
			if err := pd.publishPending(); err != nil {
				t.Fatal(err)
			}
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatalf("%s: not within %v", what, within)
		}
	}
}

// startFeed is ParseRpzFeed for src, with the engine pumped until it returns.
func startFeed(t *testing.T, pd *PopData, src *tapir.WBGlist, within time.Duration) {
	t.Helper()
	errc := make(chan error, 1)
	go func() { errc <- pd.ParseRpzFeed(src.Name, src) }()
	var err error
	returned := false
	pump(t, pd, within, "ParseRpzFeed returning", func() bool {
		select {
		case err = <-errc:
			returned = true
		default:
		}
		return returned
	})
	if err != nil {
		t.Fatal(err)
	}
}

func rpzHas(pd *PopData, name string) bool {
	return pd.rpzOut.zone.Snapshot().Owner(name+"rpz.zone.") != nil
}

func listNames(pd *PopData, src *tapir.WBGlist) []string {
	pd.mu.RLock()
	defer pd.mu.RUnlock()
	var names []string
	for n := range src.Names {
		names = append(names, n)
	}
	return names
}

func exchange(t *testing.T, addr string, m *dns.Msg) *dns.Msg {
	t.Helper()
	c := &dns.Client{Net: "tcp", Timeout: 5 * time.Second}
	r, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A feed is loaded before startup goes on, and what changes in it later
// reaches the RPZ: an added rule, and a removed one.
func TestFeedFlowsIntoTheRpz(t *testing.T) {
	pd := newFeedTestPopData(t, 1)
	feed := mustFeed(t, "deny.feed.test.")
	feed.Set("a.example.", rig.NXDOMAIN)
	src := feedSource(t, "denyfeed", "denylist", feed.Zone(), feed.Addr())

	startFeed(t, pd, src, 10*time.Second)
	if got := listNames(pd, src); len(got) != 1 || got[0] != "a.example." {
		t.Fatalf("after startup the list holds %v, want [a.example.]", got)
	}
	pump(t, pd, 5*time.Second, "a.example. in the RPZ", func() bool { return rpzHas(pd, "a.example.") })

	feed.Set("b.example.", rig.NXDOMAIN)
	feed.Remove("a.example.")
	pump(t, pd, 10*time.Second, "b.example. in and a.example. out", func() bool {
		return rpzHas(pd, "b.example.") && !rpzHas(pd, "a.example.")
	})
	if got := listNames(pd, src); len(got) != 1 || got[0] != "b.example." {
		t.Fatalf("the list holds %v, want [b.example.]", got)
	}
}

// Every NOTIFY reaching pop goes to xfr: one for a feed, from its upstream,
// has the feed refreshed at once; one for a zone pop does not pull is refused.
// Queries at a feed's apex are xfr's too, and pop answers none for the names
// in a feed.
func TestFeedNotifyThroughPopsHandler(t *testing.T) {
	pd := newFeedTestPopData(t, 600) // no polling to speak of
	feed := mustFeed(t, "deny.feed.test.")
	feed.Set("a.example.", rig.NXDOMAIN)
	src := feedSource(t, "denyfeed", "denylist", feed.Zone(), feed.Addr())
	startFeed(t, pd, src, 10*time.Second)
	addr := startDNS(t, pd)

	serial := feed.Set("b.example.", rig.NXDOMAIN)
	n := new(dns.Msg)
	n.SetNotify(feed.Zone())
	if r := exchange(t, addr, n); r.Rcode != dns.RcodeSuccess {
		t.Fatalf("NOTIFY for the feed: %s", dns.RcodeToString[r.Rcode])
	}
	pump(t, pd, 5*time.Second, "b.example. in the RPZ after NOTIFY", func() bool { return rpzHas(pd, "b.example.") })

	n = new(dns.Msg)
	n.SetNotify("other.zone.")
	if r := exchange(t, addr, n); r.Rcode == dns.RcodeSuccess {
		t.Fatal("NOTIFY for a zone pop does not pull: NOERROR, want a refusal")
	}

	q := new(dns.Msg)
	q.SetQuestion(feed.Zone(), dns.TypeSOA)
	r := exchange(t, addr, q)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || r.Answer[0].(*dns.SOA).Serial != serial {
		t.Fatalf("SOA of the feed: %s %v, want serial %d", dns.RcodeToString[r.Rcode], r.Answer, serial)
	}
	q = new(dns.Msg)
	q.SetQuestion("a.example."+feed.Zone(), dns.TypeCNAME)
	if r := exchange(t, addr, q); r.Rcode != dns.RcodeRefused {
		t.Fatalf("a name in the feed: %s, want REFUSED", dns.RcodeToString[r.Rcode])
	}
}

// A feed that is down at startup does not hold startup up, is reported, and
// is pulled when it comes up: here on its first NOTIFY. Its names are
// published through the seam.
func TestFeedDownAtStartupLoadsLater(t *testing.T) {
	pd := newFeedTestPopData(t, 1)
	status := make(chan tapir.ComponentStatusUpdate, 16)
	pd.ComponentStatusCh = status

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := l.Addr().String()
	l.Close() // nothing answers there yet

	src := feedSource(t, "latefeed", "denylist", "late.feed.test.", upstream)
	startFeed(t, pd, src, 30*time.Second)
	if got := listNames(pd, src); len(got) != 0 {
		t.Fatalf("a feed never loaded: the list holds %v", got)
	}
	if csu := lastStatus(status); csu.Status != tapir.StatusFail || !strings.Contains(csu.Msg, "late.feed.test. not loaded") {
		t.Fatalf("rpz-inbound status %v %q, want a failure naming the feed", csu.Status, csu.Msg)
	}

	feed, err := rig.NewFeedAt("late.feed.test.", upstream)
	if err != nil {
		t.Skipf("the feed's port was taken meanwhile: %v", err)
	}
	t.Cleanup(feed.Close)
	feed.Set("late.example.", rig.NXDOMAIN)
	n := new(dns.Msg)
	n.SetNotify(feed.Zone())
	if r := exchange(t, startDNS(t, pd), n); r.Rcode != dns.RcodeSuccess {
		t.Fatalf("NOTIFY for the feed: %s", dns.RcodeToString[r.Rcode])
	}
	pump(t, pd, 10*time.Second, "late.example. in the RPZ", func() bool { return rpzHas(pd, "late.example.") })
	if csu := lastStatus(status); csu.Status != tapir.StatusOK || csu.Msg != "RPZ feeds: 1 of 1 served" {
		t.Fatalf("rpz-inbound status %v %q once the feed loaded, want OK, 1 of 1 served", csu.Status, csu.Msg)
	}
}

// lastStatus is the newest status sent, or the zero one.
func lastStatus(ch chan tapir.ComponentStatusUpdate) tapir.ComponentStatusUpdate {
	var csu tapir.ComponentStatusUpdate
	for {
		select {
		case csu = <-ch:
		default:
			return csu
		}
	}
}

// A feed past EXPIRE has no version served, and its names leave the list and
// the RPZ until it is confirmed again.
func TestExpiredFeedLeavesTheRpz(t *testing.T) {
	pd := newFeedTestPopData(t, 1)
	feed := mustFeed(t, "deny.feed.test.")
	feed.Set("a.example.", rig.NXDOMAIN)
	src := feedSource(t, "denyfeed", "denylist", feed.Zone(), feed.Addr())
	startFeed(t, pd, src, 10*time.Second)
	pump(t, pd, 5*time.Second, "a.example. in the RPZ", func() bool { return rpzHas(pd, "a.example.") })

	f := pd.rpzIn.feed(feed.Zone())
	held := f.zone.Snapshot()
	pd.applyFeed(f, nil) // what the engine sees once xfr has let the copy expire
	if got := listNames(pd, src); len(got) != 0 {
		t.Fatalf("an expired feed: the list holds %v", got)
	}
	if rpzHas(pd, "a.example.") {
		t.Fatal("an expired feed: a.example. is still in the RPZ")
	}

	pd.applyFeed(f, held) // confirmed again
	if !rpzHas(pd, "a.example.") {
		t.Fatal("a feed confirmed again: a.example. is not back in the RPZ")
	}
}

// A rule a feed's list type cannot hold goes to the shared catchall bucket, and
// an action is read whatever its case.
func TestStageRuleSortsRules(t *testing.T) {
	pd, _ := newSeamTestPopData(0)
	allowCatch := &tapir.WBGlist{Name: "allow_catchall", Names: map[string]tapir.TapirName{}}
	doubtCatch := &tapir.WBGlist{Name: "doubt_catchall", Names: map[string]tapir.TapirName{}}
	pd.Lists["allowlist"]["allow_catchall"] = allowCatch
	pd.Lists["doubtlist"]["doubt_catchall"] = doubtCatch

	allow := &tapir.WBGlist{Name: "a", Type: "allowlist", Names: map[string]tapir.TapirName{}}
	ing := pd.newRpzFeedIngest(allow)
	ing.stageRule("ok.example.", "RPZ-PASSTHRU.")
	ing.stageRule("bad.example.", "rpz-drop.")
	added, _ := ing.Commit()
	if len(added) != 1 || added[0].Name != "ok.example." {
		t.Fatalf("allowlist feed added %v, want [ok.example.]", added)
	}
	if tn, ok := doubtCatch.Names["bad.example."]; !ok || tn.Action != tapir.DROP {
		t.Fatalf("a drop rule in an allowlist feed: doubt_catchall holds %v", doubtCatch.Names)
	}

	deny := &tapir.WBGlist{Name: "d", Type: "denylist", Names: map[string]tapir.TapirName{}}
	ing = pd.newRpzFeedIngest(deny)
	ing.stageRule("pass.example.", "rpz-passthru.")
	ing.stageRule("gone.example.", ".")
	if added, _ := ing.Commit(); len(added) != 1 || deny.Names["gone.example."].Action != tapir.NXDOMAIN {
		t.Fatalf("denylist feed added %v holding %v", added, deny.Names)
	}
	if _, ok := allowCatch.Names["pass.example."]; !ok {
		t.Fatalf("a passthru rule in a denylist feed: allow_catchall holds %v", allowCatch.Names)
	}
	// Nothing staged: every name goes.
	if _, removed := ing.Commit(); len(removed) != 1 || len(deny.Names) != 0 {
		t.Fatalf("an empty commit removed %v, leaving %v", removed, deny.Names)
	}
}
