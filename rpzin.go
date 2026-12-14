/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dnstapir/tapir"
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// The RPZ feeds come in through tdns's xfr package, as secondary zones of the
// same xfr.Server that serves the RPZ. xfr asks each upstream for its SOA,
// transfers by IXFR or AXFR, retries a feed that is down (at startup too),
// takes the upstream's NOTIFYs, and stops serving a copy past its SOA EXPIRE.
// Pop turns the version xfr holds of each feed into that source's list, and
// hands the names whose rule changed to the publication seam.

// feedLoadWait bounds how long startup waits for a feed's first round. A feed
// that has not loaded by then is pulled on regardless, and its names are
// published when it loads.
const feedLoadWait = 2 * time.Minute

// rpzFeed is one RPZ source pulled by xfr.
type rpzFeed struct {
	src    *tapir.WBGlist
	ingest *rpzFeedIngest
	zone   *xfr.Served

	// dirty is set by xfr's callbacks, on the feed's refresh goroutine, and
	// cleared by the engine when it looks.
	dirty atomic.Bool
	// loaded is closed once the first round has ended, loaded or failed.
	loaded chan struct{}

	// Engine goroutine only.
	applied *xfr.Snapshot // the version the list holds; nil: none
	ended   bool          // loaded is closed
}

// rpzFeeds is the RPZ feeds' xfr side.
type rpzFeeds struct {
	server *xfr.Server
	wake   chan struct{} // capacity 1: some feed is dirty

	mu    sync.RWMutex
	feeds map[string]*rpzFeed // by canonical zone name

	status string // the rpz-inbound status last reported; engine goroutine only
}

func newRpzFeeds(server *xfr.Server) *rpzFeeds {
	return &rpzFeeds{server: server, wake: make(chan struct{}, 1), feeds: map[string]*rpzFeed{}}
}

// add has xfr pull the feed s from upstream, unsigned. NOTIFYs are taken from
// the upstream's address only.
func (in *rpzFeeds) add(s *tapir.WBGlist, upstream string, ing *rpzFeedIngest) (*rpzFeed, error) {
	f := &rpzFeed{src: s, ingest: ing, loaded: make(chan struct{})}
	changed := func() {
		f.dirty.Store(true)
		select {
		case in.wake <- struct{}{}:
		default:
		}
	}
	z, err := in.server.AddZone(xfr.ZoneConfig{
		Name:      s.RpzZoneName,
		Upstreams: []xfr.PeerConf{{Addr: upstream, Key: xfr.NOKEY}},
		// The engine reads the version and the state from xfr itself: they
		// may have moved on again by the time it looks.
		OnUpdate: func(*xfr.Snapshot, bool) { changed() },
		OnStatus: func(xfr.ZoneStatus) { changed() },
	})
	if err != nil {
		return nil, err
	}
	f.zone = z
	in.mu.Lock()
	in.feeds[z.ZoneName] = f
	in.mu.Unlock()
	// The first round may have called back before the feed was in the map.
	changed()
	return f, nil
}

// feed is the feed of zone name, or nil.
func (in *rpzFeeds) feed(name string) *rpzFeed {
	if in == nil {
		return nil
	}
	in.mu.RLock()
	defer in.mu.RUnlock()
	return in.feeds[strings.ToLower(dns.Fqdn(name))]
}

// list is the feeds, in zone order.
func (in *rpzFeeds) list() []*rpzFeed {
	in.mu.RLock()
	defer in.mu.RUnlock()
	var feeds []*rpzFeed
	for _, name := range slices.Sorted(maps.Keys(in.feeds)) {
		feeds = append(feeds, in.feeds[name])
	}
	return feeds
}

// wakeup is what the engine waits on; nil with no feeds side.
func (in *rpzFeeds) wakeup() <-chan struct{} {
	if in == nil {
		return nil
	}
	return in.wake
}

// serves reports whether a query is xfr's to answer: one at a feed's apex.
// xfr answers the SOA and refuses the rest, transfers included.
func (in *rpzFeeds) serves(r *dns.Msg) bool {
	return in != nil && r.Opcode == dns.OpcodeQuery && len(r.Question) == 1 &&
		in.feed(r.Question[0].Name) != nil
}

// refreshFeeds brings each feed's list up to the version xfr holds of it.
// Engine goroutine.
func (pd *PopData) refreshFeeds() {
	if pd.rpzIn == nil {
		return
	}
	for _, f := range pd.rpzIn.list() {
		if !f.dirty.Swap(false) {
			continue
		}
		pd.applyFeed(f, f.zone.Snapshot())
		if st := f.zone.Status(); !f.ended && (st.State != xfr.ZoneUnloaded || st.Err != nil) {
			f.ended = true
			close(f.loaded)
		}
	}
	pd.reportFeedStatus()
}

// applyFeed makes snap the version of the feed that its list holds, and
// touches the names whose rule changed. A nil snap is no version: the feed is
// past EXPIRE, and its names leave the list until it is confirmed again.
// Engine goroutine.
func (pd *PopData) applyFeed(f *rpzFeed, snap *xfr.Snapshot) {
	if snap == f.applied {
		return
	}
	if snap != nil {
		zone := f.zone.ZoneName
		for owner, od := range snap.Data {
			if od == nil || od.RRtypes == nil {
				continue
			}
			rrset, ok := od.RRtypes.Get(dns.TypeCNAME)
			if !ok || len(rrset.RRs) == 0 {
				continue
			}
			cname, ok := rrset.RRs[0].(*dns.CNAME)
			name := strings.TrimSuffix(owner, zone)
			if !ok || name == "" {
				continue
			}
			f.ingest.stageRule(name, cname.Target)
		}
	} else {
		pd.Logger.Printf("RPZ feed %s: no version is served (expired); its names leave the %s list",
			f.zone.ZoneName, f.src.Name)
	}
	f.applied = snap
	added, removed := f.ingest.Commit()
	if len(added) == 0 && len(removed) == 0 {
		return
	}
	serial := uint32(0)
	if snap != nil {
		serial = snap.Serial
	}
	pd.Logger.Printf("RPZ feed %s: serial %d: %d names added, %d removed", f.zone.ZoneName, serial,
		len(added), len(removed))
	pd.touchDomains(added, removed)
	pd.publishSoon(false)
}

// reportFeedStatus sends an rpz-inbound status when it has changed: Fail
// naming each feed that is expired, not loaded or failing to refresh, and OK
// otherwise, naming those still on their first round. Engine goroutine.
func (pd *PopData) reportFeedStatus() {
	in := pd.rpzIn
	if in == nil || pd.ComponentStatusCh == nil {
		return
	}
	var bad, loading, why []string
	feeds := in.list()
	served := 0
	for _, f := range feeds {
		st := f.zone.Status()
		if st.Err != nil {
			why = append(why, fmt.Sprintf("%s: %v", f.zone.ZoneName, st.Err))
		}
		switch {
		case st.State == xfr.ZoneExpired:
			bad = append(bad, f.zone.ZoneName+" expired")
		case st.State == xfr.ZoneUnloaded && st.Err != nil:
			bad = append(bad, f.zone.ZoneName+" not loaded")
		case st.State == xfr.ZoneUnloaded:
			loading = append(loading, f.zone.ZoneName+" loading")
		case st.Err != nil:
			served++
			bad = append(bad, f.zone.ZoneName+" failing to refresh")
		default:
			served++
		}
	}
	csu := tapir.ComponentStatusUpdate{
		Component: "rpz-inbound",
		Status:    tapir.StatusOK,
		Msg:       fmt.Sprintf("RPZ feeds: %d of %d served", served, len(feeds)),
		TimeStamp: time.Now(),
	}
	if len(bad) > 0 {
		csu.Status = tapir.StatusFail
	}
	if notes := slices.Concat(bad, loading); len(notes) > 0 {
		csu.Msg += "; " + strings.Join(notes, ", ")
	}
	// The error text is left out of the message: it carries port numbers that
	// differ on every attempt, and the message is what is compared.
	if csu.Msg == in.status {
		return
	}
	in.status = csu.Msg
	pd.Logger.Print(csu.Msg)
	for _, w := range why {
		pd.Logger.Printf("RPZ feed %s", w)
	}
	pd.ComponentStatusCh <- csu
}
