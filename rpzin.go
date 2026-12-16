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
	"github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// The RPZ feeds come in through tdns's xfr package, as secondary zones of the
// same xfr.Server that serves the RPZ. xfr asks each upstream for its SOA,
// transfers by IXFR or AXFR, retries a feed that is down (at startup too),
// takes the upstream's NOTIFYs, and stops serving a copy past its SOA EXPIRE.
// Pop turns the version xfr holds of each feed into that source's list, and
// hands the names whose rule changed to the publication seam. After an IXFR it
// reads only the owners the delta changed; after a whole transfer, every one.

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
	// What OnUpdate has reported since the engine last took it: the newest
	// version, and the owners where it may differ from the one taken before.
	// whole: any owner may, a whole transfer was among them.
	mu      sync.Mutex
	next    *xfr.Snapshot
	changed map[string]bool
	whole   bool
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
	wake := func() {
		f.dirty.Store(true)
		select {
		case in.wake <- struct{}{}:
		default:
		}
	}
	z, err := in.server.AddZone(xfr.ZoneConfig{
		Name:      s.RpzZoneName,
		Upstreams: []xfr.PeerConf{{Addr: upstream, Key: xfr.NOKEY}},
		OnUpdate: func(snap *xfr.Snapshot, changed []string) {
			f.note(snap, changed)
			wake()
		},
		// The engine reads the state from xfr itself: it may have moved on
		// again by the time it looks.
		OnStatus: func(xfr.ZoneStatus) { wake() },
	})
	if err != nil {
		return nil, err
	}
	f.zone = z
	in.mu.Lock()
	in.feeds[z.ZoneName] = f
	in.mu.Unlock()
	// The first round may have called back before the feed was in the map.
	wake()
	return f, nil
}

// note records a version OnUpdate reported, and the owners where it may differ
// from the one before; nil: any may.
func (f *rpzFeed) note(snap *xfr.Snapshot, changed []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next = snap
	switch {
	case f.whole:
	case changed == nil:
		f.whole, f.changed = true, nil
	default:
		if f.changed == nil {
			f.changed = make(map[string]bool, len(changed))
		}
		for _, owner := range changed {
			f.changed[owner] = true
		}
	}
}

// take is the newest version noted, and the owners where it may differ from
// the version taken before; nil: any may. Engine goroutine.
func (f *rpzFeed) take() (*xfr.Snapshot, map[string]bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	changed := f.changed
	if f.whole {
		changed = nil
	}
	f.changed, f.whole = nil, false
	return f.next, changed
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

// holding is the feed whose zone qname is in, its apex included, or nil.
func (in *rpzFeeds) holding(qname string) *rpzFeed {
	if in == nil {
		return nil
	}
	name := dns.CanonicalName(qname)
	in.mu.RLock()
	defer in.mu.RUnlock()
	for off, end := 0, false; !end; off, end = dns.NextLabel(name, off) {
		if f := in.feeds[name[off:]]; f != nil {
			return f
		}
	}
	return nil
}

// answer answers a query for qname, a name in the feed, from the version xfr
// serves of it: the RRset of qtype, or else a CNAME (the rule), or NODATA, or
// NXDOMAIN for a name with nothing. SERVFAIL with no version served. xfr
// answers the SOA, AXFR and IXFR at the apex itself.
func (f *rpzFeed) answer(w dns.ResponseWriter, r *dns.Msg, qname string, qtype uint16) error {
	m := new(dns.Msg)
	m.SetReply(r)
	snap := f.zone.Snapshot()
	if snap == nil || snap.SOA == nil {
		m.Rcode = dns.RcodeServerFailure
		return w.WriteMsg(m)
	}
	m.Authoritative = true
	od := snap.Owner(qname)
	var rrsets []core.RRset
	if od != nil && od.RRtypes != nil {
		if qtype == dns.TypeANY {
			for _, t := range od.RRtypes.Keys() {
				if rrset, ok := od.RRtypes.Get(t); ok {
					rrsets = append(rrsets, rrset)
				}
			}
		} else if rrset, ok := od.RRtypes.Get(qtype); ok {
			rrsets = append(rrsets, rrset)
		} else if rrset, ok := od.RRtypes.Get(dns.TypeCNAME); ok {
			rrsets = append(rrsets, rrset)
		}
	}
	for _, rrset := range rrsets {
		m.Answer = append(m.Answer, rrset.RRs...)
	}
	if len(m.Answer) == 0 {
		if od == nil {
			m.Rcode = dns.RcodeNameError
		}
		m.Ns = append(m.Ns, snap.SOA)
	}
	return w.WriteMsg(m)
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
		snap, changed := f.take()
		if f.zone.Snapshot() == nil {
			// Past EXPIRE, or not loaded yet: no version is served.
			snap, changed = nil, nil
		}
		pd.applyFeed(f, snap, changed)
		if st := f.zone.Status(); !f.ended && (st.State != xfr.ZoneUnloaded || st.Err != nil) {
			f.ended = true
			close(f.loaded)
		}
	}
	pd.reportFeedStatus()
}

// applyFeed makes snap the version of the feed that its list holds, and
// touches the names whose rule changed. changed is the owners where snap may
// differ from the version the list holds, as OnUpdate reported them; nil: any
// may, and every owner of snap is read. A nil snap is no version: the feed is
// past EXPIRE, and its names leave the list until it is confirmed again.
// Engine goroutine.
func (pd *PopData) applyFeed(f *rpzFeed, snap *xfr.Snapshot, changed map[string]bool) {
	if snap == f.applied {
		return
	}
	var added, removed []tapir.Domain
	switch {
	case snap == nil:
		pd.Logger.Printf("RPZ feed %s: no version is served (expired); its names leave the %s list",
			f.zone.ZoneName, f.src.Name)
		added, removed = f.ingest.Commit()
	case changed == nil || f.applied == nil:
		for owner, od := range snap.Data {
			if name := f.listName(owner); name != "" {
				f.stage(name, od)
			}
		}
		added, removed = f.ingest.Commit()
	default:
		names := make([]string, 0, len(changed))
		for owner := range changed {
			if name := f.listName(owner); name != "" {
				names = append(names, name)
				f.stage(name, snap.Data[owner])
			}
		}
		added, removed = f.ingest.CommitNames(names)
	}
	f.applied = snap
	if len(added) == 0 && len(removed) == 0 {
		return
	}
	serial := uint32(0)
	if snap != nil {
		serial = snap.Serial
	}
	pd.Logger.Printf("RPZ feed %s: serial %d: %d names added or changed, %d removed", f.zone.ZoneName,
		serial, len(added), len(removed))
	pd.touchDomains(added, removed)
	pd.publishSoon(false)
}

// listName is the name in the list for owner, a canonical name in the feed's
// zone: owner without the zone. "" for the apex.
func (f *rpzFeed) listName(owner string) string {
	return strings.TrimSuffix(owner, f.zone.ZoneName)
}

// stage stages the rule at od, the owner of name in the list: its CNAME
// target is the action. Nothing is staged for an owner without one.
func (f *rpzFeed) stage(name string, od *xfr.OwnerData) {
	if od == nil || od.RRtypes == nil {
		return
	}
	rrset, ok := od.RRtypes.Get(dns.TypeCNAME)
	if !ok || len(rrset.RRs) == 0 {
		return
	}
	if cname, ok := rrset.RRs[0].(*dns.CNAME); ok {
		f.ingest.stageRule(name, cname.Target)
	}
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
