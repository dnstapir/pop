/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"fmt"
	"maps"
	"time"

	"github.com/dnstapir/tapir"
	"github.com/miekg/dns"
)

// rpzKey is a name's key in a snapshot's Data: its owner name in the RPZ, the
// same key a DNS query uses (see QueryResponder).
func (pd *PopData) rpzKey(name string) string { return dns.Fqdn(name) + pd.Rpz.ZoneName }

// rpzName is the rule for name: a CNAME whose target says what to do.
func (pd *PopData) rpzName(name string, action tapir.Action) *tapir.RpzName {
	cname := new(dns.CNAME)
	cname.Hdr = dns.RR_Header{
		Name:   pd.rpzKey(name),
		Rrtype: dns.TypeCNAME,
		Class:  dns.ClassINET,
		Ttl:    3600,
	}
	cname.Target = tapir.ActionToCNAMETarget[action]
	rr := dns.RR(cname)
	return &tapir.RpzName{Name: name, RR: &rr, Action: action}
}

// GenerateRpzAxfr rebuilds the whole RPZ from the lists: at startup, and on
// the GEN-OUTPUT command.
//
//  1. Every name on a denylist or a doubtlist is a candidate.
//  2. decide() settles each candidate: an allowlisted name passes whatever
//     else lists it (#175), and a doubtlisted one is filtered only when a
//     doubtlist rule fires.
//  3. The filtered names become the new zone, published with the SOA and NS
//     of the one before it.
//
// It also hands every decision to the EDM feed, and it covers whatever the
// publication seam had pending.
func (pd *PopData) GenerateRpzAxfr() error {
	pd.publishMu.Lock()
	defer pd.publishMu.Unlock()

	var deny = make(map[string]bool, 10000)
	var doubt = make(map[string]*tapir.TapirName, 10000)

	for bname, blist := range pd.Lists["denylist"] {
		pd.Logger.Printf("---> GenerateRpzAxfr: working on denylist %s (%d names)",
			bname, len(blist.Names))
		switch blist.Format {
		case "dawg":
			pd.Logger.Printf("Cannot list DAWG lists. Ignoring denylist %s.", bname)
		case "map":
			for k := range blist.Names {
				deny[k] = true
			}
		}
	}
	pd.DenylistedNames = deny
	pd.Logger.Printf("GenRpzAxfr: There are a total of %d Denylisted names in the sources", len(deny))

	// The candidate doubtlisted names. One that is also denylisted is a
	// denylist candidate already.
	for gname, glist := range pd.Lists["doubtlist"] {
		pd.Logger.Printf("---> GenRpzAxfr: working on doubtlist %s (%d names)",
			gname, len(glist.Names))
		switch glist.Format {
		case "map":
			for k, v := range glist.Names {
				if _, exists := pd.DenylistedNames[k]; exists {
					continue
				}
				if existing, exists := doubt[k]; exists {
					// Same name in several doubtlists: merge tags/actions.
					// Order-independent because OR is commutative.
					existing.TagMask |= v.TagMask
					existing.Action |= v.Action
				} else {
					v := v // copy; don't alias the map value
					doubt[k] = &v
				}
			}
		default:
			pd.Logger.Printf("*** Error: Doubtlist %s has unknown format \"%s\".", gname, glist.Format)
		}
	}
	pd.DoubtlistedNames = doubt
	pd.Logger.Printf("GenRpzAxfr: There are a total of %d candidate doubtlisted names in the sources", len(doubt))

	// A fresh Data map, published below as a new snapshot. A full rebuild
	// starts a new IXFR chain: a downstream that asks for IXFR from an older
	// serial gets the whole zone, which is correct.
	data := make(map[string]*tapir.RpzName, len(deny)+len(doubt))
	decisions := make([]decision, 0, len(deny)+len(doubt))
	emit := func(name string) {
		if !pd.validRpzName(dns.Fqdn(name)) {
			pd.Logger.Printf("GenRpzAxfr: %q cannot be an owner in RPZ %s; left out", name, pd.Rpz.ZoneName)
			return
		}
		action, reason := pd.decide(name)
		decisions = append(decisions, decision{Name: name, Action: action, Reason: reason})
		if action != tapir.ALLOWLIST {
			data[pd.rpzKey(name)] = pd.rpzName(name, action)
		}
	}
	for name := range deny {
		emit(name)
	}
	for name := range doubt {
		emit(name)
	}

	// The rebuild has decided every name there is, so nothing is pending any
	// more.
	now := time.Now()
	pd.gate.pending = map[string]struct{}{}
	pd.gate.lastPublish = now

	// Publish the new full zone, carrying SOA/NSrrs forward from the current
	// snapshot (set up by BootstrapRpzOutput). A rebuild that produced the
	// very same zone is not republished under a new serial: that would make
	// every downstream transfer it again for nothing.
	old := pd.snapshot.Load()
	if old != nil && rpzDataEqual(old.Data, data) {
		pd.Logger.Printf("GenerateRpzAxfr: rebuild produced identical content for %s; not republishing (serial stays %d)",
			pd.Rpz.ZoneName, pd.Rpz.CurrentSerial)
		// The reasons can have changed even so.
		pd.edmCompleteLocked(old.Serial, now, decisions)
		return nil
	}
	if old != nil {
		// Bump from the PUBLISHED serial, not from pd.Rpz.CurrentSerial. The
		// snapshot is what downstreams actually hold, and it is the only value
		// that cannot be rewound behind our back -- ParseOutputs re-reads the
		// serial cache into the counter and runs a second time at startup,
		// after the zone is already live.
		//
		// Not on the first publish: that one carries the serial restored from
		// the serial cache, which must not be skipped past.
		pd.Rpz.CurrentSerial = old.Serial + 1
	}
	snap := &ZoneSnapshot{
		ZoneName:  pd.Rpz.ZoneName,
		Serial:    pd.Rpz.CurrentSerial,
		Data:      data,
		IxfrChain: nil, // full rebuild invalidates the delta chain
	}
	if old != nil {
		snap.SOA = old.SOA
		snap.NSrrs = old.NSrrs
	}
	snap.SOA.Serial = pd.Rpz.CurrentSerial
	pd.snapshot.Store(snap)

	pd.Logger.Printf("GenerateRpzAxfr: published snapshot with %d RRs in %s (serial %d)",
		len(data), pd.Rpz.ZoneName, snap.Serial)
	pd.edmCompleteLocked(snap.Serial, now, decisions)
	return pd.NotifyDownstreams()
}

// rpzPublish is what GenerateRpzIxfr did.
type rpzPublish struct {
	Ixfr      RpzIxfr       // FromSerial == ToSerial: nothing changed, nothing published
	Decisions []decision    // one per name, for the EDM feed
	Snap      *ZoneSnapshot // the snapshot served now
}

// GenerateRpzIxfr decides each name again and publishes the RPZ that follows:
// one new snapshot, one IXFR delta. With no names it publishes nothing and
// returns the snapshot being served.
//
// names are the publication seam's pending names: fully qualified and
// distinct. The caller holds publishMu (publishPending).
//
// For each name:
//   - not filtered before, not now: nothing
//   - not filtered before, filtered now: ADD
//   - filtered before, not now: DELETE
//   - filtered before and now, with another action: DELETE + ADD
//   - filtered before and now, with the same action: nothing
func (pd *PopData) GenerateRpzIxfr(names []string) (rpzPublish, error) {
	// The delta is computed against the published snapshot and a NEW snapshot
	// is published at the end; snap is never mutated.
	snap := pd.snapshot.Load()
	if snap == nil {
		return rpzPublish{}, fmt.Errorf("GenerateRpzIxfr: no snapshot published yet")
	}

	decisions := make([]decision, 0, len(names))
	var removeData, addData []*tapir.RpzName
	for _, name := range names {
		action, reason := pd.decide(name)
		decisions = append(decisions, decision{Name: name, Action: action, Reason: reason})
		cur, inZone := snap.Data[pd.rpzKey(name)]
		switch {
		case !inZone && action == tapir.ALLOWLIST:
		case !inZone:
			addData = append(addData, pd.rpzName(name, action))
		case action == tapir.ALLOWLIST:
			removeData = append(removeData, cur)
		case cur.Action != action:
			removeData = append(removeData, cur)
			addData = append(addData, pd.rpzName(name, action))
		}
	}
	pd.Policy.Logger.Printf("GenerateRpzIxfr: %d names decided: %d rules removed, %d added",
		len(names), len(removeData), len(addData))

	if len(removeData) == 0 && len(addData) == 0 {
		return rpzPublish{Ixfr: RpzIxfr{FromSerial: snap.Serial, ToSerial: snap.Serial}, Decisions: decisions, Snap: snap}, nil
	}

	// From the published snapshot, for the same reason as in GenerateRpzAxfr:
	// pd.Rpz.CurrentSerial can be rewound by a re-run of ParseOutputs, and
	// publishing a CHANGED zone under a serial a downstream already holds is
	// exactly the failure #198 is about.
	curserial := snap.Serial
	newserial := curserial + 1 // XXX: serial wrap handled separately (see #166)
	thisixfr := RpzIxfr{
		FromSerial: curserial,
		ToSerial:   newserial,
		Removed:    removeData,
		Added:      addData,
	}

	// The next snapshot: a copy of the current Data with the delta applied,
	// plus a fresh IXFR chain (old + this delta, bounded). The old snapshot is
	// never mutated.
	//
	// The copy is shallow: unchanged entries share the *RpzName pointer with
	// the old snapshot. This is safe ONLY because a published *RpzName is never
	// mutated in place -- a change always makes a NEW *RpzName (rpzName). Do
	// not introduce in-place edits of RpzName fields, or snapshots would alias
	// mutable state and break immutability.
	newData := maps.Clone(snap.Data)
	if newData == nil {
		newData = map[string]*tapir.RpzName{}
	}
	for _, rpzn := range removeData {
		delete(newData, pd.rpzKey(rpzn.Name))
	}
	for _, rpzn := range addData {
		newData[pd.rpzKey(rpzn.Name)] = rpzn
	}

	// Fresh chain slice (never append onto the old snapshot's backing array),
	// oldest-first. Prune deltas all tracked downstreams have moved past, then
	// hard-bound to the most recent maxIxfrChain as a backstop.
	newChain := make([]RpzIxfr, 0, len(snap.IxfrChain)+1)
	newChain = append(newChain, snap.IxfrChain...)
	newChain = append(newChain, thisixfr)
	low, have := pd.downstreamSerials.lowest()
	newChain = pruneIxfrChain(newChain, low, have)
	if len(newChain) > maxIxfrChain {
		newChain = newChain[len(newChain)-maxIxfrChain:]
	}

	newsnap := &ZoneSnapshot{
		ZoneName:  snap.ZoneName,
		Serial:    newserial,
		SOA:       snap.SOA,
		NSrrs:     snap.NSrrs,
		Data:      newData,
		IxfrChain: newChain,
	}
	newsnap.SOA.Serial = newserial
	pd.snapshot.Store(newsnap)
	pd.Rpz.CurrentSerial = newserial

	if pd.Verbose {
		pd.Policy.Logger.Printf("GenRpzIxfr: published snapshot serial %d->%d (%d del, %d add); chain has %d IXFRs",
			curserial, newserial, len(removeData), len(addData), len(newChain))
	}
	return rpzPublish{Ixfr: thisixfr, Decisions: decisions, Snap: newsnap}, nil
}

// rpzDataEqual reports whether two published zone bodies are the same.
//
// Compared by name and action rather than by the dns.RR pointers, which differ
// on every rebuild even when the zone does not.
func rpzDataEqual(a, b map[string]*tapir.RpzName) bool {
	if len(a) != len(b) {
		return false
	}
	for name, ra := range a {
		rb, ok := b[name]
		if !ok || ra == nil || rb == nil || ra.Action != rb.Action {
			return false
		}
	}
	return true
}
