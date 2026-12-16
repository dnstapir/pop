/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/dnstapir/tapir"
	"github.com/miekg/dns"
	"github.com/spf13/viper"
)

// The publication seam.
//
// An input -- an MQTT observation, an upstream RPZ feed delta, a reaper expiry
// -- changes pop's lists and then only records which names it touched. It
// publishes nothing itself.
//
// Publishing is paced: at once when pop has not published for a cadence, and
// otherwise at the last publish plus the cadence. A burst therefore becomes
// one publish, not one per message. Each publish decides every touched name
// once, against the lists as they stand at that moment, and hands the result
// to both outputs: the RPZ (one IXFR delta, one NOTIFY round) and the EDM
// feed (one POST, with the names whose decision changed).
//
// Deciding at publish time is what merges the inputs: a name added and removed
// again within a cadence is decided once, finds itself as it was, and changes
// nothing.

// DefaultPublishCadence is the shortest time between two publishes when the
// configuration does not set services.rpz.publishcadence.
const DefaultPublishCadence = 5 * time.Second

// minRetry is the shortest wait before a failed publish is tried again.
const minRetry = time.Second

// decision is what decide() says about one name.
type decision struct {
	Name   string // fully qualified, as the lists hold it, without the RPZ zone
	Action tapir.Action
	Reason Reason
}

func (d decision) filtered() bool { return d.Action != tapir.ALLOWLIST }

// publishGate holds what waits to be published and when it may be. All of it
// is guarded by PopData.publishMu.
type publishGate struct {
	cadence     time.Duration
	pending     map[string]struct{} // names whose decision may have changed
	lastPublish time.Time
	timer       *time.Timer // set while a publish is scheduled
}

func newPublishGate(cadence time.Duration) publishGate {
	return publishGate{cadence: cadence, pending: map[string]struct{}{}}
}

// publishCadence reads services.rpz.publishcadence.
func publishCadence() (time.Duration, error) {
	const key = "services.rpz.publishcadence"
	if !viper.IsSet(key) {
		return DefaultPublishCadence, nil
	}
	s := viper.GetString(key)
	d, err := time.ParseDuration(s)
	switch {
	case err != nil:
		return 0, fmt.Errorf("%s: %q is not a duration such as \"5s\": %w", key, s, err)
	case d < 0:
		return 0, fmt.Errorf("%s: %q is negative", key, s)
	}
	return d, nil
}

// wait is how long to hold a publish requested at now: zero to publish at
// once.
func (g *publishGate) wait(now time.Time, urgent bool) time.Duration {
	if urgent || g.lastPublish.IsZero() {
		return 0
	}
	if since := now.Sub(g.lastPublish); since < g.cadence {
		return g.cadence - since
	}
	return 0
}

// arm schedules a publish in d, unless one is scheduled already.
func (g *publishGate) arm(d time.Duration) {
	if g.timer == nil {
		g.timer = time.NewTimer(d)
	}
}

func (g *publishGate) disarm() {
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
}

// validRpzName reports whether name can be an owner in the RPZ: name plus the
// zone must be a domain name a DNS message can carry. One that cannot would
// break every transfer of the zone, so it is left out.
func (pd *PopData) validRpzName(name string) bool {
	if name == "" || name == "." {
		return false
	}
	_, ok := dns.IsDomainName(name + pd.Rpz.ZoneName)
	return ok
}

// touch records that the decision for each name may have changed. It is
// called by whatever changed the lists, after changing them.
func (pd *PopData) touch(names ...string) {
	pd.publishMu.Lock()
	defer pd.publishMu.Unlock()
	for _, n := range names {
		n = dns.Fqdn(n)
		if !pd.validRpzName(n) {
			pd.Logger.Printf("publish: %q cannot be an owner in RPZ %s; left out", n, pd.Rpz.ZoneName)
			continue
		}
		pd.gate.pending[n] = struct{}{}
	}
}

// touchDomains is touch for the names of an update.
func (pd *PopData) touchDomains(lists ...[]tapir.Domain) {
	var names []string
	for _, l := range lists {
		for _, d := range l {
			names = append(names, d.Name)
		}
	}
	pd.touch(names...)
}

// publishSoon publishes what is pending at once when pop has been idle for a
// cadence, or when urgent; otherwise it makes sure the engine's timer will.
// Engine goroutine.
func (pd *PopData) publishSoon(urgent bool) {
	pd.publishMu.Lock()
	if len(pd.gate.pending) == 0 {
		pd.publishMu.Unlock()
		return
	}
	if w := pd.gate.wait(time.Now(), urgent); w > 0 {
		pd.gate.arm(w)
		pd.publishMu.Unlock()
		return
	}
	pd.publishMu.Unlock()
	if err := pd.publishPending(); err != nil {
		pd.Logger.Printf("publish: %v", err)
	}
}

// publishTimer is what the engine waits on for a scheduled publish; nil when
// none is scheduled.
func (pd *PopData) publishTimer() <-chan time.Time {
	pd.publishMu.Lock()
	defer pd.publishMu.Unlock()
	if pd.gate.timer == nil {
		return nil
	}
	return pd.gate.timer.C
}

// publishPending decides every pending name and publishes the result to the
// RPZ and to EDM. On failure the names stay pending and a retry is scheduled.
// Engine goroutine.
func (pd *PopData) publishPending() error {
	pd.publishMu.Lock()
	pd.gate.disarm()
	if len(pd.gate.pending) == 0 {
		pd.publishMu.Unlock()
		return nil
	}
	if !pd.rpzOut.published() {
		// Nothing is served before the first full rebuild, and it decides
		// every name there is: these wait for it, rather than going out as a
		// first version holding only them.
		pd.publishMu.Unlock()
		return nil
	}
	names := slices.Sorted(maps.Keys(pd.gate.pending))
	res, err := pd.GenerateRpzIxfr(names)
	if err != nil {
		pd.gate.arm(max(pd.gate.cadence, minRetry))
		pd.publishMu.Unlock()
		return fmt.Errorf("%d names stay pending, retry scheduled: %w", len(names), err)
	}
	// xfr NOTIFYs the downstreams of a new version itself.
	now := time.Now()
	pd.clearPendingLocked(now)
	pd.edmDeltaLocked(res, now)
	pd.publishMu.Unlock()
	return nil
}

// clearPendingLocked records a publish that covered every pending name. The
// caller holds publishMu.
func (pd *PopData) clearPendingLocked(now time.Time) {
	pd.gate.disarm()
	pd.gate.pending = map[string]struct{}{}
	pd.gate.lastPublish = now
}
