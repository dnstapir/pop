/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package main

import (
	"time"

	"github.com/dnstapir/tapir"
)

// type WBGC map[string]*tapir.WBGlist

// 1. Iterate over all lists
// 2. Delete all items from the list that is in the ReaperData bucket for this time slot
// 3. Hand the deleted names to the publication seam (publish.go)
// 4. Delete the bucket from the ReaperData map
func (pd *PopData) Reaper(full bool) error {
	timekey := time.Now().Truncate(pd.ReaperInterval)
	// tpkg := tapir.MqttPkgIn{}
	tm := tapir.TapirMsg{}
	// The names leave pd.Lists first, so that decide() reflects the removal
	// when the seam publishes them. Once the seam holds them, it is the retry
	// source: it keeps them pending until a publish succeeds. So the buckets
	// can go as soon as the names are handed over.
	bucketsToClear := []*tapir.WBGlist{}
	pd.Logger.Printf("Reaper: working on time slot %s across all lists", timekey.Format(tapir.TimeLayout))
	for _, listtype := range []string{"allowlist", "doubtlist", "denylist"} {
		for listname, wbgl := range pd.Lists[listtype] {
			// This loop is here to ensure that we don't have any old data in the ReaperData bucket
			// that has already passed its time slot.
			for t, d := range wbgl.ReaperData {
				if t.Before(timekey) {
					if len(d) == 0 {
						continue
					}

					pd.Logger.Printf("Reaper: Warning: found old reaperdata for time slot %s (that has already passed). Moving %d names to current time slot (%s)", t.Format(tapir.TimeLayout), len(d), timekey.Format(tapir.TimeLayout))
					pd.mu.Lock()
					if _, exist := wbgl.ReaperData[timekey]; !exist {
						wbgl.ReaperData[timekey] = map[string]bool{}
					}
					for name := range d {
						wbgl.ReaperData[timekey][name] = true
					}
					// wbgl.ReaperData[timekey] = d
					delete(wbgl.ReaperData, t)
					pd.mu.Unlock()
				}
			}
			// pd.Logger.Printf("Reaper: working on %s %s", listtype, listname)
			if len(wbgl.ReaperData[timekey]) > 0 {
				pd.Logger.Printf("Reaper: list [%s][%s] has %d timekeys stored", listtype, listname,
					len(wbgl.ReaperData[timekey]))
				pd.mu.Lock()
				for name := range wbgl.ReaperData[timekey] {
					pd.Logger.Printf("Reaper: removing %s from %s %s", name, listtype, listname)
					delete(pd.Lists[listtype][listname].Names, name)
					tm.Removed = append(tm.Removed, tapir.Domain{Name: name})
				}
				pd.mu.Unlock()
				// Defer clearing this bucket until the publish succeeds (below).
				bucketsToClear = append(bucketsToClear, wbgl)
			}
		}
	}

	if len(tm.Removed) > 0 {
		// The names are gone from pd.Lists, so decide() reflects the removal.
		// Handing them to the publication seam is what makes them leave the
		// served zone; the seam keeps them pending until a publish succeeds,
		// so the ReaperData buckets are no longer needed as the retry source.
		pd.touchDomains(tm.Removed)
		pd.mu.Lock()
		for _, wbgl := range bucketsToClear {
			delete(wbgl.ReaperData, timekey)
		}
		pd.mu.Unlock()
		pd.publishSoon(false)
	}
	return nil
}
