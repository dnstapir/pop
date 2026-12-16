/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package fake

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"dnstapir-pop/edmfeed"
)

var t0 = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func filtered(name, action, source string) edmfeed.Name {
	return edmfeed.Name{Name: name, Filtered: true,
		Policy:  edmfeed.Policy{Action: action, Stage: "denylist"},
		Sources: []edmfeed.Source{{Source: source, List: "denylist"}}}
}

func passed(name string) edmfeed.Name {
	return edmfeed.Name{Name: name, Policy: edmfeed.Policy{Action: "PASSTHRU", Stage: "allowlist"},
		Sources: []edmfeed.Source{{Source: "allow", List: "allowlist"}}}
}

func apply(t *testing.T, s *Store, u edmfeed.Update) {
	t.Helper()
	if status, reply := s.Apply(u); status != http.StatusOK {
		t.Fatalf("update %d: %d %+v", u.Seq, status, reply)
	}
}

func TestWhyAtTime(t *testing.T) {
	s := NewStore(nil)
	apply(t, s, edmfeed.Update{Epoch: "e", Seq: 1, Full: true, Serial: 10, Time: t0,
		Names: []edmfeed.Name{filtered("bad.example.", "NXDOMAIN", "feed-a")}})
	apply(t, s, edmfeed.Update{Epoch: "e", Seq: 2, PrevSeq: 1, Serial: 11, Time: t0.Add(time.Hour),
		Names: []edmfeed.Name{filtered("bad.example.", "DROP", "feed-b")}})
	apply(t, s, edmfeed.Update{Epoch: "e", Seq: 3, PrevSeq: 2, Serial: 12, Time: t0.Add(2 * time.Hour),
		Names: []edmfeed.Name{passed("bad.example.")}})

	for _, c := range []struct {
		at       time.Time
		known    bool
		filtered bool
		action   string
		source   string
		serial   uint32
	}{
		{t0.Add(-time.Minute), false, false, "", "", 0},
		{t0, true, true, "NXDOMAIN", "feed-a", 10},
		{t0.Add(30 * time.Minute), true, true, "NXDOMAIN", "feed-a", 10},
		{t0.Add(time.Hour), true, true, "DROP", "feed-b", 11},
		{t0.Add(3 * time.Hour), true, false, "PASSTHRU", "allow", 12},
	} {
		w := s.Why("BAD.example", c.at) // case and the final dot do not matter
		if w.Known != c.known || w.Filtered != c.filtered || w.Serial != c.serial {
			t.Errorf("at %v: known %v filtered %v serial %d; want %v %v %d",
				c.at, w.Known, w.Filtered, w.Serial, c.known, c.filtered, c.serial)
			continue
		}
		if !c.known {
			continue
		}
		if w.Policy.Action != c.action || len(w.Sources) != 1 || w.Sources[0].Source != c.source {
			t.Errorf("at %v: %s from %+v; want %s from %s", c.at, w.Policy.Action, w.Sources, c.action, c.source)
		}
	}
}

func TestDeltaOutOfStepWantsFull(t *testing.T) {
	s := NewStore(nil)
	// A delta before any full update.
	if status, reply := s.Apply(edmfeed.Update{Epoch: "e", Seq: 1, PrevSeq: 0}); status != http.StatusConflict || !reply.WantFull {
		t.Errorf("a delta into an empty store: %d %+v, want 409 want_full", status, reply)
	}
	apply(t, s, edmfeed.Update{Epoch: "e", Seq: 1, Full: true, Time: t0})
	// A gap.
	if status, reply := s.Apply(edmfeed.Update{Epoch: "e", Seq: 3, PrevSeq: 2, Time: t0}); status != http.StatusConflict || !reply.WantFull {
		t.Errorf("a delta after a gap: %d %+v, want 409 want_full", status, reply)
	}
	// Another epoch: pop restarted.
	if status, _ := s.Apply(edmfeed.Update{Epoch: "f", Seq: 2, PrevSeq: 1, Time: t0}); status != http.StatusConflict {
		t.Errorf("a delta from another epoch: %d, want 409", status)
	}
	// In step.
	apply(t, s, edmfeed.Update{Epoch: "e", Seq: 2, PrevSeq: 1, Time: t0})
}

// A full update that leaves a name out takes it out of the RPZ, and one that
// repeats a decision does not restart it.
func TestFullUpdateReplaces(t *testing.T) {
	s := NewStore(nil)
	apply(t, s, edmfeed.Update{Epoch: "e", Seq: 1, Full: true, Serial: 1, Time: t0,
		Names: []edmfeed.Name{filtered("stays.example.", "NXDOMAIN", "a"), filtered("goes.example.", "NXDOMAIN", "a")}})
	apply(t, s, edmfeed.Update{Epoch: "g", Seq: 1, Full: true, Serial: 2, Time: t0.Add(time.Hour),
		Names: []edmfeed.Name{filtered("stays.example.", "NXDOMAIN", "a")}})

	at := t0.Add(2 * time.Hour)
	if w := s.Why("goes.example.", at); !w.Known || w.Filtered {
		t.Errorf("left out of a full update: %+v, want known and not filtered", w)
	}
	if w := s.Why("stays.example.", at); !w.Filtered || !w.Since.Equal(t0) || w.Serial != 1 {
		t.Errorf("repeated by a full update: filtered %v since %v serial %d; want filtered since %v, serial 1",
			w.Filtered, w.Since, w.Serial, t0)
	}
}

func TestWhyHandler(t *testing.T) {
	s := NewStore(nil)
	apply(t, s, edmfeed.Update{Epoch: "e", Seq: 1, Full: true, Serial: 7, Time: t0,
		Names: []edmfeed.Name{filtered("bad.example.", "NXDOMAIN", "feed-a")}})
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	get := func(q url.Values) (int, edmfeed.Why) {
		resp, err := http.Get(srv.URL + edmfeed.WhyPath + "?" + q.Encode())
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var w edmfeed.Why
		_ = json.NewDecoder(resp.Body).Decode(&w)
		return resp.StatusCode, w
	}
	status, w := get(url.Values{"name": {"bad.example"}, "at": {t0.Add(time.Minute).Format(time.RFC3339)}})
	if status != http.StatusOK || !w.Filtered || w.Policy == nil || w.Policy.Action != "NXDOMAIN" {
		t.Errorf("why: %d %+v", status, w)
	}
	if status, _ := get(url.Values{"name": {"bad.example"}, "at": {"yesterday"}}); status != http.StatusBadRequest {
		t.Errorf("a bad time: %d, want 400", status)
	}
	if status, _ := get(url.Values{}); status != http.StatusBadRequest {
		t.Errorf("no name: %d, want 400", status)
	}
}
