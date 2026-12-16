/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

// Package fake is a stand-in for EDM's side of the decision feed: it keeps the
// names pop says are filtered, why, and since when, and answers "why was this
// name filtered at that time". It holds everything in memory.
package fake

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"dnstapir-pop/edmfeed"
)

// maxBody bounds a request body after decompression. A full update for a
// million names is a few hundred megabytes of JSON.
const maxBody = 1 << 30

// event is one decision for a name, from At until the next event.
type event struct {
	At     time.Time
	Serial uint32
	Name   edmfeed.Name
}

// Store is the fake's state.
type Store struct {
	mu      sync.Mutex
	epoch   string
	seq     uint64
	current map[string]edmfeed.Name // the names filtered now, by key
	history map[string][]event      // every decision per name, oldest first
	logger  *log.Logger
}

// NewStore returns an empty store. logger may be nil.
func NewStore(logger *log.Logger) *Store {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &Store{
		current: map[string]edmfeed.Name{},
		history: map[string][]event{},
		logger:  logger,
	}
}

// key is how a name is looked up: DNS names do not differ by case.
func key(name string) string {
	name = strings.ToLower(name)
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}

// Apply takes one update. It returns the HTTP status to answer with.
func (s *Store) Apply(u edmfeed.Update) (int, edmfeed.Reply) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !u.Full && (u.Epoch == "" || u.Epoch != s.epoch || u.PrevSeq != s.seq) {
		s.logger.Printf("delta %s/%d on %d refused: this store holds %s/%d; asking for a full update",
			u.Epoch, u.Seq, u.PrevSeq, s.epoch, s.seq)
		return http.StatusConflict, edmfeed.Reply{Seq: s.seq, WantFull: true,
			Error: fmt.Sprintf("holding %s/%d, not %s/%d", s.epoch, s.seq, u.Epoch, u.PrevSeq)}
	}

	if u.Full {
		listed := make(map[string]bool, len(u.Names))
		for _, n := range u.Names {
			if n.Filtered {
				listed[key(n.Name)] = true
			}
		}
		// What the full update leaves out is no longer filtered.
		for k, n := range s.current {
			if !listed[k] {
				s.record(k, u, edmfeed.Name{Name: n.Name, Filtered: false,
					Policy: edmfeed.Policy{Action: "PASSTHRU", Stage: "none"}})
			}
		}
	}
	for _, n := range u.Names {
		if u.Full && !n.Filtered {
			continue // a full update lists the filtered names; nothing else is news
		}
		s.record(key(n.Name), u, n)
	}
	s.epoch, s.seq = u.Epoch, u.Seq
	s.logger.Printf("update %s/%d (full %v, serial %d): %d names; %d filtered now",
		u.Epoch, u.Seq, u.Full, u.Serial, len(u.Names), len(s.current))
	return http.StatusOK, edmfeed.Reply{Seq: s.seq}
}

// record notes n as the decision for k from u's time on. The caller holds mu.
func (s *Store) record(k string, u edmfeed.Update, n edmfeed.Name) {
	if n.Filtered {
		s.current[k] = n
	} else {
		delete(s.current, k)
	}
	at := u.Time
	h := s.history[k]
	if len(h) > 0 && reflect.DeepEqual(h[len(h)-1].Name, n) {
		// The same decision again (a full update after a resync, say): it
		// has held since the first time it was said.
		return
	}
	if len(h) > 0 && at.Before(h[len(h)-1].At) {
		// pop's clock went back (a restart on another host, say): keep the
		// history in order rather than reorder what was said.
		at = h[len(h)-1].At
	}
	s.history[k] = append(h, event{At: at, Serial: u.Serial, Name: n})
}

// Why answers for name at the time at.
func (s *Store) Why(name string, at time.Time) edmfeed.Why {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := edmfeed.Why{Name: name, At: at}
	h := s.history[key(name)]
	// The last event at or before at.
	i := sort.Search(len(h), func(i int) bool { return h[i].At.After(at) }) - 1
	if i < 0 {
		return w
	}
	e := h[i]
	w.Known, w.Filtered, w.Since, w.Serial = true, e.Name.Filtered, e.At, e.Serial
	p := e.Name.Policy
	w.Policy = &p
	w.Sources = e.Name.Sources
	return w
}

// Handler serves the POST of updates and the why query.
func (s *Store) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+edmfeed.UpdatePath, s.serveUpdate)
	mux.HandleFunc("GET "+edmfeed.WhyPath, s.serveWhy)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("fake-edm: writing the reply: %v", err)
	}
}

func (s *Store) serveUpdate(w http.ResponseWriter, r *http.Request) {
	var body io.Reader = r.Body
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, edmfeed.Reply{Error: "bad gzip body: " + err.Error()})
			return
		}
		defer zr.Close()
		body = zr
	}
	var u edmfeed.Update
	if err := json.NewDecoder(io.LimitReader(body, maxBody)).Decode(&u); err != nil {
		writeJSON(w, http.StatusBadRequest, edmfeed.Reply{Error: "bad update: " + err.Error()})
		return
	}
	status, reply := s.Apply(u)
	writeJSON(w, status, reply)
}

func (s *Store) serveWhy(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" {
		writeJSON(w, http.StatusBadRequest, edmfeed.Reply{Error: "name is required"})
		return
	}
	at := time.Now()
	if v := r.URL.Query().Get("at"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, edmfeed.Reply{Error: "at: want an RFC 3339 time: " + err.Error()})
			return
		}
		at = t
	}
	writeJSON(w, http.StatusOK, s.Why(name, at))
}
