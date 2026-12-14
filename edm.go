/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dnstapir/tapir"
	"github.com/google/uuid"

	"dnstapir-pop/edmfeed"
)

// The EDM feed: with each publish, pop tells EDM which names changed decision
// and why (edmfeed has the contract). Only changed decisions are sent: pop
// keeps a hash of the decision it last sent for every filtered name, and a
// name goes out again only when that hash changes or it leaves the RPZ.
//
// The engine side (the hashes, the sequence numbers) is guarded by
// PopData.publishMu. A goroutine of its own sends the updates in order, so a
// slow or absent EDM never holds up the RPZ.

const (
	edmQueueLen   = 1024
	edmTimeout    = 30 * time.Second
	edmMaxBackoff = 30 * time.Second
)

type edmFeed struct {
	url    string
	client *http.Client
	logger *log.Logger
	zone   string

	// Engine side, guarded by PopData.publishMu.
	epoch   string
	seq     uint64
	started bool              // a full update has been queued in this epoch
	sent    map[string]uint64 // per filtered name, the hash of the decision last queued

	queue chan edmfeed.Update
	// wantFull: EDM asked for a full update, or one was lost; the engine sends
	// one as soon as the RPZ and the lists agree. dropToFull: until a full
	// update is queued, the sender discards deltas, which could not apply.
	wantFull   atomic.Bool
	dropToFull atomic.Bool
}

// newEdmFeed returns the feed to url, or nil when url is empty. caCert, cert
// and key are PEM files: the CA that EDM's certificate chains to (empty: the
// system's), and pop's client certificate and key (both or neither).
func newEdmFeed(url, caCert, cert, key, zone string, logger *log.Logger) (*edmFeed, error) {
	if url == "" {
		return nil, nil
	}
	if (cert == "") != (key == "") {
		return nil, errors.New("services.edm: cert and key go together")
	}
	var tlsConf *tls.Config
	var err error
	switch {
	case caCert != "" && cert != "":
		tlsConf, err = tapir.NewClientConfig(caCert, key, cert)
	case caCert != "":
		tlsConf, err = tapir.NewSimpleClientConfig(caCert)
	case cert != "":
		var pair tls.Certificate
		pair, err = tls.LoadX509KeyPair(cert, key)
		tlsConf = &tls.Config{Certificates: []tls.Certificate{pair}}
	}
	if err != nil {
		return nil, fmt.Errorf("services.edm: %w", err)
	}
	if tlsConf != nil {
		tlsConf.MinVersion = tls.VersionTLS12
	}
	f := &edmFeed{
		url:    strings.TrimSuffix(url, "/"),
		client: &http.Client{Timeout: edmTimeout, Transport: &http.Transport{TLSClientConfig: tlsConf}},
		logger: logger,
		zone:   zone,
		epoch:  uuid.NewString(),
		sent:   map[string]uint64{},
		queue:  make(chan edmfeed.Update, edmQueueLen),
	}
	go f.run()
	logger.Printf("EDM feed: posting decisions to %s%s (epoch %s)", f.url, edmfeed.UpdatePath, f.epoch)
	return f, nil
}

// --- what is sent ---------------------------------------------------------

// decisionHash covers what makes a decision different to EDM: the action, the
// stage, the rules that fired, and the sources with their tags. It leaves out
// what changes on every refresh of an unchanged decision (when a source added
// the name, its TTL) and the detail text, which follows from the rest.
func decisionHash(d decision) uint64 {
	h := fnv.New64a()
	fmt.Fprintf(h, "a%d|s%d", d.Action, d.Reason.Stage)
	if w := d.Reason.Winner; w != nil {
		fmt.Fprintf(h, "|w%s", w.Rule)
	}
	for _, r := range d.Reason.Fired {
		fmt.Fprintf(h, "|f%s:%d", r.Rule, r.Action)
	}
	for _, s := range d.Reason.Sources { // sorted by listOf
		fmt.Fprintf(h, "|src%s", s.Source)
		if s.Entry != nil {
			fmt.Fprintf(h, ":%d", s.Entry.TagMask)
		}
	}
	return h.Sum64()
}

func edmAction(a tapir.Action) string {
	if a == tapir.ALLOWLIST {
		return "PASSTHRU"
	}
	if s, ok := tapir.ActionToString[a]; ok {
		return s
	}
	return fmt.Sprintf("ACTION%d", a)
}

func tagNames(m tapir.TagMask) []string {
	var out []string
	for i, name := range tapir.DefinedTags {
		if m&(1<<i) != 0 {
			out = append(out, name)
		}
	}
	return out
}

// edmName is how a decision is sent.
func edmName(d decision) edmfeed.Name {
	n := edmfeed.Name{
		Name:     d.Name,
		Filtered: d.filtered(),
		Policy:   edmfeed.Policy{Action: edmAction(d.Action), Stage: d.Reason.Stage.String()},
	}
	if w := d.Reason.Winner; w != nil {
		n.Policy.Rule, n.Policy.Detail = w.Rule, w.Detail
	}
	for _, r := range d.Reason.Fired {
		n.Policy.Fired = append(n.Policy.Fired, edmfeed.Rule{Rule: r.Rule, Action: edmAction(r.Action), Detail: r.Detail})
	}
	list := d.Reason.Stage.String()
	for _, h := range d.Reason.Sources {
		s := edmfeed.Source{Source: h.Source, List: list}
		if e := h.Entry; e != nil {
			s.Tags = tagNames(e.TagMask)
			if !e.TimeAdded.IsZero() {
				t := e.TimeAdded
				s.TimeAdded = &t
			}
			s.TTL = int64(e.TTL / time.Second)
		}
		n.Sources = append(n.Sources, s)
	}
	return n
}

// changed returns the decisions that differ from what was last sent, and
// records them as sent. complete: decisions cover every name pop could
// filter, so a name sent as filtered and absent from them has left the RPZ.
func (f *edmFeed) changed(decisions []decision, complete bool) []edmfeed.Name {
	var out []edmfeed.Name
	var seen map[string]bool
	if complete {
		seen = make(map[string]bool, len(decisions))
	}
	for _, d := range decisions {
		if complete {
			seen[d.Name] = true
		}
		old, had := f.sent[d.Name]
		switch {
		case d.filtered():
			h := decisionHash(d)
			if had && old == h {
				continue
			}
			f.sent[d.Name] = h
			out = append(out, edmName(d))
		case had:
			delete(f.sent, d.Name)
			out = append(out, edmName(d))
		}
	}
	if complete {
		for name := range f.sent {
			if !seen[name] {
				delete(f.sent, name)
				out = append(out, edmfeed.Name{Name: name, Filtered: false,
					Policy: edmfeed.Policy{Action: "PASSTHRU", Stage: StageNone.String()}})
			}
		}
	}
	return out
}

// enqueue numbers u and queues it for the sender, and reports whether it
// could. Engine side.
func (f *edmFeed) enqueue(u edmfeed.Update) bool {
	u.Epoch, u.PrevSeq, u.Seq, u.Zone = f.epoch, f.seq, f.seq+1, f.zone
	select {
	case f.queue <- u:
		f.seq = u.Seq
		if u.Full {
			f.wantFull.Store(false)
		}
		return true
	default:
		// EDM has been away for a long time. What is queued is still sent, but
		// once it has gone this update is missing, so EDM needs a full update.
		f.logger.Printf("EDM feed: the queue is full; update %d dropped, a full update will follow", u.Seq)
		f.wantFull.Store(true)
		f.dropToFull.Store(true)
		return false
	}
}

// full queues every filtered decision as a full update. Engine side.
func (f *edmFeed) full(serial uint32, at time.Time, decisions []decision) {
	f.sent = make(map[string]uint64, len(decisions))
	names := make([]edmfeed.Name, 0, len(decisions))
	for _, d := range decisions {
		if d.filtered() {
			f.sent[d.Name] = decisionHash(d)
			names = append(names, edmName(d))
		}
	}
	f.started = true
	if f.enqueue(edmfeed.Update{Full: true, Serial: serial, Time: at, Names: names}) {
		f.logger.Printf("EDM feed: full update %d queued: %d filtered names (RPZ serial %d)", f.seq, len(names), serial)
	}
}

// delta queues the decisions that changed, if any. Engine side.
func (f *edmFeed) delta(serial uint32, at time.Time, decisions []decision, complete bool) {
	names := f.changed(decisions, complete)
	if len(names) == 0 {
		return
	}
	f.enqueue(edmfeed.Update{Serial: serial, Time: at, Names: names})
}

// --- the engine's calls ----------------------------------------------------

// edmDeltaLocked hands EDM the outcome of an incremental publish. The caller
// holds publishMu.
func (pd *PopData) edmDeltaLocked(res rpzPublish, at time.Time) {
	f := pd.edm
	if f == nil {
		return
	}
	if !f.started || f.wantFull.Load() {
		pd.edmFullLocked(res.Snap, at)
		return
	}
	f.delta(res.Snap.Serial, at, res.Decisions, false)
}

// edmCompleteLocked hands EDM the outcome of a full rebuild, whose decisions
// cover every candidate name. The caller holds publishMu.
func (pd *PopData) edmCompleteLocked(serial uint32, at time.Time, decisions []decision) {
	f := pd.edm
	if f == nil {
		return
	}
	if !f.started || f.wantFull.Load() {
		f.full(serial, at, decisions)
		return
	}
	f.delta(serial, at, decisions, true)
}

// edmFullLocked sends EDM every name in snap, decided again. Only right after
// a publish, or with nothing pending, do the lists and the RPZ agree, so only
// then is this what the RPZ means. The caller holds publishMu.
//
// With the queue full (EDM has been away a long time) it does nothing:
// deciding every name only to drop the result would cost a full update's work
// on every tick. wantFull stays set, so it is tried again once there is room.
func (pd *PopData) edmFullLocked(snap *ZoneSnapshot, at time.Time) {
	if snap == nil || len(pd.edm.queue) >= cap(pd.edm.queue) {
		return
	}
	decisions := make([]decision, 0, len(snap.Data))
	for _, rpzn := range snap.Data {
		action, reason := pd.decide(rpzn.Name)
		decisions = append(decisions, decision{Name: rpzn.Name, Action: action, Reason: reason})
	}
	pd.edm.full(snap.Serial, at, decisions)
}

// edmResync sends a full update when EDM wants one and nothing is waiting to
// be published; otherwise the next publish sends it. Engine goroutine, on its
// one-second tick.
func (pd *PopData) edmResync() {
	if pd.edm == nil || !pd.edm.wantFull.Load() {
		return
	}
	pd.publishMu.Lock()
	defer pd.publishMu.Unlock()
	if len(pd.gate.pending) > 0 {
		return
	}
	// No names: nothing is decided or published, and the served snapshot is
	// returned, pinned once by the publisher.
	res, err := pd.GenerateRpzIxfr(nil)
	if err != nil {
		return
	}
	pd.edmFullLocked(res.Snap, time.Now())
}

// --- the sender --------------------------------------------------------------

// run sends the queued updates in order, for the life of the process.
func (f *edmFeed) run() {
	backoff := time.Second
	for u := range f.queue {
		if f.dropToFull.Load() && !u.Full {
			continue
		}
		if u.Full {
			f.dropToFull.Store(false)
		}
		body, err := encodeUpdate(u)
		if err != nil {
			f.logger.Printf("EDM feed: encoding update %d: %v", u.Seq, err)
			f.wantFull.Store(true)
			f.dropToFull.Store(true)
			continue
		}
	send:
		for {
			status, reply, err := f.post(body)
			switch {
			case err == nil && status == http.StatusOK:
				backoff = time.Second
				break send
			case err == nil && status >= 400 && status < 500:
				// EDM does not hold what this update applies to (409), or
				// refused it outright. Either way only a full update helps; a
				// refused full update is retried, but not at once.
				f.logger.Printf("EDM feed: update %d (full %v) refused with %d: %s", u.Seq, u.Full, status, reply.Error)
				if u.Full {
					time.Sleep(backoff)
					backoff = min(backoff*2, edmMaxBackoff)
				}
				f.dropToFull.Store(true)
				f.wantFull.Store(true)
				break send
			default:
				f.logger.Printf("EDM feed: update %d not delivered (status %d, %v); retrying in %v", u.Seq, status, err, backoff)
				time.Sleep(backoff)
				backoff = min(backoff*2, edmMaxBackoff)
				if !u.Full && f.dropToFull.Load() {
					break send // a full update is coming; this one is moot
				}
			}
		}
	}
}

func encodeUpdate(u edmfeed.Update) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(u); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (f *edmFeed) post(body []byte) (int, edmfeed.Reply, error) {
	var reply edmfeed.Reply
	req, err := http.NewRequest(http.MethodPost, f.url+edmfeed.UpdatePath, bytes.NewReader(body))
	if err != nil {
		return 0, reply, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := f.client.Do(req)
	if err != nil {
		return 0, reply, err
	}
	defer resp.Body.Close()
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&reply) // best effort: the status decides
	return resp.StatusCode, reply, nil
}
