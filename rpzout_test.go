/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dnstapir/tapir"
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// Pop's use of xfr: xfr answers the RPZ's SOA, AXFR and IXFR queries and
// hands pop's handler the rest, transfers only to those allowed, and NOTIFYs
// the downstreams of each version.

// startDNS serves pop's handlers over TCP on 127.0.0.1, as DnsEngine does, and
// returns the address.
func startDNS(t *testing.T, pd *PopData) string {
	t.Helper()
	conf := &Config{PopData: pd}
	conf.Loggers.Dnsengine = discardLogger()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	srv := &dns.Server{Listener: l, NotifyStartedFunc: func() { close(started) }}
	installHandlers(conf, srv)
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return l.Addr().String()
}

// transfer is what an AXFR (from 0) or IXFR (from a serial) of rpz.zone. at
// addr answers.
func transfer(addr string, ixfrFrom uint32) ([]dns.RR, error) {
	m := new(dns.Msg)
	if ixfrFrom == 0 {
		m.SetAxfr("rpz.zone.")
	} else {
		m.SetIxfr("rpz.zone.", ixfrFrom, "mname.", "hostmaster.")
	}
	ch, err := new(dns.Transfer).In(m, addr)
	if err != nil {
		return nil, err
	}
	var out []dns.RR
	for env := range ch {
		if env.Error != nil {
			return nil, env.Error
		}
		out = append(out, env.RR...)
	}
	return out, nil
}

// shape is records as "TYPE serial-or-owner", for comparing transfers.
func shape(rrs []dns.RR) string {
	var out []string
	for _, rr := range rrs {
		switch rr := rr.(type) {
		case *dns.SOA:
			out = append(out, "SOA "+strconv.Itoa(int(rr.Serial)))
		default:
			out = append(out, dns.TypeToString[rr.Header().Rrtype]+" "+rr.Header().Name)
		}
	}
	return strings.Join(out, ", ")
}

func TestRpzServedThroughXfr(t *testing.T) {
	pd, l := newSeamTestPopData(0)
	addr := startDNS(t, pd)

	list(l.doubt, "a.example")
	pd.touch("a.example")
	pd.publishSoon(false)

	cases := []struct {
		what string
		from uint32
		want string
	}{
		{"AXFR", 0, "SOA 2, CNAME a.example.rpz.zone., SOA 2"},
		{"IXFR from 1: the delta", 1, "SOA 2, SOA 1, SOA 2, CNAME a.example.rpz.zone., SOA 2"},
		{"IXFR from 2: current, a single SOA (RFC 1995 section 2)", 2, "SOA 2"},
	}
	for _, c := range cases {
		rrs, err := transfer(addr, c.from)
		if err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		if got := shape(rrs); got != c.want {
			t.Errorf("%s: got %s, want %s", c.what, got, c.want)
		}
	}

	// A query for a rule is pop's own, answered from its snapshot.
	m := new(dns.Msg)
	m.SetQuestion("a.example.rpz.zone.", dns.TypeCNAME)
	r, _, err := (&dns.Client{Net: "tcp"}).Exchange(m, addr)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Answer) != 1 || r.Answer[0].(*dns.CNAME).Target != tapir.ActionToCNAMETarget[tapir.NXDOMAIN] {
		t.Errorf("the rule for a.example: got %v, want the NXDOMAIN CNAME", r.Answer)
	}
	// And the SOA at the apex is xfr's, at the same serial.
	m.SetQuestion("rpz.zone.", dns.TypeSOA)
	if r, _, err = (&dns.Client{Net: "tcp"}).Exchange(m, addr); err != nil {
		t.Fatal(err)
	}
	if len(r.Answer) != 1 || r.Answer[0].(*dns.SOA).Serial != 2 {
		t.Errorf("SOA: got %v, want serial 2", r.Answer)
	}
	// Another type at the apex is handed to pop: the name exists.
	m.SetQuestion("rpz.zone.", dns.TypeA)
	if r, _, err = (&dns.Client{Net: "tcp"}).Exchange(m, addr); err != nil {
		t.Fatal(err)
	}
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 || len(r.Ns) != 1 {
		t.Errorf("A at the apex: %s %v %v, want NODATA with the SOA", dns.RcodeToString[r.Rcode], r.Answer, r.Ns)
	}
	// The RPZ takes no NOTIFY: pop is its primary.
	n := new(dns.Msg)
	n.SetNotify("rpz.zone.")
	if r, _, err = (&dns.Client{Net: "tcp"}).Exchange(n, addr); err != nil {
		t.Fatal(err)
	}
	if r.Rcode != dns.RcodeRefused {
		t.Errorf("NOTIFY for the RPZ: %s, want REFUSED", dns.RcodeToString[r.Rcode])
	}
}

// Only the downstreams and services.rpz.allowtransfer may transfer the zone.
func TestRpzTransferRefusedToOthers(t *testing.T) {
	pd, _ := newSeamTestPopData(0)
	out, err := newRpzOut("rpz.zone.", nil, []string{"192.0.2.0/24"}, nil, xfr.Timing{}, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	pd.rpzOut = out
	mustServe(pd, pd.snapshot.Load())
	addr := startDNS(t, pd)
	if rrs, err := transfer(addr, 0); err == nil {
		t.Errorf("an AXFR from 127.0.0.1, which may not transfer, got %s", shape(rrs))
	}
}

// Nothing is served before the first full rebuild: a downstream keeps the
// copy it has rather than being handed an empty or partial zone. Changes
// before it wait for it.
func TestNothingServedBeforeTheFirstRebuild(t *testing.T) {
	pd, l := newSeamTestPopData(0)
	pd.rpzOut = mustRpzOut(nil) // as BootstrapRpzOutput leaves it: nothing published
	addr := startDNS(t, pd)

	list(l.doubt, "early.example")
	pd.touch("early.example")
	pd.publishSoon(false)
	if pd.rpzOut.published() {
		t.Fatal("a change before the first full rebuild was published on its own")
	}
	if _, pending := pd.gate.pending["early.example."]; !pending {
		t.Fatal("the change before the first full rebuild was dropped")
	}
	m := new(dns.Msg)
	m.SetQuestion("rpz.zone.", dns.TypeSOA)
	r, _, err := (&dns.Client{Net: "tcp"}).Exchange(m, addr)
	if err != nil {
		t.Fatal(err)
	}
	if r.Rcode != dns.RcodeServerFailure {
		t.Errorf("SOA before anything is published: rcode %s, want SERVFAIL", dns.RcodeToString[r.Rcode])
	}

	if err := pd.GenerateRpzAxfr(); err != nil {
		t.Fatalf("GenerateRpzAxfr: %v", err)
	}
	if len(pd.gate.pending) != 0 {
		t.Errorf("still pending after the full rebuild: %v", pd.gate.pending)
	}
	rrs, err := transfer(addr, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := shape(rrs), "SOA 1, CNAME early.example.rpz.zone., SOA 1"; got != want {
		t.Errorf("AXFR after the first full rebuild: got %s, want %s", got, want)
	}
}

// Each version is NOTIFYed to the downstreams, and the status updater hears
// that they answer.
func TestRpzNotifiesDownstreams(t *testing.T) {
	notifies := make(chan uint32, 10)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	downstream := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			if r.Opcode == dns.OpcodeNotify && len(r.Answer) == 1 {
				notifies <- r.Answer[0].(*dns.SOA).Serial
			}
			m := new(dns.Msg)
			m.SetReply(r)
			_ = w.WriteMsg(m)
		})}
	go func() { _ = downstream.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = downstream.Shutdown() })
	port := pc.LocalAddr().(*net.UDPAddr).Port

	pd, l := newSeamTestPopData(0)
	pd.Downstreams = map[string]RpzDownstream{"127.0.0.1": {Address: "127.0.0.1", Port: port}}
	out, err := newRpzOut("rpz.zone.", pd.Downstreams, nil, nil, xfr.Timing{}, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	pd.rpzOut = out
	pd.ComponentStatusCh = make(chan tapir.ComponentStatusUpdate, 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go pd.RunRpzOutput(ctx)

	want := func(serial uint32) {
		t.Helper()
		select {
		case got := <-notifies:
			if got != serial {
				t.Errorf("NOTIFY for serial %d, want %d", got, serial)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no NOTIFY for serial %d", serial)
		}
	}
	mustServe(pd, pd.snapshot.Load())
	want(1)
	list(l.doubt, "b.example")
	pd.touch("b.example")
	pd.publishSoon(false)
	want(2)

	// The answer is in once the tracker says so.
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := pd.rpzOut.zone.NotifyStatus()
		if len(st) == 1 && st[0].State == "ok" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("NOTIFY state %+v, want one target ok", st)
		}
		time.Sleep(20 * time.Millisecond)
	}
	pd.reportNotifyStatus()
	select {
	case csu := <-pd.ComponentStatusCh:
		if csu.Component != "downstream-notify" || csu.Status != tapir.StatusOK {
			t.Errorf("status %s %v (%s), want downstream-notify OK", csu.Component, csu.Status, csu.Msg)
		}
	default:
		t.Error("no NOTIFY status reported")
	}
	pd.reportNotifyStatus()
	if len(pd.ComponentStatusCh) != 0 {
		t.Error("the same NOTIFY status was reported twice")
	}
}

// The serial cache keeps pop's format, and a serial is saved before it is
// served: a restart continues past it.
func TestSerialCache(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pop-serial.yaml")
	c := serialCache{file: file}
	if _, ok, err := c.Load("rpz.zone."); ok || err != nil {
		t.Fatalf("no file: ok %v, err %v; want neither", ok, err)
	}
	pd, _ := newSeamTestPopData(0)
	pd.rpzOut = mustRpzOut(c)
	mustServe(pd, pd.snapshot.Load())
	if b, err := os.ReadFile(file); err != nil || string(b) != "current_serial: 1\n" {
		t.Fatalf("serial cache after serial 1: %q, %v", b, err)
	}

	// A restart: the first version goes past the serial saved.
	pd2, _ := newSeamTestPopData(0)
	pd2.rpzOut = mustRpzOut(c)
	pd2.publishMu.Lock()
	serial, err := pd2.publishRpz(pd2.snapshot.Load(), nil, nil, nil)
	pd2.publishMu.Unlock()
	if err != nil || serial != 2 {
		t.Errorf("first serial after a restart at 1: %d (%v), want 2", serial, err)
	}

	if err := os.WriteFile(file, []byte("current_serial: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Load("rpz.zone."); err == nil {
		t.Error("a cache that cannot be read was taken as no serial")
	}
}
