/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package main

import (
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dnstapir/tapir"
	"github.com/miekg/dns"
)

type PopData struct {
	mu                     sync.RWMutex
	Lists                  map[string]map[string]*tapir.WBGlist
	RpzRefreshCh           chan RpzRefresh
	RpzCommandCh           chan RpzCmdData
	TapirMqttEngineRunning bool
	TapirMqttCmdCh         chan tapir.MqttEngineCmd
	// TapirMqttSubCh         chan tapir.MqttPkg
	TapirObservations chan tapir.MqttPkgIn
	TapirMqttPubCh    chan tapir.MqttPkgOut
	ComponentStatusCh chan tapir.ComponentStatusUpdate
	Logger            *log.Logger
	MqttLogger        *log.Logger
	DenylistedNames   map[string]bool
	DoubtlistedNames  map[string]*tapir.TapirName
	Policy            PopPolicy

	// snapshot is the immutable RPZ as pop has decided it, at the serial xfr
	// serves. Readers (owner-name queries, HTTP debug, the publishers' own
	// delta) do snapshot.Load() and read the returned *ZoneSnapshot
	// lock-free; it is never mutated after publish. The publishers
	// (GenerateRpzAxfr, GenerateRpzIxfr) store it, under publishMu.
	// See docs/2026-06-02-pop-149-snapshot-concurrency-design.md.
	snapshot atomic.Pointer[ZoneSnapshot]

	// Rpz holds engine-private working state used to BUILD snapshots
	// (the canonical serial, the zone name). Only touched on the engine
	// goroutine (plus the guarded startup window).
	Rpz RpzData

	// publishMu guards the publication seam (publish.go): the names waiting
	// to be published, its timer, the EDM feed's record of what it has sent,
	// and the publishes themselves. GenerateRpzAxfr also runs at startup, off
	// the engine goroutine, so a comment saying "engine only" would not do.
	publishMu sync.Mutex
	gate      publishGate
	edm       *edmFeed // nil: no EDM feed configured

	// rpzOut is the RPZ in xfr, which serves it and NOTIFYs the downstreams.
	rpzOut *rpzOut

	RpzSources     map[string]*tapir.ZoneData // input feeds (generic zones); engine-side
	Downstreams    map[string]RpzDownstream   // map[ipaddr]RpzDownstream; fixed at startup
	ReaperInterval time.Duration
	MqttEngine     *tapir.MqttEngine
	Verbose        bool
	Debug          bool
}

type RpzDownstream struct {
	Address string
	Port    int
}

// RpzData is engine-private working state. The served zone lives in the
// published ZoneSnapshot, not here.
type RpzData struct {
	CurrentSerial uint32
	ZoneName      string
}

// RpzIxfr is one publish's change to the RPZ: the rules taken out and the
// ones put in. xfr keeps the IXFR history; this is what pop hands it.
type RpzIxfr struct {
	FromSerial uint32
	ToSerial   uint32
	Removed    []*tapir.RpzName
	Added      []*tapir.RpzName
}

// ZoneSnapshot is the RPZ as pop has decided it: the base the next delta is
// computed from, and what owner-name queries are answered from. xfr holds the
// zone as served, at the same serial. Once published via
// PopData.snapshot.Store it is NEVER mutated, so a single atomic pointer load
// yields a mutually-consistent view.
type ZoneSnapshot struct {
	ZoneName string
	Serial   uint32
	SOA      dns.SOA
	NSrrs    []dns.RR
	Data     map[string]*tapir.RpzName // fresh map per publish
}

type PopPolicy struct {
	Logger          *log.Logger
	AllowlistAction tapir.Action
	DenylistAction  tapir.Action
	Doubtlist       DoubtlistPolicy
}

type DoubtlistPolicy struct {
	NumSources         int
	NumSourcesAction   tapir.Action
	NumTapirTags       int
	NumTapirTagsAction tapir.Action
	DenyTapirTags      tapir.TagMask
	DenyTapirAction    tapir.Action
}

// type WBGC map[string]*tapir.WBGlist

type SrcFoo struct {
	Src struct {
		Style string `yaml:"style"`
	} `yaml:"src"`
	Sources map[string]SourceConf `yaml:"sources"`
}
