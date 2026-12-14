/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dnstapir/tapir"
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
)

// The RPZ goes out through tdns's xfr package. Pop decides what the zone holds
// (rpz.go) and hands xfr each new version; xfr keeps the IXFR history, answers
// SOA, AXFR and IXFR for the zone, saves each serial before it is served, and
// NOTIFYs the downstreams, resending until they answer. Nothing in pop serves
// a transfer itself any more. The feeds come in through the same xfr.Server
// (rpzin.go).

// maxIxfrDeltas bounds the IXFR history in versions. A downstream further
// behind is sent the whole zone.
const maxIxfrDeltas = 1000

// rpzOut is the RPZ's xfr side.
type rpzOut struct {
	server *xfr.Server // pulls the feeds too
	zone   *xfr.Served
	// handler is xfr's, for the queries at the apex of the RPZ and of the
	// feeds, and for every NOTIFY. tsig goes on every
	// dns.Server that hands it requests: miekg reports a signed request on a
	// server without a TsigProvider as verified.
	handler dns.Handler
	tsig    dns.TsigProvider
	// notified is the NOTIFY state last reported; engine goroutine only.
	notified string
}

// newRpzOut sets up the RPZ in xfr: whom to NOTIFY, and who may transfer it.
// That is each downstream, by its address, and the ip-specs of allow (CIDR,
// range or mask), all unsigned. Anyone else is refused a transfer. timing is
// how often the feeds are refreshed.
func newRpzOut(zone string, downstreams map[string]RpzDownstream, allow []string,
	serials xfr.SerialStore, timing xfr.Timing, lg *log.Logger) (*rpzOut, error) {
	conf := xfr.ZoneConfig{Name: zone, IxfrLimits: xfr.IxfrLimits{Deltas: maxIxfrDeltas}}
	for _, key := range slices.Sorted(maps.Keys(downstreams)) {
		d := downstreams[key]
		addr, err := netip.ParseAddr(d.Address)
		if err != nil {
			return nil, fmt.Errorf("RPZ downstream %q: %w", d.Address, err)
		}
		addr = addr.Unmap()
		conf.Notify = append(conf.Notify, xfr.PeerConf{
			Addr: net.JoinHostPort(addr.String(), strconv.Itoa(d.Port)), Key: xfr.NOKEY})
		conf.Downstreams = append(conf.Downstreams, xfr.AclEntry{
			Prefix: netip.PrefixFrom(addr, addr.BitLen()).String(), Key: xfr.NOKEY})
	}
	for _, spec := range allow {
		conf.Downstreams = append(conf.Downstreams, xfr.AclEntry{Prefix: spec, Key: xfr.NOKEY})
	}
	server := xfr.NewServer(xfr.ServerConfig{Serials: serials, Timing: timing, Logger: lg})
	z, err := server.AddZone(conf)
	if err != nil {
		return nil, err
	}
	// Install sets a dns.Server's Handler and TsigProvider. Pop's own servers
	// keep pop's handler, which hands xfr the queries that are xfr's.
	var into dns.Server
	server.Install(&into)
	return &rpzOut{server: server, zone: z, handler: into.Handler, tsig: into.TsigProvider}, nil
}

// published reports whether xfr serves a version of the RPZ yet.
func (o *rpzOut) published() bool { return o.zone.Snapshot() != nil }

// serves reports whether a request is xfr's to answer: a query at the RPZ
// apex (SOA, AXFR, IXFR; xfr refuses the rest).
func (o *rpzOut) serves(r *dns.Msg) bool {
	return o != nil && r.Opcode == dns.OpcodeQuery && len(r.Question) == 1 &&
		strings.EqualFold(dns.Fqdn(r.Question[0].Name), o.zone.ZoneName)
}

// BootstrapRpzOutput sets up the RPZ's output: the zone in xfr, and pop's own
// snapshot of it, empty, at the cached serial.
//
// Nothing is served until the first full rebuild (GenerateRpzAxfr) publishes.
// A downstream that asks before then gets SERVFAIL for the SOA and keeps the
// copy it has, rather than being handed an empty zone.
func (pd *PopData) BootstrapRpzOutput() error {
	apextmpl := `
$TTL 3600
${ZONE}		IN	SOA	mname. hostmaster.dnstapir.se. (
				${SERIAL}
				60
				60
				86400
				60 )
${ZONE}		IN	NS	ns1.${ZONE}
${ZONE}		IN	NS	ns2.${ZONE}
ns1.${ZONE}	IN	A	127.0.0.1
ns2.${ZONE}	IN	AAAA	::1`

	rpzzone := viper.GetString("services.rpz.zonename")
	apex := strings.Replace(apextmpl, "${ZONE}", rpzzone, -1)
	apex = strings.Replace(apex, "${SERIAL}", fmt.Sprintf("%d", pd.Rpz.CurrentSerial), -1)

	zd := tapir.ZoneData{
		ZoneName: rpzzone,
		ZoneType: tapir.RpzZone,
		Logger:   log.Default(),
		Verbose:  true,
		Debug:    true,
	}

	_, err := zd.ReadZoneString(apex)
	if err != nil {
		pd.Logger.Printf("Error from ReadZoneString(): %v", err)
	}

	var serials xfr.SerialStore
	if file := viper.GetString("services.rpz.serialcache"); file != "" {
		serials = serialCache{file: filepath.Clean(file)}
	}
	timing, err := feedTiming()
	if err != nil {
		return fmt.Errorf("BootstrapRpzOutput: %w", err)
	}
	out, err := newRpzOut(rpzzone, pd.Downstreams, viper.GetStringSlice("services.rpz.allowtransfer"),
		serials, timing, pd.Logger)
	if err != nil {
		return fmt.Errorf("BootstrapRpzOutput: %w", err)
	}
	pd.rpzOut = out
	pd.rpzIn = newRpzFeeds(out.server)

	// Pop's snapshot is what it has decided, the base of the next delta. It
	// carries the SOA and NS that xfr gets with the first version. Runs at
	// startup before the engine serves, so no concurrent reader yet.
	soa := zd.SOA
	soa.Serial = pd.Rpz.CurrentSerial
	pd.snapshot.Store(&ZoneSnapshot{
		ZoneName: rpzzone,
		Serial:   pd.Rpz.CurrentSerial,
		SOA:      soa,
		NSrrs:    zd.NSrrs,
		Data:     map[string]*tapir.RpzName{},
	})
	return nil
}

// feedTiming is the bounds on a feed's SOA REFRESH and RETRY, in seconds:
// service.minrefresh and service.maxrefresh. 0 is xfr's default, 60 s and 8 h.
func feedTiming() (xfr.Timing, error) {
	least, most := viper.GetInt("service.minrefresh"), viper.GetInt("service.maxrefresh")
	if least < 0 || most < 0 || least > math.MaxUint32 || most > math.MaxUint32 {
		return xfr.Timing{}, fmt.Errorf("service.minrefresh %d and service.maxrefresh %d: seconds, 0 or more", least, most)
	}
	return xfr.Timing{MinRefresh: uint32(least), MaxRefresh: uint32(most)}, nil
}

// RunRpzOutput sends the RPZ's NOTIFYs until ctx ends.
func (pd *PopData) RunRpzOutput(ctx context.Context) {
	if err := pd.rpzOut.server.Run(ctx); err != nil {
		pd.Logger.Printf("RunRpzOutput: %v", err)
	}
}

// publishRpz hands xfr the RPZ's next version, data, which is snap's with
// removed taken out and added put in. The first version goes whole, with the
// SOA and NS of snap; after that only the change. It returns the serial now
// served, which is the old one when the change leaves the zone as it was.
// The caller holds publishMu.
func (pd *PopData) publishRpz(snap *ZoneSnapshot, data map[string]*tapir.RpzName,
	removed, added []*tapir.RpzName) (uint32, error) {
	z := pd.rpzOut.zone
	if !pd.rpzOut.published() {
		soa := snap.SOA
		soa.Serial = pd.Rpz.CurrentSerial
		records := make([]dns.RR, 0, len(data)+len(snap.NSrrs)+1)
		records = append(records, &soa)
		records = append(records, snap.NSrrs...)
		for _, rpzn := range data {
			records = append(records, *rpzn.RR)
		}
		return z.Publish(records)
	}
	// Removals first: a name whose action changed is deleted, then added.
	var changes xfr.Changes
	for _, rpzn := range removed {
		changes.DeleteName(pd.rpzKey(rpzn.Name))
	}
	for _, rpzn := range added {
		changes.AddRR(*rpzn.RR)
	}
	return z.PublishDelta(changes)
}

// reportNotifyStatus tells the status updater how the NOTIFYs to the RPZ's
// downstreams are doing, when that has changed. Engine goroutine.
func (pd *PopData) reportNotifyStatus() {
	if pd.rpzOut == nil || pd.ComponentStatusCh == nil {
		return
	}
	var failing []string
	for _, t := range pd.rpzOut.zone.NotifyStatus() {
		switch t.State {
		case "retrying", "given up", "cannot sign":
			failing = append(failing, fmt.Sprintf("%s %s", t.Target, t.State))
		}
	}
	csu := tapir.ComponentStatusUpdate{
		Component: "downstream-notify",
		Status:    tapir.StatusOK,
		Msg:       fmt.Sprintf("RPZ %s: no NOTIFY is failing", pd.Rpz.ZoneName),
		TimeStamp: time.Now(),
	}
	if len(failing) > 0 {
		csu.Status = tapir.StatusFail
		csu.Msg = fmt.Sprintf("RPZ %s: NOTIFY to %s", pd.Rpz.ZoneName, strings.Join(failing, ", "))
	}
	if csu.Msg == pd.rpzOut.notified {
		return
	}
	pd.rpzOut.notified = csu.Msg
	pd.Logger.Print(csu.Msg)
	pd.ComponentStatusCh <- csu
}

// serialCache is the serial cache file (services.rpz.serialcache) as xfr's
// SerialStore. xfr saves each serial in it before the version is served, so a
// restart never publishes changed content under a serial a downstream has
// seen (#198), crash or not.
type serialCache struct{ file string }

// Load returns the serial saved, if any. A file that is there but cannot be
// read is an error: guessing would risk reusing a serial.
func (c serialCache) Load(string) (uint32, bool, error) {
	b, err := os.ReadFile(c.file)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	var s struct {
		CurrentSerial *uint32 `yaml:"current_serial"`
	}
	if err := yaml.Unmarshal(b, &s); err != nil {
		return 0, false, fmt.Errorf("serial cache %s: %w", c.file, err)
	}
	if s.CurrentSerial == nil {
		return 0, false, fmt.Errorf("serial cache %s: no current_serial", c.file)
	}
	return *s.CurrentSerial, true, nil
}

// Save returns once the serial is on stable storage: the file before it takes
// the name, and the directory after.
func (c serialCache) Save(_ string, serial uint32) error {
	tmp := c.file + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644) // #nosec G302 -- not secret
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "current_serial: %d\n", serial)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp, c.file); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(c.file))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
