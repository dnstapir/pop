/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"log"
	"strings"

	"github.com/miekg/dns"
	"github.com/spf13/viper"
)

// var RpzZones = make(map[string]*tapir.ZoneData, 5)

// func DnsEngine(scannerq chan ScanRequest, updateq chan UpdateRequest) error {
func DnsEngine(conf *Config) error {
	addresses := viper.GetStringSlice("dnsengine.addresses")

	//      verbose := viper.GetBool("dnsengine.verbose")
	//      debug := viper.GetBool("dnsengine.debug")

	conf.Loggers.Dnsengine.Printf("DnsEngine: addresses: %v", addresses)
	for _, addr := range addresses {
		for _, net := range []string{"udp", "tcp"} {
			go func(addr, net string) {
				conf.Loggers.Dnsengine.Printf("DnsEngine: serving on %s (%s)\n", addr, net)
				server := &dns.Server{Addr: addr, Net: net}
				installHandlers(conf, server)

				// Must bump the buffer size of incoming UDP msgs, as updates
				// may be much larger then queries
				server.UDPSize = dns.DefaultMsgSize // 4096
				if err := server.ListenAndServe(); err != nil {
					conf.Loggers.Dnsengine.Printf("Failed to setup the %s server: %s\n", net, err.Error())
				} else {
					conf.Loggers.Dnsengine.Printf("DnsEngine: listening on %s/%s\n", addr, net)
				}
			}(addr, net)
		}
	}
	return nil
}

// installHandlers has srv hand every request to xfr, which answers the SOA,
// AXFR and IXFR at the apex of the RPZ and of each feed, and a feed's NOTIFY
// from its upstream, and hands pop's handler the rest. It sets the Handler
// and the TsigProvider together: miekg reports a signed request on a
// dns.Server without a TsigProvider as verified.
func installHandlers(conf *Config, srv *dns.Server) {
	xs := conf.PopData.rpzOut.server
	xs.SetDefaultHandler(createHandler(conf))
	xs.Install(srv)
}

// createHandler is pop's handler: xfr hands it the requests that are not xfr's
// (installHandlers). Pop answers the queries for the names in the RPZ from its
// snapshot and those for the names in a feed from xfr's version of it, and
// refuses the rest: a NOTIFY for the RPZ, and anything for a zone pop has not.
func createHandler(conf *Config) dns.HandlerFunc {

	pd := conf.PopData
	lg := conf.Loggers.Dnsengine

	refuse := func(w dns.ResponseWriter, r *dns.Msg, rcode int) {
		m := new(dns.Msg)
		m.SetRcode(r, rcode)
		if err := w.WriteMsg(m); err != nil {
			lg.Printf("Error from WriteMsg(): %v", err)
		}
	}

	return func(w dns.ResponseWriter, r *dns.Msg) {
		if len(r.Question) != 1 {
			refuse(w, r, dns.RcodeFormatError)
			return
		}
		q := r.Question[0]
		qname, qtype := q.Name, q.Qtype
		if r.Opcode != dns.OpcodeQuery || q.Qclass != dns.ClassINET {
			lg.Printf("Zone %s %s %s from %s: refused", qname, dns.OpcodeToString[r.Opcode],
				dns.TypeToString[qtype], w.RemoteAddr())
			refuse(w, r, dns.RcodeRefused)
			return
		}
		lg.Printf("Zone %s %s request from %s", qname, dns.TypeToString[qtype], w.RemoteAddr())
		if dns.IsSubDomain(pd.Rpz.ZoneName, qname) {
			lg.Printf("Query for qname %s belongs in our own RPZ \"%s\"",
				qname, pd.Rpz.ZoneName)
			if err := pd.QueryResponder(w, r, qname, qtype, lg); err != nil {
				lg.Printf("Error from QueryResponder(): %v", err)
			}
			return
		}
		if f := pd.rpzIn.holding(qname); f != nil {
			if err := f.answer(w, r, qname, qtype); err != nil {
				lg.Printf("Error answering %s in RPZ feed %s: %v", qname, f.zone.ZoneName, err)
			}
			return
		}
		lg.Printf("DnsHandler: qname %s is in no zone pop answers for", qname)
		refuse(w, r, dns.RcodeRefused)
	}
}

func (pd *PopData) QueryResponder(w dns.ResponseWriter, r *dns.Msg, qname string, qtype uint16, lg *log.Logger) error {

	m := new(dns.Msg)
	m.SetReply(r)
	m.MsgHdr.Authoritative = true

	snap := pd.snapshot.Load()
	if snap == nil {
		m.MsgHdr.Rcode = dns.RcodeServerFailure
		return w.WriteMsg(m)
	}
	soa := snap.SOA // copy from immutable snapshot

	returnNXDOMAIN := func() {
		m.MsgHdr.Rcode = dns.RcodeNameError
		m.Ns = append(m.Ns, dns.RR(&soa))
		err := w.WriteMsg(m)
		if err != nil {
			lg.Printf("Error from WriteMsg(): %v", err)
		}
	}

	// The apex: xfr answers its SOA, AXFR and IXFR, and pop the rest.
	if strings.EqualFold(dns.Fqdn(qname), snap.ZoneName) {
		if qtype == dns.TypeNS || qtype == dns.TypeANY {
			m.Answer = append(m.Answer, snap.NSrrs...)
		}
		if len(m.Answer) == 0 {
			m.Ns = append(m.Ns, dns.RR(&soa))
		}
		return w.WriteMsg(m)
	}

	if tn, exist := snap.Data[qname]; exist {
		m.MsgHdr.Rcode = dns.RcodeSuccess
		switch qtype {
		case dns.TypeCNAME, dns.TypeANY:
			m.Answer = append(m.Answer, *tn.RR)
			m.Ns = append(m.Ns, snap.NSrrs...)
		default:
			m.Ns = append(m.Ns, dns.RR(&soa))
		}
		err := w.WriteMsg(m)
		if err != nil {
			lg.Printf("Error from WriteMsg(): %v", err)
		}
		return nil
	}
	returnNXDOMAIN()
	return nil
}
