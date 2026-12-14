/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"log"

	"github.com/miekg/dns"
	"github.com/spf13/viper"
)

// var RpzZones = make(map[string]*tapir.ZoneData, 5)

// func DnsEngine(scannerq chan ScanRequest, updateq chan UpdateRequest) error {
func DnsEngine(conf *Config) error {
	addresses := viper.GetStringSlice("dnsengine.addresses")

	//      verbose := viper.GetBool("dnsengine.verbose")
	//      debug := viper.GetBool("dnsengine.debug")
	dns.HandleFunc(".", createHandler(conf))

	conf.Loggers.Dnsengine.Printf("DnsEngine: addresses: %v", addresses)
	for _, addr := range addresses {
		for _, net := range []string{"udp", "tcp"} {
			go func(addr, net string) {
				conf.Loggers.Dnsengine.Printf("DnsEngine: serving on %s (%s)\n", addr, net)
				// xfr's TsigProvider: it checks the TSIG of the requests it
				// is handed (see rpzOut).
				server := &dns.Server{Addr: addr, Net: net, TsigProvider: conf.PopData.rpzOut.tsig}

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

func createHandler(conf *Config) func(w dns.ResponseWriter, r *dns.Msg) {

	pd := conf.PopData
	lg := conf.Loggers.Dnsengine

	return func(w dns.ResponseWriter, r *dns.Msg) {
		if len(r.Question) != 1 {
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeFormatError)
			if err := w.WriteMsg(m); err != nil {
				lg.Printf("Error from WriteMsg(): %v", err)
			}
			return
		}
		qname := r.Question[0].Name

		switch {
		case r.Opcode == dns.OpcodeNotify, pd.rpzOut.serves(r), pd.rpzIn.serves(r):
			// xfr's: every NOTIFY (it takes a feed's from its upstream and
			// refuses the rest), and the queries at the apex of the RPZ (SOA,
			// AXFR, IXFR) and of a feed (SOA).
			lg.Printf("Zone %s %s %s from %s: xfr's", qname, dns.OpcodeToString[r.Opcode],
				dns.TypeToString[r.Question[0].Qtype], w.RemoteAddr())
			pd.rpzOut.handler.ServeDNS(w, r)

		case r.Opcode == dns.OpcodeQuery:
			qtype := r.Question[0].Qtype
			lg.Printf("Zone %s %s request from %s", qname, dns.TypeToString[qtype], w.RemoteAddr())
			if dns.IsSubDomain(pd.Rpz.ZoneName, qname) {
				lg.Printf("Query for qname %s belongs in our own RPZ \"%s\"",
					qname, pd.Rpz.ZoneName)
				err := pd.QueryResponder(w, r, qname, qtype, lg)
				if err != nil {
					lg.Printf("Error from QueryResponder(): %v", err)
				}
				return
			}
			// The names in a feed are xfr's, and pop no longer answers for
			// them.
			lg.Printf("DnsHandler: qname %s is in no zone pop answers for", qname)
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeRefused)
			if err := w.WriteMsg(m); err != nil {
				lg.Printf("Error from WriteMsg(): %v", err)
			}

		default:
			lg.Printf("Error: unable to handle msgs of type %s",
				dns.OpcodeToString[r.Opcode])
		}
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
