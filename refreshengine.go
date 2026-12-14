/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/spf13/viper"

	"github.com/dnstapir/tapir"
)

func (pd *PopData) RefreshEngine(conf *Config, stopch chan struct{}) {

	var ObservationsCh = pd.TapirObservations

	var rpzcmdch = pd.RpzCommandCh

	refreshTicker := time.NewTicker(1 * time.Second)

	reaperStart := time.Now().Truncate(pd.ReaperInterval).Add(pd.ReaperInterval)
	reaperTicker := time.NewTicker(pd.ReaperInterval)

	go func() {
		time.Sleep(time.Until(reaperStart))
		reaperTicker.Reset(pd.ReaperInterval)
	}()

	if !viper.GetBool("services.refreshengine.active") {
		// The feeds are still pulled by xfr, but nothing applies what they
		// bring, and nothing is decided or published.
		log.Printf("Refresh Engine is NOT active. Nothing is decided or published.")
		<-stopch
		return
	} else {
		log.Printf("RefreshEngine: Starting")
	}

	var zone string
	var cmd RpzCmdData
	var tpkg tapir.MqttPkgIn

	for {
		select {
		case tpkg = <-ObservationsCh:
			tm := tapir.TapirMsg{}
			err := json.Unmarshal(tpkg.Payload, &tm)
			if err != nil {
				log.Printf("RefreshEngine: Error unmarshalling TapirMsg: %v", err)
				continue
			}
			switch tm.MsgType {
			case "observation", "intel-update":
				log.Printf("RefreshEngine: Tapir Observation update: (src: %s) %d additions and %d removals\n",
					tm.SrcName, len(tm.Added), len(tm.Removed))
				_, err := pd.ProcessTapirUpdate(tm)
				if err != nil {
					Gconfig.Internal.ComponentStatusCh <- tapir.ComponentStatusUpdate{
						Status:    tapir.StatusFail,
						Component: "tapir-observation",
						Msg:       fmt.Sprintf("ProcessTapirUpdate error: %v", err),
					}
					log.Printf("RefreshEngine: Error from ProcessTapirUpdate(): %v", err)
				}
				Gconfig.Internal.ComponentStatusCh <- tapir.ComponentStatusUpdate{
					Status:    tapir.StatusOK,
					Component: "tapir-observation",
					Msg:       fmt.Sprintf("ProcessTapirUpdate: MQTT observation message received"),
				}
				log.Printf("RefreshEngine: Tapir Observation update evaluated.")

				//			case "global-config":
				//				if !strings.HasSuffix(tpkg.Topic, "config") {
				//					log.Printf("RefreshEngine: received global-config message on wrong topic: %s. Ignored", tpkg.Topic)
				//					Gconfig.Internal.ComponentStatusCh <- tapir.ComponentStatusUpdate{
				//						Status:    "fail",
				//						Component: "mqtt-config",
				//						Msg:       fmt.Sprintf("RefreshEngine: received global-config message on wrong topic: %s. Ignored", tpkg.Topic),
				//					}
				//					continue
				//				}
				//				pd.ProcessTapirGlobalConfig(tm)
				//				log.Printf("RefreshEngine: Tapir Global Config evaluated.")
				//				Gconfig.Internal.ComponentStatusCh <- tapir.ComponentStatusUpdate{
				//					Status:    "ok",
				//					Component: "mqtt-config",
				//					Msg:       fmt.Sprintf("RefreshEngine: Tapir Global Config evaluated."),
				//				}

			default:
				log.Printf("RefreshEngine: Tapir Message: unknown msg type: %s", tm.MsgType)
				Gconfig.Internal.ComponentStatusCh <- tapir.ComponentStatusUpdate{
					Status:    tapir.StatusFail,
					Component: "mqtt-unknown",
					Msg:       fmt.Sprintf("RefreshEngine: Tapir Message: unknown msg type: %s", tm.MsgType),
				}
			}
			// log.Printf("RefreshEngine: Tapir IntelUpdate: %v", tpkg.Data)

		case <-pd.rpzIn.wakeup():
			// xfr has a new version or state of a feed.
			pd.refreshFeeds()

		case <-pd.publishTimer():
			// The cadence has run out on names waiting to be published.
			if err := pd.publishPending(); err != nil {
				log.Printf("RefreshEngine: publish: %v", err)
			}

		case <-refreshTicker.C:
			ObservationsCh = pd.TapirObservations // stupid kludge
			pd.edmResync()
			pd.reportNotifyStatus()

		case <-reaperTicker.C:
			err := pd.Reaper(false)
			if err != nil {
				log.Printf("Reaper: error: %v", err)
			}

		case cmd = <-rpzcmdch:
			command := cmd.Command
			log.Printf("RefreshEngine: recieved an %s command on the RpzCmd channel", command)
			resp := RpzCmdResponse{
				Zone: zone,
			}
			switch command {
			case "BUMP":
				zone = cmd.Zone
				if zone != "" {
					if f := pd.rpzIn.feed(zone); f != nil {
						// xfr holds the feed, at its upstream's serial: pop
						// has no serial of its own for it to bump.
						resp.Error = true
						resp.ErrorMsg = fmt.Sprintf("Zone %s is an RPZ feed; its serial is its upstream's and is not bumped",
							f.zone.ZoneName)
						log.Print(resp.ErrorMsg)
					} else {
						resp.Error = true
						resp.ErrorMsg = fmt.Sprintf("Request to bump serial for unknown zone '%s'", zone)
						log.Print(resp.ErrorMsg)
					}
				}
				cmd.Result <- resp

			case "RPZ-ADD":
				log.Printf("RefreshEngine: recieved an RPZ ADD command: %s (policy %s)", cmd.Domain, cmd.Policy)
				if pd.Allowlisted(cmd.Domain) {
					resp.Error = true
					resp.ErrorMsg = fmt.Sprintf("Domain name \"%s\" is allowlisted. No change.",
						cmd.Domain)
					cmd.Result <- resp
					continue
				}

				if pd.Denylisted(cmd.Domain) {
					resp.Error = true
					resp.ErrorMsg = fmt.Sprintf("Domain name \"%s\" is already denylisted. No change.",
						cmd.Domain)

					cmd.Result <- resp
					continue
				}

				// if the name isn't either allowlisted or denylisted
				if cmd.ListType == "doubtlist" {
					_, err := pd.DoubtlistAdd(cmd.Domain, cmd.Policy, cmd.RpzSource)
					if err != nil {
						resp.Error = true
						resp.ErrorMsg = fmt.Sprintf("Error adding domain name \"%s\" to doubtlisting DB: %v", cmd.Domain, err)
					} else {
						resp.Msg = fmt.Sprintf("Domain name \"%s\" (policy %s) added to doubtlisting DB.",
							cmd.Domain, cmd.Policy)
					}
					cmd.Result <- resp
					continue
				}
				log.Printf("rf: RPZ-ADD 3")

			case "RPZ-REMOVE":
				log.Printf("RefreshEngine: recieved an RPZ REMOVE command: %s", cmd.Domain)
				resp.Msg = "RPZ-REMOVE NYI"
				cmd.Result <- resp

			case "RPZ-LOOKUP":
				log.Printf("RefreshEngine: recieved an RPZ LOOKUP command: %s", cmd.Domain)
				// Explain via the same decide() path that builds the served
				// zone, so the lookup verdict can never disagree with AXFR/IXFR.
				resp.Msg = pd.LookupReport(cmd.Domain)
				cmd.Result <- resp
				continue

			case "RPZ-LIST-SOURCES":
				log.Printf("RefreshEngine: recieved an RPZ LIST-SOURCES command")
				list := []string{}
				//				for _, wl := range pd.Allowlists {
				for _, wl := range pd.Lists["allowlist"] {
					list = append(list, wl.Name)
				}
				resp.Msg += fmt.Sprintf("Allowlist srcs: %s\n", strings.Join(list, ", "))

				list = []string{}
				//				for _, bl := range pd.Denylists {
				for _, bl := range pd.Lists["denylist"] {
					list = append(list, bl.Name)
				}
				resp.Msg += fmt.Sprintf("denylist srcs: %s\n", strings.Join(list, ", "))

				list = []string{}
				//				for _, gl := range pd.Doubtlists {
				for _, gl := range pd.Lists["doubtlist"] {
					list = append(list, gl.Name)
				}
				resp.Msg += fmt.Sprintf("Doubtlist srcs: %s\n", strings.Join(list, ", "))
				cmd.Result <- resp

			case "GEN-OUTPUT":
				// Full RPZ rebuild, run on the engine goroutine (the sole writer
				// of Lists/DenylistedNames/the snapshot). The /debug gen-output
				// HTTP handler dispatches here rather than calling
				// GenerateRpzAxfr itself, so it never races the engine's writers.
				log.Printf("RefreshEngine: received a GEN-OUTPUT command")
				if err := pd.GenerateRpzAxfr(); err != nil {
					resp.Error = true
					resp.ErrorMsg = err.Error()
				}
				// Capture the response payload here, on the engine goroutine,
				// from the freshly published snapshot and engine-owned maps.
				resp.DenylistedNames = pd.DenylistedNames
				resp.DoubtlistedNames = pd.DoubtlistedNames
				if snap := pd.snapshot.Load(); snap != nil {
					for _, rpzn := range snap.Data {
						resp.RpzOutput = append(resp.RpzOutput, *rpzn)
					}
				}
				resp.Status = !resp.Error
				cmd.Result <- resp

			default:
				pd.Logger.Printf("RefreshEngine: unknown command: \"%s\". Ignored.", command)
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("RefreshEngine: unknown command: \"%s\". Ignored.",
					command)
				cmd.Result <- resp
			}
		}
	}
}
