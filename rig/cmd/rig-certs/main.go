/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * rig-certs writes the throwaway certificates pop needs to start outside the
 * Go tests: a CA and a server certificate for 127.0.0.1 and localhost, in
 * <dir>/certs/{ca.crt,server.crt,server.key}. pop will not start without a
 * certificate for its HTTPS API listener, even when nothing connects to it.
 * The same certificates the rig's tests make, so the rig's two halves do not
 * drift apart.
 *
 *   rig-certs -dir var [-days 30]
 */
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"dnstapir-pop/rig"
)

func main() {
	dir := flag.String("dir", "", "directory to write certs/ into (required)")
	days := flag.Int("days", 30, "validity in days")
	flag.Parse()
	if *dir == "" || *days < 1 {
		flag.Usage()
		os.Exit(2)
	}
	if err := rig.MintCerts(*dir, time.Duration(*days)*24*time.Hour); err != nil {
		fmt.Fprintf(os.Stderr, "rig-certs: %v\n", err)
		os.Exit(1)
	}
}
