/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

// fake-edm stands in for EDM's side of pop's decision feed. It keeps, in
// memory, which names pop has filtered, why and since when, and answers one
// query:
//
//	GET /api/v1/why?name=<name>[&at=<RFC 3339 time>]
//
// which says whether the name was filtered at that time (default: now), by
// which sources and under which policy, and since when.
//
// pop POSTs to /api/v1/rpz-decisions. Without -cert and -key fake-edm speaks
// plain HTTP; with them, HTTPS, and with -client-ca as well it requires a
// client certificate signed by that CA.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"dnstapir-pop/edmfeed/fake"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8445", "address to listen on")
	cert := flag.String("cert", "", "server certificate (PEM); serves HTTPS with -key")
	key := flag.String("key", "", "server private key (PEM)")
	clientCA := flag.String("client-ca", "", "CA (PEM) that client certificates must chain to; none: no client certificate required")
	quiet := flag.Bool("quiet", false, "do not log each update")
	flag.Parse()

	logger := log.New(os.Stderr, "fake-edm: ", log.LstdFlags)
	var storeLog *log.Logger
	if !*quiet {
		storeLog = logger
	}
	store := fake.NewStore(storeLog)

	srv := &http.Server{
		Addr:              *listen,
		Handler:           store.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	if (*cert == "") != (*key == "") {
		logger.Fatal("-cert and -key go together")
	}
	if *cert == "" {
		if *clientCA != "" {
			logger.Fatal("-client-ca needs -cert and -key")
		}
		logger.Printf("listening on http://%s", *listen)
		err := srv.ListenAndServe()
		if !errors.Is(err, http.ErrServerClosed) {
			logger.Fatal(err)
		}
		return
	}

	tlsConf := &tls.Config{MinVersion: tls.VersionTLS13}
	if *clientCA != "" {
		pem, err := os.ReadFile(*clientCA)
		if err != nil {
			logger.Fatalf("reading -client-ca: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			logger.Fatalf("-client-ca %s holds no certificate", *clientCA)
		}
		tlsConf.ClientCAs = pool
		tlsConf.ClientAuth = tls.RequireAndVerifyClientCert
	}
	srv.TLSConfig = tlsConf
	logger.Printf("listening on https://%s (client certificate required: %v)", *listen, *clientCA != "")
	err := srv.ListenAndServeTLS(*cert, *key)
	if !errors.Is(err, http.ErrServerClosed) {
		logger.Fatal(err)
	}
}
