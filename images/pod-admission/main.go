// Copyright Elven Observability. Licensed under the Apache License, Version 2.0.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	data, err := os.ReadFile("/etc/elven/plan/plan.json")
	if err != nil {
		log.Fatal("Elven admission plan unavailable")
	}
	config, err := readPlan(data)
	if err != nil {
		log.Fatal(err)
	}
	scope, err := inCluster(config.Namespace)
	if err != nil {
		log.Fatal(err)
	}
	keypair, err := tls.LoadX509KeyPair("/etc/elven/tls/tls.crt", "/etc/elven/tls/tls.key")
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			log.Fatal("Elven admission cannot read serving identity permissions")
		}
		if errors.Is(err, os.ErrNotExist) {
			log.Fatal("Elven admission serving identity mount is missing")
		}
		log.Fatal("Elven admission TLS keypair is malformed")
	}
	leaf, err := x509.ParseCertificate(keypair.Certificate[0])
	if err != nil || time.Now().Before(leaf.NotBefore) || time.Now().After(leaf.NotAfter) {
		log.Fatal("Elven admission serving certificate is outside its validity window")
	}
	mux := http.NewServeMux()
	mux.Handle("POST /mutate", handler{config, scope})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if time.Now().After(leaf.NotAfter) {
			http.Error(w, "serving certificate expired", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	srv := &http.Server{
		Addr: ":9443", Handler: mux, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 4 * time.Second,
		WriteTimeout: 6 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 16 * 1024,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{keypair}},
	}
	term, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-term.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal("Elven admission server could not start")
	}
}
