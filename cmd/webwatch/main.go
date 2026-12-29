// Command webwatch is a small monitor for public websites. This file is the
// composition root: the only place that knows every adapter.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/adapter/httpapi"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/adapter/httpprobe"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/adapter/netguard"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/adapter/sqlite"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/app"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	dbPath := flag.String("db", "webwatch.db", "SQLite database file")
	timeout := flag.Duration("timeout", 10*time.Second, "timeout per check")
	concurrency := flag.Int("concurrency", 4, "maximum simultaneous checks")
	hosts := flag.String("hosts", "localhost,127.0.0.1,::1", "accepted Host header names")
	demo := flag.Bool("demo", false, "seed sample data into an empty database")
	flag.Parse()
	if *timeout <= 0 || *concurrency < 1 {
		log.Fatal("-timeout and -concurrency must be positive")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store, err := sqlite.Open(*dbPath)
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()
	if *demo {
		if err := store.SeedDemo(ctx, time.Now()); err != nil {
			log.Fatal(err)
		}
	}

	guard := netguard.Guard{}
	svc := app.New(store, httpprobe.Probe{Guard: guard, Timeout: *timeout}, guard, *concurrency)
	done := make(chan struct{})
	go func() { svc.Run(ctx); close(done) }()

	srv := &http.Server{
		Addr:              *addr,
		Handler:           httpapi.New(svc, strings.Split(*hosts, ",")),
		BaseContext:       func(net.Listener) context.Context { return ctx }, // cancels manual checks on shutdown
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	log.Printf("WebWatch 0.2 listening on http://%s", *addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	<-stopped // let handlers finish before the database closes
	<-done
}
