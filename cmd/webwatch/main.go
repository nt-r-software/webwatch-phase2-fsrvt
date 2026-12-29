// Command webwatch is a small monitor for public websites.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/nt-r-software/webwatch/internal/api"
	"github.com/nt-r-software/webwatch/internal/monitor"
	"github.com/nt-r-software/webwatch/internal/netguard"
	"github.com/nt-r-software/webwatch/internal/store"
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

	st, err := store.Open(*dbPath)
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	if *demo {
		if err := st.SeedDemo(time.Now()); err != nil {
			log.Fatal(err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	guard := netguard.Guard{}
	svc := monitor.NewService(st, monitor.Checker{Guard: guard, Timeout: *timeout}, *concurrency)
	done := make(chan struct{})
	go func() { svc.Run(ctx); close(done) }()

	srv := &http.Server{
		Addr:              *addr,
		Handler:           api.New(st, svc, guard, strings.Split(*hosts, ",")),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	log.Printf("WebWatch 0.1 listening on http://%s", *addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	<-done
}
