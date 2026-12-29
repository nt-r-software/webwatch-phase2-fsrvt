// Package monitor performs HTTP checks and schedules them.
package monitor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/nt-r-software/webwatch/internal/netguard"
	"github.com/nt-r-software/webwatch/internal/store"
)

const (
	maxRedirects = 5
	maxBody      = 64 << 10
)

var ErrBusy = errors.New("check already running")

type Checker struct {
	Guard   netguard.Guard
	Timeout time.Duration
	RootCAs *x509.CertPool // nil means system roots; set by tests
}

// Check requests rawURL once. Every hop is validated by the guard.
func (c Checker) Check(ctx context.Context, rawURL string) (res store.Check) {
	start := time.Now()
	res = store.Check{CheckedAt: start.UTC(), Status: "down"}
	defer func() { res.LatencyMS = time.Since(start).Milliseconds() }()

	fail := func(err error) store.Check {
		if errors.Is(err, netguard.ErrBlocked) {
			res.Status = "blocked"
		}
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) && len(certErr.UnverifiedCertificates) > 0 {
			exp := certErr.UnverifiedCertificates[0].NotAfter.UTC()
			res.TLSExpires = &exp
		}
		res.Error = err.Error()
		return res
	}

	u, err := netguard.ParseURL(rawURL)
	if err != nil {
		return fail(err)
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	transport := &http.Transport{
		Proxy:                  nil, // a proxy would bypass the address checks
		DialContext:            c.Guard.DialContext,
		TLSClientConfig:        &tls.Config{RootCAs: c.RootCAs, MinVersion: tls.VersionTLS12},
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      true,
		MaxResponseHeaderBytes: maxBody,
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return fmt.Errorf("more than %d redirects", maxRedirects)
			}
			if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return fmt.Errorf("%w: redirect downgrades https to http", netguard.ErrBlocked)
			}
			return netguard.CheckURL(req.URL)
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fail(err)
	}
	req.Header.Set("User-Agent", "WebWatch/0.1")
	resp, err := client.Do(req)
	if err != nil {
		return fail(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))

	res.HTTPStatus = resp.StatusCode
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		exp := resp.TLS.PeerCertificates[0].NotAfter.UTC()
		res.TLSExpires = &exp
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		res.Status = "up"
	} else {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return res
}

// Service runs checks with a shared concurrency limit.
type Service struct {
	store   *store.Store
	checker Checker
	slots   chan struct{}

	mu      sync.Mutex
	running map[int64]bool
	wg      sync.WaitGroup
}

func NewService(s *store.Store, c Checker, concurrency int) *Service {
	return &Service{store: s, checker: c, slots: make(chan struct{}, max(concurrency, 1)), running: map[int64]bool{}}
}

func (s *Service) claim(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running[id] {
		return false
	}
	s.running[id] = true
	return true
}

func (s *Service) release(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.running, id)
}

// run assumes the monitor is claimed and a slot is held, and frees both.
func (s *Service) run(ctx context.Context, m store.Monitor) (store.Check, error) {
	defer func() { <-s.slots; s.release(m.ID) }()
	res := s.checker.Check(ctx, m.URL)
	if ctx.Err() != nil {
		return res, ctx.Err() // cancelled: not a verdict about the target
	}
	return res, s.store.Record(m.ID, res)
}

// CheckNow runs a check immediately, waiting for a free slot.
func (s *Service) CheckNow(ctx context.Context, m store.Monitor) (store.Check, error) {
	if !s.claim(m.ID) {
		return store.Check{}, ErrBusy
	}
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done():
		s.release(m.ID)
		return store.Check{}, ctx.Err()
	}
	return s.run(ctx, m)
}

// Schedule starts the checks that are due. It blocks while all slots are busy.
func (s *Service) Schedule(ctx context.Context, now time.Time) error {
	ms, err := s.store.List()
	if err != nil {
		return err
	}
	for _, m := range ms {
		due := m.Last == nil || now.Sub(m.Last.CheckedAt) >= time.Duration(m.Interval)*time.Second
		if m.Demo || !due || !s.claim(m.ID) {
			continue
		}
		select {
		case s.slots <- struct{}{}:
		case <-ctx.Done():
			s.release(m.ID)
			return nil
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if _, err := s.run(ctx, m); err != nil && ctx.Err() == nil {
				log.Printf("check monitor %d: %v", m.ID, err) // e.g. deleted while running
			}
		}()
	}
	return nil
}

// Run schedules checks until ctx is cancelled, then waits for in-flight ones.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		if err := s.Schedule(ctx, time.Now()); err != nil {
			log.Printf("scheduler: %v", err)
		}
		select {
		case <-ctx.Done():
			s.wg.Wait()
			return
		case <-t.C:
		}
	}
}
