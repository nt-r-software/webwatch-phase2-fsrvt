package app_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/adapter/memory"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/app"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/domain"
)

type allow struct{}

func (allow) Admit(_ context.Context, raw string) (string, string, error) {
	return raw, "example.com", nil
}

// prober blocks until released or cancelled, and tracks peak concurrency.
type prober struct {
	cur, peak, calls atomic.Int32
	started          chan struct{}
	release          chan struct{}
}

func newProber() *prober {
	return &prober{started: make(chan struct{}, 100), release: make(chan struct{})}
}

func (p *prober) Probe(ctx context.Context, _ string) domain.Check {
	p.calls.Add(1)
	n := p.cur.Add(1)
	for m := p.peak.Load(); n > m && !p.peak.CompareAndSwap(m, n); m = p.peak.Load() {
	}
	defer p.cur.Add(-1)
	p.started <- struct{}{}
	select {
	case <-p.release:
	case <-ctx.Done():
	}
	return domain.Check{CheckedAt: time.Now(), Status: domain.StatusUp}
}

func setup(t *testing.T, n, concurrency int) (*app.Service, *memory.Repo, *prober) {
	repo, p := memory.New(), newProber()
	s := app.New(repo, p, allow{}, concurrency)
	for range n {
		if _, err := s.Add(context.Background(), "", "http://example.com/", 0); err != nil {
			t.Fatal(err)
		}
	}
	return s, repo, p
}

func TestConcurrencyIsBounded(t *testing.T) {
	s, repo, p := setup(t, 6, 2)
	done := make(chan error)
	go func() { done <- s.Schedule(context.Background(), time.Now()) }()
	<-p.started
	<-p.started
	close(p.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	s.Wait()
	ms, _ := repo.List(context.Background())
	if p.peak.Load() != 2 || p.calls.Load() != 6 || ms[5].Last == nil {
		t.Errorf("peak %d, calls %d", p.peak.Load(), p.calls.Load())
	}
}

func TestOneCheckPerMonitorAndDeleteCancels(t *testing.T) {
	ctx := context.Background()
	s, _, p := setup(t, 1, 2)
	done := make(chan error)
	go func() { _, err := s.CheckNow(ctx, 1); done <- err }()
	<-p.started
	if _, err := s.CheckNow(ctx, 1); !errors.Is(err, domain.ErrBusy) {
		t.Errorf("want ErrBusy, got %v", err)
	}
	if err := s.Delete(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("want canceled, got %v", err)
	}
}

func TestCancellationIsNotRecorded(t *testing.T) {
	s, repo, p := setup(t, 1, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	<-p.started
	cancel()
	<-done
	if h, _ := repo.History(context.Background(), 1, 10); len(h) != 0 {
		t.Errorf("recorded %+v", h)
	}
}

func TestDueAndInvariants(t *testing.T) {
	now := time.Now()
	m := domain.Monitor{Interval: 60, Last: &domain.Check{CheckedAt: now}}
	if m.Due(now.Add(59*time.Second)) || !m.Due(now.Add(time.Minute)) || (domain.Monitor{Demo: true}).Due(now) {
		t.Error("due rule")
	}
	s, _, _ := setup(t, 0, 1)
	var invalid domain.InvalidError
	if _, err := s.Add(context.Background(), "", "http://example.com/", 29); !errors.As(err, &invalid) {
		t.Errorf("interval: %v", err)
	}
}
