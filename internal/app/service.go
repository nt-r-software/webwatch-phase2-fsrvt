// Package app holds the use cases: managing monitors and running checks with a
// shared concurrency limit. It talks to the outside world only through ports.
package app

import (
	"context"
	"log"
	"slices"
	"sync"
	"time"

	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/domain"
)

type Service struct {
	repo   Repository
	prober Prober
	policy TargetPolicy
	slots  chan struct{}

	mu      sync.Mutex
	running map[int64]context.CancelFunc // one check per monitor
	wg      sync.WaitGroup
}

func New(repo Repository, prober Prober, policy TargetPolicy, concurrency int) *Service {
	return &Service{repo: repo, prober: prober, policy: policy,
		slots: make(chan struct{}, max(concurrency, 1)), running: map[int64]context.CancelFunc{}}
}

// Add validates and stores a new monitor.
func (s *Service) Add(ctx context.Context, name, raw string, interval int) (domain.Monitor, error) {
	url, host, err := s.policy.Admit(ctx, raw)
	if err != nil {
		return domain.Monitor{}, err
	}
	m, err := domain.NewMonitor(name, url, host, interval)
	if err != nil {
		return m, err
	}
	return s.repo.Add(ctx, m)
}

func (s *Service) List(ctx context.Context) ([]domain.Monitor, error) { return s.repo.List(ctx) }

// History returns up to limit checks; an out-of-range limit means 50.
func (s *Service) History(ctx context.Context, id int64, limit int) ([]domain.Check, error) {
	if _, err := s.repo.Get(ctx, id); err != nil {
		return nil, err
	}
	if limit < 1 || limit > domain.MaxHistory {
		limit = 50
	}
	return s.repo.History(ctx, id, limit)
}

// Delete removes a monitor and cancels its in-flight check.
func (s *Service) Delete(ctx context.Context, id int64) error {
	if err := s.repo.Delete(ctx, id); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cancel := s.running[id]; cancel != nil {
		cancel()
	}
	return nil
}

// claim reserves the monitor and returns the context of its check.
func (s *Service) claim(parent context.Context, id int64) (context.Context, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running[id] != nil {
		return nil, false
	}
	ctx, cancel := context.WithCancel(parent)
	s.running[id] = cancel
	return ctx, true
}

func (s *Service) release(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.running[id]()
	delete(s.running, id)
}

// run assumes the monitor is claimed and a slot is held, and frees both.
func (s *Service) run(ctx context.Context, m domain.Monitor) (domain.Check, error) {
	defer func() { <-s.slots; s.release(m.ID) }()
	res := s.prober.Probe(ctx, m.URL)
	if ctx.Err() != nil {
		return res, ctx.Err() // cancelled: not a verdict about the target
	}
	return res, s.repo.Record(ctx, m.ID, res)
}

// CheckNow runs a check immediately, waiting for a free slot.
func (s *Service) CheckNow(ctx context.Context, id int64) (domain.Check, error) {
	m, err := s.repo.Get(ctx, id)
	if err != nil {
		return domain.Check{}, err
	}
	if m.Demo {
		return domain.Check{}, domain.ErrDemo
	}
	ctx, ok := s.claim(ctx, id)
	if !ok {
		return domain.Check{}, domain.ErrBusy
	}
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done():
		s.release(id)
		return domain.Check{}, ctx.Err()
	}
	return s.run(ctx, m)
}

// Schedule starts the checks that are due, longest-waiting first. It blocks
// while all slots are busy, so pending work never piles up in goroutines.
func (s *Service) Schedule(ctx context.Context, now time.Time) error {
	ms, err := s.repo.List(ctx)
	if err != nil {
		return err
	}
	ms = slices.DeleteFunc(ms, func(m domain.Monitor) bool { return !m.Due(now) })
	slices.SortStableFunc(ms, func(a, b domain.Monitor) int { return lastRun(a).Compare(lastRun(b)) })
	for _, m := range ms {
		select {
		case s.slots <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		// Claim only once a slot is free, and skip monitors deleted or
		// checked meanwhile.
		cctx, ok := s.claim(ctx, m.ID)
		if ok {
			if fresh, err := s.repo.Get(cctx, m.ID); err != nil || !fresh.Due(now) {
				s.release(m.ID)
				ok = false
			}
		}
		if !ok {
			<-s.slots
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if _, err := s.run(cctx, m); err != nil && cctx.Err() == nil {
				log.Printf("check monitor %d: %v", m.ID, err)
			}
		}()
	}
	return nil
}

func lastRun(m domain.Monitor) time.Time {
	if m.Last == nil {
		return time.Time{}
	}
	return m.Last.CheckedAt
}

// Run schedules checks until ctx is cancelled, then waits for in-flight ones.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		if err := s.Schedule(ctx, time.Now()); err != nil && ctx.Err() == nil {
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

// Wait blocks until scheduled checks have finished.
func (s *Service) Wait() { s.wg.Wait() }
