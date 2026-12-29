// Package memory is an in-memory app.Repository, used by use-case tests.
package memory

import (
	"context"
	"slices"
	"sync"

	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/domain"
)

type Repo struct {
	mu     sync.Mutex
	nextID int64
	ms     []domain.Monitor
	checks map[int64][]domain.Check // oldest first
}

func New() *Repo { return &Repo{checks: map[int64][]domain.Check{}} }

func (r *Repo) index(id int64) int {
	return slices.IndexFunc(r.ms, func(m domain.Monitor) bool { return m.ID == id })
}

func (r *Repo) withLast(m domain.Monitor) domain.Monitor {
	if h := r.checks[m.ID]; len(h) > 0 {
		last := h[len(h)-1]
		m.Last = &last
	}
	return m
}

func (r *Repo) Add(_ context.Context, m domain.Monitor) (domain.Monitor, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.ms) >= domain.MaxMonitors {
		return m, domain.ErrLimit
	}
	r.nextID++
	m.ID = r.nextID
	r.ms = append(r.ms, m)
	return m, nil
}

func (r *Repo) Get(_ context.Context, id int64) (domain.Monitor, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := r.index(id)
	if i < 0 {
		return domain.Monitor{}, domain.ErrNotFound
	}
	return r.withLast(r.ms[i]), nil
}

func (r *Repo) List(context.Context) ([]domain.Monitor, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []domain.Monitor{}
	for _, m := range r.ms {
		out = append(out, r.withLast(m))
	}
	return out, nil
}

func (r *Repo) Delete(_ context.Context, id int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := r.index(id)
	if i < 0 {
		return domain.ErrNotFound
	}
	r.ms = slices.Delete(r.ms, i, i+1)
	delete(r.checks, id)
	return nil
}

func (r *Repo) Record(_ context.Context, id int64, c domain.Check) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.index(id) < 0 {
		return domain.ErrNotFound
	}
	h := append(r.checks[id], c)
	r.checks[id] = h[max(0, len(h)-domain.MaxHistory):]
	return nil
}

func (r *Repo) History(_ context.Context, id int64, limit int) ([]domain.Check, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := slices.Clone(r.checks[id])
	slices.Reverse(out)
	if out == nil {
		out = []domain.Check{}
	}
	return out[:min(limit, len(out))], nil
}
