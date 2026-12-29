package app

import (
	"context"

	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/domain"
)

// Repository persists monitors and their history. Implementations must pass
// repotest.Run.
type Repository interface {
	Add(context.Context, domain.Monitor) (domain.Monitor, error) // ErrLimit
	Get(context.Context, int64) (domain.Monitor, error)          // ErrNotFound
	List(context.Context) ([]domain.Monitor, error)              // by ID
	Delete(context.Context, int64) error                         // ErrNotFound
	Record(context.Context, int64, domain.Check) error           // ErrNotFound
	History(context.Context, int64, int) ([]domain.Check, error) // newest first
}

// Prober performs one check. Failures are reported in the Check, not as errors.
type Prober interface {
	Probe(ctx context.Context, url string) domain.Check
}

// TargetPolicy decides whether a URL may be monitored.
type TargetPolicy interface {
	// Admit returns the normalised URL and its host, or an error.
	Admit(ctx context.Context, raw string) (url, host string, err error)
}
