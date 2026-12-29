// Package repotest is the contract every app.Repository must satisfy.
package repotest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/app"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/domain"
)

// Run checks the contract against empty repositories built by open.
func Run(t *testing.T, open func(*testing.T) app.Repository) {
	ctx := context.Background()
	mon := domain.Monitor{Name: "m", URL: "http://example.com/", Interval: 60}
	t.Run("lifecycle", func(t *testing.T) {
		r := open(t)
		a, err := r.Add(ctx, mon)
		if err != nil || a.ID == 0 {
			t.Fatalf("add: %+v %v", a, err)
		}
		if got, err := r.Get(ctx, a.ID); err != nil || got.Last != nil || got.Name != "m" {
			t.Fatalf("get: %+v %v", got, err)
		}
		exp := time.Unix(2_000_000_000, 0).UTC()
		for i := range 3 {
			c := domain.Check{CheckedAt: time.UnixMilli(int64(1000 + i)).UTC(), Status: domain.StatusDown,
				LatencyMS: int64(i), TLSExpires: &exp, Error: "x", ErrorKind: domain.KindTimeout}
			if err := r.Record(ctx, a.ID, c); err != nil {
				t.Fatal(err)
			}
		}
		h, err := r.History(ctx, a.ID, 2)
		if err != nil || len(h) != 2 || h[0].LatencyMS != 2 || h[0].ErrorKind != domain.KindTimeout || !h[0].TLSExpires.Equal(exp) {
			t.Fatalf("history: %+v %v", h, err)
		}
		if ms, _ := r.List(ctx); len(ms) != 1 || ms[0].Last == nil || ms[0].Last.LatencyMS != 2 {
			t.Fatalf("list: %+v", ms)
		}
		if err := r.Delete(ctx, a.ID); err != nil {
			t.Fatal(err)
		}
		_, getErr := r.Get(ctx, a.ID)
		for _, err := range []error{getErr, r.Delete(ctx, a.ID), r.Record(ctx, a.ID, domain.Check{Status: domain.StatusUp})} {
			if !errors.Is(err, domain.ErrNotFound) {
				t.Errorf("after delete: %v", err)
			}
		}
	})
	t.Run("limit", func(t *testing.T) {
		r := open(t)
		for range domain.MaxMonitors {
			if _, err := r.Add(ctx, mon); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := r.Add(ctx, mon); !errors.Is(err, domain.ErrLimit) {
			t.Fatalf("want ErrLimit, got %v", err)
		}
	})
}
