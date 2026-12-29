// Package sqlite is the SQLite adapter for app.Repository.
package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/domain"
	_ "modernc.org/sqlite"
)

type Store struct{ db *sql.DB }

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;
CREATE TABLE IF NOT EXISTS monitors(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, url TEXT NOT NULL,
  interval_s INTEGER NOT NULL, demo INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS checks(
  id INTEGER PRIMARY KEY, monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
  checked_at INTEGER NOT NULL, status TEXT NOT NULL, http_status INTEGER NOT NULL,
  latency_ms INTEGER NOT NULL, tls_expires INTEGER, error TEXT NOT NULL,
  error_kind TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS checks_monitor ON checks(monitor_id, id DESC);`)
	if err != nil {
		db.Close()
		return nil, err
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db}, nil
}

// migrate upgrades a 0.1 database, which has no error_kind column.
func migrate(db *sql.DB) error {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('checks') WHERE name='error_kind'`).Scan(&n); err != nil || n > 0 {
		return err
	}
	_, err := db.Exec(`ALTER TABLE checks ADD COLUMN error_kind TEXT NOT NULL DEFAULT ''`)
	return err
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Add(ctx context.Context, m domain.Monitor) (domain.Monitor, error) {
	// One statement, so concurrent adds cannot exceed the limit.
	res, err := s.db.ExecContext(ctx, `INSERT INTO monitors(name,url,interval_s,demo)
SELECT ?,?,?,? WHERE (SELECT COUNT(*) FROM monitors) < ?`, m.Name, m.URL, m.Interval, m.Demo, domain.MaxMonitors)
	if err != nil {
		return m, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return m, domain.ErrLimit
	}
	m.ID, err = res.LastInsertId()
	return m, err
}

func (s *Store) Delete(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM monitors WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

const checkCols = `c.checked_at,c.status,c.http_status,c.latency_ms,c.tls_expires,c.error,c.error_kind`

type row struct {
	at, status, code, latency, tls, errText, kind any
}

func (r *row) dest() []any {
	return []any{&r.at, &r.status, &r.code, &r.latency, &r.tls, &r.errText, &r.kind}
}

func (r *row) check() *domain.Check {
	if r.at == nil {
		return nil
	}
	c := &domain.Check{
		CheckedAt:  time.UnixMilli(r.at.(int64)).UTC(),
		Status:     domain.Status(r.status.(string)),
		HTTPStatus: int(r.code.(int64)),
		LatencyMS:  r.latency.(int64),
		Error:      r.errText.(string),
		ErrorKind:  domain.ErrorKind(r.kind.(string)),
	}
	if v, ok := r.tls.(int64); ok {
		t := time.Unix(v, 0).UTC()
		c.TLSExpires = &t
	}
	return c
}

func (s *Store) monitors(ctx context.Context, where string, args ...any) ([]domain.Monitor, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT m.id,m.name,m.url,m.interval_s,m.demo,`+checkCols+` FROM monitors m
LEFT JOIN checks c ON c.id=(SELECT MAX(id) FROM checks WHERE monitor_id=m.id) `+where+` ORDER BY m.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Monitor{}
	for rows.Next() {
		var m domain.Monitor
		var r row
		if err := rows.Scan(append([]any{&m.ID, &m.Name, &m.URL, &m.Interval, &m.Demo}, r.dest()...)...); err != nil {
			return nil, err
		}
		m.Last = r.check()
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) List(ctx context.Context) ([]domain.Monitor, error) { return s.monitors(ctx, "") }

func (s *Store) Get(ctx context.Context, id int64) (domain.Monitor, error) {
	ms, err := s.monitors(ctx, "WHERE m.id=?", id)
	if err != nil {
		return domain.Monitor{}, err
	}
	if len(ms) == 0 {
		return domain.Monitor{}, domain.ErrNotFound
	}
	return ms[0], nil
}

func (s *Store) Record(ctx context.Context, id int64, c domain.Check) error {
	var tls any
	if c.TLSExpires != nil {
		tls = c.TLSExpires.Unix()
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO checks(monitor_id,checked_at,status,http_status,latency_ms,tls_expires,error,error_kind)
SELECT ?,?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM monitors WHERE id=?)`,
		id, c.CheckedAt.UnixMilli(), string(c.Status), c.HTTPStatus, c.LatencyMS, tls, c.Error, string(c.ErrorKind), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM checks WHERE monitor_id=? AND id <= (SELECT id FROM checks WHERE monitor_id=? ORDER BY id DESC LIMIT 1 OFFSET ?)`,
		id, id, domain.MaxHistory)
	return err
}

// History returns up to limit checks, newest first.
func (s *Store) History(ctx context.Context, id int64, limit int) ([]domain.Check, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+checkCols+` FROM checks c WHERE c.monitor_id=? ORDER BY c.id DESC LIMIT ?`, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Check{}
	for rows.Next() {
		var r row
		if err := rows.Scan(r.dest()...); err != nil {
			return nil, err
		}
		out = append(out, *r.check())
	}
	return out, rows.Err()
}

// SeedDemo inserts sample monitors with synthetic history into an empty database.
// Demo monitors are never contacted over the network.
func (s *Store) SeedDemo(ctx context.Context, now time.Time) error {
	ms, err := s.List(ctx)
	if err != nil || len(ms) > 0 {
		return err
	}
	samples := []struct {
		name, url string
		latency   int64
		tlsDays   int
		failEvery int
		code      int
	}{
		{"Demo: Marketing site", "https://example.com/", 120, 74, 0, 200},
		{"Demo: Docs (certificate expiring)", "https://example.org/docs", 240, 9, 0, 200},
		{"Demo: Flaky API", "https://example.net/api", 610, 41, 6, 503},
	}
	for _, d := range samples {
		m, err := s.Add(ctx, domain.Monitor{Name: d.name, URL: d.url, Interval: 300, Demo: true})
		if err != nil {
			return err
		}
		exp := now.AddDate(0, 0, d.tlsDays)
		for i := 29; i >= 0; i-- {
			c := domain.Check{CheckedAt: now.Add(-time.Duration(i*5) * time.Minute), Status: domain.StatusUp, HTTPStatus: 200,
				LatencyMS: d.latency + int64((i*37)%80), TLSExpires: &exp}
			if d.failEvery > 0 && i%d.failEvery == 0 {
				c.Status, c.HTTPStatus, c.Error, c.ErrorKind = domain.StatusDown, d.code, "HTTP 503", domain.KindHTTPStatus
			}
			if err := s.Record(ctx, m.ID, c); err != nil {
				return err
			}
		}
	}
	return nil
}
