// Package store persists monitors and check history in SQLite.
package store

import (
	"database/sql"
	"errors"
	"time"

	_ "modernc.org/sqlite"
)

const (
	MaxMonitors = 100
	maxHistory  = 1000 // checks kept per monitor
)

var (
	ErrNotFound = errors.New("monitor not found")
	ErrLimit    = errors.New("monitor limit reached")
)

type Check struct {
	CheckedAt  time.Time  `json:"checked_at"`
	Status     string     `json:"status"` // up, down or blocked
	HTTPStatus int        `json:"http_status,omitempty"`
	LatencyMS  int64      `json:"latency_ms"`
	TLSExpires *time.Time `json:"tls_expires_at,omitempty"`
	Error      string     `json:"error,omitempty"`
}

type Monitor struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Interval int    `json:"interval_seconds"`
	Demo     bool   `json:"demo"`
	Last     *Check `json:"last_check"`
}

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
  latency_ms INTEGER NOT NULL, tls_expires INTEGER, error TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS checks_monitor ON checks(monitor_id, id DESC);`)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Add(m Monitor) (Monitor, error) {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM monitors`).Scan(&n); err != nil {
		return m, err
	}
	if n >= MaxMonitors {
		return m, ErrLimit
	}
	res, err := s.db.Exec(`INSERT INTO monitors(name,url,interval_s,demo) VALUES(?,?,?,?)`, m.Name, m.URL, m.Interval, m.Demo)
	if err != nil {
		return m, err
	}
	m.ID, err = res.LastInsertId()
	return m, err
}

func (s *Store) Delete(id int64) error {
	res, err := s.db.Exec(`DELETE FROM monitors WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

const checkCols = `c.checked_at,c.status,c.http_status,c.latency_ms,c.tls_expires,c.error`

type row struct {
	at, status, code, latency, tls, errText any
}

func (r *row) dest() []any {
	return []any{&r.at, &r.status, &r.code, &r.latency, &r.tls, &r.errText}
}

func (r *row) check() *Check {
	if r.at == nil {
		return nil
	}
	c := &Check{
		CheckedAt:  time.UnixMilli(r.at.(int64)).UTC(),
		Status:     r.status.(string),
		HTTPStatus: int(r.code.(int64)),
		LatencyMS:  r.latency.(int64),
		Error:      r.errText.(string),
	}
	if v, ok := r.tls.(int64); ok {
		t := time.Unix(v, 0).UTC()
		c.TLSExpires = &t
	}
	return c
}

func (s *Store) monitors(where string, args ...any) ([]Monitor, error) {
	rows, err := s.db.Query(`SELECT m.id,m.name,m.url,m.interval_s,m.demo,`+checkCols+` FROM monitors m
LEFT JOIN checks c ON c.id=(SELECT MAX(id) FROM checks WHERE monitor_id=m.id) `+where+` ORDER BY m.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Monitor{}
	for rows.Next() {
		var m Monitor
		var r row
		if err := rows.Scan(append([]any{&m.ID, &m.Name, &m.URL, &m.Interval, &m.Demo}, r.dest()...)...); err != nil {
			return nil, err
		}
		m.Last = r.check()
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) List() ([]Monitor, error) { return s.monitors("") }

func (s *Store) Get(id int64) (Monitor, error) {
	ms, err := s.monitors("WHERE m.id=?", id)
	if err != nil {
		return Monitor{}, err
	}
	if len(ms) == 0 {
		return Monitor{}, ErrNotFound
	}
	return ms[0], nil
}

func (s *Store) Record(id int64, c Check) error {
	var tls any
	if c.TLSExpires != nil {
		tls = c.TLSExpires.Unix()
	}
	if _, err := s.db.Exec(`INSERT INTO checks(monitor_id,checked_at,status,http_status,latency_ms,tls_expires,error) VALUES(?,?,?,?,?,?,?)`,
		id, c.CheckedAt.UnixMilli(), c.Status, c.HTTPStatus, c.LatencyMS, tls, c.Error); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM checks WHERE monitor_id=? AND id <= (SELECT id FROM checks WHERE monitor_id=? ORDER BY id DESC LIMIT 1 OFFSET ?)`,
		id, id, maxHistory)
	return err
}

// History returns up to limit checks, newest first.
func (s *Store) History(id int64, limit int) ([]Check, error) {
	rows, err := s.db.Query(`SELECT `+checkCols+` FROM checks c WHERE c.monitor_id=? ORDER BY c.id DESC LIMIT ?`, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Check{}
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
func (s *Store) SeedDemo(now time.Time) error {
	ms, err := s.List()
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
		m, err := s.Add(Monitor{Name: d.name, URL: d.url, Interval: 300, Demo: true})
		if err != nil {
			return err
		}
		exp := now.AddDate(0, 0, d.tlsDays)
		for i := 29; i >= 0; i-- {
			c := Check{CheckedAt: now.Add(-time.Duration(i*5) * time.Minute), Status: "up", HTTPStatus: 200,
				LatencyMS: d.latency + int64((i*37)%80), TLSExpires: &exp}
			if d.failEvery > 0 && i%d.failEvery == 0 {
				c.Status, c.HTTPStatus, c.Error = "down", d.code, "HTTP 503"
			}
			if err := s.Record(m.ID, c); err != nil {
				return err
			}
		}
	}
	return nil
}
