package sqlite_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/adapter/sqlite"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/app"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/app/repotest"
)

func TestContract(t *testing.T) {
	repotest.Run(t, func(t *testing.T) app.Repository {
		s, err := sqlite.Open(filepath.Join(t.TempDir(), "t.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	})
}

func TestMigratesVersion01Database(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
CREATE TABLE monitors(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, url TEXT NOT NULL, interval_s INTEGER NOT NULL, demo INTEGER NOT NULL DEFAULT 0);
CREATE TABLE checks(id INTEGER PRIMARY KEY, monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE, checked_at INTEGER NOT NULL, status TEXT NOT NULL, http_status INTEGER NOT NULL, latency_ms INTEGER NOT NULL, tls_expires INTEGER, error TEXT NOT NULL);
INSERT INTO monitors VALUES(1,'old','http://example.com/',60,0);
INSERT INTO checks VALUES(1,1,1000,'down',503,5,NULL,'HTTP 503');`)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // idempotent
		s, err := sqlite.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		m, err := s.Get(context.Background(), 1)
		if err != nil || m.Last == nil || m.Last.Error != "HTTP 503" || m.Last.ErrorKind != "" {
			t.Fatalf("%+v %v", m, err)
		}
		s.Close()
	}
}
