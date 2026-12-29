package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nt-r-software/webwatch/internal/monitor"
	"github.com/nt-r-software/webwatch/internal/netguard"
	"github.com/nt-r-software/webwatch/internal/store"
)

type public struct{}

func (public) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
}

// Smoke test of the whole HTTP surface against a temporary database.
func TestAPI(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SeedDemo(time.Now()); err != nil {
		t.Fatal(err)
	}
	guard := netguard.Guard{Resolver: public{}}
	h := New(st, monitor.NewService(st, monitor.Checker{Guard: guard, Timeout: time.Second}, 1), guard, []string{"localhost"})

	do := func(method, path, body string, hdr ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://localhost"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		for i := 0; i < len(hdr); i += 2 {
			if hdr[i] == "Host" {
				r.Host = hdr[i+1]
			} else {
				r.Header.Set(hdr[i], hdr[i+1])
			}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	expect := func(code int, contains, method, path, body string, hdr ...string) {
		t.Helper()
		if w := do(method, path, body, hdr...); w.Code != code || !strings.Contains(w.Body.String(), contains) {
			t.Errorf("%s %s %s: %d %s", method, path, body, w.Code, w.Body)
		}
	}

	expect(200, "WebWatch", "GET", "/", "")
	expect(200, "How it works", "GET", "/how.html", "")
	expect(200, "ok", "GET", "/healthz", "")
	expect(200, "Demo: Flaky API", "GET", "/api/monitors", "")
	expect(200, "latency_ms", "GET", "/api/monitors/1/history?limit=2", "")
	expect(201, `"id":4`, "POST", "/api/monitors", `{"url":"https://site.example"}`)
	expect(400, "blocked", "POST", "/api/monitors", `{"url":"http://192.168.0.1"}`)
	expect(400, "interval", "POST", "/api/monitors", `{"url":"https://site.example","interval_seconds":1}`)
	expect(415, "", "POST", "/api/monitors", `{}`, "Content-Type", "text/plain")
	expect(403, "", "POST", "/api/monitors", `{"url":"https://site.example"}`, "Sec-Fetch-Site", "cross-site")
	expect(421, "", "GET", "/api/monitors", "", "Host", "evil.example")
	expect(409, "demo", "POST", "/api/monitors/1/check", "")
	expect(http.StatusNoContent, "", "DELETE", "/api/monitors/4", "")
	expect(404, "", "DELETE", "/api/monitors/4", "")
}
