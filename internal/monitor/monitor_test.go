package monitor

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nt-r-software/webwatch/internal/netguard"
	"github.com/nt-r-software/webwatch/internal/store"
)

type dns map[string]string

func (d dns) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if ip, ok := d[host]; ok {
		return []netip.Addr{netip.MustParseAddr(ip)}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host}
}

// mock pretends that "example.com" is public and routes it to a local server, so
// the real SSRF policy stays in force.
func mock(t *testing.T, srv *httptest.Server) Checker {
	return Checker{Timeout: time.Second, Guard: netguard.Guard{
		Resolver: dns{"example.com": "93.184.216.34", "private.example": "10.0.0.5"},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !strings.HasPrefix(addr, "93.184.216.34:") {
				t.Errorf("unexpected dial to %s", addr)
			}
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}}
}

func handler(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/ok":
	case "/fail":
		w.WriteHeader(503)
	case "/slow":
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	case "/loop":
		http.Redirect(w, r, "/loop", 302)
	default: // /to?u=...
		http.Redirect(w, r, r.URL.Query().Get("u"), 302)
	}
}

func TestCheckHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(handler))
	defer srv.Close()
	c := mock(t, srv)
	c.Timeout = 300 * time.Millisecond
	for path, want := range map[string]string{
		"/ok": "up", "/fail": "down", "/slow": "down", "/loop": "down", "/to?u=/ok": "up",
		"/to?u=http://127.0.0.1/":       "blocked",
		"/to?u=http://169.254.169.254/": "blocked",
		"/to?u=http://private.example/": "blocked",
		"/to?u=http://example.com:22/":  "blocked",
		"/to?u=file:///etc/passwd":      "blocked",
	} {
		if got := c.Check(context.Background(), "http://example.com"+path); got.Status != want {
			t.Errorf("%s: status %q (%s), want %q", path, got.Status, got.Error, want)
		}
	}
}

func TestCheckTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(handler))
	defer srv.Close()
	c := mock(t, srv)
	want := srv.Certificate().NotAfter.UTC()

	untrusted := c.Check(context.Background(), "https://example.com/ok")
	if untrusted.Status != "down" || untrusted.TLSExpires == nil || !untrusted.TLSExpires.Equal(want) {
		t.Fatalf("untrusted: %+v", untrusted)
	}
	c.RootCAs = x509.NewCertPool()
	c.RootCAs.AddCert(srv.Certificate())
	ok := c.Check(context.Background(), "https://example.com/ok")
	if ok.Status != "up" || ok.TLSExpires == nil || !ok.TLSExpires.Equal(want) {
		t.Fatalf("trusted: %+v", ok)
	}
	if got := c.Check(context.Background(), "https://example.com/to?u=http://example.com/ok"); got.Status != "blocked" {
		t.Fatalf("downgrade: %+v", got)
	}
}

func TestConcurrencyLimitAndHistory(t *testing.T) {
	var cur, peak atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		n := cur.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		time.Sleep(50 * time.Millisecond)
		cur.Add(-1)
	}))
	defer srv.Close()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for range 6 {
		if _, err := st.Add(store.Monitor{Name: "m", URL: "http://example.com/", Interval: 60}); err != nil {
			t.Fatal(err)
		}
	}
	s := NewService(st, mock(t, srv), 2)
	if err := s.Schedule(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	s.wg.Wait()
	if p := peak.Load(); p != 2 {
		t.Errorf("peak concurrency %d, want 2", p)
	}
	ms, _ := st.List()
	for _, m := range ms {
		if m.Last == nil || m.Last.Status != "up" {
			t.Errorf("monitor %d: %+v", m.ID, m.Last)
		}
	}
	if h, _ := st.History(ms[0].ID, 10); len(h) != 1 {
		t.Errorf("history length %d", len(h))
	}
}
