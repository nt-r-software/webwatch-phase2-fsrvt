// Package e2e wires the real adapters together against isolated local fixtures:
// a fake resolver and dialer route invented public names to loopback servers, so
// no packet leaves the machine and the SSRF policy stays enabled.
package e2e

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/adapter/httpapi"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/adapter/httpprobe"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/adapter/netguard"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/adapter/sqlite"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/app"
)

type resolver struct{}

func (resolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	switch {
	case host == "rebind.example":
		return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
	case strings.HasSuffix(host, ".example"):
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host}
}

func stack(t *testing.T) (*app.Service, http.Handler, []string) {
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "broken.example" {
			w.WriteHeader(503)
		}
	}))
	t.Cleanup(fixture.Close)
	guard := netguard.Guard{Resolver: resolver{}, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, fixture.Listener.Addr().String())
	}}
	store, err := sqlite.Open(filepath.Join(t.TempDir(), "e2e.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	svc := app.New(store, httpprobe.Probe{Guard: guard, Timeout: time.Second}, guard, 2)
	return svc, httpapi.New(svc, []string{"127.0.0.1", "localhost"}), []string{"http://ok.example/", "http://broken.example/"}
}

func TestScheduledChecksReachTheAPI(t *testing.T) {
	svc, h, urls := stack(t)
	for _, u := range urls {
		if _, err := svc.Add(context.Background(), "", u, 60); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.Schedule(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	svc.Wait()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://localhost/api/monitors", nil))
	for _, want := range []string{`"status":"up"`, `"status":"down"`, `"error_kind":"http_status"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("missing %s in %s", want, w.Body)
		}
	}
	if _, err := svc.Add(context.Background(), "", "http://rebind.example/", 60); err == nil {
		t.Error("private DNS answer accepted")
	}
}

// TestUIFixture serves the fixture-backed stack for manual or browser testing:
//
//	WEBWATCH_UI_ADDR=127.0.0.1:18090 go test -run UIFixture -timeout 0 -v ./internal/e2e
func TestUIFixture(t *testing.T) {
	addr := os.Getenv("WEBWATCH_UI_ADDR")
	if addr == "" {
		t.Skip("set WEBWATCH_UI_ADDR to serve")
	}
	if host, _, err := net.SplitHostPort(addr); err != nil || host != "127.0.0.1" {
		t.Fatal("loopback only")
	}
	svc, h, _ := stack(t)
	go svc.Run(t.Context())
	fmt.Println("fixture UI on http://" + addr)
	t.Fatal(http.ListenAndServe(addr, h))
}
