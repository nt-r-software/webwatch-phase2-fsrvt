package httpprobe

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/adapter/netguard"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/domain"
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
func mock(t *testing.T, srv *httptest.Server) Probe {
	return Probe{Timeout: time.Second, Guard: netguard.Guard{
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
	for path, want := range map[string]struct {
		status domain.Status
		kind   domain.ErrorKind
	}{
		"/ok":                           {domain.StatusUp, domain.KindNone},
		"/fail":                         {domain.StatusDown, domain.KindHTTPStatus},
		"/slow":                         {domain.StatusDown, domain.KindTimeout},
		"/loop":                         {domain.StatusDown, domain.KindRedirect},
		"/to?u=/ok":                     {domain.StatusUp, domain.KindNone},
		"/to?u=http://127.0.0.1/":       {domain.StatusBlocked, domain.KindBlocked},
		"/to?u=http://169.254.169.254/": {domain.StatusBlocked, domain.KindBlocked},
		"/to?u=http://private.example/": {domain.StatusBlocked, domain.KindBlocked},
		"/to?u=http://example.com:22/":  {domain.StatusBlocked, domain.KindBlocked},
		"/to?u=file:///etc/passwd":      {domain.StatusBlocked, domain.KindBlocked},
	} {
		got := c.Probe(context.Background(), "http://example.com"+path)
		if got.Status != want.status || got.ErrorKind != want.kind {
			t.Errorf("%s: %s/%s (%s), want %v", path, got.Status, got.ErrorKind, got.Error, want)
		}
	}
}

func TestClassifyNetworkFailures(t *testing.T) {
	c := Probe{Timeout: time.Second, Guard: netguard.Guard{
		Resolver: dns{"example.com": "93.184.216.34"},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Err: errors.New("refused by 10.9.9.9")}
		},
	}}
	for url, want := range map[string]domain.ErrorKind{
		"http://example.com/": domain.KindConnect,
		"http://nx.example/":  domain.KindDNS,
	} {
		got := c.Probe(context.Background(), url)
		if got.ErrorKind != want || strings.Contains(got.Error, "10.9.9.9") {
			t.Errorf("%s: %s %q", url, got.ErrorKind, got.Error)
		}
	}
}

func TestCheckTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(handler))
	defer srv.Close()
	c := mock(t, srv)
	want := srv.Certificate().NotAfter.UTC()

	untrusted := c.Probe(context.Background(), "https://example.com/ok")
	if untrusted.ErrorKind != domain.KindTLSUntrust || untrusted.TLSExpires == nil || !untrusted.TLSExpires.Equal(want) {
		t.Fatalf("untrusted: %+v", untrusted)
	}
	c.RootCAs = x509.NewCertPool()
	c.RootCAs.AddCert(srv.Certificate())
	ok := c.Probe(context.Background(), "https://example.com/ok")
	if ok.Status != domain.StatusUp || ok.TLSExpires == nil || !ok.TLSExpires.Equal(want) {
		t.Fatalf("trusted: %+v", ok)
	}
	if got := c.Probe(context.Background(), "https://example.com/to?u=http://example.com/ok"); got.Status != domain.StatusBlocked {
		t.Fatalf("downgrade: %+v", got)
	}
}

func TestTLSHostnameMismatch(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(handler))
	defer srv.Close()
	c := mock(t, srv)
	c.RootCAs = x509.NewCertPool()
	c.RootCAs.AddCert(srv.Certificate())
	c.Guard.Resolver = dns{"other.test": "93.184.216.34"}
	if got := c.Probe(context.Background(), "https://other.test/"); got.ErrorKind != domain.KindTLSHostname {
		t.Fatalf("%+v", got)
	}
}
