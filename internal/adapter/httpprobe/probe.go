// Package httpprobe is the HTTP/TLS adapter for app.Prober. Every connection
// goes through netguard.
package httpprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/adapter/netguard"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/domain"
)

const (
	maxRedirects = 5
	maxBody      = 64 << 10
)

var errRedirects = errors.New("too many redirects")

type Probe struct {
	Guard   netguard.Guard
	Timeout time.Duration
	RootCAs *x509.CertPool // nil means system roots; set by tests
}

// Probe requests rawURL once. Every hop is validated by the guard.
func (p Probe) Probe(ctx context.Context, rawURL string) (res domain.Check) {
	start := time.Now()
	res = domain.Check{CheckedAt: start.UTC(), Status: domain.StatusDown}
	defer func() { res.LatencyMS = time.Since(start).Milliseconds() }()

	fail := func(err error) domain.Check {
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) && len(certErr.UnverifiedCertificates) > 0 {
			exp := certErr.UnverifiedCertificates[0].NotAfter.UTC()
			res.TLSExpires = &exp
		}
		res.ErrorKind, res.Error = classify(err)
		if res.ErrorKind == domain.KindBlocked {
			res.Status = domain.StatusBlocked
		}
		return res
	}

	u, err := netguard.ParseURL(rawURL)
	if err != nil {
		return fail(err)
	}
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()

	client := &http.Client{
		Transport: &http.Transport{
			Proxy:                  nil, // a proxy would bypass the address checks
			DialContext:            p.Guard.DialContext,
			TLSClientConfig:        &tls.Config{RootCAs: p.RootCAs, MinVersion: tls.VersionTLS12},
			DisableKeepAlives:      true,
			ForceAttemptHTTP2:      true,
			MaxResponseHeaderBytes: maxBody,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return errRedirects
			}
			if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return fmt.Errorf("%w: redirect downgrades https to http", netguard.ErrBlocked)
			}
			return netguard.CheckURL(req.URL)
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fail(err)
	}
	req.Header.Set("User-Agent", "WebWatch/0.2")
	resp, err := client.Do(req)
	if err != nil {
		return fail(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))

	res.HTTPStatus = resp.StatusCode
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		exp := resp.TLS.PeerCertificates[0].NotAfter.UTC()
		res.TLSExpires = &exp
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		res.Status = domain.StatusUp
	} else {
		res.ErrorKind, res.Error = domain.KindHTTPStatus, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return res
}

// classify maps a transport error to a kind and a message that is safe to show:
// raw Go errors can name the local DNS server or local addresses.
func classify(err error) (domain.ErrorKind, string) {
	var (
		dnsErr    *net.DNSError
		netErr    net.Error
		opErr     *net.OpError
		invalid   x509.CertificateInvalidError
		unknown   x509.UnknownAuthorityError
		hostname  x509.HostnameError
		certErr   *tls.CertificateVerificationError
		recordErr tls.RecordHeaderError
		alert     tls.AlertError
	)
	switch {
	case errors.Is(err, netguard.ErrBlocked):
		// Policy messages are ours; drop net/http's wrapping around them.
		for e := err; e != nil; e = errors.Unwrap(e) {
			if errors.Unwrap(e) == netguard.ErrBlocked {
				return domain.KindBlocked, e.Error()
			}
		}
		return domain.KindBlocked, netguard.ErrBlocked.Error()
	case errors.Is(err, errRedirects):
		return domain.KindRedirect, fmt.Sprintf("more than %d redirects", maxRedirects)
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout():
		return domain.KindTimeout, "timed out"
	case errors.As(err, &dnsErr):
		return domain.KindDNS, "DNS lookup failed"
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return domain.KindTLSExpired, "TLS certificate expired or not yet valid"
	case errors.As(err, &hostname):
		return domain.KindTLSHostname, "TLS certificate does not match the host name"
	case errors.As(err, &unknown):
		return domain.KindTLSUntrust, "TLS certificate is not trusted"
	case errors.As(err, &certErr) || errors.As(err, &recordErr) || errors.As(err, &alert):
		return domain.KindTLS, "TLS handshake failed"
	case errors.As(err, &opErr) && opErr.Op == "dial":
		return domain.KindConnect, "connection failed"
	default:
		return domain.KindProtocol, "request failed"
	}
}
