// Package netguard enforces the outbound policy that protects against SSRF:
// only http/https on ports 80/443 towards publicly routable addresses.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/domain"
)

// ErrBlocked marks a destination rejected by policy.
var ErrBlocked = domain.ErrBlocked

var reserved = prefixes(
	// IPv4 special-purpose ranges not covered by the netip predicates.
	"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
	"168.63.129.16/32", // Azure platform endpoint
	// IPv6 special-purpose ranges inside global unicast space.
	"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
)

var globalV6 = netip.MustParsePrefix("2000::/3")

func prefixes(s ...string) (out []netip.Prefix) {
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

// PublicIP reports whether ip is safe to connect to.
func PublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if ip.Is6() && !globalV6.Contains(ip) {
		return false
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// ParseURL validates the static parts of a target URL.
func ParseURL(raw string) (*url.URL, error) {
	if len(raw) > 2048 {
		return nil, fmt.Errorf("%w: URL too long", ErrBlocked)
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if err := CheckURL(u); err != nil {
		return nil, err
	}
	u.Fragment = ""
	return u, nil
}

// CheckURL applies the scheme, credentials, host and port rules.
func CheckURL(u *url.URL) error {
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: only http and https are allowed", ErrBlocked)
	}
	if u.User != nil {
		return fmt.Errorf("%w: credentials in URL are not allowed", ErrBlocked)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return fmt.Errorf("%w: missing host", ErrBlocked)
	}
	for _, s := range []string{"localhost", "local", "internal", "home.arpa"} {
		if host == s || strings.HasSuffix(host, "."+s) {
			return fmt.Errorf("%w: local hostname %q", ErrBlocked, host)
		}
	}
	if p := u.Port(); p != "" && p != "80" && p != "443" {
		return fmt.Errorf("%w: only ports 80 and 443 are allowed", ErrBlocked)
	}
	if ip, err := netip.ParseAddr(host); err == nil && !PublicIP(ip) {
		return fmt.Errorf("%w: non-public address %s", ErrBlocked, ip)
	}
	return nil
}

// Resolver is the subset of *net.Resolver used here.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Guard resolves and dials targets. The zero value uses the system resolver and
// dialer; tests replace them to reach local servers without relaxing the policy.
type Guard struct {
	Resolver Resolver
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Resolve returns the addresses of host, failing if any of them is not public.
func (g Guard) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		var r Resolver = net.DefaultResolver
		if g.Resolver != nil {
			r = g.Resolver
		}
		if ips, err = r.LookupNetIP(ctx, "ip", host); err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for %q", host)
	}
	for _, ip := range ips {
		if !PublicIP(ip) {
			return nil, fmt.Errorf("%w: %q resolves to non-public address %s", ErrBlocked, host, ip.Unmap())
		}
	}
	return ips, nil
}

// DialContext resolves once, validates, and connects to the validated IP, so a
// second DNS answer (rebinding) can never change the destination.
func (g Guard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if port != "80" && port != "443" {
		return nil, fmt.Errorf("%w: port %s", ErrBlocked, port)
	}
	ips, err := g.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	dial := g.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	for _, ip := range ips {
		var c net.Conn
		if c, err = dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port)); err == nil {
			return c, nil
		}
	}
	return nil, err
}

// Admit implements app.TargetPolicy. A DNS failure is not a reason to refuse a
// monitor: the dialer validates again on every check.
func (g Guard) Admit(ctx context.Context, raw string) (string, string, error) {
	u, err := ParseURL(raw)
	if err != nil {
		return "", "", domain.InvalidError{Msg: err.Error()}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if _, err := g.Resolve(ctx, u.Hostname()); errors.Is(err, ErrBlocked) {
		return "", "", domain.InvalidError{Msg: err.Error()}
	}
	return u.String(), u.Hostname(), nil
}
