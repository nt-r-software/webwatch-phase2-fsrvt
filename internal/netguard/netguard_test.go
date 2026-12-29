package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestPublicIP(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254",
		"100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1", "203.0.113.5", "168.63.129.16",
		"::1", "::", "fe80::1", "fc00::1", "ff02::1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "2002:a00:1::", "2001:db8::1"} {
		if PublicIP(netip.MustParseAddr(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"} {
		if !PublicIP(netip.MustParseAddr(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
}

func TestParseURL(t *testing.T) {
	for _, s := range []string{"ftp://example.com", "file:///etc/passwd", "http://user:pw@example.com",
		"http://localhost", "http://api.internal", "http://127.0.0.1", "http://[::1]/", "http://example.com:8080", "https://", "//example.com"} {
		if _, err := ParseURL(s); err == nil {
			t.Errorf("%q should be rejected", s)
		}
	}
	if _, err := ParseURL("https://example.com:443/path?q=1"); err != nil {
		t.Fatal(err)
	}
}

type resolver []string

func (r resolver) LookupNetIP(context.Context, string, string) (out []netip.Addr, err error) {
	for _, s := range r {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

func TestDialRejectsAnyPrivateAnswer(t *testing.T) {
	g := Guard{
		Resolver: resolver{"93.184.216.34", "10.0.0.1"},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("must not dial")
			return nil, nil
		},
	}
	// Also covers numeric host forms that only the resolver would interpret.
	for _, addr := range []string{"mixed.example:80", "2130706433:80"} {
		if _, err := g.DialContext(context.Background(), "tcp", addr); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: got %v", addr, err)
		}
	}
}
