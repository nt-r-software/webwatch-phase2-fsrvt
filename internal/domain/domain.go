// Package domain holds WebWatch's core types and rules. It depends only on the
// standard library and on no adapter.
package domain

import (
	"errors"
	"strings"
	"time"
)

// Status is the verdict of one check.
type Status string

const (
	StatusUp      Status = "up"
	StatusDown    Status = "down"
	StatusBlocked Status = "blocked" // refused by policy; not a target outage
)

// ErrorKind classifies why a check did not succeed.
type ErrorKind string

const (
	KindNone        ErrorKind = ""
	KindBlocked     ErrorKind = "blocked"
	KindDNS         ErrorKind = "dns"
	KindConnect     ErrorKind = "connect"
	KindTimeout     ErrorKind = "timeout"
	KindTLSExpired  ErrorKind = "tls_expired"
	KindTLSUntrust  ErrorKind = "tls_untrusted"
	KindTLSHostname ErrorKind = "tls_hostname"
	KindTLS         ErrorKind = "tls"
	KindRedirect    ErrorKind = "redirect"
	KindHTTPStatus  ErrorKind = "http_status"
	KindProtocol    ErrorKind = "protocol"
)

type Check struct {
	CheckedAt  time.Time  `json:"checked_at"`
	Status     Status     `json:"status"`
	HTTPStatus int        `json:"http_status,omitempty"`
	LatencyMS  int64      `json:"latency_ms"`
	TLSExpires *time.Time `json:"tls_expires_at,omitempty"`
	Error      string     `json:"error,omitempty"`
	ErrorKind  ErrorKind  `json:"error_kind,omitempty"`
}

type Monitor struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Interval int    `json:"interval_seconds"`
	Demo     bool   `json:"demo"`
	Last     *Check `json:"last_check"`
}

const (
	MaxMonitors     = 100
	MaxHistory      = 1000 // checks kept per monitor
	DefaultInterval = 60
	MinInterval     = 30
	MaxInterval     = 86400
	maxName         = 100
)

var (
	ErrNotFound = errors.New("monitor not found")
	ErrLimit    = errors.New("monitor limit reached")
	ErrBusy     = errors.New("check already running")
	ErrDemo     = errors.New("demo monitors are never contacted")
	ErrBlocked  = errors.New("destination blocked by SSRF policy")
)

// InvalidError is a rejected user input; its message is safe to show.
type InvalidError struct{ Msg string }

func (e InvalidError) Error() string { return e.Msg }

// NewMonitor applies the monitor invariants. host names an unnamed monitor.
func NewMonitor(name, url, host string, interval int) (Monitor, error) {
	if interval == 0 {
		interval = DefaultInterval
	}
	if interval < MinInterval || interval > MaxInterval {
		return Monitor{}, InvalidError{"interval_seconds must be between 30 and 86400"}
	}
	if name = strings.TrimSpace(name); name == "" {
		name = host
	}
	if len(name) > maxName {
		return Monitor{}, InvalidError{"name is too long (100 bytes max)"}
	}
	return Monitor{Name: name, URL: url, Interval: interval}, nil
}

// Due reports whether a scheduled check should start at now.
func (m Monitor) Due(now time.Time) bool {
	return !m.Demo && (m.Last == nil || now.Sub(m.Last.CheckedAt) >= time.Duration(m.Interval)*time.Second)
}
