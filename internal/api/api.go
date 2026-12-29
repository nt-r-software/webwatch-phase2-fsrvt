// Package api serves the REST API and the embedded dashboard.
package api

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nt-r-software/webwatch/internal/monitor"
	"github.com/nt-r-software/webwatch/internal/netguard"
	"github.com/nt-r-software/webwatch/internal/store"
)

//go:embed web
var web embed.FS

type server struct {
	store *store.Store
	svc   *monitor.Service
	guard netguard.Guard
}

// New builds the handler. hosts lists the accepted Host header names, which
// blocks DNS-rebinding attacks against this unauthenticated local service.
func New(st *store.Store, svc *monitor.Service, guard netguard.Guard, hosts []string) http.Handler {
	s := &server{st, svc, guard}
	mux := http.NewServeMux()
	static, err := fs.Sub(web, "web")
	if err != nil {
		panic(err)
	}
	mux.Handle("GET /", http.FileServerFS(static))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, 200, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /api/monitors", s.list)
	mux.HandleFunc("POST /api/monitors", s.add)
	mux.HandleFunc("DELETE /api/monitors/{id}", s.remove)
	mux.HandleFunc("POST /api/monitors/{id}/check", s.check)
	mux.HandleFunc("GET /api/monitors/{id}/history", s.history)

	// Rejects cross-origin state-changing requests from browsers (CSRF).
	protected := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = strings.Trim(r.Host, "[]")
		}
		if !slices.Contains(hosts, host) {
			fail(w, http.StatusMisdirectedRequest, "host not allowed")
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		protected.ServeHTTP(w, r)
	})
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	reply(w, code, map[string]string{"error": msg})
}

func storeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		fail(w, 404, err.Error())
	case errors.Is(err, store.ErrLimit), errors.Is(err, monitor.ErrBusy):
		fail(w, 409, err.Error())
	default:
		log.Printf("api: %v", err)
		fail(w, 500, "internal error")
	}
}

func (s *server) list(w http.ResponseWriter, _ *http.Request) {
	ms, err := s.store.List()
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, 200, ms)
}

func (s *server) add(w http.ResponseWriter, r *http.Request) {
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
		fail(w, 415, "Content-Type must be application/json")
		return
	}
	var in struct {
		Name     string `json:"name"`
		URL      string `json:"url"`
		Interval int    `json:"interval_seconds"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		fail(w, 400, "invalid JSON body")
		return
	}
	if in.Interval == 0 {
		in.Interval = 60
	}
	if in.Interval < 30 || in.Interval > 86400 {
		fail(w, 400, "interval_seconds must be between 30 and 86400")
		return
	}
	u, err := netguard.ParseURL(in.URL)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	// Early feedback only; the dialer validates again on every check, so a DNS
	// failure here is not a reason to refuse the monitor.
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if _, err := s.guard.Resolve(ctx, u.Hostname()); errors.Is(err, netguard.ErrBlocked) {
		fail(w, 400, err.Error())
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = u.Hostname()
	}
	if len(name) > 100 {
		fail(w, 400, "name is too long (100 bytes max)")
		return
	}
	m, err := s.store.Add(store.Monitor{Name: name, URL: u.String(), Interval: in.Interval})
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, 201, m)
}

func (s *server) lookup(w http.ResponseWriter, r *http.Request) (store.Monitor, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		fail(w, 400, "invalid id")
		return store.Monitor{}, false
	}
	m, err := s.store.Get(id)
	if err != nil {
		storeError(w, err)
		return m, false
	}
	return m, true
}

func (s *server) remove(w http.ResponseWriter, r *http.Request) {
	m, ok := s.lookup(w, r)
	if !ok {
		return
	}
	if err := s.store.Delete(m.ID); err != nil {
		storeError(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *server) check(w http.ResponseWriter, r *http.Request) {
	m, ok := s.lookup(w, r)
	if !ok {
		return
	}
	if m.Demo {
		fail(w, 409, "demo monitors are never contacted")
		return
	}
	res, err := s.svc.CheckNow(r.Context(), m)
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, 200, res)
}

func (s *server) history(w http.ResponseWriter, r *http.Request) {
	m, ok := s.lookup(w, r)
	if !ok {
		return
	}
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit < 1 || limit > 1000 {
		limit = 50
	}
	h, err := s.store.History(m.ID, limit)
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, 200, h)
}
