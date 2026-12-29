// Package httpapi is the inbound adapter: REST API and embedded dashboard.
package httpapi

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

	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/app"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/domain"
)

//go:embed web
var web embed.FS

type server struct{ svc *app.Service }

// New builds the handler. hosts lists the accepted Host header names, which
// blocks DNS-rebinding attacks against this unauthenticated local service.
func New(svc *app.Service, hosts []string) http.Handler {
	s := &server{svc}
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

func failErr(w http.ResponseWriter, err error) {
	var invalid domain.InvalidError
	switch {
	case errors.As(err, &invalid):
		fail(w, 400, invalid.Msg)
	case errors.Is(err, context.Canceled): // monitor deleted or server stopping
		fail(w, 409, "check cancelled")
	case errors.Is(err, domain.ErrNotFound):
		fail(w, 404, err.Error())
	case errors.Is(err, domain.ErrLimit), errors.Is(err, domain.ErrBusy), errors.Is(err, domain.ErrDemo):
		fail(w, 409, err.Error())
	default:
		log.Printf("api: %v", err)
		fail(w, 500, "internal error")
	}
}

func (s *server) list(w http.ResponseWriter, r *http.Request) {
	ms, err := s.svc.List(r.Context())
	if err != nil {
		failErr(w, err)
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
	m, err := s.svc.Add(r.Context(), in.Name, in.URL, in.Interval)
	if err != nil {
		failErr(w, err)
		return
	}
	reply(w, 201, m)
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		fail(w, 400, "invalid id")
	}
	return id, err == nil
}

func (s *server) remove(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.svc.Delete(r.Context(), id); err != nil {
		failErr(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *server) check(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	res, err := s.svc.CheckNow(r.Context(), id)
	if err != nil {
		failErr(w, err)
		return
	}
	reply(w, 200, res)
}

func (s *server) history(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	h, err := s.svc.History(r.Context(), id, limit)
	if err != nil {
		failErr(w, err)
		return
	}
	reply(w, 200, h)
}
