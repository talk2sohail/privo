// Package server runs Privo's HTTP server with graceful shutdown (ADR 0010).
package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"privo.club/privo/internal/buildinfo"
	"privo.club/privo/internal/health"
	"privo.club/privo/internal/limit"
)

// Options configure a Server.
type Options struct {
	Logger          *slog.Logger
	Health          *health.Registry
	ShutdownTimeout time.Duration
	// Secure is true when the gateway is served over HTTPS (PRIVO_PUBLIC_URL
	// uses https), enabling Strict-Transport-Security on responses.
	Secure bool
	// MaxInFlight caps concurrent non-health HTTP requests with 503 shedding
	// (ADR 0010). Zero means unlimited.
	MaxInFlight int
	// OnReject is called with the rejection reason ("inflight") when the
	// global in-flight cap sheds a request.
	OnReject func(reason string)
	// Routes lets later packages (gateway, admin API) mount handlers.
	Routes func(mux *http.ServeMux)
	// Home is what the root page offers.
	Home Home
}

// Server is Privo's HTTP server.
type Server struct {
	opts Options
	http *http.Server
}

// New builds a server. It does not start listening.
func New(opts Options) *Server {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Health == nil {
		opts.Health = health.NewRegistry(0)
	}
	if opts.ShutdownTimeout <= 0 {
		opts.ShutdownTimeout = 30 * time.Second
	}
	mux := http.NewServeMux()
	mux.Handle("GET /{$}", rootHandler(opts.Home)) // exactly "/"; every other unknown path stays 404
	mux.Handle("GET /livez", health.LiveHandler())
	mux.Handle("GET /readyz", opts.Health.ReadyHandler())
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(buildinfo.Get())
	})
	if opts.Routes != nil {
		opts.Routes(mux)
	}
	inflight := limit.NewInFlight(opts.MaxInFlight)
	handler := edgeMiddleware(mux, opts.Secure, inflight, opts.OnReject)
	return &Server{
		opts: opts,
		http: &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    1 << 20,
			ErrorLog:          slog.NewLogLogger(opts.Logger.Handler(), slog.LevelWarn),
		},
	}
}

func edgeMiddleware(next http.Handler, secure bool, inflight *limit.InFlight, onReject func(string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := w.Header()
		hdr.Set("X-Content-Type-Options", "nosniff")
		if secure {
			hdr.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if inflight != nil && !isHealthPath(r.URL.Path) {
			if !inflight.Acquire() {
				if onReject != nil {
					onReject("inflight")
				}
				hdr.Set("Content-Type", "application/json")
				hdr.Set("Cache-Control", "no-store")
				hdr.Set("Retry-After", "1")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":"server busy; retry shortly"}` + "\n"))
				return
			}
			defer inflight.Release()
		}
		next.ServeHTTP(w, r)
	})
}

func isHealthPath(path string) bool {
	return path == "/livez" || path == "/readyz" || path == "/version"
}

// Serve accepts connections on ln until ctx is cancelled, then drains:
// readiness fails at once, in-flight requests get up to ShutdownTimeout.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	errc := make(chan error, 1)
	go func() { errc <- s.http.Serve(ln) }()
	s.opts.Logger.Info("listening", "addr", ln.Addr().String())

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}

	s.opts.Health.SetDraining(true)
	s.opts.Logger.Info("draining", "timeout", s.opts.ShutdownTimeout.String())
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.opts.ShutdownTimeout)
	defer cancel()
	if err := s.http.Shutdown(shutdownCtx); err != nil {
		_ = s.http.Close()
		return err
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	s.opts.Logger.Info("stopped")
	return nil
}
