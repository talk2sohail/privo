package gateway

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"

	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"

	"privo.club/privo/internal/auth"
	"privo.club/privo/internal/limit"
)

// MaxRequestBodyBytes is the default HTTP request body limit on /mcp (2 MiB).
// It accommodates MaxArgumentBytes (1 MiB) plus JSON-RPC envelope overhead
// while preventing oversized POSTs from exhausting gateway memory.
const MaxRequestBodyBytes int64 = 2 << 20

// DefaultMaxInFlightPerCaller caps concurrent in-flight /mcp requests per
// caller when per-caller limiting is active, keeping one user's slow calls
// from starving the rest of the organisation.
const DefaultMaxInFlightPerCaller = 32

func (g *Gateway) maxBodyBytes() int64 {
	if g.MaxBodyBytes > 0 {
		return g.MaxBodyBytes
	}
	return MaxRequestBodyBytes
}

func (g *Gateway) reject(reason string) {
	if g.OnReject != nil {
		g.OnReject(reason)
	}
}

// edgeWrap enforces transport-level protections around /mcp: unbuffered SSE
// hint for reverse proxies and a strict HTTP body size limit.
func (g *Gateway) edgeWrap(next http.Handler) http.Handler {
	maxBody := g.maxBodyBytes()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Prevent Nginx / Ingress-Nginx from buffering Streamable HTTP SSE replies.
		w.Header().Set("X-Accel-Buffering", "no")
		if r.ContentLength > maxBody {
			g.reject("body_too_large")
			writeEdgeError(w, http.StatusRequestEntityTooLarge, 0, "request body exceeds gateway limit")
			return
		}
		tr := &maxBytesTrackReader{rc: http.MaxBytesReader(w, r.Body, maxBody)}
		r.Body = tr
		tw := &maxBytesResponseWriter{ResponseWriter: w, track: tr, onTooLarge: func() { g.reject("body_too_large") }}
		next.ServeHTTP(tw, r)
		if tr.tooLarge.Load() && !tw.wroteHdr {
			tw.WriteHeader(http.StatusRequestEntityTooLarge)
		}
	})
}

// stage2Wrap enforces ADR 0001 stage 2 (per-token / per-user GCRA rate limits
// and per-caller in-flight caps) immediately after bearer authentication.
func (g *Gateway) stage2Wrap(next http.Handler) http.Handler {
	var tokenLim, userLim *limit.GCRA
	if g.RateLimitRPS > 0 {
		burst := max(3*g.RateLimitRPS, 10)
		tokenLim = limit.NewGCRA(float64(g.RateLimitRPS), burst, g.Now)
		// Users running two AI clients (e.g., Claude Code and Cursor) get 2x
		// the per-token allowance before the per-user cap triggers.
		userLim = limit.NewGCRA(float64(g.RateLimitRPS*2), burst*2, g.Now)
	}
	inflight := limit.NewKeyedInFlight(g.MaxInFlightPerCaller)
	if tokenLim == nil && inflight == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := auth.FromTokenInfo(mcpauth.TokenInfoFromContext(r.Context()))
		if !ok {
			writeEdgeError(w, http.StatusUnauthorized, 0, "authentication required")
			return
		}
		tokKey := p.TokenID
		if tokKey == "" {
			tokKey = "unknown"
		}
		if tokenLim != nil {
			if allowed, wait := tokenLim.Allow(tokKey); !allowed {
				g.reject("rate_limit")
				writeEdgeError(w, http.StatusTooManyRequests, limit.RetryAfterSeconds(wait), "rate limit exceeded; retry shortly")
				return
			}
			if p.UserID != "" {
				if allowed, wait := userLim.Allow(p.UserID); !allowed {
					g.reject("rate_limit")
					writeEdgeError(w, http.StatusTooManyRequests, limit.RetryAfterSeconds(wait), "user rate limit exceeded; retry shortly")
					return
				}
			}
		}
		if inflight != nil {
			callerKey := tokKey
			if p.UserID != "" {
				callerKey = "user:" + p.UserID
			}
			if !inflight.Acquire(callerKey) {
				g.reject("inflight")
				writeEdgeError(w, http.StatusTooManyRequests, 1, "too many concurrent requests; retry shortly")
				return
			}
			defer inflight.Release(callerKey)
		}
		next.ServeHTTP(w, r)
	})
}

func writeEdgeError(w http.ResponseWriter, status, retryAfter int, msg string) {
	hdr := w.Header()
	hdr.Set("Content-Type", "application/json")
	hdr.Set("Cache-Control", "no-store")
	if retryAfter > 0 {
		hdr.Set("Retry-After", strconv.Itoa(retryAfter))
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":` + strconv.Quote(msg) + "}\n"))
}

// maxBytesTrackReader wraps http.MaxBytesReader to record when the limit fired.
type maxBytesTrackReader struct {
	rc       io.ReadCloser
	tooLarge atomic.Bool
}

func (m *maxBytesTrackReader) Read(p []byte) (int, error) {
	n, err := m.rc.Read(p)
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		m.tooLarge.Store(true)
	}
	return n, err
}

func (m *maxBytesTrackReader) Close() error { return m.rc.Close() }

// maxBytesResponseWriter turns any downstream read failure caused by
// http.MaxBytesReader into an HTTP 413 response while preserving http.Flusher
// and http.ResponseController via Unwrap.
type maxBytesResponseWriter struct {
	http.ResponseWriter
	track      *maxBytesTrackReader
	onTooLarge func()
	wroteHdr   bool
	replaced   bool
}

func (w *maxBytesResponseWriter) WriteHeader(code int) {
	if w.wroteHdr {
		return
	}
	w.wroteHdr = true
	if w.track.tooLarge.Load() {
		w.replaced = true
		if w.onTooLarge != nil {
			w.onTooLarge()
		}
		w.Header().Del("Content-Length")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.ResponseWriter.WriteHeader(http.StatusRequestEntityTooLarge)
		_, _ = w.ResponseWriter.Write([]byte(`{"error":"request body exceeds gateway limit"}` + "\n"))
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *maxBytesResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHdr {
		w.WriteHeader(http.StatusOK)
	}
	if w.replaced {
		return len(b), nil
	}
	return w.ResponseWriter.Write(b)
}

// Flush forwards streaming flushes for SSE responses.
func (w *maxBytesResponseWriter) Flush() {
	if !w.wroteHdr {
		w.WriteHeader(http.StatusOK)
	}
	if w.replaced {
		return
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap exposes the underlying ResponseWriter for http.ResponseController.
func (w *maxBytesResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
