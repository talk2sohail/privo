package gateway

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"

	"privo.club/privo/internal/auth"
	"privo.club/privo/internal/store"
	"privo.club/privo/internal/token"
)

type memTokenStore struct {
	tokens map[string]store.APIToken
}

func (m *memTokenStore) TokenByID(_ context.Context, id string) (store.APIToken, error) {
	t, ok := m.tokens[id]
	if !ok {
		return store.APIToken{}, store.ErrNotFound
	}
	return t, nil
}

func makeGatewayToken(t *testing.T, ts *memTokenStore, userID string) string {
	t.Helper()
	tok, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	ts.tokens[tok.ID] = store.APIToken{
		ID:         tok.ID,
		OrgID:      "org1",
		Name:       "tok-" + tok.ID,
		Role:       store.RoleMember,
		Kind:       store.KindGateway,
		UserID:     userID,
		SecretHash: tok.SecretHash,
		ExpiresAt:  time.Now().Add(time.Hour),
	}
	return tok.Plain
}

func mcpPingReq(tok string, body io.Reader, contentLen int64) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/mcp", body)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.ContentLength = contentLen
	return req
}

func TestEdgeBodyLimitAndUnbufferedHeader(t *testing.T) {
	ts := &memTokenStore{tokens: map[string]store.APIToken{}}
	tok := makeGatewayToken(t, ts, "u1")

	var reasons []string
	gw := &Gateway{
		Auth:         auth.New(ts),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		MaxBodyBytes: 256,
		OnReject:     func(r string) { reasons = append(reasons, r) },
	}
	h := gw.Handler()

	// Normal request gets X-Accel-Buffering: no.
	small := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, mcpPingReq(tok, strings.NewReader(small), int64(len(small))))
	if rec.Header().Get("X-Accel-Buffering") != "no" {
		t.Errorf("X-Accel-Buffering = %q, want no", rec.Header().Get("X-Accel-Buffering"))
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("small ping = %d %s, want 200", rec.Code, rec.Body.String())
	}

	// Known Content-Length over limit -> 413.
	big := `{"jsonrpc":"2.0","id":2,"method":"ping","params":{"pad":"` + strings.Repeat("a", 512) + `"}}`
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, mcpPingReq(tok, strings.NewReader(big), int64(len(big))))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized Content-Length = %d %s, want 413", rec.Code, rec.Body.String())
	}

	// Chunked / unknown Content-Length (-1) over limit -> 413 via MaxBytesReader.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, mcpPingReq(tok, bytes.NewReader([]byte(big)), -1))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized chunked = %d %s, want 413", rec.Code, rec.Body.String())
	}
	if len(reasons) != 2 || reasons[0] != "body_too_large" || reasons[1] != "body_too_large" {
		t.Fatalf("reasons = %v, want two body_too_large", reasons)
	}
}

func TestEdgeRateLimitPerTokenAndPerUser(t *testing.T) {
	ts := &memTokenStore{tokens: map[string]store.APIToken{}}
	tok1 := makeGatewayToken(t, ts, "u1")
	tok2 := makeGatewayToken(t, ts, "u2")

	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	var rejected int
	gw := &Gateway{
		Auth:         auth.New(ts),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		RateLimitRPS: 1, // burst = max(3*1, 10) = 10
		OnReject: func(r string) {
			if r == "rate_limit" {
				rejected++
			}
		},
		Now: func() time.Time { return now },
	}
	h := gw.Handler()

	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	for i := range 10 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, mcpPingReq(tok1, strings.NewReader(ping), int64(len(ping))))
		if rec.Code != http.StatusOK {
			t.Fatalf("burst request %d: got %d, want 200", i, rec.Code)
		}
	}
	// 11th request from tok1 is rejected with 429 and Retry-After.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, mcpPingReq(tok1, strings.NewReader(ping), int64(len(ping))))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("11th request: status=%d Retry-After=%q, want 429 with Retry-After", rec.Code, rec.Header().Get("Retry-After"))
	}
	if rejected != 1 {
		t.Fatalf("rejected = %d, want 1", rejected)
	}

	// Independent user tok2 is unaffected.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, mcpPingReq(tok2, strings.NewReader(ping), int64(len(ping))))
	if rec.Code != http.StatusOK {
		t.Fatalf("other user request: got %d, want 200", rec.Code)
	}

	// Advancing clock by 1s allows tok1 again.
	now = now.Add(time.Second)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, mcpPingReq(tok1, strings.NewReader(ping), int64(len(ping))))
	if rec.Code != http.StatusOK {
		t.Fatalf("after 1s: got %d, want 200", rec.Code)
	}
}

func TestEdgePerCallerInFlightCap(t *testing.T) {
	ts := &memTokenStore{tokens: map[string]store.APIToken{}}
	tok := makeGatewayToken(t, ts, "u1")

	entered := make(chan struct{})
	release := make(chan struct{})
	var mu sync.Mutex
	var rejected string

	gw := &Gateway{
		Auth:                 auth.New(ts),
		Logger:               slog.New(slog.NewTextHandler(io.Discard, nil)),
		MaxInFlightPerCaller: 1,
		OnReject: func(r string) {
			mu.Lock()
			rejected = r
			mu.Unlock()
		},
	}

	slow := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		w.WriteHeader(http.StatusOK)
	})
	h := gw.edgeWrap(mcpauth.RequireBearerToken(gw.Auth.MCPVerifier(), nil)(gw.stage2Wrap(slow)))

	firstDone := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, mcpPingReq(tok, strings.NewReader("{}"), 2))
		firstDone <- rec.Code
	}()
	<-entered

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, mcpPingReq(tok, strings.NewReader("{}"), 2))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("second concurrent request: status=%d Retry-After=%q, want 429 and 1", rec.Code, rec.Header().Get("Retry-After"))
	}
	mu.Lock()
	gotReason := rejected
	mu.Unlock()
	if gotReason != "inflight" {
		t.Fatalf("rejected reason = %q, want inflight", gotReason)
	}

	close(release)
	if code := <-firstDone; code != http.StatusOK {
		t.Fatalf("first request = %d, want 200", code)
	}
}

type trackingReader struct {
	remaining int64
	readBytes int64
}

func (tr *trackingReader) Read(p []byte) (int, error) {
	if tr.remaining <= 0 {
		return 0, io.EOF
	}
	n := int64(len(p))
	if n > tr.remaining {
		n = tr.remaining
	}
	for i := range int(n) {
		p[i] = 'a'
	}
	tr.remaining -= n
	tr.readBytes += n
	return int(n), nil
}

func (tr *trackingReader) Close() error { return nil }

// Threat: chunked transfer (Content-Length: -1) exceeding MaxBodyBytes must fail
// with 413 without reading the full hostile stream into memory, and valid SSE
// responses must still flush cleanly through maxBytesResponseWriter.
func TestEdgeChunkedBodyCapAndSSEFlushIntegrity(t *testing.T) {
	var reasons []string
	gw := &Gateway{
		MaxBodyBytes: 1024,
		OnReject:     func(r string) { reasons = append(reasons, r) },
	}

	// 1. Chunked 10 MiB hostile stream stops near 1024 bytes and returns 413.
	hostile := &trackingReader{remaining: 10 << 20}
	h := gw.edgeWrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/mcp", hostile)
	req.ContentLength = -1 // simulates Transfer-Encoding: chunked
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked oversized body: status=%d, want 413", rec.Code)
	}
	if hostile.readBytes > 64<<10 {
		t.Fatalf("hostile chunked reader drained %d bytes, want bounded near MaxBodyBytes", hostile.readBytes)
	}
	if len(reasons) != 1 || reasons[0] != "body_too_large" {
		t.Fatalf("reasons = %v, want [body_too_large]", reasons)
	}

	// 2. Valid streaming SSE handler can flush through maxBytesResponseWriter.
	sseHandler := gw.edgeWrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: hello\n\n"))
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("maxBytesResponseWriter does not implement http.Flusher")
			return
		}
		flusher.Flush()
	}))
	sseReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	sseReq.ContentLength = -1
	sseRec := httptest.NewRecorder()
	sseHandler.ServeHTTP(sseRec, sseReq)
	if sseRec.Code != http.StatusOK || !sseRec.Flushed {
		t.Fatalf("SSE flush: status=%d flushed=%v, want 200 and true", sseRec.Code, sseRec.Flushed)
	}
	if sseRec.Header().Get("X-Accel-Buffering") != "no" {
		t.Fatalf("X-Accel-Buffering = %q, want no", sseRec.Header().Get("X-Accel-Buffering"))
	}

	// 3. Unauthenticated oversized POST is rejected with 413 BEFORE auth runs.
	authCalled := false
	authLayer := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		authCalled = true
		w.WriteHeader(http.StatusUnauthorized)
	})
	bigReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(strings.Repeat("x", 2048)))
	bigRec := httptest.NewRecorder()
	gw.edgeWrap(authLayer).ServeHTTP(bigRec, bigReq)
	if bigRec.Code != http.StatusRequestEntityTooLarge || authCalled {
		t.Fatalf("unauth oversized POST: status=%d authCalled=%v, want 413 and false", bigRec.Code, authCalled)
	}
}

// E-02 (M14, M15) & E-03: multiple tokens belonging to the same user hit the
// 2x per-user GCRA cap and share the per-user KeyedInFlight slot; missing
// token info in stage2Wrap fails closed with 401.
func TestEdgePerUserMultiTokenLimitsAndStage2FailClosed(t *testing.T) {
	ts := &memTokenStore{tokens: map[string]store.APIToken{}}
	// Three tokens for the same user "u1" (each has per-token burst=10, while
	// per-user burst is 2*10=20 at rps=1).
	tokA := makeGatewayToken(t, ts, "u1")
	tokB := makeGatewayToken(t, ts, "u1")
	tokC := makeGatewayToken(t, ts, "u1")

	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	gw := &Gateway{
		Auth:         auth.New(ts),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		RateLimitRPS: 1,
		Now:          func() time.Time { return now },
	}
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	h := gw.edgeWrap(mcpauth.RequireBearerToken(gw.Auth.MCPVerifier(), nil)(gw.stage2Wrap(okHandler)))

	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	// Exhaust 10 on tokA + 10 on tokB = 20 total for user u1 (both tokens at burst).
	for i := range 10 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, mcpPingReq(tokA, strings.NewReader(ping), int64(len(ping))))
		if rec.Code != http.StatusOK {
			t.Fatalf("tokA req %d: got %d, want 200", i, rec.Code)
		}
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, mcpPingReq(tokB, strings.NewReader(ping), int64(len(ping))))
		if rec.Code != http.StatusOK {
			t.Fatalf("tokB req %d: got %d, want 200", i, rec.Code)
		}
	}
	// tokC has full per-token burst left, yet MUST be denied by the 2x per-user cap!
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, mcpPingReq(tokC, strings.NewReader(ping), int64(len(ping))))
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "user rate limit") {
		t.Fatalf("tokC (same user) after 2x burst: status=%d body=%q, want 429 user rate limit", rec.Code, rec.Body.String())
	}

	// Shared per-user KeyedInFlight cap across tokA and tokB (M15).
	entered := make(chan struct{})
	release := make(chan struct{})
	gwIF := &Gateway{
		Auth:                 auth.New(ts),
		Logger:               slog.New(slog.NewTextHandler(io.Discard, nil)),
		MaxInFlightPerCaller: 1,
	}
	slow := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		w.WriteHeader(http.StatusOK)
	})
	hIF := gwIF.edgeWrap(mcpauth.RequireBearerToken(gwIF.Auth.MCPVerifier(), nil)(gwIF.stage2Wrap(slow)))
	done := make(chan int, 1)
	go func() {
		r := httptest.NewRecorder()
		hIF.ServeHTTP(r, mcpPingReq(tokA, strings.NewReader("{}"), 2))
		done <- r.Code
	}()
	<-entered
	recB := httptest.NewRecorder()
	hIF.ServeHTTP(recB, mcpPingReq(tokB, strings.NewReader("{}"), 2))
	if recB.Code != http.StatusTooManyRequests {
		t.Fatalf("second token of same user exceeded per-user in-flight cap: got %d, want 429", recB.Code)
	}
	close(release)
	if code := <-done; code != http.StatusOK {
		t.Fatalf("first tokA call: got %d, want 200", code)
	}

	// E-03: stage2Wrap called without authenticated token info fails closed with 401.
	unauthRec := httptest.NewRecorder()
	gw.stage2Wrap(okHandler).ServeHTTP(unauthRec, httptest.NewRequest(http.MethodPost, "/mcp", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("stage2Wrap without token info: got %d, want 401", unauthRec.Code)
	}
}

// E-04: if a downstream handler triggers MaxBytesError and returns silently
// without writing a header, edgeWrap still emits 413 and clears stale Content-Length.
func TestEdgeMaxBytesSilentHandlerAndContentLengthCleanup(t *testing.T) {
	var rejected int
	gw := &Gateway{MaxBodyBytes: 64, OnReject: func(r string) {
		if r == "body_too_large" {
			rejected++
		}
	}}
	// Silent handler reads past limit and returns without calling WriteHeader.
	silent := gw.edgeWrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "99999")
		_, _ = io.ReadAll(r.Body)
	}))
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(strings.Repeat("z", 128)))
	req.ContentLength = -1
	rec := httptest.NewRecorder()
	silent.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge || rejected != 1 {
		t.Fatalf("silent MaxBytes handler: status=%d rejected=%d, want 413 and 1", rec.Code, rejected)
	}
	if got := rec.Header().Get("Content-Length"); got != "" {
		t.Fatalf("stale Content-Length header survived 413 rewrite: %q", got)
	}
}
