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

func makeGatewayToken(t *testing.T, ts *memTokenStore, org store.OrgID, userID string) string {
	t.Helper()
	tok, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	ts.tokens[tok.ID] = store.APIToken{
		ID:         tok.ID,
		OrgID:      org,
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
	tok := makeGatewayToken(t, ts, "org1", "u1")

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
	tok1 := makeGatewayToken(t, ts, "org1", "u1")
	tok2 := makeGatewayToken(t, ts, "org1", "u2")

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
	tok := makeGatewayToken(t, ts, "org1", "u1")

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
