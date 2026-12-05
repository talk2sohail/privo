//go:build acceptance

package acceptance

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

func TestEdgeBoundaryHardening(t *testing.T) {
	g := startGateway(t, "PRIVO_RATE_LIMIT_RPS=1", "PRIVO_MAX_INFLIGHT=64")
	tok := g.issue("ada")

	// 1. Oversized POST to /mcp is rejected with 413 before decoding.
	big := bytes.Repeat([]byte("a"), 3<<20)
	req, err := http.NewRequest(http.MethodPost, g.base+"/mcp", bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized /mcp POST: status=%d, want 413", resp.StatusCode)
	}
	if resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Errorf("X-Accel-Buffering = %q, want no", resp.Header.Get("X-Accel-Buffering"))
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", resp.Header.Get("X-Content-Type-Options"))
	}

	// 2. Per-caller rate limit on /mcp returns 429 with Retry-After once burst (10) is exceeded.
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	saw429 := false
	for range 15 {
		r, err := http.NewRequest(http.MethodPost, g.base+"/mcp", strings.NewReader(ping))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode == http.StatusTooManyRequests {
			if res.Header.Get("Retry-After") == "" {
				t.Errorf("429 response missing Retry-After header")
			}
			saw429 = true
			break
		}
	}
	if !saw429 {
		t.Fatalf("expected 429 Too Many Requests after exceeding burst at PRIVO_RATE_LIMIT_RPS=1")
	}
}
