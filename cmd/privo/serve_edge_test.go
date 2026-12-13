package main

import (
	"bytes"
	"log/slog"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"privo.club/privo/internal/config"
)

// E-01 & E-02 (M30): HTTPS deployments with empty PRIVO_TRUSTED_PROXIES log a
// clear warning, and PRIVO_RATE_LIMIT_RPS=0 keeps public auth/OAuth per-IP
// rate limiting fail-closed at DefaultRateLimitRPS.
func TestHTTPSWithoutTrustedProxiesWarnsAndPublicRPSFailsClosed(t *testing.T) {
	httpsURL, _ := url.Parse("https://privo.example.com")
	httpURL, _ := url.Parse("http://127.0.0.1:8080")

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	warnHTTPSWithoutTrustedProxies(config.Config{PublicURL: httpsURL}, logger)
	if !strings.Contains(buf.String(), "PRIVO_TRUSTED_PROXIES is empty") {
		t.Fatalf("expected warning for HTTPS without trusted proxies, got %q", buf.String())
	}

	buf.Reset()
	warnHTTPSWithoutTrustedProxies(config.Config{
		PublicURL:      httpsURL,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
	}, logger)
	if buf.Len() != 0 {
		t.Fatalf("unexpected warning when TrustedProxies is set: %q", buf.String())
	}

	buf.Reset()
	warnHTTPSWithoutTrustedProxies(config.Config{PublicURL: httpURL}, logger)
	if buf.Len() != 0 {
		t.Fatalf("unexpected warning for plain HTTP URL: %q", buf.String())
	}

	if got := publicAuthRateLimitRPS(0); got != config.DefaultRateLimitRPS {
		t.Fatalf("publicAuthRateLimitRPS(0) = %d, want %d (fail closed)", got, config.DefaultRateLimitRPS)
	}
	if got := publicAuthRateLimitRPS(50); got != 50 {
		t.Fatalf("publicAuthRateLimitRPS(50) = %d, want 50", got)
	}
}
