//go:build acceptance

package acceptance

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Boundary 4 (ADR 0008): verify on the real compiled binary that
// PRIVO_EGRESS_ALLOW_HOSTS scopes internal access to exact host:port (refusing
// other loopback ports and cloud metadata 169.254.169.254 with 422), and
// PRIVO_CA_CERT_FILE enables TLS verification against an internal corporate CA.
func TestEgressRealBinaryScopedAllowHostAndCustomCA(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	otherLoopback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer otherLoopback.Close()

	caFile := filepath.Join(t.TempDir(), "corp-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	uAllowed, _ := url.Parse(tlsSrv.URL)

	// Start the real binary with ONLY PRIVO_EGRESS_ALLOW_HOSTS (no PRIVO_EGRESS_ALLOW_CIDRS)
	// and PRIVO_CA_CERT_FILE.
	g := startGateway(t,
		"PRIVO_EGRESS_ALLOW_HOSTS="+uAllowed.Host,
		"PRIVO_CA_CERT_FILE="+caFile,
	)

	// 1. Registering cloud metadata endpoint (169.254.169.254) fails with 422.
	code, body := g.raw(http.MethodPost, "/api/v1/servers", g.owner, map[string]any{
		"alias": "imds", "transport": "http", "url": "http://169.254.169.254/latest/meta-data",
	})
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "cloud metadata") {
		t.Fatalf("IMDS server registration: status=%d body=%s, want 422 cloud metadata", code, body)
	}

	// 2. Registering an unallowed loopback port fails with 422 (proving ALLOW_HOSTS did not open 127.0.0.0/8).
	code, body = g.raw(http.MethodPost, "/api/v1/servers", g.owner, map[string]any{
		"alias": "other", "transport": "http", "url": otherLoopback.URL,
	})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("unallowed loopback port registration: status=%d body=%s, want 422", code, body)
	}

	// 3. Registering the allowed host:port passes CheckURL (201) and does NOT fail TLS verification
	// with x509 unknown authority (status is down only because tlsSrv isn't an MCP JSON-RPC server).
	out := g.api(http.MethodPost, "/api/v1/servers", g.owner, map[string]any{
		"alias": "corp", "transport": "http", "url": tlsSrv.URL + "/mcp",
	}, http.StatusCreated)
	srvObj, _ := out["server"].(map[string]any)
	if errMsg, _ := srvObj["error"].(string); strings.Contains(errMsg, "certificate") || strings.Contains(errMsg, "x509") || strings.Contains(errMsg, "egress") {
		t.Fatalf("allowed corporate TLS server failed egress or CA verification: %s", errMsg)
	}

	// 4. Starting with a catch-all 0.0.0.0/0 CIDR fails closed at startup.
	gBad := newGateway(t, "PRIVO_EGRESS_ALLOW_CIDRS=0.0.0.0/0")
	if out, err := gBad.command("serve").CombinedOutput(); err == nil || !strings.Contains(string(out), "catch-all") {
		t.Fatalf("expected serve to refuse 0.0.0.0/0: err=%v out=%s", err, out)
	}
}
