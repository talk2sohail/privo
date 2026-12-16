package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTestCA(t *testing.T, dir string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Privo Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestEgressConfigValidation(t *testing.T) {
	caFile := writeTestCA(t, t.TempDir())
	validEnv := map[string]string{
		"PRIVO_EGRESS_ALLOW_CIDRS": "10.20.0.15/32",
		"PRIVO_EGRESS_ALLOW_HOSTS": "mcp.corp.internal:8443,10.20.0.15:8080",
		"PRIVO_EGRESS_PROXY":       "http://proxy.corp.internal:3128",
		"PRIVO_EGRESS_NO_PROXY":    ".corp.internal,10.20.0.0/16",
		"PRIVO_CA_CERT_FILE":       caFile,
	}
	cfg, err := Load(func(k string) string { return validEnv[k] })
	if err != nil {
		t.Fatalf("valid egress config rejected: %v", err)
	}
	if len(cfg.EgressAllowHosts) != 2 || cfg.EgressProxy == nil || cfg.CACertFile != caFile {
		t.Fatalf("unexpected parsed egress config: %+v", cfg)
	}

	// Bad settings must all fail closed without leaking embedded credentials.
	for name, env := range map[string]map[string]string{
		"catch-all CIDR":       {"PRIVO_EGRESS_ALLOW_CIDRS": "0.0.0.0/0"},
		"wildcard host":        {"PRIVO_EGRESS_ALLOW_HOSTS": "*.corp.internal:443"},
		"proxy credentials":    {"PRIVO_EGRESS_PROXY": "http://u:DO_NOT_LEAK_PROXY_PW@proxy:3128"},
		"malformed proxy cred": {"PRIVO_EGRESS_PROXY": "http://u:DO_NOT_LEAK_PROXY_PW%zz@proxy:3128"},
		"proxy IMDS":           {"PRIVO_EGRESS_PROXY": "http://169.254.169.254:80"},
		"no_proxy wildcard":    {"PRIVO_EGRESS_NO_PROXY": "*"},
		"no_proxy /0":          {"PRIVO_EGRESS_NO_PROXY": "0.0.0.0/0"},
	} {
		_, err := Load(func(k string) string { return env[k] })
		if err == nil {
			t.Errorf("%s: expected Load error, got nil", name)
			continue
		}
		if strings.Contains(err.Error(), "DO_NOT_LEAK_PROXY_PW") {
			t.Fatalf("%s: error leaked proxy credentials: %v", name, err)
		}
	}

	// E-05: Describe (`privo config show`) redacts PRIVO_EGRESS_PROXY if it contains '@'.
	rows := Describe(func(k string) string {
		if k == "PRIVO_EGRESS_PROXY" {
			return "http://user:SUPER_SECRET@proxy.corp:3128"
		}
		return ""
	}, nil)
	for _, r := range rows {
		if r.Name == "PRIVO_EGRESS_PROXY" {
			if strings.Contains(r.Value, "SUPER_SECRET") || !strings.Contains(r.Value, "redacted") {
				t.Fatalf("Describe leaked or failed to redact PRIVO_EGRESS_PROXY: %+v", r)
			}
		}
	}
}
