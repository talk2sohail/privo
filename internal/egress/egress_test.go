package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "::1", "10.1.2.3", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "fe80::1", "fc00::1", "0.0.0.0", "::",
		"100.64.0.1", "224.0.0.1", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
		"198.18.0.1", "240.0.0.1", "64:ff9b:1::a00:1", "2002:a00:1::1", "2001:0:4136:e378::1",
		"fd00:ec2::254", "169.254.170.2", "169.254.169.253", "100.100.100.200",
	}
	for _, s := range blocked {
		if err := (Policy{}).Check(netip.MustParseAddr(s)); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s allowed", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if err := (Policy{}).Check(netip.MustParseAddr(s)); err != nil {
			t.Errorf("%s blocked: %v", s, err)
		}
	}
}

func TestAllowList(t *testing.T) {
	allow, err := ParseAllowList(" 10.0.0.0/8, 127.0.0.1/32 ,")
	if err != nil {
		t.Fatal(err)
	}
	p := Policy{Allow: allow}
	for _, s := range []string{"10.9.9.9", "127.0.0.1", "::ffff:127.0.0.1"} {
		if err := p.Check(netip.MustParseAddr(s)); err != nil {
			t.Errorf("%s blocked despite allow list: %v", s, err)
		}
	}
	if err := p.Check(netip.MustParseAddr("127.0.0.2")); err == nil {
		t.Error("127.0.0.2 allowed outside the allow list")
	}
	if _, err := ParseAllowList("not-a-cidr"); err == nil {
		t.Error("bad CIDR accepted")
	}
}

// Threat: catch-all /0 CIDRs must be rejected at parse time so an operator
// cannot accidentally disable SSRF protection globally.
func TestParseAllowListRejectsCatchAll(t *testing.T) {
	for _, bad := range []string{"0.0.0.0/0", "::/0", "10.0.0.0/8, 0.0.0.0/0"} {
		if _, err := ParseAllowList(bad); err == nil {
			t.Errorf("ParseAllowList(%q) succeeded, want error", bad)
		}
	}
}

// Threat: cloud metadata endpoints must remain unconditionally blocked even if
// an operator allows 169.254.0.0/16, 100.64.0.0/10, fd00::/8, or AllowHosts.
func TestCloudMetadataUnconditionallyBlockedDespiteAllowLists(t *testing.T) {
	allow, err := ParseAllowList("169.254.0.0/16, 100.64.0.0/10, fd00::/8")
	if err != nil {
		t.Fatal(err)
	}
	hosts, err := ParseAllowHosts("169.254.169.254:80, [fd00:ec2::254]:80, 100.100.100.200:80")
	if err != nil {
		t.Fatal(err)
	}
	p := Policy{Allow: allow, AllowHosts: hosts}
	imds := []string{
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"169.254.170.2",
		"169.254.169.253",
		"100.100.100.200",
		"fd00:ec2::254",
	}
	for _, ip := range imds {
		addr := netip.MustParseAddr(ip)
		if err := p.Check(addr); !errors.Is(err, ErrBlocked) {
			t.Errorf("Check(%s) allowed despite IMDS hard-deny", ip)
		}
		if err := p.CheckForHost(net.JoinHostPort(ip, "80"), addr); !errors.Is(err, ErrBlocked) {
			t.Errorf("CheckForHost(%s:80) allowed despite IMDS hard-deny", ip)
		}
	}
}

// Threat: scoped PRIVO_EGRESS_ALLOW_HOSTS permits only the exact host:port
// (defeating DNS rebinding from unrelated hostnames resolving to the same IP)
// and still blocks link-local/multicast/unspecified/wrong-port targets.
func TestScopedAllowHostsDefeatsDNSRebindingAndRejectsWrongPort(t *testing.T) {
	for _, bad := range []string{
		"mcp.corp.internal",           // missing port
		"*.corp.internal:443",         // wildcard
		"mcp.corp.internal:0",         // port 0
		"mcp.corp.internal:70000",     // port overflow
		"mcp.corp.internal:080",       // leading zero
		"[fe80::1%eth0]:443",          // IPv6 zone
		"0x7f000001:8080",             // obfuscated IPv4
		"mcp.corp.internal/path:8080", // invalid chars
	} {
		if _, err := ParseAllowHosts(bad); err == nil {
			t.Errorf("ParseAllowHosts(%q) succeeded, want error", bad)
		}
	}

	srvAllowed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer srvAllowed.Close()
	srvOtherPort := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer srvOtherPort.Close()

	uAllowed, _ := url.Parse(srvAllowed.URL)
	hosts, err := ParseAllowHosts(uAllowed.Host)
	if err != nil {
		t.Fatal(err)
	}
	p := Policy{AllowHosts: hosts}
	client := NewClient(Options{Policy: p})

	// Exact host:port succeeds.
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srvAllowed.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("allowed host:port %s failed: %v", srvAllowed.URL, err)
	}
	_ = resp.Body.Close()

	// Different port on the exact same IP is BLOCKED.
	reqOther, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srvOtherPort.URL, nil)
	if _, err := client.Do(reqOther); !errors.Is(err, ErrBlocked) {
		t.Fatalf("disallowed port %s: err = %v, want ErrBlocked", srvOtherPort.URL, err)
	}

	// DNS rebinding / different hostname resolving to the exact same allowed IP:port is BLOCKED.
	uRebind := "http://localhost:" + uAllowed.Port()
	reqRebind, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, uRebind, nil)
	if _, err := client.Do(reqRebind); !errors.Is(err, ErrBlocked) {
		t.Fatalf("different hostname resolving to allowed IP (%s): err = %v, want ErrBlocked", uRebind, err)
	}

	// Link-local, multicast, and unspecified remain blocked even for an allowed host:port.
	for _, blockedIP := range []string{"169.254.1.1", "fe80::1", "224.0.0.1", "0.0.0.0", "::"} {
		if err := p.CheckForHost(uAllowed.Host, netip.MustParseAddr(blockedIP)); !errors.Is(err, ErrBlocked) {
			t.Errorf("CheckForHost allowed %s for allowed host", blockedIP)
		}
	}
}

func TestClientRefusesLoopbackAtDialTime(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	_, err := NewClient(Options{}).Do(req)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("loopback request: err = %v, want ErrBlocked", err)
	}

	allow, _ := ParseAllowList("127.0.0.0/8")
	resp, err := NewClient(Options{Policy: Policy{Allow: allow}}).Do(req.Clone(context.Background()))
	if err != nil {
		t.Fatalf("allow-listed loopback: %v", err)
	}
	_ = resp.Body.Close()
}

func TestClientChecksRedirects(t *testing.T) {
	allow, _ := ParseAllowList("127.0.0.0/8")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, redirector.URL, nil)
	_, err := NewClient(Options{Policy: Policy{Allow: allow}, SameHostOnly: true}).Do(req)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("cross-host redirect: err = %v, want ErrBlocked", err)
	}
}

// Threat: hostile URLs (obfuscated IPv4, IPv6 zones, opaque URLs) and hostile
// redirects (credentials smuggling, https->http downgrade, MaxRedirects < 0).
func TestCheckURLAndRedirectHostileInputs(t *testing.T) {
	ctx := context.Background()
	p := Policy{}
	for _, raw := range []string{
		"http://127.0.0.1:1/mcp",
		"http://localhost/mcp",
		"ftp://example.com",
		"https://u:p@example.com/",
		"http://[::1]/",
		"http://[fe80::1%25eth0]/mcp",
		"http://0x7f000001/mcp",
		"http://2130706433/mcp",
		"http://0177.0.0.1/mcp",
		"http://127.1/mcp",
		"http://169.254.169.254./mcp",
		"http://0xa9fea9fe./mcp",
		"https:opaque-no-slashes",
	} {
		if _, err := p.CheckURL(ctx, raw, nil); !errors.Is(err, ErrBlocked) {
			t.Errorf("CheckURL(%q): err = %v, want ErrBlocked", raw, err)
		}
	}
	if _, err := p.CheckURL(ctx, "https://1.1.1.1:99999/mcp", nil); err == nil {
		t.Error("invalid port 99999 accepted")
	}
	if _, err := p.CheckURL(ctx, "https://1.1.1.1/mcp", nil); err != nil {
		t.Errorf("public IP refused: %v", err)
	}

	// Redirect carrying embedded userinfo on the SAME host must be blocked.
	allow, _ := ParseAllowList("127.0.0.0/8")
	var credRedirURL string
	credSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := url.Parse(credRedirURL)
		u.User = url.UserPassword("smuggled", "secret")
		u.Path = "/next"
		http.Redirect(w, r, u.String(), http.StatusFound)
	}))
	defer credSrv.Close()
	credRedirURL = credSrv.URL

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, credSrv.URL, nil)
	if _, err := NewClient(Options{Policy: Policy{Allow: allow}, SameHostOnly: true}).Do(req); !errors.Is(err, ErrBlocked) {
		t.Fatalf("redirect with credentials: err = %v, want ErrBlocked", err)
	}

	// MaxRedirects < 0 disables redirects and returns the 3xx directly.
	resp, err := NewClient(Options{Policy: Policy{Allow: allow}, MaxRedirects: -1}).Do(req.Clone(ctx))
	if err != nil {
		t.Fatalf("MaxRedirects=-1: err = %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("MaxRedirects=-1: status = %d, want 302", resp.StatusCode)
	}
}

// P0 reliability fix: ResponseHeaderTimeout must be configurable so slow
// upstream MCP calls are not killed at 60s when PRIVO_UPSTREAM_CALL_TIMEOUT is longer.
func TestResponseHeaderTimeoutConfigurable(t *testing.T) {
	allow, _ := ParseAllowList("127.0.0.0/8")
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(120 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slow.Close()

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, slow.URL, nil)
	if _, err := NewClient(Options{Policy: Policy{Allow: allow}, ResponseHeaderTimeout: 30 * time.Millisecond}).Do(req); err == nil {
		t.Fatal("expected timeout with short ResponseHeaderTimeout")
	}
	resp, err := NewClient(Options{Policy: Policy{Allow: allow}, ResponseHeaderTimeout: time.Second}).Do(req.Clone(context.Background()))
	if err != nil {
		t.Fatalf("expected success with longer ResponseHeaderTimeout: %v", err)
	}
	_ = resp.Body.Close()
}

// Threat: private corporate Root CA bundle works cleanly while missing/corrupt
// CA files fail closed and TLS < 1.2 is rejected.
func TestCustomRootCABundleAndTLS12Minimum(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadRootCAs(filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("missing CA file accepted")
	}
	badCA := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badCA, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRootCAs(badCA); err == nil {
		t.Fatal("invalid PEM CA file accepted")
	}

	// E-06: directory and oversized (>4 MiB) CA bundles must fail closed.
	if _, err := LoadRootCAs(dir); err == nil {
		t.Fatal("directory CA path accepted")
	}
	hugeCA := filepath.Join(dir, "huge.pem")
	if err := os.WriteFile(hugeCA, make([]byte, MaxCABundleBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRootCAs(hugeCA); err == nil {
		t.Fatal("oversized CA bundle accepted")
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	caFile := filepath.Join(dir, "corp-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool, err := LoadRootCAs(caFile)
	if err != nil {
		t.Fatalf("LoadRootCAs: %v", err)
	}

	allow, _ := ParseAllowList("127.0.0.0/8")
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, tlsSrv.URL, nil)

	// Without RootCAs, untrusted private cert fails TLS verification.
	if _, err := NewClient(Options{Policy: Policy{Allow: allow}}).Do(req); err == nil {
		t.Fatal("untrusted private TLS cert succeeded without RootCAs")
	}

	// With RootCAs, private cert succeeds.
	c := NewClient(Options{Policy: Policy{Allow: allow}, RootCAs: pool})
	resp, err := c.Do(req.Clone(context.Background()))
	if err != nil {
		t.Fatalf("private CA request failed: %v", err)
	}
	_ = resp.Body.Close()

	// Verify TLS 1.2 minimum is explicitly enforced on the transport.
	tr := c.Transport.(*http.Transport)
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("TLSClientConfig.MinVersion = %v, want TLS 1.2", tr.TLSClientConfig)
	}
}

// Threat: ambient HTTP_PROXY / HTTPS_PROXY environment variables must NEVER be
// honored by egress.NewClient (prevents proxy-based SSRF bypass).
func TestAmbientEnvProxyIgnored(t *testing.T) {
	var proxyHits atomic.Int32
	trapProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer trapProxy.Close()

	t.Setenv("HTTP_PROXY", trapProxy.URL)
	t.Setenv("HTTPS_PROXY", trapProxy.URL)
	t.Setenv("http_proxy", trapProxy.URL)
	t.Setenv("https_proxy", trapProxy.URL)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	allow, _ := ParseAllowList("127.0.0.0/8")
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, target.URL, nil)
	resp, err := NewClient(Options{Policy: Policy{Allow: allow}}).Do(req)
	if err != nil {
		t.Fatalf("direct allow-listed request failed: %v", err)
	}
	_ = resp.Body.Close()
	if proxyHits.Load() != 0 {
		t.Fatalf("ambient HTTP_PROXY was contacted %d times, want 0", proxyHits.Load())
	}
}

// Threat: explicit PRIVO_EGRESS_PROXY must forbid embedded credentials, still
// block SSRF targets (IMDS, loopback, private, localhost, obfuscated IPs, and
// redirects to IMDS/private) BEFORE forwarding to the proxy, and honor NO_PROXY
// with full dial-time SSRF enforcement.
func TestExplicitProxyEnforcesSSRFAndNoProxy(t *testing.T) {
	// ParseProxyURL validation & secret hygiene (including E-01 trailing dots and E-05 malformed URLs).
	for _, bad := range []string{
		"socks5://proxy.corp:1080",
		"http://user:TOP_SECRET_PASS@proxy.corp:3128",
		"http://user:TOP_SECRET_PASS%zz@proxy.corp:3128",
		"http://proxy.corp:3128/path",
		"http://proxy.corp:3128?q=1",
		"http://169.254.169.254:80",
		"http://169.254.169.254.:80",
		"http://0xa9fea9fe.:80",
		"http://metadata.google.internal:80",
		"http://metadata:80",
		"http://0x7f000001:3128",
	} {
		_, err := ParseProxyURL(bad)
		if err == nil {
			t.Errorf("ParseProxyURL(%q) succeeded, want error", bad)
		}
		if err != nil && strings.Contains(err.Error(), "TOP_SECRET_PASS") {
			t.Fatalf("ParseProxyURL error leaked proxy password: %v", err)
		}
	}

	// ParseNoProxy validation (including E-08 /0 and host:port rejection).
	for _, bad := range []string{"*", "*.corp.internal", "not/a/cidr", "host with space", "0.0.0.0/0", "::/0", "mcp.corp:8443", "[::1]"} {
		if _, err := ParseNoProxy(bad); err == nil {
			t.Errorf("ParseNoProxy(%q) succeeded, want error", bad)
		}
	}

	var proxiedTargets []string
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxiedTargets = append(proxiedTargets, r.URL.String())
		if r.URL.Path == "/redir-imds" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer proxySrv.Close()

	directSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer directSrv.Close()

	proxyURL, err := ParseProxyURL(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	uDirect, _ := url.Parse(directSrv.URL)
	noProxy, err := ParseNoProxy("127.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	allowedHosts, err := ParseAllowHosts(uDirect.Host)
	if err != nil {
		t.Fatal(err)
	}

	client := NewClient(Options{
		Policy:  Policy{AllowHosts: allowedHosts},
		Proxy:   proxyURL,
		NoProxy: noProxy,
	})

	// 1. SSRF destinations must be blocked BEFORE touching the proxy (except NO_PROXY which blocks at dial time).
	clientAllProxied := NewClient(Options{
		Policy: Policy{},
		Proxy:  proxyURL,
	})
	for _, evil := range []string{
		"http://169.254.169.254/latest/meta-data",
		"http://169.254.169.254./latest/meta-data",
		"http://169.254.169.254../latest/meta-data",
		"http://0xa9fea9fe./latest/meta-data",
		"http://2852039166./latest/meta-data",
		"http://0177.0.0.1./",
		"http://127.1./",
		"http://127.0.0.1.:8080/admin",
		"http://10.0.0.5./",
		"http://[fd00:ec2::254]/latest/meta-data",
		"http://[::169.254.169.254]/latest/meta-data",
		"http://[::ffff:0:169.254.169.254]/latest/meta-data",
		"http://127.0.0.1:8080/admin",
		"http://10.0.0.5:5432/",
		"http://localhost:8080/",
		"http://localhost.:8080/",
		"http://sub.localhost:8080/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://metadata.google.internal../computeMetadata/v1/",
		"http://metadata/computeMetadata/v1/",
		"http://0x7f000001/",
		"http://user:pass@1.1.1.1/",
	} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, evil, nil)
		if _, err := clientAllProxied.Do(req); !errors.Is(err, ErrBlocked) {
			t.Errorf("proxied SSRF target %s: err = %v, want ErrBlocked", evil, err)
		}
	}
	if len(proxiedTargets) != 0 {
		t.Fatalf("proxy received %d blocked SSRF requests: %v", len(proxiedTargets), proxiedTargets)
	}

	// 2. Public IP target traverses the corporate proxy cleanly.
	reqPub, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://1.1.1.1/ok", nil)
	resp, err := clientAllProxied.Do(reqPub)
	if err != nil {
		t.Fatalf("proxied public request failed: %v", err)
	}
	_ = resp.Body.Close()
	if len(proxiedTargets) != 1 {
		t.Fatalf("proxy saw %d requests, want 1", len(proxiedTargets))
	}

	// 3. Redirect returned by proxied upstream to IMDS (169.254.169.254) is blocked before hitting proxy again.
	reqRedir, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://1.1.1.1/redir-imds", nil)
	if _, err := clientAllProxied.Do(reqRedir); !errors.Is(err, ErrBlocked) {
		t.Fatalf("proxied redirect to IMDS: err = %v, want ErrBlocked", err)
	}
	if len(proxiedTargets) != 2 {
		t.Fatalf("proxy should NOT have received the redirected IMDS hop: %v", proxiedTargets)
	}

	// 4. NO_PROXY target bypasses the proxy and connects directly (allowed by AllowHosts).
	reqDirect, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, directSrv.URL, nil)
	respDirect, err := client.Do(reqDirect)
	if err != nil || respDirect.StatusCode != http.StatusAccepted {
		t.Fatalf("NO_PROXY direct request: resp=%v err=%v, want 202", respDirect, err)
	}
	_ = respDirect.Body.Close()

	// 5. NO_PROXY target NOT in AllowHosts is STILL blocked at dial time!
	blockedDirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer blockedDirect.Close()
	reqBlockedDirect, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, blockedDirect.URL, nil)
	if _, err := client.Do(reqBlockedDirect); !errors.Is(err, ErrBlocked) {
		t.Fatalf("disallowed NO_PROXY direct request: err = %v, want ErrBlocked", err)
	}
}

// E-02: IPv4-compatible IPv6 (::/96), SIIT IPv4-translated (::ffff:0:0:0/96),
// deprecated site-local (fec0::/10), EKS pod identity metadata, and non-global
// IPv6 ranges are blocked (and metadata embeddings are blocked unconditionally).
func TestNonGlobalAndEmbeddedIPv6Blocked(t *testing.T) {
	imdsAllow, _ := ParseAllowList("169.254.0.0/16, fd00::/8")
	pStrict := Policy{}
	pBroad := Policy{Allow: imdsAllow}

	for _, ip := range []string{
		"::169.254.169.254",
		"::ffff:0:169.254.169.254",
		"169.254.170.23",
		"fd00:ec2::23",
	} {
		addr := netip.MustParseAddr(ip)
		if err := pStrict.Check(addr); !errors.Is(err, ErrBlocked) {
			t.Errorf("strict Check(%s) allowed", ip)
		}
		if err := pBroad.Check(addr); !errors.Is(err, ErrBlocked) {
			t.Errorf("broad Check(%s) allowed despite IMDS hard-deny", ip)
		}
	}
	for _, ip := range []string{"::127.0.0.1", "::10.0.0.1", "::ffff:0:127.0.0.1", "fec0::1", "2001:2::1", "2001:10::1", "2001:20::1"} {
		if err := pStrict.Check(netip.MustParseAddr(ip)); !errors.Is(err, ErrBlocked) {
			t.Errorf("non-global IPv6 %s allowed", ip)
		}
	}
}

// startStubDNS starts a minimal local UDP DNS responder mapping lowercase FQDN
// to (rcode, IPv4 answers) for deterministic DNS-based SSRF tests (M16, M26, M34, E-03).
func startStubDNS(t *testing.T, records map[string]struct {
	rcode uint8
	ips   [][4]byte
}) *net.Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			// Parse QNAME starting at byte 12.
			idx := 12
			var labels []string
			for idx < n && buf[idx] != 0 {
				l := int(buf[idx])
				idx++
				if idx+l > n {
					break
				}
				labels = append(labels, strings.ToLower(string(buf[idx:idx+l])))
				idx += l
			}
			if idx+5 > n {
				continue
			}
			qend := idx + 5 // null byte + QTYPE(2) + QCLASS(2)
			qtype := binary.BigEndian.Uint16(buf[idx+1 : idx+3])
			name := strings.Join(labels, ".")

			rec, ok := records[name]
			rcode := uint8(3) // NXDOMAIN by default
			var answers [][4]byte
			if ok {
				rcode = rec.rcode
				if qtype == 1 { // A record
					answers = rec.ips
				}
			}

			resp := make([]byte, 0, 256)
			resp = append(resp, buf[0], buf[1]) // ID
			resp = append(resp, 0x81, 0x80|(rcode&0x0f))
			resp = binary.BigEndian.AppendUint16(resp, 1) // QDCOUNT
			resp = binary.BigEndian.AppendUint16(resp, uint16(len(answers)))
			resp = binary.BigEndian.AppendUint16(resp, 0) // NSCOUNT
			resp = binary.BigEndian.AppendUint16(resp, 0) // ARCOUNT
			resp = append(resp, buf[12:qend]...)
			for _, ip := range answers {
				resp = append(resp, 0xc0, 0x0c)               // pointer to QNAME
				resp = binary.BigEndian.AppendUint16(resp, 1) // TYPE A
				resp = binary.BigEndian.AppendUint16(resp, 1) // CLASS IN
				resp = binary.BigEndian.AppendUint32(resp, 60)
				resp = binary.BigEndian.AppendUint16(resp, 4)
				resp = append(resp, ip[:]...)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	dnsAddr := pc.LocalAddr().String()
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", dnsAddr)
		},
	}
}

// E-03 & E-07 (M16, M26, M34): deterministic DNS resolver tests for proxied
// local-DNS blocking, SERVFAIL fail-closed, split-DNS NXDOMAIN tolerance,
// empty DNS answer fail-closed, and proxy hostname resolving to IMDS.
func TestProxiedDNSValidationFailClosedAndSplitDNS(t *testing.T) {
	resolver := startStubDNS(t, map[string]struct {
		rcode uint8
		ips   [][4]byte
	}{
		"private.corp.local": {rcode: 0, ips: [][4]byte{{10, 0, 0, 5}}},
		"imds-proxy.local":   {rcode: 0, ips: [][4]byte{{169, 254, 169, 254}}},
		"servfail.example":   {rcode: 2}, // SERVFAIL
		"empty.example":      {rcode: 0}, // NOERROR, 0 A records
		// "public-split.example" absent -> NXDOMAIN (rcode 3)
	})

	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer proxySrv.Close()
	proxyURL, _ := ParseProxyURL(proxySrv.URL)

	ctx := context.Background()
	client := NewClient(Options{Policy: Policy{}, Proxy: proxyURL, Resolver: resolver})

	// 1. M34: local DNS resolving to 10.0.0.5 is blocked BEFORE hitting proxy.
	reqPriv, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://private.corp.local/secret", nil)
	if _, err := client.Do(reqPriv); !errors.Is(err, ErrBlocked) {
		t.Fatalf("proxied private DNS name: err = %v, want ErrBlocked", err)
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("proxy contacted %d times for private local DNS target", proxyHits.Load())
	}

	// 2. E-03: SERVFAIL fails closed (does NOT forward to proxy).
	reqSF, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://servfail.example/x", nil)
	if _, err := client.Do(reqSF); err == nil {
		t.Fatal("SERVFAIL failed open to proxy")
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("proxy contacted %d times after SERVFAIL", proxyHits.Load())
	}

	// 3. E-03: NXDOMAIN (split-DNS public host) forwards to proxy AND passes CheckURL when Policy.Proxy is set.
	reqSplit, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://public-split.example/mcp", nil)
	resp, err := client.Do(reqSplit)
	if err != nil {
		t.Fatalf("split-DNS NXDOMAIN through proxy failed: %v", err)
	}
	_ = resp.Body.Close()
	if proxyHits.Load() != 1 {
		t.Fatalf("proxy hits = %d, want 1", proxyHits.Load())
	}
	pWithProxy := Policy{Proxy: proxyURL}
	if _, err := pWithProxy.CheckURL(ctx, "https://public-split.example/mcp", resolver); err != nil {
		t.Fatalf("CheckURL with Proxy for split-DNS public host failed: %v", err)
	}
	if _, err := pWithProxy.CheckURL(ctx, "https://private.corp.local/mcp", resolver); !errors.Is(err, ErrBlocked) {
		t.Fatalf("CheckURL with Proxy allowed local private DNS target: %v", err)
	}

	// 4. M26: CheckURL fails closed on NOERROR with 0 addresses.
	if _, err := (Policy{}).CheckURL(ctx, "https://empty.example/mcp", resolver); err == nil {
		t.Fatal("CheckURL accepted host with 0 DNS records")
	}

	// 5. M16: Proxy hostname resolving to IMDS (169.254.169.254) is blocked at DialContext.
	imdsProxyURL, _ := ParseProxyURL("http://imds-proxy.local:3128")
	imdsClient := NewClient(Options{Policy: Policy{}, Proxy: imdsProxyURL, Resolver: resolver})
	reqIMDSProxy, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://1.1.1.1/ok", nil)
	if _, err := imdsClient.Do(reqIMDSProxy); !errors.Is(err, ErrBlocked) {
		t.Fatalf("proxy resolving to IMDS: err = %v, want ErrBlocked", err)
	}
}

// E-07 (M21): Redirect downgrading https to http on the same host is refused.
func TestRedirectHTTPSDowngradeBlocked(t *testing.T) {
	allow, _ := ParseAllowList("127.0.0.0/8")
	var srvURL string
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := url.Parse(srvURL)
		u.Scheme = "http"
		u.Path = "/plain"
		http.Redirect(w, r, u.String(), http.StatusFound)
	}))
	defer tlsSrv.Close()
	srvURL = tlsSrv.URL

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw}), 0o600)
	pool, err := LoadRootCAs(caFile)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, tlsSrv.URL, nil)
	if _, err := NewClient(Options{Policy: Policy{Allow: allow}, RootCAs: pool, SameHostOnly: true}).Do(req); !errors.Is(err, ErrBlocked) {
		t.Fatalf("https->http redirect downgrade: err = %v, want ErrBlocked", err)
	}
}

// E-07 (M35): HTTPS CONNECT tunneling through PRIVO_EGRESS_PROXY works end to
// end with a custom private CA while still blocking CONNECT to IMDS/loopback.
func TestHTTPSConnectTunnelThroughCorporateProxy(t *testing.T) {
	tlsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("tunneled-ok"))
	}))
	defer tlsTarget.Close()

	var connectCount atomic.Int32
	connectProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		connectCount.Add(1)
		up, err := net.DialTimeout("tcp", r.Host, 2*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = up.Close()
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = rw.Flush()
		go func() {
			defer func() { _ = up.Close(); _ = conn.Close() }()
			_, _ = io.Copy(up, bufio.NewReader(conn))
		}()
		go func() {
			defer func() { _ = up.Close(); _ = conn.Close() }()
			_, _ = io.Copy(conn, up)
		}()
	}))
	defer connectProxy.Close()

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsTarget.Certificate().Raw}), 0o600)
	pool, err := LoadRootCAs(caFile)
	if err != nil {
		t.Fatal(err)
	}
	proxyURL, err := ParseProxyURL(connectProxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	uTarget, _ := url.Parse(tlsTarget.URL)
	allowedHosts, _ := ParseAllowHosts(uTarget.Host)

	client := NewClient(Options{
		Policy:  Policy{AllowHosts: allowedHosts},
		Proxy:   proxyURL,
		RootCAs: pool,
	})

	// 1. CONNECT to IMDS is blocked BEFORE hitting the proxy.
	reqIMDS, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://169.254.169.254/latest", nil)
	if _, err := client.Do(reqIMDS); !errors.Is(err, ErrBlocked) {
		t.Fatalf("CONNECT to IMDS: err = %v, want ErrBlocked", err)
	}
	if connectCount.Load() != 0 {
		t.Fatalf("proxy saw %d CONNECTs for blocked IMDS", connectCount.Load())
	}

	// 2. CONNECT to allowed corporate HTTPS target succeeds through the proxy and verifies custom CA.
	reqOK, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, tlsTarget.URL+"/mcp", nil)
	resp, err := client.Do(reqOK)
	if err != nil {
		t.Fatalf("HTTPS CONNECT through proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "tunneled-ok" || connectCount.Load() != 1 {
		t.Fatalf("CONNECT tunnel: status=%d body=%q connects=%d", resp.StatusCode, string(body), connectCount.Load())
	}
}

// FuzzEgressParsersAndCheckURL verifies arbitrary untrusted strings never panic
// in CIDR/host/proxy/no_proxy parsers or CheckURL, never allow /0 CIDRs, and
// never permit cloud metadata IPs.
func FuzzEgressParsersAndCheckURL(f *testing.F) {
	f.Add("10.0.0.0/8", "mcp.corp:8443", "http://proxy.corp:3128", ".corp.internal", "https://1.1.1.1/mcp")
	f.Add("0.0.0.0/0", "*.corp:443", "http://u:p@proxy:3128", "*", "http://169.254.169.254/latest")
	f.Add("169.254.0.0/16", "169.254.169.254:80", "http://[::ffff:169.254.169.254]:80", "10.0.0.0/8", "http://0x7f000001/")
	f.Add("", "", "", "", "http://[fe80::1%25eth0]/")

	f.Fuzz(func(t *testing.T, cidrs, hosts, proxyRaw, noProxyRaw, targetURL string) {
		allow, errA := ParseAllowList(cidrs)
		if errA == nil {
			for _, pre := range allow {
				if pre.Bits() == 0 {
					t.Fatalf("ParseAllowList(%q) returned /0 prefix %v", cidrs, pre)
				}
			}
		}
		ah, _ := ParseAllowHosts(hosts)
		pu, errP := ParseProxyURL(proxyRaw)
		if errP == nil && pu != nil && pu.User != nil {
			t.Fatalf("ParseProxyURL(%q) accepted embedded credentials", proxyRaw)
		}
		np, _ := ParseNoProxy(noProxyRaw)
		if pu != nil {
			_ = np.Matches(pu)
		}

		p := Policy{Allow: allow, AllowHosts: ah}
		// Cloud metadata IPs must NEVER pass Check or CheckForHost under any parsed policy.
		if err := p.Check(netip.MustParseAddr("169.254.169.254")); err == nil {
			t.Fatalf("IMDS IPv4 passed Check under cidrs=%q", cidrs)
		}
		if err := p.CheckForHost("169.254.169.254:80", netip.MustParseAddr("169.254.169.254")); err == nil {
			t.Fatalf("IMDS IPv4 passed CheckForHost under hosts=%q", hosts)
		}
		// Only run CheckURL on IP literals/schemes (never trigger real network DNS during fuzzing).
		if u, err := url.Parse(targetURL); err == nil {
			if _, ipErr := netip.ParseAddr(u.Hostname()); ipErr == nil || u.Scheme != "http" && u.Scheme != "https" || u.User != nil || isObfuscatedIPLiteral(u.Hostname()) || strings.Contains(u.Hostname(), "%") {
				_, _ = p.CheckURL(context.Background(), targetURL, nil)
			}
		}
	})
}
