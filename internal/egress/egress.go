// Package egress provides the one HTTP client Privo uses for outbound requests
// to addresses supplied by others (ADR 0008).
//
// The dialer checks the resolved IP at connect time, which also defeats DNS
// rebinding. Non-public ranges are refused unless an operator explicitly allows
// a CIDR (PRIVO_EGRESS_ALLOW_CIDRS) or a scoped host:port
// (PRIVO_EGRESS_ALLOW_HOSTS). Cloud metadata endpoints are refused
// unconditionally, even when an allow list covers their surrounding range.
package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ErrBlocked is returned when a destination is not allowed.
var ErrBlocked = errors.New("egress: destination not allowed")

// MaxCABundleBytes bounds the size of a PEM bundle loaded by LoadRootCAs (4 MiB).
const MaxCABundleBytes int64 = 4 << 20

// BlockedError says which address was refused and why.
type BlockedError struct {
	Addr   string
	Reason string
}

func (e *BlockedError) Error() string { return fmt.Sprintf("egress: %s refused: %s", e.Addr, e.Reason) }
func (e *BlockedError) Unwrap() error { return ErrBlocked }

// AllowedHost is one operator-permitted internal host:port target
// (PRIVO_EGRESS_ALLOW_HOSTS).
type AllowedHost struct {
	Host string // canonical lowercase hostname without trailing dot, or IP string
	Port string // explicit decimal port 1..65535
}

// String returns the canonical host:port representation.
func (a AllowedHost) String() string {
	return net.JoinHostPort(a.Host, a.Port)
}

// Policy decides which destinations are allowed.
type Policy struct {
	// Allow lists non-public prefixes an operator explicitly permits
	// (PRIVO_EGRESS_ALLOW_CIDRS). Cloud metadata endpoints remain refused even
	// if covered by an allowed prefix.
	Allow []netip.Prefix
	// AllowHosts lists specific internal host:port destinations permitted to
	// resolve to private, loopback, or CGNAT addresses without opening an
	// entire CIDR (PRIVO_EGRESS_ALLOW_HOSTS).
	AllowHosts []AllowedHost
	// Proxy and NoProxy, when set, inform CheckURL that non-bypassed
	// destinations route through an explicit corporate proxy (allowing
	// split-DNS public hostnames that return NXDOMAIN locally to register
	// while still refusing local private/metadata resolutions).
	Proxy   *url.URL
	NoProxy NoProxy
}

// ParseAllowList parses a comma-separated list of CIDRs (PRIVO_EGRESS_ALLOW_CIDRS).
// Catch-all /0 prefixes (0.0.0.0/0, ::/0) are refused so an operator cannot
// accidentally disable SSRF protection globally.
func ParseAllowList(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("egress: allow list entry %q: %w", part, err)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("egress: allow list entry %q: catch-all /0 prefix is not permitted", part)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// ParseAllowHosts parses a comma-separated list of explicit host:port entries
// (PRIVO_EGRESS_ALLOW_HOSTS), such as "mcp.corp.internal:8443,10.20.0.15:8080".
// Wildcards, missing ports, obfuscated IPs, and IPv6 zones are refused.
func ParseAllowHosts(s string) ([]AllowedHost, error) {
	var out []AllowedHost
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		host, port, err := net.SplitHostPort(part)
		if err != nil {
			return nil, fmt.Errorf("egress: allow host %q: must be host:port (%w)", part, err)
		}
		if err := validatePort(port); err != nil {
			return nil, fmt.Errorf("egress: allow host %q: %w", part, err)
		}
		norm, err := normalizeHost(host)
		if err != nil {
			return nil, fmt.Errorf("egress: allow host %q: %w", part, err)
		}
		if strings.Contains(norm, "*") {
			return nil, fmt.Errorf("egress: allow host %q: wildcards are not permitted", part)
		}
		out = append(out, AllowedHost{Host: norm, Port: port})
	}
	return out, nil
}

func validatePort(port string) error {
	if port == "" {
		return errors.New("port is required")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return fmt.Errorf("invalid port %q", port)
	}
	return nil
}

// normalizeHost canonicalizes a hostname or IP literal. Trailing dots are
// stripped before IP/obfuscated-IP checks so forms like "169.254.169.254." or
// "0xa9fea9fe." cannot evade IP checks (security review E-01).
func normalizeHost(host string) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", errors.New("host is empty")
	}
	if strings.Contains(host, "%") {
		return "", errors.New("IPv6 zone identifier is not permitted")
	}
	if strings.ContainsAny(host, " \t\r\n/@\\") {
		return "", errors.New("host contains invalid characters")
	}
	if strings.Contains(host, "..") || strings.HasPrefix(host, ".") {
		return "", errors.New("host has malformed dot labels")
	}
	trimmed := strings.TrimRight(host, ".")
	if trimmed == "" {
		return "", errors.New("host is empty")
	}
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		if trimmed != host {
			return "", errors.New("trailing dot on IP literal is not permitted")
		}
		return ip.Unmap().String(), nil
	}
	if isObfuscatedIPLiteral(host) {
		return "", errors.New("obfuscated IP literal is not permitted")
	}
	return strings.ToLower(trimmed), nil
}

// isObfuscatedIPLiteral reports whether host looks like a non-canonical IPv4
// address (hex 0x7f000001, decimal 2130706433, octal 0177.0.0.1, short form
// 127.1, or any IPv4 literal with a trailing dot like 169.254.169.254.) that
// some OS resolvers or proxies interpret as an IPv4 address.
func isObfuscatedIPLiteral(host string) bool {
	trimmed := strings.TrimRight(host, ".")
	if trimmed == "" {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	// A canonical IP literal followed by trailing dot(s), e.g. "169.254.169.254.".
	if trimmed != host {
		if _, err := netip.ParseAddr(trimmed); err == nil {
			return true
		}
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		if _, err := strconv.ParseUint(p, 0, 32); err != nil {
			return false
		}
	}
	return true
}

// cloudMetadataPrefixes are cloud instance metadata service endpoints that must
// never be reachable through Privo, even if an operator's CIDR or host allow
// list covers their surrounding address block.
var cloudMetadataPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.169.254/32"), // AWS, GCP, Azure, DigitalOcean, Oracle IMDS
	netip.MustParsePrefix("169.254.170.2/32"),   // AWS ECS task metadata
	netip.MustParsePrefix("169.254.170.23/32"),  // AWS EKS Pod Identity Agent
	netip.MustParsePrefix("169.254.169.253/32"), // AWS DNS / Time Sync metadata
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud IMDS
	netip.MustParsePrefix("fd00:ec2::254/128"),  // AWS IPv6 IMDS
	netip.MustParsePrefix("fd00:ec2::23/128"),   // AWS EKS Pod Identity Agent IPv6
}

var (
	ipv4CompatPrefix = netip.MustParsePrefix("::/96")           // deprecated IPv4-compatible IPv6
	ipv4TransPrefix  = netip.MustParsePrefix("::ffff:0:0:0/96") // RFC 2765 SIIT IPv4-translated IPv6
	globalIPv6Prefix = netip.MustParsePrefix("2000::/3")        // IANA global unicast IPv6
)

func isCloudMetadata(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	for _, pre := range cloudMetadataPrefixes {
		if pre.Contains(ip) {
			return true
		}
	}
	// Check embedded IPv4 addresses inside deprecated IPv4-compatible (::/96)
	// and SIIT IPv4-translated (::ffff:0:0:0/96) IPv6 encodings (review E-02).
	if ip.Is6() && (ipv4CompatPrefix.Contains(ip) || ipv4TransPrefix.Contains(ip)) {
		b := ip.As16()
		v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		for _, pre := range cloudMetadataPrefixes {
			if pre.Contains(v4) {
				return true
			}
		}
	}
	return false
}

// Check reports whether ip may be dialled under the policy's CIDR rules.
// Cloud metadata endpoints are always refused regardless of Allow.
func (p Policy) Check(ip netip.Addr) error {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() {
		return &BlockedError{Addr: ip.String(), Reason: "invalid address"}
	}
	if isCloudMetadata(ip) {
		return &BlockedError{Addr: ip.String(), Reason: "cloud metadata endpoint"}
	}
	for _, pre := range p.Allow {
		if pre.Contains(ip) {
			return nil
		}
	}
	if reason := nonPublic(ip); reason != "" {
		return &BlockedError{Addr: ip.String(), Reason: reason}
	}
	return nil
}

// CheckForHost reports whether ip may be dialled when connecting to hostPort
// (such as "mcp.corp.internal:8443"). When hostPort matches Policy.AllowHosts,
// private, loopback, and CGNAT addresses are permitted for that exact host:port
// while cloud metadata, link-local, multicast, unspecified, and reserved ranges
// remain refused.
func (p Policy) CheckForHost(hostPort string, ip netip.Addr) error {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() {
		return &BlockedError{Addr: ip.String(), Reason: "invalid address"}
	}
	if isCloudMetadata(ip) {
		return &BlockedError{Addr: ip.String(), Reason: "cloud metadata endpoint"}
	}
	if p.hostAllowed(hostPort) && isScopedInternalAllowed(ip) {
		return nil
	}
	return p.Check(ip)
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// isScopedInternalAllowed reports whether ip is a private, loopback, CGNAT, or
// public unicast address permitted for an explicitly allow-listed host:port.
// Link-local (including metadata), multicast, unspecified, and reserved/NAT64
// ranges remain blocked.
func isScopedInternalAllowed(ip netip.Addr) bool {
	if ip.IsPrivate() || ip.IsLoopback() || cgnatPrefix.Contains(ip) {
		return true
	}
	return nonPublic(ip) == ""
}

func (p Policy) hostAllowed(hostPort string) bool {
	if len(p.AllowHosts) == 0 {
		return false
	}
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		return false
	}
	norm, err := normalizeHost(host)
	if err != nil {
		return false
	}
	for _, a := range p.AllowHosts {
		if a.Host == norm && a.Port == port {
			return true
		}
	}
	return false
}

var blockedPrefixes = []struct {
	prefix netip.Prefix
	reason string
}{
	{netip.MustParsePrefix("0.0.0.0/8"), "this network"},
	{netip.MustParsePrefix("100.64.0.0/10"), "carrier-grade NAT"},
	{netip.MustParsePrefix("192.0.0.0/24"), "IETF protocol assignments"},
	{netip.MustParsePrefix("192.0.2.0/24"), "documentation"},
	{netip.MustParsePrefix("198.18.0.0/15"), "benchmarking"},
	{netip.MustParsePrefix("198.51.100.0/24"), "documentation"},
	{netip.MustParsePrefix("203.0.113.0/24"), "documentation"},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved"},
	{netip.MustParsePrefix("64:ff9b::/96"), "NAT64"},
	{netip.MustParsePrefix("64:ff9b:1::/48"), "local NAT64"},
	{netip.MustParsePrefix("2002::/16"), "6to4 (can embed private IPv4)"},
	{netip.MustParsePrefix("2001::/32"), "Teredo (can embed private IPv4)"},
	{netip.MustParsePrefix("2001:2::/48"), "benchmarking"},
	{netip.MustParsePrefix("2001:10::/28"), "ORCHID"},
	{netip.MustParsePrefix("2001:20::/28"), "ORCHIDv2"},
	{netip.MustParsePrefix("100::/64"), "discard"},
	{netip.MustParsePrefix("2001:db8::/32"), "documentation"},
}

func nonPublic(ip netip.Addr) string {
	switch {
	case !ip.IsValid():
		return "invalid address"
	case ip.IsLoopback():
		return "loopback"
	case ip.IsPrivate():
		return "private network"
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		return "link-local (includes cloud metadata)"
	case ip.IsMulticast(), ip.IsInterfaceLocalMulticast():
		return "multicast"
	case ip.IsUnspecified():
		return "unspecified"
	}
	for _, b := range blockedPrefixes {
		if b.prefix.Contains(ip) {
			return b.reason
		}
	}
	// Block all remaining non-global IPv6 special-purpose ranges: IPv4-compatible
	// (::/96), SIIT IPv4-translated (::ffff:0:0:0/96), deprecated site-local
	// (fec0::/10), and unallocated IANA space outside 2000::/3 (review E-02).
	if ip.Is6() && !globalIPv6Prefix.Contains(ip) {
		return "non-global IPv6"
	}
	return ""
}

// LoadRootCAs loads a PEM-encoded corporate or private CA certificate bundle
// from path and appends it to the host's system root pool (PRIVO_CA_CERT_FILE).
// Fails closed if path is not a regular file, exceeds MaxCABundleBytes, cannot
// be read, or contains no valid certificates.
func LoadRootCAs(path string) (*x509.CertPool, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("egress: stat CA bundle %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("egress: CA bundle %s must be a regular file", path)
	}
	f, err := os.Open(path) //nolint:gosec // operator-configured CA bundle path
	if err != nil {
		return nil, fmt.Errorf("egress: opening CA bundle %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	pemBytes, err := io.ReadAll(io.LimitReader(f, MaxCABundleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("egress: reading CA bundle %s: %w", path, err)
	}
	if int64(len(pemBytes)) > MaxCABundleBytes {
		return nil, fmt.Errorf("egress: CA bundle %s exceeds %d bytes", path, MaxCABundleBytes)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("egress: CA bundle %s contains no valid PEM certificates", path)
	}
	return pool, nil
}

// Options configure an egress HTTP client.
type Options struct {
	Policy                Policy
	Timeout               time.Duration // whole request; 0 means none (streams)
	DialTimeout           time.Duration // default 10s when <= 0
	ResponseHeaderTimeout time.Duration // default 60s when <= 0
	MaxRedirects          int           // default 3 when 0; negative disables redirects
	SameHostOnly          bool          // refuse redirects to another host (metadata fetches)
	MaxIdlePerHost        int           // default 16 when <= 0
	RootCAs               *x509.CertPool
	Proxy                 *url.URL      // optional explicit corporate proxy (PRIVO_EGRESS_PROXY)
	NoProxy               NoProxy       // optional bypass rules when Proxy is set (PRIVO_EGRESS_NO_PROXY)
	Resolver              *net.Resolver // optional DNS resolver override (tests)
}

// NewClient returns an HTTP client that enforces the egress policy on every
// dial and redirect. Ambient HTTP_PROXY/HTTPS_PROXY environment variables are
// always ignored; proxying occurs only when Options.Proxy is explicitly set,
// and still validates destinations against Options.Policy.
func NewClient(o Options) *http.Client {
	if o.DialTimeout <= 0 {
		o.DialTimeout = 10 * time.Second
	}
	if o.ResponseHeaderTimeout <= 0 {
		o.ResponseHeaderTimeout = 60 * time.Second
	}
	if o.MaxRedirects == 0 {
		o.MaxRedirects = 3
	}
	if o.MaxIdlePerHost <= 0 {
		o.MaxIdlePerHost = 16
	}

	var proxyHostPort string
	if o.Proxy != nil {
		proxyHostPort = urlHostPort(o.Proxy)
	}

	dialContext := func(ctx context.Context, network, addr string) (net.Conn, error) {
		// When routing through an explicitly configured corporate proxy, the
		// dial target is the proxy itself (which may live on RFC1918); still
		// unconditionally block cloud metadata IPs on the proxy dial. Direct
		// connections (no proxy or NO_PROXY bypass) enforce full Policy checks.
		proxied, _ := ctx.Value(dialModeKey{}).(dialMode)
		d := &net.Dialer{
			Timeout:  o.DialTimeout,
			Resolver: o.Resolver,
			Control: func(_, ipAddr string, _ syscall.RawConn) error {
				ap, err := netip.ParseAddrPort(ipAddr)
				if err != nil {
					return &BlockedError{Addr: ipAddr, Reason: "unparseable address"}
				}
				if proxied == modeProxied && o.Proxy != nil && sameHostPort(addr, proxyHostPort) {
					if isCloudMetadata(ap.Addr()) {
						return &BlockedError{Addr: ap.Addr().Unmap().String(), Reason: "cloud metadata endpoint"}
					}
					return nil
				}
				return o.Policy.CheckForHost(addr, ap.Addr())
			},
		}
		return d.DialContext(ctx, network, addr)
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    o.RootCAs,
	}

	var proxyFunc func(*http.Request) (*url.URL, error)
	if o.Proxy != nil {
		proxyURL := *o.Proxy
		noProxy := o.NoProxy
		proxyFunc = func(req *http.Request) (*url.URL, error) {
			if noProxy.Matches(req.URL) {
				return nil, nil
			}
			u := proxyURL
			return &u, nil
		}
	}

	transport := &http.Transport{
		Proxy:                 proxyFunc,
		DialContext:           dialContext,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   o.MaxIdlePerHost,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: o.ResponseHeaderTimeout,
	}

	var rt http.RoundTripper = transport
	if o.Proxy != nil {
		rt = &proxyPolicyRT{
			base:     transport,
			policy:   o.Policy,
			noProxy:  o.NoProxy,
			resolver: o.Resolver,
		}
	}

	return &http.Client{
		Transport: rt,
		Timeout:   o.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if o.MaxRedirects < 0 {
				return http.ErrUseLastResponse
			}
			if len(via) >= o.MaxRedirects {
				return fmt.Errorf("egress: more than %d redirects", o.MaxRedirects)
			}
			if req.URL.User != nil {
				return &BlockedError{Addr: req.URL.Host, Reason: "credentials in redirect URL"}
			}
			if req.URL.Opaque != "" || req.URL.Hostname() == "" {
				return &BlockedError{Addr: req.URL.Host, Reason: "malformed redirect URL"}
			}
			if o.SameHostOnly && req.URL.Host != via[0].URL.Host {
				return &BlockedError{Addr: req.URL.Host, Reason: "cross-host redirect"}
			}
			if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
				return &BlockedError{Addr: req.URL.Host, Reason: "unsupported scheme"}
			}
			if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return &BlockedError{Addr: req.URL.Host, Reason: "redirect downgrades https to http"}
			}
			return nil
		},
	}
}

func urlHostPort(u *url.URL) string {
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

func sameHostPort(a, b string) bool {
	ha, pa, errA := net.SplitHostPort(a)
	hb, pb, errB := net.SplitHostPort(b)
	if errA != nil || errB != nil || pa != pb {
		return false
	}
	na, errA := normalizeHost(ha)
	nb, errB := normalizeHost(hb)
	return errA == nil && errB == nil && na == nb
}

// CheckURL validates a URL before it is stored (for example when an admin
// registers a remote server): scheme, no credentials, no IPv6 zone or
// obfuscated IP literal, valid port, and every address the host resolves to
// must pass the policy. When Policy.Proxy is configured and the URL does not
// match Policy.NoProxy, split-DNS NXDOMAIN is tolerated while local private
// and metadata resolutions still fail closed. Dial-time checks still apply later.
func (p Policy) CheckURL(ctx context.Context, raw string, resolver *net.Resolver) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("egress: invalid URL: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, &BlockedError{Addr: raw, Reason: "scheme must be http or https"}
	}
	if u.Opaque != "" {
		return nil, &BlockedError{Addr: raw, Reason: "opaque URL not permitted"}
	}
	if u.User != nil {
		return nil, &BlockedError{Addr: u.Host, Reason: "credentials in URL"}
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("egress: URL has no host")
	}
	if strings.Contains(host, "%") {
		return nil, &BlockedError{Addr: host, Reason: "IPv6 zone identifier not permitted"}
	}
	if strings.Contains(host, "..") || strings.HasPrefix(host, ".") {
		return nil, &BlockedError{Addr: host, Reason: "malformed host labels"}
	}
	if port := u.Port(); port != "" {
		if err := validatePort(port); err != nil {
			return nil, fmt.Errorf("egress: invalid port in URL: %w", err)
		}
	}
	if isObfuscatedIPLiteral(host) {
		return nil, &BlockedError{Addr: host, Reason: "obfuscated IP literal"}
	}
	if p.Proxy != nil && !p.NoProxy.Matches(u) {
		if err := validateProxiedTarget(ctx, p, u, resolver); err != nil {
			return nil, err
		}
		return u, nil
	}
	hostPort := urlHostPort(u)
	if ip, err := netip.ParseAddr(host); err == nil {
		return u, p.CheckForHost(hostPort, ip)
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	addrs, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("egress: resolving %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, &BlockedError{Addr: host, Reason: "host resolved to no addresses"}
	}
	for _, a := range addrs {
		if err := p.CheckForHost(hostPort, a); err != nil {
			return nil, err
		}
	}
	return u, nil
}
