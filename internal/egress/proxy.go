package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

type dialModeKey struct{}

type dialMode uint8

const (
	modeDirect dialMode = iota + 1
	modeProxied
)

// NoProxy holds parsed PRIVO_EGRESS_NO_PROXY bypass rules. Matching targets
// connect directly (subject to full dial-time Policy checks) instead of going
// through PRIVO_EGRESS_PROXY.
type NoProxy struct {
	hosts    []string       // exact lowercase hostnames
	suffixes []string       // domain suffixes including leading dot, e.g. ".corp.internal"
	prefixes []netip.Prefix // CIDR prefixes
}

// ParseProxyURL validates PRIVO_EGRESS_PROXY. Only http and https proxy URLs
// without embedded credentials, paths, queries, or fragments are accepted, and
// cloud metadata hosts/IPs are refused. Errors never echo raw credentials.
func ParseProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		// Never wrap *url.Error verbatim: its Error() string echoes raw URLs
		// including any mistyped embedded proxy credentials (review E-05).
		var ue *url.Error
		if errors.As(err, &ue) && ue.Err != nil {
			return nil, fmt.Errorf("egress: invalid proxy URL: %s", ue.Err.Error())
		}
		return nil, errors.New("egress: invalid proxy URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("egress: proxy URL scheme must be http or https")
	}
	if u.User != nil {
		return nil, errors.New("egress: credentials in PRIVO_EGRESS_PROXY are not supported")
	}
	if u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("egress: proxy URL must be scheme://host[:port] with no path, query, or fragment")
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("egress: proxy URL has no host")
	}
	if port := u.Port(); port != "" {
		if err := validatePort(port); err != nil {
			return nil, fmt.Errorf("egress: proxy URL: %w", err)
		}
	}
	norm, err := normalizeHost(host)
	if err != nil {
		return nil, fmt.Errorf("egress: proxy host: %w", err)
	}
	if isMetadataHostname(norm) {
		return nil, &BlockedError{Addr: norm, Reason: "cloud metadata hostname"}
	}
	if ip, err := netip.ParseAddr(norm); err == nil && isCloudMetadata(ip) {
		return nil, &BlockedError{Addr: ip.String(), Reason: "cloud metadata endpoint"}
	}
	u.Path = ""
	return u, nil
}

// ParseNoProxy parses comma-separated PRIVO_EGRESS_NO_PROXY entries: exact
// hostnames ("mcp.internal"), domain suffixes (".corp.internal"), or CIDRs
// ("10.20.0.0/16"). Catch-all "*" and /0 CIDRs are rejected so proxy bypass
// stays explicit.
func ParseNoProxy(raw string) (NoProxy, error) {
	var out NoProxy
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if part == "*" {
			return NoProxy{}, errors.New("egress: PRIVO_EGRESS_NO_PROXY does not accept wildcard \"*\"")
		}
		if p, err := netip.ParsePrefix(part); err == nil {
			if p.Bits() == 0 {
				return NoProxy{}, fmt.Errorf("egress: PRIVO_EGRESS_NO_PROXY %q: catch-all /0 prefix is not permitted", part)
			}
			out.prefixes = append(out.prefixes, p.Masked())
			continue
		}
		if strings.HasPrefix(part, ".") {
			if strings.Contains(part, "..") {
				return NoProxy{}, fmt.Errorf("egress: invalid PRIVO_EGRESS_NO_PROXY suffix %q", part)
			}
			suf := strings.TrimRight(strings.ToLower(part), ".")
			if len(suf) <= 1 || strings.ContainsAny(suf, " \t\r\n*/@\\:%") {
				return NoProxy{}, fmt.Errorf("egress: invalid PRIVO_EGRESS_NO_PROXY suffix %q", part)
			}
			out.suffixes = append(out.suffixes, suf)
			continue
		}
		norm, err := normalizeHost(part)
		if err != nil {
			return NoProxy{}, fmt.Errorf("egress: invalid PRIVO_EGRESS_NO_PROXY entry %q: %w", part, err)
		}
		// Reject host:port or bracketed literals (unless valid bare IPv6), since
		// Matches compares against u.Hostname() without port (review E-08).
		if strings.Contains(part, ":") {
			if _, ipErr := netip.ParseAddr(part); ipErr != nil {
				return NoProxy{}, fmt.Errorf("egress: PRIVO_EGRESS_NO_PROXY %q: omit ports and brackets (use bare host or IP)", part)
			}
		}
		if strings.Contains(norm, "*") {
			return NoProxy{}, fmt.Errorf("egress: PRIVO_EGRESS_NO_PROXY %q: wildcards are not permitted (use a leading dot like .corp.internal)", part)
		}
		out.hosts = append(out.hosts, norm)
	}
	return out, nil
}

// Matches reports whether u should bypass the corporate proxy and connect directly.
func (n NoProxy) Matches(u *url.URL) bool {
	if u == nil {
		return false
	}
	host := u.Hostname()
	if host == "" {
		return false
	}
	trimmed := strings.TrimRight(host, ".")
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		ip = ip.Unmap().WithZone("")
		for _, pre := range n.prefixes {
			if pre.Contains(ip) {
				return true
			}
		}
		s := ip.String()
		for _, h := range n.hosts {
			if h == s {
				return true
			}
		}
		return false
	}
	norm := strings.ToLower(trimmed)
	for _, h := range n.hosts {
		if h == norm {
			return true
		}
	}
	for _, suf := range n.suffixes {
		if strings.HasSuffix(norm, suf) || norm == strings.TrimPrefix(suf, ".") {
			return true
		}
	}
	return false
}

// isMetadataHostname blocks well-known cloud metadata hostnames before
// forwarding a request to an outbound corporate proxy.
func isMetadataHostname(normHost string) bool {
	switch normHost {
	case "metadata",
		"metadata.google.internal",
		"metadata.goog",
		"metadata.tencentyun.com",
		"instance-data",
		"instance-data.ec2.internal":
		return true
	}
	return false
}

func isLocalhostName(normHost string) bool {
	return normHost == "localhost" || strings.HasSuffix(normHost, ".localhost")
}

// proxyPolicyRT wraps an http.Transport when an explicit corporate proxy is
// configured, ensuring destination SSRF checks run on every initial request
// and redirect hop before traffic is handed to the proxy.
type proxyPolicyRT struct {
	base     http.RoundTripper
	policy   Policy
	noProxy  NoProxy
	resolver *net.Resolver
}

func (rt *proxyPolicyRT) RoundTrip(req *http.Request) (*http.Response, error) {
	u := req.URL
	if u == nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, &BlockedError{Addr: "", Reason: "scheme must be http or https"}
	}
	if u.User != nil {
		return nil, &BlockedError{Addr: u.Host, Reason: "credentials in URL"}
	}
	if u.Opaque != "" || u.Hostname() == "" {
		return nil, &BlockedError{Addr: u.Host, Reason: "URL has no host"}
	}
	host := u.Hostname()
	if strings.Contains(host, "%") {
		return nil, &BlockedError{Addr: host, Reason: "IPv6 zone identifier not permitted"}
	}
	if strings.Contains(host, "..") || strings.HasPrefix(host, ".") {
		return nil, &BlockedError{Addr: host, Reason: "malformed host labels"}
	}
	if port := u.Port(); port != "" {
		if err := validatePort(port); err != nil {
			return nil, &BlockedError{Addr: u.Host, Reason: "invalid port"}
		}
	}
	if isObfuscatedIPLiteral(host) {
		return nil, &BlockedError{Addr: host, Reason: "obfuscated IP literal"}
	}

	mode := modeProxied
	if rt.noProxy.Matches(u) {
		mode = modeDirect
	} else {
		if err := validateProxiedTarget(req.Context(), rt.policy, u, rt.resolver); err != nil {
			return nil, err
		}
	}
	cloned := req.Clone(context.WithValue(req.Context(), dialModeKey{}, mode))
	return rt.base.RoundTrip(cloned)
}

func validateProxiedTarget(ctx context.Context, p Policy, u *url.URL, resolver *net.Resolver) error {
	host := u.Hostname()
	hostPort := urlHostPort(u)
	norm, err := normalizeHost(host)
	if err != nil {
		return &BlockedError{Addr: host, Reason: err.Error()}
	}
	if ip, err := netip.ParseAddr(norm); err == nil {
		return p.CheckForHost(hostPort, ip)
	}
	if isMetadataHostname(norm) {
		return &BlockedError{Addr: norm, Reason: "cloud metadata hostname"}
	}
	if isLocalhostName(norm) && !p.hostAllowed(hostPort) {
		return &BlockedError{Addr: norm, Reason: "loopback hostname"}
	}
	// If local DNS resolves the target (for example an internal corporate name
	// or a DNS-rebinding domain pointing inside the VPC), enforce Policy on
	// every resolved IP before forwarding to the proxy. Fail open ONLY on
	// explicit NXDOMAIN (dnsErr.IsNotFound) for split-DNS VPCs where only the
	// corporate proxy resolves internet names; transient/SERVFAIL/canceled DNS
	// errors fail closed (review E-03).
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	addrs, err := resolver.LookupNetIP(ctx, "ip", norm)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil
		}
		return fmt.Errorf("egress: resolving %s: %w", norm, err)
	}
	if len(addrs) == 0 {
		return &BlockedError{Addr: norm, Reason: "host resolved to no addresses"}
	}
	for _, a := range addrs {
		if cerr := p.CheckForHost(hostPort, a); cerr != nil {
			return cerr
		}
	}
	return nil
}
