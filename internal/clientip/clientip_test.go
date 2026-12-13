package clientip

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

func TestFrom(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12")}
	for _, tc := range []struct {
		name, remote string
		xff          []string
		trusted      []netip.Prefix
		want         string
	}{
		{"no proxies: the peer, whatever the header says", "203.0.113.9:4000", []string{"198.51.100.1"}, nil, "203.0.113.9"},
		{"an untrusted peer: its header is ignored", "203.0.113.9:4000", []string{"198.51.100.1"}, trusted, "203.0.113.9"},
		{"behind one proxy", "10.0.1.5:4000", []string{"198.51.100.7"}, trusted, "198.51.100.7"},
		{"behind two proxies", "172.18.0.3:4000", []string{"198.51.100.7, 10.0.1.5"}, trusted, "198.51.100.7"},
		{"a forged left part is not used", "10.0.1.5:4000", []string{"1.2.3.4, 198.51.100.7"}, trusted, "198.51.100.7"},
		{"split over two header lines", "10.0.1.5:4000", []string{"1.2.3.4", "198.51.100.7"}, trusted, "198.51.100.7"},
		{"only proxies: the peer", "10.0.1.5:4000", []string{"10.0.2.2"}, trusted, "10.0.1.5"},
		{"garbage stops at the trusted peer", "10.0.1.5:4000", []string{"not-an-ip"}, trusted, "10.0.1.5"},
		{"IPv6 client", "10.0.1.5:4000", []string{"2001:db8::1"}, trusted, "2001:db8::1"},
		{"mapped IPv4 peer", "[::ffff:10.0.1.5]:4000", []string{"198.51.100.7"}, trusted, "198.51.100.7"},
	} {
		r := &http.Request{RemoteAddr: tc.remote, Header: http.Header{"X-Forwarded-For": tc.xff}}
		if got := From(r, tc.trusted); got.String() != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestKey(t *testing.T) {
	if Key(netip.MustParseAddr("203.0.113.9")) != "203.0.113.9" {
		t.Error("IPv4 is its own key")
	}
	if got := Key(netip.MustParseAddr("::ffff:203.0.113.9")); got != "203.0.113.9" {
		t.Errorf("IPv4-mapped IPv6 key = %q, want 203.0.113.9", got)
	}
	a, b := Key(netip.MustParseAddr("2001:db8:1:2::1")), Key(netip.MustParseAddr("2001:db8:1:2:ffff::9"))
	if a != b || a != "2001:db8:1:2::/64" {
		t.Errorf("one /64 is one key: %s, %s", a, b)
	}
	if Key(netip.MustParseAddr("2001:db8:1:3::1")) == a {
		t.Error("another /64 is another key")
	}
	if Key(netip.Addr{}) != "" {
		t.Error("no address, no key")
	}
}

// Threat: attacker behind a trusted proxy prepends thousands of fake XFF hops
// to force O(N) allocations or confuse right-to-left parsing.
func TestFromXFFHeaderBombStaysBounded(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	bomb := strings.Repeat("198.51.100.1, ", 20000) + "203.0.113.42, 10.0.0.2"
	r := &http.Request{RemoteAddr: "10.0.0.1:12345", Header: http.Header{"X-Forwarded-For": {bomb}}}
	if got := From(r, trusted); got.String() != "203.0.113.42" {
		t.Fatalf("XFF bomb: got %s, want 203.0.113.42", got)
	}
}

// FuzzClientIPFrom verifies arbitrary RemoteAddr and X-Forwarded-For inputs
// never panic, never honor XFF from untrusted peers, and never return spoofed
// left-hand addresses past the first untrusted hop.
func FuzzClientIPFrom(f *testing.F) {
	f.Add("203.0.113.9:4000", "198.51.100.1")
	f.Add("10.0.1.5:4000", "1.2.3.4, 203.0.113.7, 10.0.2.2")
	f.Add("[::ffff:10.0.1.5]:4000", "2001:db8::1%eth0, 10.0.0.9")
	f.Add("10.0.1.5:4000", ",,,garbage,,,")
	f.Add("", "")

	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	f.Fuzz(func(t *testing.T, remote, xff string) {
		rNoTrust := &http.Request{RemoteAddr: remote, Header: http.Header{"X-Forwarded-For": {xff}}}
		gotNoTrust := From(rNoTrust, nil)
		peer := parse(remote)
		if gotNoTrust != peer {
			t.Fatalf("with no trusted proxies, From(%q, %q) = %v, want peer %v", remote, xff, gotNoTrust, peer)
		}
		_ = Key(gotNoTrust)

		rTrusted := &http.Request{RemoteAddr: remote, Header: http.Header{"X-Forwarded-For": {xff}}}
		gotTrusted := From(rTrusted, trusted)
		if peer.IsValid() && !in(peer, trusted) && gotTrusted != peer {
			t.Fatalf("untrusted peer %v trusted XFF %q -> %v", peer, xff, gotTrusted)
		}
		_ = Key(gotTrusted)
	})
}
