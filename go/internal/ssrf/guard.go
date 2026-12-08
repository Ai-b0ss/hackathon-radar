// Package ssrf provides zero-TOCTOU SSRF protection and IDN/Punycode URL normalization.
package ssrf

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// ErrSSRFBlocked marks any URL or resolved IP rejected by the SSRF policy.
var ErrSSRFBlocked = errors.New("ssrf_blocked")

var (
	fakeIPPrefix = netip.MustParsePrefix("198.18.0.0/15")

	blockedPrefixes = mustPrefixes(
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"255.255.255.255/32",
		"::/128",
		"::1/128",
		"64:ff9b::/96",
		"64:ff9b:1::/48",
		"100::/64",
		"2001::/32",
		"2001:db8::/32",
		"2002::/16",
		"fc00::/7",
		"fe80::/10",
		"ff00::/8",
	)
)

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// IsPublicIP returns true only for globally routable public IPv4/IPv6 addresses.
func IsPublicIP(addr netip.Addr) bool {
	return IsAllowedIP(addr, false)
}

// IsAllowedIP enforces public-only IP routing with an explicit opt-in flag for
// local TUN Fake-IP (198.18.0.0/15) on developer/RU-local workstations.
func IsAllowedIP(addr netip.Addr, allowTunFakeIP bool) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if allowTunFakeIP && fakeIPPrefix.Contains(addr) {
		return true
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// NormalizeIDNURL decodes percent-encoded Cyrillic/UTF-8 hostnames (Telegram IDN
// quirk) and raw UTF-8 Location headers (hackrus.ru -> хакатоны.рус) into ASCII
// Punycode BEFORE URL validation and dialing.
func NormalizeIDNURL(raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty URL")
	}
	// If raw bytes were interpreted as Latin-1 by an upstream header, recover UTF-8.
	if !utf8.ValidString(s) {
		b := make([]byte, len(s))
		for i := 0; i < len(s); i++ {
			b[i] = s[i]
		}
		if utf8.Valid(b) {
			s = string(b)
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	if host == "" {
		return u, nil
	}
	// Handle percent-encoded IDN hostnames like https://%d0%bb%d0%b8%d0%b3%d0%b0%d1%86%d1%82%d1%84.%d1%80%d1%83%d1%81
	if strings.Contains(host, "%") {
		if unesc, err := url.PathUnescape(host); err == nil && unesc != "" {
			host = unesc
		}
	}
	hasNonASCII := false
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			hasNonASCII = true
			break
		}
	}
	if hasNonASCII {
		asciiHost, err := idna.Lookup.ToASCII(host)
		if err != nil {
			return nil, fmt.Errorf("idna conversion failed for %q: %w", host, err)
		}
		port := u.Port()
		if port != "" {
			u.Host = net.JoinHostPort(asciiHost, port)
		} else {
			u.Host = asciiHost
		}
	}
	return u, nil
}

// ValidateURL checks scheme, userinfo, port, hostname, and rejects non-public IP literals.
func ValidateURL(raw string) (*url.URL, error) {
	u, err := NormalizeIDNURL(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid URL: %v", ErrSSRFBlocked, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%w: disallowed scheme %q", ErrSSRFBlocked, u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || u.User != nil {
		return nil, fmt.Errorf("%w: missing host or disallowed userinfo", ErrSSRFBlocked)
	}
	if host == "localhost" || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".localhost") {
		return nil, fmt.Errorf("%w: disallowed local hostname %q", ErrSSRFBlocked, host)
	}
	port := u.Port()
	if port != "" && port != "80" && port != "443" {
		return nil, fmt.Errorf("%w: disallowed port %q", ErrSSRFBlocked, port)
	}
	if ip, err := netip.ParseAddr(host); err == nil && !IsPublicIP(ip) {
		return nil, fmt.Errorf("%w: non-public IP literal %s", ErrSSRFBlocked, ip)
	}
	return u, nil
}

// MakeDialControl returns a net.Dialer.Control callback that validates the actual
// resolved IP right before connect(2), eliminating DNS-rebinding TOCTOU windows.
func MakeDialControl(allowTunFakeIP bool) func(string, string, syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("%w: malformed dial address %q", ErrSSRFBlocked, address)
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !IsAllowedIP(addr, allowTunFakeIP) {
			return fmt.Errorf("%w: non-public resolved IP %q", ErrSSRFBlocked, host)
		}
		return nil
	}
}
