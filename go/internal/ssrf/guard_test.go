package ssrf

import (
	"errors"
	"net/netip"
	"testing"
)

func TestIsAllowedIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.5.10",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"198.18.0.1",
		"0.0.0.0",
		"::1",
		"fc00::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"64:ff9b::1",
	}
	for _, s := range blocked {
		if IsPublicIP(netip.MustParseAddr(s)) {
			t.Fatalf("expected %s to be blocked by default SSRF guard", s)
		}
	}

	// Opt-in TUN Fake-IP allows ONLY 198.18.0.0/15, still blocking loopback/private/metadata.
	if !IsAllowedIP(netip.MustParseAddr("198.18.0.42"), true) {
		t.Fatalf("expected 198.18.0.42 to be allowed when allowTunFakeIP=true")
	}
	for _, stillBlocked := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "::1"} {
		if IsAllowedIP(netip.MustParseAddr(stillBlocked), true) {
			t.Fatalf("expected %s to remain blocked even with allowTunFakeIP=true", stillBlocked)
		}
	}

	for _, allowed := range []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"} {
		if !IsPublicIP(netip.MustParseAddr(allowed)) {
			t.Fatalf("expected public IP %s to be allowed", allowed)
		}
	}
}

func TestValidateURLAndIDNNormalization(t *testing.T) {
	bad := []string{
		"file:///etc/passwd",
		"http://127.0.0.1/admin",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.5/",
		"http://100.64.0.1/",
		"http://198.18.0.1/",
		"https://user:pass@example.com/",
		"https://example.com:8443/hack",
		"http://[::1]/x",
		"http://localhost/secret",
		"http://service.internal/x",
	}
	for _, raw := range bad {
		_, err := ValidateURL(raw)
		if err == nil || !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected ValidateURL(%q) to fail with ErrSSRFBlocked, got %v", raw, err)
		}
	}

	// Telegram percent-encoded IDN: https://%d0%bb%d0%b8%d0%b3%d0%b0%d1%86%d1%82%d1%84.%d1%80%d1%83%d1%81
	u1, err := ValidateURL("https://%d0%bb%d0%b8%d0%b3%d0%b0%d1%86%d1%82%d1%84.%d1%80%d1%83%d1%81/register")
	if err != nil {
		t.Fatalf("expected percent-encoded IDN to normalize cleanly, got %v", err)
	}
	if u1.Hostname() != "xn--80afol2bmm.xn--p1acf" {
		t.Fatalf("unexpected punycode host: got %q want %q", u1.Hostname(), "xn--80afol2bmm.xn--p1acf")
	}

	// Raw Cyrillic domain (hackrus.ru redirect target): https://www.хакатоны.рус/tpost/123
	u2, err := ValidateURL("https://www.хакатоны.рус/tpost/123")
	if err != nil {
		t.Fatalf("expected Cyrillic IDN to normalize cleanly, got %v", err)
	}
	if u2.Hostname() != "www.xn--80aa3anexr8c.xn--p1acf" {
		t.Fatalf("unexpected punycode host: got %q want %q", u2.Hostname(), "www.xn--80aa3anexr8c.xn--p1acf")
	}
}
