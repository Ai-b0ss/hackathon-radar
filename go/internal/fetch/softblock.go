// Package fetch implements the concurrent HTTP/2 + HTTP/1.1 fallback client,
// SSRF-safe manual redirect handler, ephemeral CookieJar, zip-bomb-safe
// decompression, WAF/soft-block classification, and bounded worker pool.
package fetch

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/parse"
)

var (
	captchaGateRE = regexp.MustCompile(
		`(?i)smartcaptcha|recaptcha|hcaptcha|cf-turnstile|turnstile|g-recaptcha|` +
			`verify\s+you\s+are\s+human|подтвердите,?\s*что\s+вы\s+не\s+робот|antibot\s+challenge\s+page`,
	)
	softBlockMarkerRE = regexp.MustCompile(
		`(?i)\b403\s+forbidden\b|access\s+denied|just\s+a\s+moment|checking\s+your\s+browser|` +
			`attention\s+required|ddos-guard|qrator|challenge-platform|document\.cookie\s*=|` +
			`enable\s+javascript|service\s+unavailable|cdn2\.ozone\.ru/s3/abt-challenge`,
	)
	spaShellRE = regexp.MustCompile(
		`(?i)<div[^>]+id=["'](?:root|app|__next|__nuxt)["'][^>]*>\s*</div>|<meta[^>]+http-equiv=["']?refresh["']?`,
	)
	scriptTagRE = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>`)
	styleTagRE  = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style>`)
)

// DetectWAFVendor inspects HTTP response headers and Set-Cookie values to identify RU/global WAFs (R03 §2.3).
func DetectWAFVendor(headers http.Header) string {
	server := strings.ToLower(headers.Get("Server"))
	cookies := strings.ToLower(strings.Join(headers.Values("Set-Cookie"), "; "))
	switch {
	case strings.Contains(server, "ddos-guard") || strings.Contains(cookies, "__ddg"):
		return "DDoS-Guard"
	case strings.Contains(server, "qrator") || strings.Contains(cookies, "qrator_"):
		return "Qrator"
	case strings.Contains(server, "cloudflare") || headers.Get("CF-Ray") != "":
		return "Cloudflare"
	case strings.Contains(cookies, "abt_data") || strings.Contains(cookies, "__secure-etc"):
		return "Ozon-Antibot"
	case strings.Contains(cookies, "ts01") || strings.Contains(cookies, "ts3d"):
		return "F5-BIG-IP"
	default:
		return ""
	}
}

// ClassifyContentQuality evaluates a 200 OK HTML/text body without bypassing any challenge (R01/R03/R04).
// Returns one of: "ok", "waf_captcha_gate", "soft_block_js_challenge", "soft_block_spa_shell", "empty".
func ClassifyContentQuality(contentType string, raw []byte, jsonLDCount int) string {
	ct := strings.ToLower(contentType)
	// Structured feeds/APIs (JSON, XML, RSS, ICS) are validated by their dedicated parsers.
	if strings.Contains(ct, "json") || strings.Contains(ct, "xml") ||
		strings.Contains(ct, "rss") || strings.Contains(ct, "atom") ||
		strings.Contains(ct, "calendar") {
		if len(strings.TrimSpace(string(raw))) == 0 {
			return "empty"
		}
		return "ok"
	}

	s := string(raw)
	if len(strings.TrimSpace(s)) == 0 {
		return "empty"
	}

	// Visible text estimate (stripping scripts/styles/tags).
	noScript := scriptTagRE.ReplaceAllString(s, " ")
	noStyle := styleTagRE.ReplaceAllString(noScript, " ")
	visible := parse.Norm(parse.HTMLTagRE.ReplaceAllString(noStyle, " "))
	visRunes := len([]rune(visible))
	headWindow := s
	if len(headWindow) > 6000 {
		headWindow = headWindow[:6000]
	}

	// 1. Interactive CAPTCHA / PoW gate — NEVER bypass, classify strictly.
	if visRunes < 1500 && captchaGateRE.MatchString(headWindow) {
		return "waf_captcha_gate"
	}

	// 2. Explicit 200-OK soft-block markers (e.g., Cloudflare "Just a moment", leader-id 403, ddos-guard).
	if visRunes < 600 && softBlockMarkerRE.MatchString(headWindow) {
		return "soft_block_js_challenge"
	}

	// 3. Empty JS SPA shell without embedded JSON-LD or __NEXT_DATA__ (e.g., sber.ru, cups.online HTML).
	hasEmbeddedState := jsonLDCount > 0 || strings.Contains(s, "__NEXT_DATA__") || strings.Contains(s, "apiPrefetchCache")
	if visRunes < 200 && !hasEmbeddedState && spaShellRE.MatchString(s) {
		return "soft_block_spa_shell"
	}

	// 4. Short JS-challenge/redirect stub (e.g., digital.gov.ru 774B with inline <script> and no SPA root).
	if len(raw) < 4096 && strings.Contains(strings.ToLower(s), "<script") && visRunes < 200 && !hasEmbeddedState {
		return "soft_block_js_challenge"
	}

	if visRunes < 40 && !hasEmbeddedState {
		return "empty"
	}

	return "ok"
}
