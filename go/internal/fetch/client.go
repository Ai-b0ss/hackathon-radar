package fetch

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/certs"
	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/parse"
	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/ratelimit"
	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/schema"
	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/ssrf"
	"github.com/andybalholm/brotli"
)

const (
	BotUA     = "HackathonRadar/0.1 (public event catalogue; daily low-rate requests)"
	BrowserUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
)

var (
	ErrTooLarge       = errors.New("response_too_large")
	ErrBadContentType = errors.New("unsupported_content_type")
	ErrTooManyRedir   = errors.New("too_many_redirects")
	ErrOzonAntibot    = errors.New("waf_ozon_antibot")
	ErrIDNRedirect    = errors.New("idn_redirect_error")
)

// Options configures the Go concurrent Fetcher.
type Options struct {
	DefaultPerHost    int
	DefaultRPS        float64
	DefaultTimeout    time.Duration
	Retries           int
	MaxBytes          int64
	Profile           string // "browser" | "bot"
	HostPolicies      map[string]schema.HostPolicy
	AllowLocalForTest bool
	AllowTunFakeIP    bool
	CustomTLSConfig   *tls.Config // Optional override for offline httptest TLS servers
}

// Fetcher holds shared pooled HTTP/2 and HTTP/1.1 transports, rate limiter, and TLS metadata.
type Fetcher struct {
	h2Transport *http.Transport
	h1Transport *http.Transport
	limiter     *ratelimit.HostLimiter
	opts        Options
	CertMeta    certs.CertBundleMetadata
}

// New creates a production-grade Fetcher with embedded RU CA + GlobalSign AIA pool and zero-TOCTOU SSRF guard.
func New(opts Options) (*Fetcher, error) {
	if opts.DefaultPerHost < 1 {
		opts.DefaultPerHost = 2
	}
	if opts.DefaultRPS <= 0 {
		opts.DefaultRPS = 3.0
	}
	if opts.DefaultTimeout <= 0 {
		opts.DefaultTimeout = 10 * time.Second
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = 6 * 1024 * 1024 // 6 MB (covers avito.tech 3.24 MB, R01 §3.4)
	}
	if opts.Profile == "" {
		opts.Profile = "browser"
	}

	var tlsH2, tlsH1 *tls.Config
	var certMeta certs.CertBundleMetadata
	if opts.CustomTLSConfig != nil {
		tlsH2 = opts.CustomTLSConfig.Clone()
		tlsH1 = opts.CustomTLSConfig.Clone()
		tlsH1.MaxVersion = tls.VersionTLS12
	} else {
		var err error
		tlsH2, certMeta, err = certs.BuildTLSConfig(false)
		if err != nil {
			return nil, fmt.Errorf("build H2 TLS config: %w", err)
		}
		tlsH1, _, err = certs.BuildTLSConfig(true)
		if err != nil {
			return nil, fmt.Errorf("build H1 TLS config: %w", err)
		}
	}

	dialer := &net.Dialer{
		Timeout:   min(6*time.Second, opts.DefaultTimeout),
		KeepAlive: 30 * time.Second,
	}
	if !opts.AllowLocalForTest {
		dialer.Control = ssrf.MakeDialControl(opts.AllowTunFakeIP)
	}

	h2Transport := &http.Transport{
		Proxy:                 nil, // Never inherit untrusted system proxy env
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   max(4, opts.DefaultPerHost*2),
		MaxConnsPerHost:       max(4, opts.DefaultPerHost*2),
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   min(8*time.Second, opts.DefaultTimeout),
		ResponseHeaderTimeout: opts.DefaultTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true, // Manual zip-bomb-capped decompression
		TLSClientConfig:       tlsH2,
	}

	h1Transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   max(2, opts.DefaultPerHost),
		MaxConnsPerHost:       max(2, opts.DefaultPerHost),
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   min(8*time.Second, opts.DefaultTimeout),
		ResponseHeaderTimeout: opts.DefaultTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
		TLSClientConfig:       tlsH1,
	}

	return &Fetcher{
		h2Transport: h2Transport,
		h1Transport: h1Transport,
		limiter:     ratelimit.New(opts.DefaultPerHost, opts.DefaultRPS, opts.HostPolicies),
		opts:        opts,
		CertMeta:    certMeta,
	}, nil
}

// CloseIdleConnections releases pooled sockets cleanly.
func (f *Fetcher) CloseIdleConnections() {
	f.h2Transport.CloseIdleConnections()
	f.h1Transport.CloseIdleConnections()
}

type rawFetchOutcome struct {
	FinalURL     string
	StatusCode   int
	HTTPProto    string
	ContentType  string
	Encoding     string
	ETag         string
	LastModified string
	NotModified  bool
	WAFVendor    string
	TLSIssuer    string
	TierUsed     string
	Body         []byte
	Attempts     int
	Err          error
}

// fetchRaw executes a single URL fetch with per-job CookieJar, manual SSRF-safe
// redirect loop (stripping Referer and fixing raw UTF-8/IDN Location), smart retry,
// and automatic Tier 1.5 HTTP/1.1+TLS1.2 fallback on H2 EOF/GOAWAY/TLS-timeout.
func (f *Fetcher) fetchRaw(ctx context.Context, job schema.Job, maxBytes int64) rawFetchOutcome {
	out := rawFetchOutcome{TierUsed: "tier1_direct_go"}
	if maxBytes <= 0 {
		maxBytes = f.opts.MaxBytes
	}

	parsedStart, err := f.checkURL(job.URL)
	if err != nil {
		out.Err = err
		return out
	}

	// Ephemeral per-job CookieJar (prevents cross-job leakage while solving DDoS-Guard/Qrator/Kaggle XSRF).
	jar, _ := cookiejar.New(nil)
	extraHeaders := make(map[string]string, len(job.Headers)+1)
	for k, v := range job.Headers {
		extraHeaders[k] = v
	}

	// Optional 2-step XSRF prefetch (e.g., Kaggle GET /competitions -> XSRF-TOKEN cookie -> POST RPC).
	if job.PreFetchURL != "" {
		if preURL, err := f.checkURL(job.PreFetchURL); err == nil {
			preJob := schema.Job{Kind: "html", URL: preURL.String(), Method: http.MethodGet}
			_, _ = f.doWithRedirects(ctx, f.h2Transport, jar, preJob, nil, 512*1024, f.limiter.HostTimeout(preURL.Hostname(), f.opts.DefaultTimeout))
			for _, ck := range jar.Cookies(preURL) {
				if strings.EqualFold(ck.Name, "XSRF-TOKEN") && ck.Value != "" {
					extraHeaders["X-Xsrf-Token"] = ck.Value
					break
				}
			}
		}
	}

	maxAttempts := 1 + max(0, f.opts.Retries)
	useH1 := false
	timeout := f.limiter.HostTimeout(parsedStart.Hostname(), f.opts.DefaultTimeout)

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		out.Attempts = attempt
		tr := f.h2Transport
		if useH1 {
			tr = f.h1Transport
			out.TierUsed = "tier15_h1_retry"
		}

		release, err := f.limiter.Acquire(ctx, parsedStart.Hostname())
		if err != nil {
			out.Err = err
			return out
		}

		attemptOut, retryAfter := f.doWithRedirects(ctx, tr, jar, job, extraHeaders, maxBytes, timeout)
		release()

		out.FinalURL = attemptOut.FinalURL
		out.StatusCode = attemptOut.StatusCode
		out.HTTPProto = attemptOut.HTTPProto
		out.ContentType = attemptOut.ContentType
		out.Encoding = attemptOut.Encoding
		out.ETag = attemptOut.ETag
		out.LastModified = attemptOut.LastModified
		out.NotModified = attemptOut.NotModified
		out.WAFVendor = attemptOut.WAFVendor
		out.TLSIssuer = attemptOut.TLSIssuer
		out.Body = attemptOut.Body
		out.Err = attemptOut.Err

		if out.Err == nil {
			return out
		}

		// Handle HTTP 429: pause all workers for this host using Retry-After (capped at 30s).
		if out.StatusCode == http.StatusTooManyRequests {
			pause := retryAfter
			if pause <= 0 {
				pause = time.Duration(attempt) * 2 * time.Second
			}
			if pause > 30*time.Second {
				pause = 30 * time.Second
			}
			f.limiter.PauseHost(parsedStart.Hostname(), pause)
		}

		// Fail-fast on non-retryable errors (R01 §4.4).
		if !isRetryable(out.Err, out.StatusCode) {
			return out
		}

		// Trigger Tier 1.5 HTTP/1.1 + TLS 1.2 fallback on H2 EOF / GOAWAY / PROTOCOL_ERROR / TLS handshake timeout (R03 §5.1).
		if !useH1 && shouldFallbackH1(out.Err) {
			useH1 = true
			if attempt == maxAttempts {
				// Allow 1 dedicated Tier 1.5 retry even when retries==0.
				maxAttempts++
			}
			continue
		}

		if attempt < maxAttempts {
			backoff := time.Duration(attempt) * 700 * time.Millisecond
			if retryAfter > 0 && retryAfter <= 5*time.Second {
				backoff = retryAfter
			}
			sleepWithCtx(ctx, backoff)
		}
	}
	return out
}

func (f *Fetcher) doWithRedirects(
	ctx context.Context,
	tr *http.Transport,
	jar http.CookieJar,
	job schema.Job,
	extraHeaders map[string]string,
	maxBytes int64,
	timeout time.Duration,
) (rawFetchOutcome, time.Duration) {
	var out rawFetchOutcome
	client := &http.Client{
		Transport: tr,
		Jar:       jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	curURL := job.URL
	method := strings.ToUpper(strings.TrimSpace(job.Method))
	if method == "" {
		method = http.MethodGet
	}
	reqBodyStr := job.Body
	rrCount := 0

	for hop := 0; hop <= 6; hop++ {
		parsed, err := f.checkURL(curURL)
		if err != nil {
			out.Err = err
			return out, 0
		}
		curURL = parsed.String()

		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		var bodyReader io.Reader
		if reqBodyStr != "" && (method == http.MethodPost || method == http.MethodPut) {
			bodyReader = strings.NewReader(reqBodyStr)
		}
		req, err := http.NewRequestWithContext(reqCtx, method, curURL, bodyReader)
		if err != nil {
			cancel()
			out.Err = err
			return out, 0
		}
		f.setHeaders(req, job, extraHeaders)
		// Explicitly NEVER attach Referer across redirects (fixes spbstu.ru Nginx 444 EOF, R03 §2.2).
		req.Header.Del("Referer")

		resp, err := client.Do(req)
		if err != nil {
			cancel()
			out.Err = err
			return out, 0
		}

		out.StatusCode = resp.StatusCode
		out.HTTPProto = resp.Proto
		out.ContentType = resp.Header.Get("Content-Type")
		out.Encoding = resp.Header.Get("Content-Encoding")
		out.ETag = resp.Header.Get("ETag")
		out.LastModified = resp.Header.Get("Last-Modified")
		out.FinalURL = curURL
		if vendor := DetectWAFVendor(resp.Header); vendor != "" {
			out.WAFVendor = vendor
		}
		if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			out.TLSIssuer = resp.TLS.PeerCertificates[0].Issuer.CommonName
		}

		// Handle redirects manually with SSRF check, IDN/raw UTF-8 Location fix, and Ozon ?__rr= loop detection.
		if isRedirectStatus(resp.StatusCode) {
			loc := resp.Header.Get("Location")
			io.Copy(io.Discard, io.LimitReader(resp.Body, 16*1024))
			resp.Body.Close()
			cancel()
			if loc == "" {
				out.Err = fmt.Errorf("HTTP %d without Location", resp.StatusCode)
				return out, 0
			}
			// Detect Ozon Antibot ?__rr= loop immediately (R03 §2.3 & §5.1).
			if strings.Contains(loc, "__rr=") {
				rrCount++
				if rrCount >= 2 {
					out.WAFVendor = "Ozon-Antibot"
					out.Err = fmt.Errorf("%w: redirect loop %s", ErrOzonAntibot, loc)
					return out, 0
				}
			}
			nextURL, err := resolveAndNormalizeRedirect(curURL, loc)
			if err != nil {
				out.Err = fmt.Errorf("%w: %v", ErrIDNRedirect, err)
				return out, 0
			}
			if hop == 6 {
				out.Err = ErrTooManyRedir
				return out, 0
			}
			curURL = nextURL
			if resp.StatusCode == http.StatusSeeOther || (resp.StatusCode != http.StatusTemporaryRedirect && resp.StatusCode != http.StatusPermanentRedirect) {
				method = http.MethodGet
				reqBodyStr = ""
			}
			continue
		}

		// Conditional GET 304 Not Modified (R01 §4.4).
		if resp.StatusCode == http.StatusNotModified {
			resp.Body.Close()
			cancel()
			out.NotModified = true
			return out, 0
		}

		retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"))
		if resp.StatusCode != http.StatusOK {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 32*1024))
			resp.Body.Close()
			cancel()
			out.Err = fmt.Errorf("HTTP %d", resp.StatusCode)
			return out, retryAfter
		}

		if !isAllowedContentType(out.ContentType) {
			resp.Body.Close()
			cancel()
			out.Err = fmt.Errorf("%w: %s", ErrBadContentType, out.ContentType)
			return out, 0
		}

		data, err := decompressBody(resp.Body, out.Encoding, maxBytes)
		resp.Body.Close()
		cancel()
		if err != nil {
			out.Err = err
			return out, 0
		}
		out.Body = data
		return out, 0
	}

	out.Err = ErrTooManyRedir
	return out, 0
}

func (f *Fetcher) checkURL(raw string) (*url.URL, error) {
	if f.opts.AllowLocalForTest {
		return ssrf.NormalizeIDNURL(raw)
	}
	return ssrf.ValidateURL(raw)
}

func (f *Fetcher) setHeaders(req *http.Request, job schema.Job, extra map[string]string) {
	if f.opts.Profile == "bot" {
		req.Header.Set("User-Agent", BotUA)
		req.Header.Set("Accept-Encoding", "gzip, br")
	} else {
		req.Header.Set("User-Agent", BrowserUA)
		req.Header.Set("Accept-Language", "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7")
		req.Header.Set("Accept-Encoding", "gzip, deflate, br")
		req.Header.Set("Cache-Control", "no-cache")
		switch job.Kind {
		case "google_news", "rss", "atom", "hacklist_sitemap", "ict_sitemap", "ods_sitemap", "sitemap":
			req.Header.Set("Accept", "application/rss+xml,application/atom+xml,application/xml,text/xml;q=0.9,*/*;q=0.8")
		case "json", "codenrock_api", "leaderid_api", "devpost_api", "kaggle_rpc", "ctftime_api", "zindi_api", "cups_api", "taikai_graphql", "lotva_api":
			req.Header.Set("Accept", "application/json,text/plain;q=0.8,*/*;q=0.5")
		default:
			req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		}
	}
	if job.Body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if job.ETag != "" {
		req.Header.Set("If-None-Match", job.ETag)
	}
	if job.LastModified != "" {
		req.Header.Set("If-Modified-Since", job.LastModified)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
}

func resolveAndNormalizeRedirect(baseStr, location string) (string, error) {
	loc := strings.TrimSpace(location)
	// First normalize raw UTF-8 / percent-encoded IDN in location if absolute.
	if strings.HasPrefix(loc, "http://") || strings.HasPrefix(loc, "https://") {
		u, err := ssrf.NormalizeIDNURL(loc)
		if err != nil {
			return "", err
		}
		return u.String(), nil
	}
	base, err := ssrf.NormalizeIDNURL(baseStr)
	if err != nil {
		return "", err
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return "", err
	}
	resolved := base.ResolveReference(ref).String()
	normed, err := ssrf.NormalizeIDNURL(resolved)
	if err != nil {
		return "", err
	}
	return normed.String(), nil
}

func decompressBody(body io.Reader, encoding string, maxBytes int64) ([]byte, error) {
	enc := strings.ToLower(strings.TrimSpace(encoding))
	var r io.Reader = body
	switch enc {
	case "", "identity":
	case "gzip":
		gr, err := gzip.NewReader(body)
		if err != nil {
			return nil, err
		}
		defer gr.Close()
		r = gr
	case "br":
		r = brotli.NewReader(body)
	case "deflate":
		fr := flate.NewReader(body)
		defer fr.Close()
		r = fr
	}
	// Streamed LimitReader prevents decompression zip-bombs from exhausting memory.
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrTooLarge
	}
	return data, nil
}

func isRedirectStatus(code int) bool {
	return code == http.StatusMovedPermanently || code == http.StatusFound ||
		code == http.StatusSeeOther || code == http.StatusTemporaryRedirect ||
		code == http.StatusPermanentRedirect
}

func isAllowedContentType(ct string) bool {
	ct = strings.ToLower(ct)
	if ct == "" {
		return true
	}
	for _, token := range []string{"text", "xml", "json", "rss", "atom", "html", "xhtml", "calendar", "javascript"} {
		if strings.Contains(ct, token) {
			return true
		}
	}
	return false
}

func isRetryable(err error, status int) bool {
	if status == http.StatusTooManyRequests || status >= 500 {
		return true
	}
	if status >= 400 {
		return false
	}
	if errors.Is(err, ssrf.ErrSSRFBlocked) || errors.Is(err, ErrTooLarge) ||
		errors.Is(err, ErrBadContentType) || errors.Is(err, ErrTooManyRedir) ||
		errors.Is(err, ErrOzonAntibot) || errors.Is(err, ErrIDNRedirect) {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return false
	}
	var certErr x509.UnknownAuthorityError
	if errors.As(err, &certErr) {
		return false
	}
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return false
	}
	return true
}

func shouldFallbackH1(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "eof") ||
		strings.Contains(msg, "protocol_error") ||
		strings.Contains(msg, "goaway") ||
		strings.Contains(msg, "http2:") ||
		strings.Contains(msg, "tls handshake timeout") ||
		strings.Contains(msg, "connection reset")
}

// ClassifyErrorClass maps transport/HTTP/WAF/TLS errors to the canonical 14-class R03 taxonomy.
func ClassifyErrorClass(err error, status int, wafVendor, contentQuality, host string) (errorKind, errorClass string) {
	if contentQuality == "waf_captcha_gate" {
		return "waf_captcha_gate", "waf_captcha_gate"
	}
	if contentQuality == "soft_block_js_challenge" {
		return "soft_block_js_challenge", wafErrorClassOr(wafVendor, "soft_block_spa_shell")
	}
	if contentQuality == "soft_block_spa_shell" {
		return "soft_block_spa_shell", "soft_block_spa_shell"
	}
	if errors.Is(err, ErrOzonAntibot) {
		return "waf_ozon_antibot", "waf_ozon_antibot"
	}
	if errors.Is(err, ssrf.ErrSSRFBlocked) {
		return "ssrf_blocked", "ssrf_blocked"
	}
	if errors.Is(err, ErrIDNRedirect) {
		return "idn_redirect_error", "idn_redirect_error"
	}
	if errors.Is(err, ErrBadContentType) {
		if strings.Contains(strings.ToLower(err.Error()), "pdf") {
			return "unsupported_pdf", "unsupported_content_type"
		}
		return "bad_content_type", "unsupported_content_type"
	}
	if errors.Is(err, ErrTooLarge) {
		return "too_large", "too_large"
	}
	if errors.Is(err, ErrTooManyRedir) {
		return "too_many_redirects", wafErrorClassOr(wafVendor, "http_4xx")
	}
	if status == http.StatusTooManyRequests {
		return "rate_429", "rate_limit_429"
	}
	if status == http.StatusForbidden {
		return "waf_403", wafErrorClassOr(wafVendor, "http_4xx")
	}
	if status >= 500 {
		return fmt.Sprintf("http_%d", status), "http_5xx"
	}
	if status >= 400 {
		return fmt.Sprintf("http_%d", status), "http_4xx"
	}
	if err == nil {
		return "", "ok"
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns_error", "dns_error"
	}
	var unknownAuth x509.UnknownAuthorityError
	if errors.As(err, &unknownAuth) {
		if unknownAuth.Cert != nil && strings.Contains(strings.ToLower(unknownAuth.Cert.Issuer.CommonName), "russian trusted") {
			return "tls_error", "tls_ru_ca"
		}
		if unknownAuth.Cert != nil && unknownAuth.Cert.Issuer.CommonName == unknownAuth.Cert.Subject.CommonName {
			return "tls_error", "tls_untrusted_selfsigned"
		}
		return "tls_error", "tls_missing_intermediate"
	}
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return "tls_error", "tls_untrusted_selfsigned"
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "tls") || strings.Contains(msg, "x509") || strings.Contains(msg, "certificate") {
		if strings.Contains(msg, "handshake timeout") && isRUHost(host) {
			return "timeout", "geo_block_suspected"
		}
		return "tls_error", "tls_handshake_failure"
	}
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(msg, "timeout") {
		if isRUHost(host) {
			return "timeout", "geo_block_suspected"
		}
		return "timeout", "timeout"
	}
	if strings.Contains(msg, "eof") || strings.Contains(msg, "reset") || strings.Contains(msg, "refused") || strings.Contains(msg, "closed") {
		if isRUHost(host) {
			return "conn_reset", "geo_block_suspected"
		}
		return "conn_reset", "conn_reset"
	}
	return "network_or_parse_error", "network_or_parse_error"
}

func wafErrorClassOr(vendor, fallback string) string {
	switch vendor {
	case "DDoS-Guard":
		return "waf_ddos_guard"
	case "Qrator":
		return "waf_qrator"
	case "Cloudflare":
		return "waf_cloudflare"
	case "Ozon-Antibot":
		return "waf_ozon_antibot"
	default:
		return fallback
	}
}

func isRUHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return strings.HasSuffix(h, ".ru") || strings.HasSuffix(h, ".su") ||
		strings.HasSuffix(h, ".moscow") || strings.HasSuffix(h, ".xn--p1ai") ||
		strings.HasSuffix(h, ".xn--p1acf")
}

func parseRetryAfter(h string) time.Duration {
	if h == "" {
		return 0
	}
	if sec, err := strconv.Atoi(strings.TrimSpace(h)); err == nil && sec > 0 {
		return time.Duration(sec) * time.Second
	}
	return 0
}

func sleepWithCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// UnwrapShortener follows up to 5 SSRF-safe redirects on a known shortener host,
// handling raw UTF-8 Location headers (hackrus.ru) and VK away.vk.ru interstitials.
func (f *Fetcher) UnwrapShortener(ctx context.Context, rawURL string) (finalURL string, hops int, hadErid bool) {
	canonicalStart, erid0 := parse.CanonicalURLWithMeta(rawURL)
	hadErid = erid0
	u, err := f.checkURL(rawURL)
	if err != nil {
		return canonicalStart, 0, hadErid
	}
	if !parse.IsShortenerHost(u.Hostname()) {
		return canonicalStart, 0, hadErid
	}

	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Transport: f.h2Transport,
		Jar:       jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	cur := u.String()
	for hop := 0; hop < 5; hop++ {
		parsedCur, err := f.checkURL(cur)
		if err != nil {
			return canonicalStart, hop, hadErid
		}
		reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, parsedCur.String(), nil)
		if err != nil {
			cancel()
			return canonicalStart, hop, hadErid
		}
		req.Header.Set("User-Agent", BrowserUA)
		req.Header.Set("Accept-Language", "ru-RU,ru;q=0.9")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			return parse.CanonicalURL(cur), hop, hadErid
		}

		if isRedirectStatus(resp.StatusCode) {
			loc := resp.Header.Get("Location")
			io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			cancel()
			if loc == "" {
				break
			}
			next, err := resolveAndNormalizeRedirect(cur, loc)
			if err != nil {
				break
			}
			if _, erid := parse.CanonicalURLWithMeta(next); erid {
				hadErid = true
			}
			cur = next
			hops++
			continue
		}

		// Handle VK away.vk.ru/away.php interstitial HTML (R05 Module 3).
		host := strings.ToLower(parsedCur.Hostname())
		if resp.StatusCode == http.StatusOK && (host == "away.vk.ru" || (host == "vk.com" && strings.HasPrefix(parsedCur.Path, "/away.php"))) {
			bodyBytes, _ := decompressBody(resp.Body, resp.Header.Get("Content-Encoding"), 64*1024)
			resp.Body.Close()
			cancel()
			if target := parse.ExtractAwayVKURL(bodyBytes); target != "" {
				if _, err := f.checkURL(target); err == nil {
					clean, erid := parse.CanonicalURLWithMeta(target)
					return clean, hops + 1, hadErid || erid
				}
			}
			break
		}

		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		cancel()
		break
	}

	clean, erid := parse.CanonicalURLWithMeta(cur)
	return clean, hops, hadErid || erid
}

// FetchAndParseICS downloads an SSRF-validated .ics file (<= 64 KB) and parses RFC 5545 metadata.
func (f *Fetcher) FetchAndParseICS(ctx context.Context, icsURL string) *schema.ICSMetadata {
	out := f.fetchRaw(ctx, schema.Job{Kind: "ics", URL: icsURL}, 64*1024)
	if out.Err != nil || len(out.Body) == 0 {
		return nil
	}
	return parse.ParseICS(out.Body, icsURL)
}

var _ = bytes.NewReader // keep bytes import available if needed
