package fetch

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/schema"
	"github.com/andybalholm/brotli"
)

func TestTransportGzipBrotliZipBombAnd304(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gzip":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("ETag", `"v1"`)
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte(`<html><body><a href="/itevents/ai-hack-2027/">AI Хакатон 2027</a></body></html>`))
			_ = gz.Close()
		case "/br":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "br")
			bw := brotli.NewWriter(w)
			_, _ = bw.Write([]byte(`<html><body><a href="/itevents/br-hack-2027/">Brotli Хакатон 2027</a></body></html>`))
			_ = bw.Close()
		case "/etag":
			if r.Header.Get("If-None-Match") == `"abc123"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>Modified</body></html>`))
		case "/zipbomb":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_, _ = gz.Write(bytes.Repeat([]byte("A"), 200*1024))
			_ = gz.Close()
		case "/pdf":
			w.Header().Set("Content-Type", "application/pdf")
			_, _ = w.Write([]byte("%PDF-1.7"))
		}
	}))
	defer srv.Close()

	f, err := New(Options{
		DefaultPerHost:    4,
		DefaultRPS:        50,
		DefaultTimeout:    5 * time.Second,
		Retries:           0,
		MaxBytes:          64 * 1024, // 64 KB cap for zip-bomb test
		Profile:           "browser",
		AllowLocalForTest: true,
	})
	if err != nil {
		t.Fatalf("New fetcher: %v", err)
	}
	defer f.CloseIdleConnections()

	rep := f.RunBatch(context.Background(), []schema.Job{
		{ID: "1", Kind: "hacklist", URL: srv.URL + "/gzip"},
		{ID: "2", Kind: "hacklist", URL: srv.URL + "/br"},
		{ID: "3", Kind: "hacklist", URL: srv.URL + "/etag", ETag: `"abc123"`},
		{ID: "4", Kind: "detail", URL: srv.URL + "/zipbomb"},
		{ID: "5", Kind: "detail", URL: srv.URL + "/pdf"},
	}, 4)

	if rep.Results[0].Count != 1 || rep.Results[0].ETag != `"v1"` {
		t.Fatalf("gzip failed: %+v", rep.Results[0])
	}
	if rep.Results[1].Count != 1 {
		t.Fatalf("brotli failed: %+v", rep.Results[1])
	}
	if !rep.Results[2].NotModified || rep.Results[2].StatusCode != 304 || rep.Meta.NotModifiedCount != 1 {
		t.Fatalf("304 Not Modified failed: %+v", rep.Results[2])
	}
	if rep.Results[3].ErrorKind != "too_large" {
		t.Fatalf("zip-bomb protection failed, got error_kind=%q err=%q", rep.Results[3].ErrorKind, rep.Results[3].Error)
	}
	if rep.Results[4].ErrorKind != "unsupported_pdf" || rep.Results[4].ErrorClass != "unsupported_content_type" {
		t.Fatalf("PDF classification failed: %+v", rep.Results[4])
	}
}

func TestRefererStripCookieRedirectOzonLoopAnd429Pause(t *testing.T) {
	var hits429 int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/spbstu-start":
			http.Redirect(w, r, "/spbstu-target", http.StatusMovedPermanently)
		case "/spbstu-target":
			// R03 finding: spbstu.ru rejects requests with Referer header on redirect.
			if r.Header.Get("Referer") != "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><main><h1>СПбПУ Хакатон 2027</h1><p>Регистрация открыта до 20 января 2027, призовой фонд 500 000 ₽. Команды студентов приглашаются.</p></main></body></html>`))
		case "/cookie-gate":
			if _, err := r.Cookie("session_ok"); err != nil {
				http.SetCookie(w, &http.Cookie{Name: "session_ok", Value: "1", Path: "/"})
				http.Redirect(w, r, "/cookie-gate", http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><main><h1>Cookie OK</h1><p>Регистрация на хакатон открыта для всех команд студентов, призовой фонд 1 млн рублей.</p></main></body></html>`))
		case "/ozon-loop":
			w.Header().Add("Set-Cookie", "abt_data=xyz; Path=/")
			http.Redirect(w, r, "/ozon-loop?__rr=1", http.StatusTemporaryRedirect)
		case "/rate-limited":
			if atomic.AddInt32(&hits429, 1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><main><h1>Recovered after 429</h1><p>Хакатон с призовым фондом 300 000 ₽, регистрация открыта для студентов вузов.</p></main></body></html>`))
		case "/kaggle-prefetch":
			http.SetCookie(w, &http.Cookie{Name: "XSRF-TOKEN", Value: "secret-xsrf-42", Path: "/"})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>Kaggle</body></html>`))
		case "/kaggle-rpc":
			if r.Method != http.MethodPost || r.Header.Get("X-Xsrf-Token") != "secret-xsrf-42" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"competitions":[{"competitionName":"test-comp","title":"Test Kaggle ML","deadline":"2027-01-15T00:00:00Z","totalTeams":120,"totalJoinedUsers":500,"reward":{"id":"USD","quantity":50000}}]}`))
		}
	}))
	defer srv.Close()

	f, err := New(Options{
		DefaultPerHost:    4,
		DefaultRPS:        50,
		DefaultTimeout:    5 * time.Second,
		Retries:           1,
		Profile:           "browser",
		AllowLocalForTest: true,
	})
	if err != nil {
		t.Fatalf("New fetcher: %v", err)
	}
	defer f.CloseIdleConnections()

	rep := f.RunBatch(context.Background(), []schema.Job{
		{ID: "spbstu", Stage: "detail", Kind: "detail", URL: srv.URL + "/spbstu-start"},
		{ID: "cookie", Stage: "detail", Kind: "detail", URL: srv.URL + "/cookie-gate"},
		{ID: "ozon", Stage: "detail", Kind: "detail", URL: srv.URL + "/ozon-loop"},
		{ID: "429", Stage: "detail", Kind: "detail", URL: srv.URL + "/rate-limited"},
		{
			ID:          "kaggle",
			Kind:        "kaggle_rpc",
			URL:         srv.URL + "/kaggle-rpc",
			Method:      "POST",
			Body:        `{"selector":{"listOption":"LIST_OPTION_ACTIVE"}}`,
			PreFetchURL: srv.URL + "/kaggle-prefetch",
		},
	}, 4)

	if rep.Results[0].Error != "" || rep.Results[0].Detail == nil || rep.Results[0].Detail.Title != "СПбПУ Хакатон 2027" {
		t.Fatalf("spbstu Referer-strip failed: %+v", rep.Results[0])
	}
	if rep.Results[1].Error != "" || rep.Results[1].Detail == nil || rep.Results[1].Detail.Title != "Cookie OK" {
		t.Fatalf("ephemeral cookie jar redirect failed: %+v", rep.Results[1])
	}
	if rep.Results[2].ErrorClass != "waf_ozon_antibot" || rep.Results[2].WAFVendor != "Ozon-Antibot" {
		t.Fatalf("Ozon antibot ?__rr= loop detection failed: %+v", rep.Results[2])
	}
	if rep.Results[3].Error != "" || rep.Results[3].Attempts != 2 {
		t.Fatalf("429 Retry-After recovery failed: %+v", rep.Results[3])
	}
	if rep.Results[4].Error != "" || rep.Results[4].Count != 1 || *rep.Results[4].Entries[0].CompetitionMetrics.ActiveTeams != 120 {
		t.Fatalf("Kaggle 2-step XSRF RPC failed: %+v", rep.Results[4])
	}
}

func TestSoftBlockAndCaptchaClassificationNeverBypasses(t *testing.T) {
	if got := ClassifyContentQuality("text/html", []byte(`<html><title>403 Forbidden</title><body>Access Denied</body></html>`), 0); got != "soft_block_js_challenge" {
		t.Fatalf("expected soft_block_js_challenge for 200-OK 403 Forbidden, got %q", got)
	}
	if got := ClassifyContentQuality("text/html", []byte(`<html><body><div class="smartcaptcha">Подтвердите, что вы не робот</div></body></html>`), 0); got != "waf_captcha_gate" {
		t.Fatalf("expected waf_captcha_gate for SmartCaptcha, got %q", got)
	}
	if got := ClassifyContentQuality("text/html", []byte(`<html><body><div id="root"></div><script src="/bundle.js"></script></body></html>`), 0); got != "soft_block_spa_shell" {
		t.Fatalf("expected soft_block_spa_shell for empty React shell, got %q", got)
	}
	// If __NEXT_DATA__ is present, it is NOT an unparseable SPA shell.
	if got := ClassifyContentQuality("text/html", []byte(`<html><body><div id="__next"></div><script id="__NEXT_DATA__">{"props":{}}</script></body></html>`), 0); got != "ok" {
		t.Fatalf("expected ok when __NEXT_DATA__ is embedded, got %q", got)
	}
	// Verify raw UTF-8 Location redirect normalization (hackrus.ru -> www.хакатоны.рус)
	normed, err := resolveAndNormalizeRedirect("https://hackrus.ru/1405", "https://www.хакатоны.рус/tpost/datsescape")
	if err != nil || !strings.HasPrefix(normed, "https://www.xn--80aa3anexr8c.xn--p1acf/tpost/datsescape") {
		t.Fatalf("resolveAndNormalizeRedirect IDN failed: got %q err=%v", normed, err)
	}
}

func TestSSRFBlocksRedirectToLoopback(t *testing.T) {
	// Strict SSRF fetcher (AllowLocalForTest: false) must reject loopback immediately.
	f, err := New(Options{
		DefaultTimeout:    2 * time.Second,
		Retries:           0,
		AllowLocalForTest: false,
	})
	if err != nil {
		t.Fatalf("New fetcher: %v", err)
	}
	res := f.ExecuteJob(context.Background(), schema.Job{ID: "ssrf", Kind: "detail", URL: "http://127.0.0.1/secret"})
	if res.ErrorKind != "ssrf_blocked" || res.ErrorClass != "ssrf_blocked" {
		t.Fatalf("expected ssrf_blocked, got %+v", res)
	}
}
