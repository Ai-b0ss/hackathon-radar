package fetch

import (
	"context"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/parse"
	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/schema"
)

// RunBatch executes a batch of Jobs concurrently using a bounded worker pool
// while preserving strict 1:1 result ordering.
func (f *Fetcher) RunBatch(ctx context.Context, jobs []schema.Job, workers int) schema.FetchReport {
	start := time.Now()
	if workers < 1 {
		workers = 16
	}
	if workers > len(jobs) && len(jobs) > 0 {
		workers = len(jobs)
	}

	results := make([]schema.FetchResult, len(jobs))
	ch := make(chan int, len(jobs))
	for i := range jobs {
		ch <- i
	}
	close(ch)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range ch {
				results[idx] = f.ExecuteJob(ctx, jobs[idx])
			}
		}()
	}
	wg.Wait()

	rep := schema.FetchReport{
		SchemaVersion: 1,
		Results:       results,
	}
	rep.Meta.Fetcher = "go"
	rep.Meta.GoVersion = runtime.Version()
	rep.Meta.Workers = workers
	rep.Meta.Profile = f.opts.Profile
	rep.Meta.RUCABundleLoaded = f.CertMeta.RUCABundleLoaded
	rep.Meta.AIAPoolLoaded = f.CertMeta.AIAPoolLoaded
	rep.Meta.WallMS = time.Since(start).Milliseconds()
	rep.Meta.TotalJobs = len(jobs)

	var totalLat int64
	for _, r := range results {
		totalLat += r.LatencyMS
		rep.Meta.TotalBytes += r.Bytes
		rep.Meta.TotalItems += r.Count
		if strings.HasPrefix(r.HTTPProto, "HTTP/2") {
			rep.Meta.HTTP2Count++
		} else if strings.HasPrefix(r.HTTPProto, "HTTP/1") {
			rep.Meta.HTTP1Count++
		}
		if r.TierUsed == "tier15_h1_retry" && r.Error == "" {
			rep.Meta.H1FallbackCount++
		}
		if r.NotModified {
			rep.Meta.NotModifiedCount++
			rep.Meta.OKCount++
		} else if r.Error == "" {
			rep.Meta.OKCount++
		} else {
			rep.Meta.ErrorCount++
		}
	}
	if len(results) > 0 {
		rep.Meta.AvgLatencyMS = float64(totalLat) / float64(len(results))
	}
	return rep
}

// ExecuteJob fetches, quality-checks, parses, and optionally enriches a single Job.
func (f *Fetcher) ExecuteJob(ctx context.Context, job schema.Job) schema.FetchResult {
	start := time.Now()
	res := schema.FetchResult{
		ID:      job.ID,
		Stage:   job.Stage,
		Kind:    job.Kind,
		URL:     job.URL,
		Entries: []schema.Entry{},
	}

	rawOut := f.fetchRaw(ctx, job, f.opts.MaxBytes)
	res.FinalURL = rawOut.FinalURL
	res.StatusCode = rawOut.StatusCode
	res.HTTPProto = rawOut.HTTPProto
	res.ContentType = rawOut.ContentType
	res.Encoding = rawOut.Encoding
	res.ETag = rawOut.ETag
	res.LastModified = rawOut.LastModified
	res.NotModified = rawOut.NotModified
	res.WAFVendor = rawOut.WAFVendor
	res.TLSIssuer = rawOut.TLSIssuer
	res.TierUsed = rawOut.TierUsed
	res.Bytes = len(rawOut.Body)
	res.Attempts = rawOut.Attempts

	host := ""
	if u, err := url.Parse(job.URL); err == nil {
		host = u.Hostname()
	}

	if rawOut.NotModified {
		res.ContentQuality = "ok"
		res.ErrorClass = "ok"
		res.LatencyMS = time.Since(start).Milliseconds()
		return res
	}

	if rawOut.Err != nil {
		res.ErrorKind, res.ErrorClass = ClassifyErrorClass(rawOut.Err, rawOut.StatusCode, rawOut.WAFVendor, "", host)
		res.Error = parse.Truncate(rawOut.Err.Error(), 240)
		res.LatencyMS = time.Since(start).Milliseconds()
		return res
	}

	// Stage "raw": return body directly without HTML/RSS parsing (for bridge callers).
	if job.Stage == "raw" || job.Kind == "raw" {
		res.ContentQuality = ClassifyContentQuality(rawOut.ContentType, rawOut.Body, 0)
		res.RawBody = string(rawOut.Body)
		res.ErrorKind, res.ErrorClass = ClassifyErrorClass(nil, rawOut.StatusCode, rawOut.WAFVendor, res.ContentQuality, host)
		res.LatencyMS = time.Since(start).Milliseconds()
		return res
	}

	entries, det, jldCount, parseErr := parse.Route(job, rawOut.FinalURL, rawOut.ContentType, rawOut.Body)
	res.JSONLDCount = jldCount

	// Follow single <meta http-equiv="refresh"> hop if detail page is a redirect stub (e.g., rosatom.ru, R03 §5.1).
	if det != nil && det.MetaRefreshURL != "" && len(det.FullText) < 120 {
		refreshJob := job
		refreshJob.URL = det.MetaRefreshURL
		refreshOut := f.fetchRaw(ctx, refreshJob, f.opts.MaxBytes)
		if refreshOut.Err == nil && len(refreshOut.Body) > 0 {
			if det2, jld2, err2 := parse.ParseDetail(refreshOut.FinalURL, refreshOut.Body, refreshOut.ContentType); err2 == nil {
				det = det2
				res.JSONLDCount = jld2
				res.FinalURL = refreshOut.FinalURL
				res.Bytes = len(refreshOut.Body)
				rawOut.Body = refreshOut.Body
				rawOut.ContentType = refreshOut.ContentType
			}
		}
	}

	res.ContentQuality = ClassifyContentQuality(rawOut.ContentType, rawOut.Body, res.JSONLDCount)

	if parseErr != nil {
		if res.ContentQuality != "ok" {
			res.ErrorKind, res.ErrorClass = ClassifyErrorClass(nil, rawOut.StatusCode, rawOut.WAFVendor, res.ContentQuality, host)
		} else {
			res.ErrorKind = "parse_error"
			res.ErrorClass = "parse_error"
		}
		res.Error = parse.Truncate(parseErr.Error(), 240)
		res.LatencyMS = time.Since(start).Milliseconds()
		return res
	}

	// Optional bounded enrichment for Codenrock /stats (non-remote only, R02 §3.1) and Telegram .ics (R05 Module 2).
	if job.Kind == "codenrock_api" && len(entries) > 0 {
		f.enrichCodenrockStats(ctx, entries, 15)
	}
	// Honor MaxPages pagination for Telegram channels via ?before=<min_msg_id>.
	if job.Kind == "telegram" && job.MaxPages > 1 {
		var extraBytes int
		entries, extraBytes = f.paginateTelegram(ctx, job, rawOut.Body, entries)
		res.Bytes += extraBytes
	}
	if job.Kind == "telegram" && job.ParseICS && len(entries) > 0 {
		f.enrichTelegramICS(ctx, entries, 10)
	}

	res.Detail = det
	if entries != nil {
		res.Entries = entries
		res.Count = len(entries)
	}
	res.ErrorKind, res.ErrorClass = ClassifyErrorClass(nil, rawOut.StatusCode, rawOut.WAFVendor, res.ContentQuality, host)
	res.LatencyMS = time.Since(start).Milliseconds()
	return res
}

func (f *Fetcher) enrichCodenrockStats(ctx context.Context, entries []schema.Entry, maxStatsCalls int) {
	fetched := 0
	for i := range entries {
		if fetched >= maxStatsCalls {
			break
		}
		if entries[i].StatsURL == "" || entries[i].ContestType == "remote" {
			continue
		}
		out := f.fetchRaw(ctx, schema.Job{Kind: "json", URL: entries[i].StatsURL}, 64*1024)
		fetched++
		if out.Err == nil && len(out.Body) > 0 {
			entries[i].CompetitionMetrics = parse.ParseCodenrockStats(out.Body, entries[i].ContestType)
		}
	}
}

func (f *Fetcher) enrichTelegramICS(ctx context.Context, entries []schema.Entry, maxICSCalls int) {
	fetched := 0
	for i := range entries {
		if fetched >= maxICSCalls {
			break
		}
		if entries[i].ICSMetadata == nil || entries[i].ICSMetadata.SourceURL == "" {
			continue
		}
		meta := f.FetchAndParseICS(ctx, entries[i].ICSMetadata.SourceURL)
		fetched++
		if meta != nil {
			entries[i].ICSMetadata = meta
			if meta.DTStart != "" && entries[i].Deadline == nil {
				d := meta.DTStart
				entries[i].Deadline = &d
			}
			if meta.EventURL != "" {
				entries[i].RegistrationURLs = parse.DedupeStrings(
					append([]string{meta.EventURL}, entries[i].RegistrationURLs...), 3,
				)
			}
		}
	}
}

func (f *Fetcher) paginateTelegram(ctx context.Context, job schema.Job, firstBody []byte, entries []schema.Entry) ([]schema.Entry, int) {
	maxPages := job.MaxPages
	if maxPages > 5 {
		maxPages = 5
	}
	baseURL, err := url.Parse(job.URL)
	if err != nil || baseURL.Query().Get("before") != "" {
		return entries, 0
	}
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		seen[e.URL] = true
	}
	curBody := firstBody
	var prevMinID int64
	extraBytes := 0

	for page := 2; page <= maxPages; page++ {
		minID := parse.ExtractTelegramMinMsgID(curBody)
		if minID <= 1 || (prevMinID > 0 && minID >= prevMinID) {
			break
		}
		prevMinID = minID

		nextU := *baseURL
		q := nextU.Query()
		q.Set("before", strconv.FormatInt(minID, 10))
		nextU.RawQuery = q.Encode()

		pageJob := job
		pageJob.URL = nextU.String()
		pageJob.MaxPages = 1
		nextOut := f.fetchRaw(ctx, pageJob, f.opts.MaxBytes)
		if nextOut.Err != nil || len(nextOut.Body) == 0 {
			break
		}
		extraBytes += len(nextOut.Body)
		more, _, _, err2 := parse.Route(pageJob, nextOut.FinalURL, nextOut.ContentType, nextOut.Body)
		if err2 != nil {
			break
		}
		for _, e := range more {
			if !seen[e.URL] {
				seen[e.URL] = true
				entries = append(entries, e)
			}
		}
		curBody = nextOut.Body
	}
	return entries, extraBytes
}
