// Package schema defines the shared JSON IPC contracts between the Go
// concurrent fetcher and the Python Hackathon Radar pipeline.
package schema

// BatchRequest is the stdin JSON payload passed from Python (go_bridge.py) to radar-fetcher.
type BatchRequest struct {
	SchemaVersion    int                   `json:"schema_version"`
	Workers          int                   `json:"workers"`
	DefaultTimeoutMS int                   `json:"default_timeout_ms"`
	MaxBytes         int64                 `json:"max_bytes"`
	Profile          string                `json:"profile"` // "browser" | "bot"
	RunnerProfile    string                `json:"runner_profile,omitempty"`
	AllowTunFakeIP   bool                  `json:"allow_tun_fakeip,omitempty"`
	HostPolicies     map[string]HostPolicy `json:"host_policies,omitempty"`
	Jobs             []Job                 `json:"jobs"`
}

// HostPolicy overrides concurrency, pacing, and timeout for a specific host.
type HostPolicy struct {
	MaxConcurrent int     `json:"max_concurrent,omitempty"`
	RPS           float64 `json:"rps,omitempty"`
	TimeoutMS     int     `json:"timeout_ms,omitempty"`
	MinDelayMS    int     `json:"min_delay_ms,omitempty"`
}

// Job describes a single fetch-and-parse unit of work.
type Job struct {
	ID           string            `json:"id"`
	Stage        string            `json:"stage,omitempty"` // "discover" | "detail" | "reg_check" | "raw"
	Kind         string            `json:"kind"`
	URL          string            `json:"url"`
	Method       string            `json:"method,omitempty"` // "GET" (default) | "POST"
	Body         string            `json:"body,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	ETag         string            `json:"etag,omitempty"`
	LastModified string            `json:"last_modified,omitempty"`
	// Optional hints for specialized sources (e.g., Kaggle XSRF pre-fetch URL, Telegram flags).
	PreFetchURL   string `json:"prefetch_url,omitempty"`
	ParseICS      bool   `json:"parse_ics,omitempty"`
	DigestExplode bool   `json:"digest_explode,omitempty"`
	StrictAd      bool   `json:"strict_ad_filter,omitempty"`
	StrictRecap   bool   `json:"strict_recap_filter,omitempty"`
	AllowBotReg   bool   `json:"allow_bot_reg,omitempty"`
	TagSchoolOnly bool   `json:"tag_school_only,omitempty"`
	MaxPages      int    `json:"max_pages,omitempty"`
	ChannelHandle string `json:"channel_handle,omitempty"`
	TodayISO      string `json:"today_iso,omitempty"`
}

// CompetitionMetrics holds live participant/team telemetry from R02 structured APIs.
// Fields remain nil when unavailable (never coerced to 0 for external/remote contests).
type CompetitionMetrics struct {
	RegisteredUsers   *int     `json:"registered_users,omitempty"`
	ActiveTeams       *int     `json:"active_teams,omitempty"`
	ActiveCompetitors *int     `json:"active_competitors,omitempty"`
	SubmissionsCount  *int     `json:"submissions_count,omitempty"`
	PrestigeWeight    *float64 `json:"prestige_weight,omitempty"`
	HypeReactions     *int     `json:"hype_reactions,omitempty"`
	CountScope        string   `json:"count_scope"` // "exact_teams" | "exact_users" | "joined_only" | "unavailable"
}

// ForwardProvenance tracks forwarded post origin for deduplication graphs (R05/R08).
type ForwardProvenance struct {
	IsForwarded bool   `json:"is_forwarded"`
	OriginName  string `json:"origin_name,omitempty"`
	OriginURL   string `json:"origin_url,omitempty"`
	OriginChan  string `json:"origin_channel,omitempty"`
}

// ICSMetadata holds structured calendar fields parsed from RFC 5545 .ics links (R05).
type ICSMetadata struct {
	SourceURL string `json:"source_url"`
	Summary   string `json:"summary,omitempty"`
	DTStart   string `json:"dtstart,omitempty"`
	DTEnd     string `json:"dtend,omitempty"`
	EventURL  string `json:"event_url,omitempty"`
}

// ExtractedLink represents a scored outbound link extracted from a post or page.
type ExtractedLink struct {
	RawURL       string  `json:"raw_url"`
	FinalURL     string  `json:"final_url"`
	Source       string  `json:"source"` // "text_a" | "inline_button" | "link_preview" | "plain_text" | "ics_url" | "vk_attachment"
	AnchorText   string  `json:"anchor_text,omitempty"`
	Kind         string  `json:"kind"` // "direct_reg" | "shortener_resolved" | "shortener_unresolved" | "tg_bot" | "calendar_ics" | "tg_internal" | "social_media"
	Score        float64 `json:"score"`
	RedirectHops int     `json:"redirect_hops,omitempty"`
	HadEridParam bool    `json:"had_erid_param,omitempty"`
}

// Entry is a normalized candidate event produced by any discovery parser.
type Entry struct {
	URL                string              `json:"url"`
	Title              string              `json:"title"`
	Context            string              `json:"context"`
	Published          *string             `json:"published"`
	Deadline           *string             `json:"deadline,omitempty"`
	StartDate          *string             `json:"start_date,omitempty"`
	EndDate            *string             `json:"end_date,omitempty"`
	Format             string              `json:"format,omitempty"`
	Location           string              `json:"location,omitempty"`
	Organizer          string              `json:"organizer,omitempty"`
	PrizeRaw           string              `json:"prize_raw,omitempty"`
	TeamSizeMin        *int                `json:"team_size_min,omitempty"`
	TeamSizeMax        *int                `json:"team_size_max,omitempty"`
	Tags               []string            `json:"tags,omitempty"`
	Views              *int64              `json:"views,omitempty"`
	ViewsRaw           string              `json:"views_raw,omitempty"`
	ViewsPrecision     string              `json:"views_precision,omitempty"` // "exact" | "rounded_display" | "missing"
	CanonicalChannel   string              `json:"canonical_channel,omitempty"`
	ParentPostURL      string              `json:"parent_post_url,omitempty"`
	IsDigestChild      bool                `json:"is_digest_child,omitempty"`
	AudienceTag        string              `json:"audience_tag,omitempty"` // "student_adult" | "school_only" | "unknown"
	Forward            *ForwardProvenance  `json:"forward,omitempty"`
	ICSMetadata        *ICSMetadata        `json:"ics_metadata,omitempty"`
	OutboundLinks      []string            `json:"outbound_links,omitempty"`
	RegistrationURLs   []string            `json:"registration_urls,omitempty"`
	RegistrationBots   []string            `json:"registration_bots,omitempty"`
	CompetitionMetrics *CompetitionMetrics `json:"competition_metrics,omitempty"`
	SourceSlug         string              `json:"source_slug,omitempty"`
	ContestType        string              `json:"contest_type,omitempty"`
	StatsURL           string              `json:"stats_url,omitempty"`
	FilterDecision     string              `json:"filter_decision,omitempty"`
}

// DetailPayload carries structured extraction from Stage 2 detail or reg_check fetches.
type DetailPayload struct {
	Title             string           `json:"title"`
	MetaDescription   string           `json:"meta_description,omitempty"`
	EvidenceBlocks    []string         `json:"evidence_blocks,omitempty"`
	FullText          string           `json:"full_text,omitempty"`
	RegistrationLinks []string         `json:"registration_links,omitempty"`
	JSONLDEvents      []map[string]any `json:"json_ld_events,omitempty"`
	EmbeddedStateKeys []string         `json:"embedded_state_keys,omitempty"`
	MetaRefreshURL    string           `json:"meta_refresh_url,omitempty"`
}

// FetchResult is the 1:1 result returned for every input Job.
type FetchResult struct {
	ID             string         `json:"id"`
	Stage          string         `json:"stage,omitempty"`
	Kind           string         `json:"kind"`
	URL            string         `json:"url"`
	FinalURL       string         `json:"final_url,omitempty"`
	StatusCode     int            `json:"status_code"`
	HTTPProto      string         `json:"http_proto,omitempty"`
	ContentType    string         `json:"content_type,omitempty"`
	Encoding       string         `json:"content_encoding,omitempty"`
	ETag           string         `json:"etag,omitempty"`
	LastModified   string         `json:"last_modified,omitempty"`
	NotModified    bool           `json:"not_modified,omitempty"`
	ContentQuality string         `json:"content_quality,omitempty"` // "ok" | "soft_block_js_challenge" | "soft_block_spa_shell" | "waf_captcha_gate" | "empty"
	WAFVendor      string         `json:"waf_vendor,omitempty"`
	TLSIssuer      string         `json:"tls_issuer,omitempty"`
	TierUsed       string         `json:"tier_used,omitempty"` // "tier1_direct_go" | "tier15_h1_retry"
	Bytes          int            `json:"bytes"`
	LatencyMS      int64          `json:"latency_ms"`
	Attempts       int            `json:"attempts"`
	Count          int            `json:"count"`
	Entries        []Entry        `json:"entries"`
	Detail         *DetailPayload `json:"detail,omitempty"`
	RawBody        string         `json:"raw_body,omitempty"` // Only populated when stage=="raw"
	JSONLDCount    int            `json:"json_ld_count,omitempty"`
	ErrorKind      string         `json:"error_kind,omitempty"`
	ErrorClass     string         `json:"error_class,omitempty"` // Canonical R03 14-class taxonomy
	Error          string         `json:"error,omitempty"`
}

// ReportMeta summarizes batch-level transport and parser telemetry.
type ReportMeta struct {
	Fetcher          string  `json:"fetcher"`
	GoVersion        string  `json:"go_version"`
	Workers          int     `json:"workers"`
	Profile          string  `json:"profile"`
	RUCABundleLoaded bool    `json:"ru_ca_bundle_loaded"`
	AIAPoolLoaded    bool    `json:"aia_pool_loaded"`
	WallMS           int64   `json:"wall_ms"`
	TotalJobs        int     `json:"total_jobs"`
	OKCount          int     `json:"ok"`
	NotModifiedCount int     `json:"not_modified"`
	ErrorCount       int     `json:"errors"`
	TotalItems       int     `json:"total_items"`
	HTTP2Count       int     `json:"http2_count"`
	HTTP1Count       int     `json:"http1_count"`
	H1FallbackCount  int     `json:"h1_fallback_count"`
	TotalBytes       int     `json:"total_bytes"`
	AvgLatencyMS     float64 `json:"avg_latency_ms"`
}

// FetchReport is the stdout JSON response returned by radar-fetcher.
type FetchReport struct {
	SchemaVersion int           `json:"schema_version"`
	Meta          ReportMeta    `json:"meta"`
	Results       []FetchResult `json:"results"`
}
