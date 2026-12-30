package config

import (
	"strings"
	"time"
)

const (
	DefaultMaxStateChars         = 16000
	MaxInputCharsLimit           = 200000
	MaxReviewContextMessages     = 20
	DefaultDedupMaxEntries       = 100000
	MaxDedupMaxEntries           = 1000000
	DefaultReviewCooldownSec     = 30
	DefaultReviewRateCooldownSec = 60
	DefaultReviewAuthCooldownSec = 300
	DefaultRetryAfterMaxSec      = 600

	DefaultLocalRulesMaxScanChars = 500000

	DefaultMultipartMaxFieldKB = 2048
	MinMultipartMaxFieldKB     = 64
	MaxMultipartMaxFieldKB     = 8192

	DefaultExtractMaxChars       = 1000000
	DefaultInspectMaxBodyBytes   = 8 << 20
	DefaultResponseMaxBodyBytes  = 32 << 20
	DefaultLocalRuleMaxBytes     = 256 << 10
	DefaultLocalRuleMaxRegexInst = 8192
	DefaultLocalRulesMaxHits     = 128
	DefaultLocalRulesMaxContext  = 240
	DefaultLocalRulesMaxEvents   = 32768
	DefaultLocalRulesBatchMax    = 500
	DefaultReviewChannelMaxKeys  = 20
	DefaultModerationAPIAddr     = "127.0.0.1:8082"
	DefaultImageMaxCount         = 8
	DefaultImageMaxBytes         = 5 << 20
	DefaultImageMaxTotalBytes    = 20 << 20
	DefaultAbuseMaxTracker       = 100000
	DefaultAbuseMaxStrikesPerIP  = 1000

	DefaultAuditQueueSize       = 8192
	MinAuditQueueSize           = 256
	MaxAuditQueueSize           = 65536
	DefaultAuditBatchSize       = 100
	MinAuditBatchSize           = 1
	MaxAuditBatchSize           = 1000
	DefaultAuditFlushIntervalMS = 50
	MinAuditFlushIntervalMS     = 10
	MaxAuditFlushIntervalMS     = 5000
)

// Settings holds the runtime configuration of the gateway. All fields are
// editable from the admin frontend and persisted in SQLite.
type Settings struct {
	// Enabled is the master switch. When false the gateway forwards everything
	// without IP/abuse/path/content checks.
	Enabled bool `json:"enabled"`

	// UpstreamBaseURL is where safe requests are forwarded.
	UpstreamBaseURL string `json:"upstream_base_url"`

	// LLMReviewEnabled turns the multi-channel LLM review stage on/off.
	LLMReviewEnabled bool `json:"llm_review_enabled"`

	// LocalRulesEnabled turns the local-rule pre-interception stage on/off.
	LocalRulesEnabled bool `json:"local_rules_enabled"`

	// ModerationAPIEnabled starts/stops the standalone moderation API listener
	// at runtime; no process restart or environment variable is required.
	ModerationAPIEnabled bool `json:"moderation_api_enabled"`

	// ModerationAPIAddr is the listen address for the standalone moderation API.
	ModerationAPIAddr string `json:"moderation_api_addr"`

	// ReviewScopes selects which parts of a request are sent to LLM channels by
	// default. Channels with non-empty scopes override it, and moderation API
	// requests can override it per call.
	ReviewScopes []string `json:"review_scopes"`

	// ImageReviewMode is exclude | mixed | separate.
	ImageReviewMode string `json:"image_review_mode"`

	// ImageFailPolicy is inherit | allow | error.
	ImageFailPolicy string `json:"image_fail_policy"`

	// SuspiciousAction is allow | block.
	SuspiciousAction string `json:"suspicious_action"`

	// FailOpen forwards when all review channels are unavailable.
	FailOpen bool `json:"fail_open"`

	// ExposeReviewDetails adds categories to error responses when true.
	ExposeReviewDetails bool `json:"expose_review_details"`

	// CheckResponse also reviews the upstream response body. Buffers the full
	// response, so streaming loses real-time delivery.
	CheckResponse bool `json:"check_response"`

	// RejectOversizeBody rejects bodies larger than the inspection cap with 413.
	RejectOversizeBody bool `json:"reject_oversize_body"`

	// ExpandBase64 decodes base64 runs inside extracted text before review.
	ExpandBase64 bool `json:"expand_base64"`

	// MaxStateChars caps how much extracted text is sent for review (runes).
	MaxStateChars int `json:"max_state_chars"`

	// ReviewContextMessages is the optional recent-message window attached to
	// model review (0 disables; max 20). Channel context_messages can override
	// or disable it with a nullable value.
	ReviewContextMessages int `json:"review_context_messages"`

	// ReviewMaxConcurrency bounds concurrent LLM review calls (0 = unlimited).
	ReviewMaxConcurrency int `json:"review_max_concurrency"`

	// ReviewQueueTimeoutMS bounds how long a request waits for a review slot.
	ReviewQueueTimeoutMS int `json:"review_queue_timeout_ms"`

	// InspectMaxConcurrency bounds concurrent body buffering/inspection.
	InspectMaxConcurrency int `json:"inspect_max_concurrency"`

	// InspectMaxBytes bounds total bytes buffered for inspection.
	InspectMaxBytes int64 `json:"inspect_max_bytes"`

	// MultipartMaxFieldKB caps a single multipart/form-data text field (KiB).
	MultipartMaxFieldKB int `json:"multipart_max_field_kb"`

	// ExtractMaxChars caps extracted text per scope before review/local rules.
	ExtractMaxChars int `json:"extract_max_chars"`

	// InspectMaxBodyBytes caps the per-request body size that is buffered and
	// inspected. Larger bodies are forwarded without inspection.
	InspectMaxBodyBytes int64 `json:"inspect_max_body_bytes"`

	// ResponseMaxBodyBytes caps the buffered response body when CheckResponse
	// is enabled.
	ResponseMaxBodyBytes int64 `json:"response_max_body_bytes"`

	// LocalRulesMaxScanChars caps how many characters of each scope local
	// rules scan. It is independent from LLM channel input limits.
	LocalRulesMaxScanChars int `json:"local_rules_max_scan_chars"`

	// Local rule validation and runtime limits.
	LocalRuleMaxBytes             int `json:"local_rule_max_bytes"`
	LocalRuleMaxRegexInstructions int `json:"local_rule_max_regex_instructions"`
	LocalRulesMaxHits             int `json:"local_rules_max_hits"`
	LocalRulesMaxContextChars     int `json:"local_rules_max_context_chars"`
	LocalRulesMaxEvents           int `json:"local_rules_max_events"`
	LocalRulesBatchMax            int `json:"local_rules_batch_max"`

	// ReviewChannelMaxAPIKeys caps API keys stored per channel.
	ReviewChannelMaxAPIKeys int `json:"review_channel_max_api_keys"`

	// Image extraction limits.
	ImageMaxCount      int   `json:"image_max_count"`
	ImageMaxBytes      int64 `json:"image_max_bytes"`
	ImageMaxTotalBytes int64 `json:"image_max_total_bytes"`

	// AuditQueueSize bounds the async audit queue; AuditBatchSize and
	// AuditFlushIntervalMS control how many operations are written per batch
	// and how often a partial batch is flushed.
	AuditQueueSize       int `json:"audit_queue_size"`
	AuditBatchSize       int `json:"audit_batch_size"`
	AuditFlushIntervalMS int `json:"audit_flush_interval_ms"`

	// TrustedProxies is a comma-separated CIDR list of trusted proxies. Empty
	// means loopback + private ranges.
	TrustedProxies string `json:"trusted_proxies"`

	// LogRetentionDays deletes audit rows older than N days; 0 disables.
	LogRetentionDays int `json:"log_retention_days"`

	// RecordSnippet persists the extracted text into the audit row.
	RecordSnippet bool `json:"record_snippet"`

	// DedupEnabled reuses a successful LLM verdict for identical input.
	DedupEnabled bool `json:"dedup_enabled"`

	// DedupWindowSec is how long a verdict may be reused.
	DedupWindowSec int `json:"dedup_window_sec"`

	// DedupMaxEntries bounds the in-process verdict cache.
	DedupMaxEntries int `json:"dedup_max_entries"`

	// ReviewCooldownSec is the default cooldown for 5xx/network/timeout/invalid
	// provider failures. 0 disables cooldown for that class.
	ReviewCooldownSec int `json:"review_cooldown_sec"`

	// ReviewCooldownRateLimitSec is the default cooldown for 429/529 responses
	// that do not carry a Retry-After header.
	ReviewCooldownRateLimitSec int `json:"review_cooldown_rate_limit_sec"`

	// ReviewCooldownAuthSec is the default cooldown for 401/403 responses.
	ReviewCooldownAuthSec int `json:"review_cooldown_auth_sec"`

	// ReviewRetryAfterMaxSec caps a provider Retry-After value; 0 means no cap.
	ReviewRetryAfterMaxSec int `json:"review_retry_after_max_sec"`

	// --- Per-IP abuse detection ---

	AbuseEnabled      bool `json:"abuse_enabled"`
	AbuseWindowSec    int  `json:"abuse_window_sec"`
	AbuseMaxHarmful   int  `json:"abuse_max_harmful"`
	AbuseBanSec       int  `json:"abuse_ban_sec"`
	AbuseBanPermanent bool `json:"abuse_ban_permanent"`

	// In-memory abuse tracker capacity guards.
	AbuseMaxTrackerEntries int `json:"abuse_max_tracker_entries"`
	AbuseMaxStrikesPerIP   int `json:"abuse_max_strikes_per_ip"`

	// --- Path gate (scan interception) ---

	PathAllowlistEnabled  bool   `json:"path_allowlist_enabled"`
	PathAllowlistPrefixes string `json:"path_allowlist_prefixes"`
	AbuseCountUnknownPath bool   `json:"abuse_count_unknown_path"`

	// BlockMessage is returned as the error message when content is blocked.
	BlockMessage string `json:"block_message"`
}

// DefaultSettings returns sensible defaults for a fresh install.
func DefaultSettings() Settings {
	return Settings{
		Enabled:                       true,
		UpstreamBaseURL:               "",
		LLMReviewEnabled:              true,
		LocalRulesEnabled:             false,
		ModerationAPIEnabled:          false,
		ModerationAPIAddr:             DefaultModerationAPIAddr,
		ReviewScopes:                  []string{"latest_turn"},
		ImageReviewMode:               "exclude",
		ImageFailPolicy:               "inherit",
		SuspiciousAction:              "allow",
		FailOpen:                      true,
		ExposeReviewDetails:           false,
		CheckResponse:                 false,
		RejectOversizeBody:            false,
		ExpandBase64:                  true,
		MaxStateChars:                 16000,
		ReviewMaxConcurrency:          64,
		ReviewQueueTimeoutMS:          2000,
		InspectMaxConcurrency:         32,
		InspectMaxBytes:               64 << 20,
		MultipartMaxFieldKB:           DefaultMultipartMaxFieldKB,
		ExtractMaxChars:               DefaultExtractMaxChars,
		InspectMaxBodyBytes:           DefaultInspectMaxBodyBytes,
		ResponseMaxBodyBytes:          DefaultResponseMaxBodyBytes,
		LocalRulesMaxScanChars:        DefaultLocalRulesMaxScanChars,
		LocalRuleMaxBytes:             DefaultLocalRuleMaxBytes,
		LocalRuleMaxRegexInstructions: DefaultLocalRuleMaxRegexInst,
		LocalRulesMaxHits:             DefaultLocalRulesMaxHits,
		LocalRulesMaxContextChars:     DefaultLocalRulesMaxContext,
		LocalRulesMaxEvents:           DefaultLocalRulesMaxEvents,
		LocalRulesBatchMax:            DefaultLocalRulesBatchMax,
		ReviewChannelMaxAPIKeys:       DefaultReviewChannelMaxKeys,
		ImageMaxCount:                 DefaultImageMaxCount,
		ImageMaxBytes:                 DefaultImageMaxBytes,
		ImageMaxTotalBytes:            DefaultImageMaxTotalBytes,
		AuditQueueSize:                DefaultAuditQueueSize,
		AuditBatchSize:                DefaultAuditBatchSize,
		AuditFlushIntervalMS:          DefaultAuditFlushIntervalMS,
		TrustedProxies:                "",
		LogRetentionDays:              0,
		RecordSnippet:                 false,
		DedupEnabled:                  true,
		DedupWindowSec:                60,
		DedupMaxEntries:               DefaultDedupMaxEntries,
		ReviewContextMessages:         0,
		ReviewCooldownSec:             DefaultReviewCooldownSec,
		ReviewCooldownRateLimitSec:    DefaultReviewRateCooldownSec,
		ReviewCooldownAuthSec:         DefaultReviewAuthCooldownSec,
		ReviewRetryAfterMaxSec:        DefaultRetryAfterMaxSec,
		AbuseEnabled:                  true,
		AbuseWindowSec:                60,
		AbuseMaxHarmful:               5,
		AbuseBanSec:                   300,
		AbuseBanPermanent:             false,
		AbuseMaxTrackerEntries:        DefaultAbuseMaxTracker,
		AbuseMaxStrikesPerIP:          DefaultAbuseMaxStrikesPerIP,
		BlockMessage:                  "请求内容被安全网关拦截 (blocked by safety gateway).",

		PathAllowlistEnabled:  false,
		PathAllowlistPrefixes: DefaultPathAllowlistPrefixes,
		AbuseCountUnknownPath: false,
	}
}

// DefaultPathAllowlistPrefixes is the prefix set a fresh install starts with.
const DefaultPathAllowlistPrefixes = "/v1/,/v1beta/"

// PathPrefixList parses PathAllowlistPrefixes into normalized prefixes.
func (s Settings) PathPrefixList() []string {
	var out []string
	for _, p := range strings.Split(s.PathAllowlistPrefixes, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return strings.Split(DefaultPathAllowlistPrefixes, ",")
	}
	return out
}

// ReviewChannel is one persisted review backend configuration.
type ReviewChannel struct {
	ID                  string             `json:"id"`
	Name                string             `json:"name"`
	Provider            string             `json:"provider"`
	Enabled             bool               `json:"enabled"`
	Priority            int                `json:"priority"`
	Weight              int                `json:"weight"`
	MaxConcurrency      int                `json:"max_concurrency"`
	TimeoutMS           int                `json:"timeout_ms"`
	BaseURL             string             `json:"base_url"`
	Model               string             `json:"model"`
	APIKeys             []string           `json:"-"`
	AccessKeyID         string             `json:"access_key_id,omitempty"`
	AccessKeySecret     string             `json:"access_key_secret,omitempty"`
	Region              string             `json:"region"`
	Instruction         string             `json:"instruction"`
	BlockThreshold      float64            `json:"block_threshold"`
	SuspiciousThreshold float64            `json:"suspicious_threshold"`
	BlockIfBelow        bool               `json:"block_if_below"`
	CategoryThresholds  map[string]float64 `json:"category_thresholds,omitempty"`
	QwenActions         map[string]string  `json:"qwen_actions,omitempty"` // QwenGuard safety -> risk level (none|suspicious|risky)
	Scopes              []string           `json:"scopes,omitempty"`
	SupportsImages      bool               `json:"supports_images"`
	MaxInputChars       int                `json:"max_input_chars"`
	InputOverflowPolicy string             `json:"input_overflow_policy"`
	// CooldownSec is nullable: nil inherits the global cooldown settings,
	// 0 explicitly disables default cooldowns, >0 overrides all three classes.
	CooldownSec *int `json:"cooldown_sec"`
	// ContextMessages is nullable: nil inherits review_context_messages,
	// 0 explicitly disables the recent-message window, >0 overrides its size.
	ContextMessages *int      `json:"context_messages"`
	RateLimitRPS    float64   `json:"rate_limit_rps"`
	RateLimitBurst  int       `json:"rate_limit_burst"`
	CreatedAt       time.Time `json:"created_at,omitempty"`
	UpdatedAt       time.Time `json:"updated_at,omitempty"`

	// API-only fields. They are never persisted.
	APIKeysMasked             []string `json:"api_keys_masked,omitempty"`
	NewAPIKeys                []string `json:"new_api_keys,omitempty"`
	RemoveAPIKeys             []int    `json:"remove_api_keys,omitempty"`
	APIKeyConfigured          bool     `json:"api_key_configured,omitempty"`
	APIKeyMasked              string   `json:"api_key_masked,omitempty"`
	AccessKeyIDMasked         string   `json:"access_key_id_masked,omitempty"`
	AccessKeySecretConfigured bool     `json:"access_key_secret_configured,omitempty"`
	ClearAPIKeys              bool     `json:"clear_api_keys,omitempty"`
	ClearAliyunAccessKey      bool     `json:"clear_aliyun_access_key,omitempty"`
}

// Masked returns a copy safe to send to the console: secrets are cleared and
// replaced by masked/configured indicators.
func (c ReviewChannel) Masked() ReviewChannel {
	out := c
	out.APIKeysMasked = make([]string, 0, len(c.APIKeys))
	for _, k := range c.APIKeys {
		out.APIKeysMasked = append(out.APIKeysMasked, MaskSecret(k))
	}
	out.APIKeyConfigured = len(c.APIKeys) > 0
	if len(out.APIKeysMasked) > 0 {
		out.APIKeyMasked = out.APIKeysMasked[0]
	}
	out.AccessKeyIDMasked = MaskSecret(c.AccessKeyID)
	out.AccessKeySecretConfigured = c.AccessKeySecret != ""
	out.APIKeys = nil
	out.NewAPIKeys = nil
	out.RemoveAPIKeys = nil
	out.ClearAPIKeys = false
	out.AccessKeyID = ""
	out.AccessKeySecret = ""
	out.ClearAliyunAccessKey = false
	return out
}

// LocalRule is one persisted local pre-interception rule.
type LocalRule struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	Category         string     `json:"category"`
	Severity         string     `json:"severity"`
	Enabled          bool       `json:"enabled"`
	RiskLevel        string     `json:"risk_level"`
	MatchType        string     `json:"match_type"`
	Scopes           []string   `json:"scopes"`
	KeywordGroups    [][]string `json:"keyword_groups"`
	Patterns         []string   `json:"patterns"`
	Exclusions       []string   `json:"exclusions"`
	Routes           []string   `json:"routes"`
	IgnoreQuoted     bool       `json:"ignore_quoted"`
	IgnoreNegated    bool       `json:"ignore_negated"`
	IgnoreDiscussion bool       `json:"ignore_discussion"`
	WindowChars      int        `json:"window_chars"`
	MinChars         int        `json:"min_chars"`
	MinMatches       int        `json:"min_matches"`
	SortOrder        int        `json:"sort_order"`
	CreatedAt        time.Time  `json:"created_at,omitempty"`
	UpdatedAt        time.Time  `json:"updated_at,omitempty"`
}

// LogEntry records the outcome of one filtered request for the admin UI.
type LogEntry struct {
	ID          int64     `json:"id"`
	TS          time.Time `json:"ts"`
	Method      string    `json:"method"`
	Path        string    `json:"path"`
	Kind        string    `json:"kind"`
	Decision    string    `json:"decision"` // allow | block | skip | error
	Source      string    `json:"source"`
	ChannelID   string    `json:"channel_id,omitempty"`
	ChannelName string    `json:"channel_name,omitempty"`
	RuleID      string    `json:"rule_id,omitempty"`
	RuleName    string    `json:"rule_name,omitempty"`
	RiskLevel   string    `json:"risk_level"`
	Categories  string    `json:"categories,omitempty"`
	Score       *float64  `json:"score,omitempty"`
	Model       string    `json:"model"`
	LatencyMS   int64     `json:"latency_ms"`
	IP          string    `json:"ip"`
	Reason      string    `json:"reason"`
	Snippet     string    `json:"snippet"`
	Detail      string    `json:"detail,omitempty"`
	TraceID     string    `json:"trace_id"`
	InspectMS   *int64    `json:"inspect_ms,omitempty"`
	UpstreamMS  *int64    `json:"upstream_ms,omitempty"`
}

// Stats is a small aggregate for the dashboard.
type Stats struct {
	Total           int64 `json:"total"`
	Allowed         int64 `json:"allowed"`
	Blocked         int64 `json:"blocked"`
	Skipped         int64 `json:"skipped"`
	Errors          int64 `json:"errors"`
	RiskNone        int64 `json:"risk_none"`
	RiskSuspicious  int64 `json:"risk_suspicious"`
	RiskRisky       int64 `json:"risk_risky"`
	RiskUnavailable int64 `json:"risk_unavailable"`
	LocalBlocked    int64 `json:"local_blocked"`
	ModelBlocked    int64 `json:"model_blocked"`
}

// StatBucket is one time bucket of the decision/risk trend.
type StatBucket struct {
	TS              int64 `json:"ts"`
	Total           int64 `json:"total"`
	Allowed         int64 `json:"allowed"`
	Blocked         int64 `json:"blocked"`
	RiskNone        int64 `json:"risk_none"`
	RiskSuspicious  int64 `json:"risk_suspicious"`
	RiskRisky       int64 `json:"risk_risky"`
	RiskUnavailable int64 `json:"risk_unavailable"`
}

// SourceCount is one source value and its occurrence count.
type SourceCount struct {
	Source string `json:"source"`
	Count  int64  `json:"count"`
}

// ChannelUsage is per-channel usage over a window.
type ChannelUsage struct {
	ChannelID    string  `json:"channel_id"`
	ChannelName  string  `json:"channel_name"`
	Provider     string  `json:"provider"`
	Total        int64   `json:"total"`
	Blocked      int64   `json:"blocked"`
	Errors       int64   `json:"errors"`
	AvgLatencyMS float64 `json:"avg_latency_ms"`
}

// RuleUsage is per-local-rule usage over a window.
type RuleUsage struct {
	RuleID   string `json:"rule_id"`
	RuleName string `json:"rule_name"`
	Category string `json:"category"`
	Hits     int64  `json:"hits"`
	Blocked  int64  `json:"blocked"`
}

// LogFacets lists distinct values for audit filter dropdowns.
type LogFacets struct {
	Sources    []string `json:"sources"`
	Channels   []string `json:"channels"`
	Rules      []string `json:"rules"`
	RiskLevels []string `json:"risk_levels"`
	Categories []string `json:"categories"`
}

// ModelCount is one model value seen in the audit log and how often it occurred.
type ModelCount struct {
	Value string `json:"value"`
	Count int64  `json:"count"`
}

// ScoreHistogram is the numeric risk-score distribution over evaluated records.
type ScoreHistogram struct {
	Counts   []int64 `json:"counts"`   // [0,0.2) [0.2,0.4) [0.4,0.6) [0.6,0.8) [0.8,1.0]
	Unscored int64   `json:"unscored"` // score IS NULL
}

// ScoreSlots is the fixed number of equal-width slots in ScoreHistogram.Counts.
const ScoreSlots = 5

// LatencyStats is the latency distribution of the window.
type LatencyStats struct {
	Count   int64   `json:"count"`
	Sampled bool    `json:"sampled"`
	P50     float64 `json:"p50"`
	P90     float64 `json:"p90"`
	P95     float64 `json:"p95"`
	P99     float64 `json:"p99"`
	Avg     float64 `json:"avg"`
	Min     int64   `json:"min"`
	Max     int64   `json:"max"`
}

// IPStat is the per-IP aggregate of the audit log over a window.
type IPStat struct {
	IP      string `json:"ip"`
	Total   int64  `json:"total"`
	Allowed int64  `json:"allowed"`
	Blocked int64  `json:"blocked"`
	Skipped int64  `json:"skipped"`
	Errors  int64  `json:"errors"`

	RiskSuspicious  int64 `json:"risk_suspicious"`
	RiskRisky       int64 `json:"risk_risky"`
	RiskUnavailable int64 `json:"risk_unavailable"`
	LocalBlocked    int64 `json:"local_blocked"`
	ModelBlocked    int64 `json:"model_blocked"`

	Scored   int64    `json:"scored"`
	AvgScore *float64 `json:"avg_score,omitempty"`
	MinScore *float64 `json:"min_score,omitempty"`

	FirstSeen  int64  `json:"first_seen"`
	LastSeen   int64  `json:"last_seen"`
	LastReason string `json:"last_reason"`

	Danger float64 `json:"danger"`
	Level  string  `json:"level"`

	Country     string `json:"country,omitempty"`
	CountryName string `json:"country_name,omitempty"`
	ASN         uint   `json:"asn,omitempty"`
	ASNOrg      string `json:"asn_org,omitempty"`
}

// IPStatsSummary is the KPI header for the IP analytics page.
type IPStatsSummary struct {
	DistinctIPs  int64 `json:"distinct_ips"`
	BlockedIPs   int64 `json:"blocked_ips"`
	Crit         int64 `json:"crit"`
	High         int64 `json:"high"`
	TotalBlocked int64 `json:"total_blocked"`
	TotalEvents  int64 `json:"total_events"`
}

// GeoResolver resolves a client IP to its country and ASN.
type GeoResolver interface {
	Lookup(ip string) (GeoInfo, bool)
	CountryEnabled() bool
	ASNEnabled() bool
	GatewayLocation() (lat, lon float64, ok bool)
}

// GeoInfo is one IP's resolved attribution.
type GeoInfo struct {
	CountryISO    string
	CountryName   string
	CountryNameZH string
	ASN           uint
	ASNOrg        string
}

// GeoBucket is the per-country aggregate over the window.
type GeoBucket struct {
	Country string `json:"country"`
	Name    string `json:"name"`
	Total   int64  `json:"total"`
	Blocked int64  `json:"blocked"`
}

// ASNBucket is the per-ASN aggregate over the window.
type ASNBucket struct {
	ASN     uint   `json:"asn"`
	Org     string `json:"org"`
	Total   int64  `json:"total"`
	Blocked int64  `json:"blocked"`
}

// IPRule is one persisted IP access rule.
type IPRule struct {
	ID        int64      `json:"id"`
	Pattern   string     `json:"pattern"`
	IsCIDR    bool       `json:"is_cidr"`
	Kind      string     `json:"kind"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Reason    string     `json:"reason"`
	CreatedAt time.Time  `json:"created_at"`
}
