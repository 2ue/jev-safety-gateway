// Package review defines the provider-neutral review model: risk levels,
// decisions, channel configuration, provider contracts, policy aggregation and
// the orchestration service shared by every review channel.
package review

import "time"

// RiskLevel is the unified risk classification returned by every source.
type RiskLevel string

const (
	RiskNone        RiskLevel = "none"
	RiskSuspicious  RiskLevel = "suspicious"
	RiskRisky       RiskLevel = "risky"
	RiskUnavailable RiskLevel = "unavailable"
)

// Decision is the gateway's final disposition for a request.
type Decision string

const (
	DecisionAllow Decision = "allow"
	DecisionBlock Decision = "block"
	DecisionError Decision = "error"
)

// Action is one source's disposition. Observe records evidence without
// blocking; the final policy decides whether suspicious content is blocked.
type Action string

const (
	ActionAllow   Action = "allow"
	ActionObserve Action = "observe"
	ActionBlock   Action = "block"
)

// Scope identifies which part of a request is sent for review.
type Scope string

const (
	ScopeLatestTurn  Scope = "latest_turn"
	ScopeCurrentUser Scope = "current_user"
	ScopeSystem      Scope = "system"
	ScopeUserHistory Scope = "user_history"
	ScopeToolResults Scope = "tool_results"
)

// ImageMode controls how images are handled.
type ImageMode string

const (
	ImageExclude  ImageMode = "exclude"
	ImageMixed    ImageMode = "mixed"
	ImageSeparate ImageMode = "separate"
)

// ImageKind distinguishes an inline data URI from a remote URL.
type ImageKind string

const (
	ImageDataURI ImageKind = "data_uri"
	ImageURL     ImageKind = "url"
)

// ImageRef is one image extracted from a request. Data is never persisted or
// logged; URL is redacted before it reaches the audit trail.
type ImageRef struct {
	Scope        Scope     `json:"scope"`
	MessageIndex int       `json:"message_index"`
	Kind         ImageKind `json:"kind"`
	MIME         string    `json:"mime,omitempty"`
	URL          string    `json:"url,omitempty"`
	Data         string    `json:"-"`
	SizeBytes    int64     `json:"size_bytes,omitempty"`
	Skipped      string    `json:"skipped,omitempty"`
}

// Capabilities reports what a provider can inspect.
type Capabilities struct {
	Text  bool `json:"text"`
	Image bool `json:"image"`
}

// ReviewRequest is the normalized input passed to a provider.
type ReviewRequest struct {
	RequestID  string
	Path       string
	Model      string
	Text       string
	ScopeTexts map[Scope]string
	Images     []ImageRef
	Scopes     []Scope
	ImageMode  ImageMode
}

// ChannelConfig is the provider-neutral form of a persisted review channel.
type ChannelConfig struct {
	ID                  string
	Name                string
	Provider            string
	Enabled             bool
	Priority            int
	Weight              int
	MaxConcurrency      int
	TimeoutMS           int
	BaseURL             string
	Model               string
	APIKey              string
	APIKeys             []string
	AccessKeyID         string
	AccessKeySecret     string
	Region              string
	Instruction         string
	BlockThreshold      float64
	SuspiciousThreshold float64
	BlockIfBelow        bool
	CategoryThresholds  map[string]float64
	QwenActions         map[string]Action
	Action              Action
	Scopes              []Scope
	SupportsImages      bool
	MaxInputChars       int
	InputOverflowPolicy string
	RateLimitRPS        float64
	RateLimitBurst      int
}

// ChannelResult is one provider's normalized verdict.
type ChannelResult struct {
	RiskLevel       RiskLevel          `json:"risk_level"`
	Action          Action             `json:"action"`
	Categories      []string           `json:"categories,omitempty"`
	Scores          map[string]float64 `json:"scores,omitempty"`
	HighestCategory string             `json:"highest_category,omitempty"`
	HighestScore    float64            `json:"highest_score,omitempty"`
	Score           *float64           `json:"score,omitempty"`
	Model           string             `json:"model,omitempty"`
	LatencyMS       int64              `json:"latency_ms"`
	SkippedImages   int                `json:"skipped_images,omitempty"`
	ReviewSuggested bool               `json:"review_suggested,omitempty"`
}

// ChannelAttempt records one channel's participation in a review pass.
type ChannelAttempt struct {
	ChannelID    string `json:"channel_id"`
	ChannelName  string `json:"channel_name,omitempty"`
	Provider     string `json:"provider,omitempty"`
	Model        string `json:"model,omitempty"`
	Status       string `json:"status"` // ok | error | timeout | skipped | cooldown | half_open | rate_limited | concurrency_full | input_unsupported | input_too_long
	ErrorCode    string `json:"error_code,omitempty"`
	HTTPStatus   int    `json:"http_status,omitempty"`
	LatencyMS    int64  `json:"latency_ms,omitempty"`
	InputClamped bool   `json:"input_clamped,omitempty"`
	KeyMasked    string `json:"key_masked,omitempty"`
}

// LocalRuleHit is one local rule match. Context is redacted and only persisted
// when snippet recording is enabled.
type LocalRuleHit struct {
	RuleID   string    `json:"rule_id"`
	RuleName string    `json:"rule_name"`
	Category string    `json:"category"`
	Action   Action    `json:"action"`
	Risk     RiskLevel `json:"risk_level"`
	Severity string    `json:"severity,omitempty"`
	Scope    Scope     `json:"scope,omitempty"`
	Matched  string    `json:"matched,omitempty"`
	Context  string    `json:"context,omitempty"`
}

// ImageSummary describes how images were handled during one review.
type ImageSummary struct {
	Mode          ImageMode `json:"mode"`
	Total         int       `json:"total"`
	Reviewed      int       `json:"reviewed"`
	Skipped       int       `json:"skipped"`
	RiskLevel     RiskLevel `json:"risk_level"`
	TextRisk      RiskLevel `json:"text_risk,omitempty"`
	ImageRisk     RiskLevel `json:"image_risk,omitempty"`
	Providers     []string  `json:"providers,omitempty"`
	SkippedReason string    `json:"skipped_reason,omitempty"`
}

// ModelResult is the outcome of the LLM review stage before local rules and
// policy are applied. Evaluated is false when LLM review is disabled.
type ModelResult struct {
	Evaluated       bool
	RiskLevel       RiskLevel
	Action          Action
	Source          string
	ChannelID       string
	ChannelName     string
	Model           string
	Category        string
	Categories      []string
	Scores          map[string]float64
	Score           *float64
	ReviewSuggested bool
	Reason          string
	LatencyMS       int64
	Attempts        []ChannelAttempt
	Image           ImageSummary
	Unavailable     bool
	InputTooLong    bool
	ForceError      bool
	ErrorCode       string
	Cached          bool
	ImageReviewed   bool
	ImageProvider   string
	SkippedImages   int
}

// Verdict is the final, unified outcome of local rules + LLM review + policy.
type Verdict struct {
	Decision        Decision           `json:"decision"`
	RiskLevel       RiskLevel          `json:"risk_level"`
	Source          string             `json:"source"`
	ChannelID       string             `json:"channel_id,omitempty"`
	ChannelName     string             `json:"channel_name,omitempty"`
	Model           string             `json:"model,omitempty"`
	RuleID          string             `json:"rule_id,omitempty"`
	RuleName        string             `json:"rule_name,omitempty"`
	Category        string             `json:"category,omitempty"`
	Categories      []string           `json:"categories,omitempty"`
	Scores          map[string]float64 `json:"scores,omitempty"`
	Score           *float64           `json:"score,omitempty"`
	ReviewSuggested bool               `json:"review_suggested,omitempty"`
	Reason          string             `json:"reason,omitempty"`
	LatencyMS       int64              `json:"latency_ms,omitempty"`
	Attempts        []ChannelAttempt   `json:"attempts,omitempty"`
	LocalHits       []LocalRuleHit     `json:"local_hits,omitempty"`
	Image           ImageSummary       `json:"image"`
	ErrorCode       string             `json:"error_code,omitempty"`
	Cached          bool               `json:"cached,omitempty"`
}

// PolicyOptions are the settings that turn source results into a final verdict.
type PolicyOptions struct {
	SuspiciousAction Action
	FailOpen         bool
	ImageFailPolicy  string // inherit | allow | error
	ExposeDetails    bool
}

// RiskRank orders risk levels for aggregation. Unavailable sits below content
// risk so a fail-open request with a local observe hit keeps the higher risk.
func RiskRank(r RiskLevel) int {
	switch r {
	case RiskRisky:
		return 3
	case RiskSuspicious:
		return 2
	case RiskUnavailable:
		return 1
	default:
		return 0
	}
}

// MaxRisk returns the higher-ranked of a and b.
func MaxRisk(a, b RiskLevel) RiskLevel {
	if RiskRank(b) > RiskRank(a) {
		return b
	}
	return a
}

// ValidRiskLevel reports whether r is one of the four contract values.
func ValidRiskLevel(r RiskLevel) bool {
	switch r {
	case RiskNone, RiskSuspicious, RiskRisky, RiskUnavailable:
		return true
	}
	return false
}

// ValidScope reports whether s is a supported review scope.
func ValidScope(s Scope) bool {
	switch s {
	case ScopeLatestTurn, ScopeCurrentUser, ScopeSystem, ScopeUserHistory, ScopeToolResults:
		return true
	}
	return false
}

// ValidImageMode reports whether m is a supported image mode.
func ValidImageMode(m ImageMode) bool {
	switch m {
	case ImageExclude, ImageMixed, ImageSeparate:
		return true
	}
	return false
}

// ValidAction reports whether a is allow, observe or block.
func ValidAction(a Action) bool {
	switch a {
	case ActionAllow, ActionObserve, ActionBlock:
		return true
	}
	return false
}

// NormalizeAction maps an empty action to allow and rejects unknown values.
func NormalizeAction(s string) Action {
	switch Action(s) {
	case ActionObserve:
		return ActionObserve
	case ActionBlock:
		return ActionBlock
	default:
		return ActionAllow
	}
}

// Now is a small indirection so tests can control time without touching the
// service's internals.
type Now func() time.Time
