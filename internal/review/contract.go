package review

import (
	"encoding/json"
	"net/http"
	"strconv"
)

// Contract headers and version.
const (
	HeaderRequestID       = "X-Safety-Request-Id"
	HeaderDecision        = "X-Safety-Decision"
	HeaderRisk            = "X-Safety-Risk"
	HeaderGateway         = "X-Safety-Gateway"
	HeaderScore           = "X-Safety-Score"
	HeaderContractVersion = "X-Safety-Contract-Version"
	HeaderRetryAfter      = "Retry-After"

	ContractVersion = "1"
)

// Error types.
const (
	TypeSafetyBlock         = "safety_block"
	TypeSafetyUnavailable   = "safety_unavailable"
	TypeSafetyInputTooLarge = "safety_input_too_large"
	TypeRateLimit           = "rate_limit_error"
	TypeInvalidRequest      = "invalid_request_error"
	TypeAuthentication      = "authentication_error"
	TypeAPIError            = "api_error"
)

// Stable error codes.
const (
	CodeContentBlocked        = "content_blocked"
	CodeContentSuspicious     = "content_suspicious"
	CodeReviewUnavailable     = "review_unavailable"
	CodeInputTooLong          = "input_too_long"
	CodeRequestTooLarge       = "request_too_large"
	CodeIPTemporarilyBanned   = "ip_temporarily_banned"
	CodeIPBlockedByRule       = "ip_blocked_by_rule"
	CodeNotFound              = "not_found"
	CodeBadRequest            = "bad_request"
	CodeInvalidAPIKey         = "invalid_api_key"
	CodeMethodNotAllowed      = "method_not_allowed"
	CodeUpstreamUnavailable   = "upstream_unavailable"
	CodeUpstreamNotConfigured = "upstream_not_configured"
)

// ErrorBody is the unified error object returned by every gateway-generated
// error response.
type ErrorBody struct {
	Message    string    `json:"message"`
	Type       string    `json:"type"`
	Code       string    `json:"code"`
	RiskLevel  RiskLevel `json:"risk_level"`
	Decision   Decision  `json:"decision"`
	Retryable  bool      `json:"retryable"`
	RequestID  string    `json:"request_id"`
	Categories []string  `json:"categories,omitempty"`
}

// ErrorEnvelope wraps ErrorBody under "error".
type ErrorEnvelope struct {
	Error ErrorBody `json:"error"`
}

// ModerationResponse is the standard result returned by the standalone
// moderation API (POST /v1/safety/review). Evaluated outcomes always use HTTP
// 200; only transport, authentication and request-shape failures use the
// unified error envelope.
type ModerationResponse struct {
	RequestID       string    `json:"request_id"`
	ClientRequestID string    `json:"client_request_id,omitempty"`
	Decision        Decision  `json:"decision"`
	RiskLevel       RiskLevel `json:"risk_level"`
	Code            string    `json:"code,omitempty"`
	Blocked         bool      `json:"blocked"`
	Retryable       bool      `json:"retryable"`
	Categories      []string  `json:"categories"`
	Score           *float64  `json:"score,omitempty"`
	Message         string    `json:"message,omitempty"`
	LatencyMS       int64     `json:"latency_ms"`
	RetryAfter      int       `json:"retry_after,omitempty"`
}

// ErrorSpec is the contract metadata for one error code.
type ErrorSpec struct {
	Status    int
	Type      string
	Code      string
	RiskLevel RiskLevel
	Decision  Decision
	Retryable bool
	Message   string
}

// SpecFor returns the contract metadata for a stable error code.
func SpecFor(code string) ErrorSpec {
	switch code {
	case CodeContentBlocked:
		return ErrorSpec{http.StatusForbidden, TypeSafetyBlock, code, RiskRisky, DecisionBlock, false, "请求内容被安全网关拦截 (blocked by safety gateway)."}
	case CodeContentSuspicious:
		return ErrorSpec{http.StatusForbidden, TypeSafetyBlock, code, RiskSuspicious, DecisionBlock, false, "请求内容被安全网关拦截 (blocked by safety gateway)."}
	case CodeReviewUnavailable:
		return ErrorSpec{http.StatusServiceUnavailable, TypeSafetyUnavailable, code, RiskUnavailable, DecisionError, true, "安全审核服务暂时不可用，请稍后重试 (review service unavailable)."}
	case CodeInputTooLong:
		return ErrorSpec{http.StatusRequestEntityTooLarge, TypeSafetyInputTooLarge, code, RiskNone, DecisionError, false, "送审内容超过审核渠道长度限制 (review input too long)."}
	case CodeRequestTooLarge:
		return ErrorSpec{http.StatusRequestEntityTooLarge, TypeSafetyInputTooLarge, code, RiskNone, DecisionError, false, "请求体超过网关检查上限 (request body too large)."}
	case CodeIPTemporarilyBanned:
		return ErrorSpec{http.StatusTooManyRequests, TypeRateLimit, code, RiskNone, DecisionError, true, "请求过于频繁，来源 IP 已被临时封禁 (temporarily banned)."}
	case CodeIPBlockedByRule:
		return ErrorSpec{http.StatusTooManyRequests, TypeRateLimit, code, RiskNone, DecisionError, true, "来源 IP 已被封禁 (blocked by IP rule)."}
	case CodeNotFound:
		return ErrorSpec{http.StatusNotFound, TypeInvalidRequest, code, RiskNone, DecisionError, false, "Not found."}
	case CodeBadRequest:
		return ErrorSpec{http.StatusBadRequest, TypeInvalidRequest, code, RiskNone, DecisionError, false, "请求格式无效 (bad request)."}
	case CodeInvalidAPIKey:
		return ErrorSpec{http.StatusUnauthorized, TypeAuthentication, code, RiskNone, DecisionError, false, "审核 API 凭据无效 (invalid api key)."}
	case CodeMethodNotAllowed:
		return ErrorSpec{http.StatusMethodNotAllowed, TypeInvalidRequest, code, RiskNone, DecisionError, false, "请求方法不允许 (method not allowed)."}
	case CodeUpstreamUnavailable:
		return ErrorSpec{http.StatusBadGateway, TypeAPIError, code, RiskNone, DecisionError, true, "上游服务暂时不可用 (upstream unavailable)."}
	case CodeUpstreamNotConfigured:
		return ErrorSpec{http.StatusBadGateway, TypeAPIError, code, RiskNone, DecisionError, false, "上游服务未配置 (upstream not configured)."}
	default:
		return ErrorSpec{http.StatusInternalServerError, TypeAPIError, code, RiskNone, DecisionError, false, "安全网关内部错误 (gateway error)."}
	}
}

// GatewayHeaderFor maps an error code to the coarse X-Safety-Gateway value.
// The path gate returns "" because it deliberately omits gateway fingerprint
// headers.
func GatewayHeaderFor(code string) string {
	switch code {
	case CodeContentBlocked, CodeContentSuspicious:
		return "blocked"
	case CodeIPTemporarilyBanned, CodeIPBlockedByRule:
		return "banned"
	case CodeNotFound:
		return ""
	default:
		return "error"
	}
}

// SetSafetyHeaders writes the contract headers. An empty decision/risk/gateway
// omits that header (used by the disabled gateway and the path gate).
func SetSafetyHeaders(h http.Header, requestID string, decision Decision, risk RiskLevel, gateway string, score *float64) {
	if requestID != "" {
		h.Set(HeaderRequestID, requestID)
	}
	h.Set(HeaderContractVersion, ContractVersion)
	if decision != "" {
		h.Set(HeaderDecision, string(decision))
	}
	if risk != "" {
		h.Set(HeaderRisk, string(risk))
	}
	if gateway != "" {
		h.Set(HeaderGateway, gateway)
	}
	if score != nil {
		h.Set(HeaderScore, strconv.FormatFloat(*score, 'g', -1, 64))
	} else {
		h.Del(HeaderScore)
	}
}

// WriteError writes the unified JSON error envelope. The caller is responsible
// for setting any safety headers before calling it.
func WriteError(w http.ResponseWriter, spec ErrorSpec, requestID string, categories []string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(spec.Status)
	body := ErrorBody{
		Message:    spec.Message,
		Type:       spec.Type,
		Code:       spec.Code,
		RiskLevel:  spec.RiskLevel,
		Decision:   spec.Decision,
		Retryable:  spec.Retryable,
		RequestID:  requestID,
		Categories: categories,
	}
	_ = json.NewEncoder(w).Encode(ErrorEnvelope{Error: body})
}

// WriteErrorWithMessage is WriteError with a caller-supplied message (used for
// the configurable block_message).
func WriteErrorWithMessage(w http.ResponseWriter, spec ErrorSpec, requestID, message string, categories []string) {
	spec.Message = message
	WriteError(w, spec, requestID, categories)
}

// IsContentCode reports whether code is a content-block code.
func IsContentCode(code string) bool {
	return code == CodeContentBlocked || code == CodeContentSuspicious
}
