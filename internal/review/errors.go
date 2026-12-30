package review

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"safety-gateway/internal/config"
)

// Provider error codes. They are internal (audit/health) and never returned to
// API callers verbatim.
const (
	ErrCodeTimeout          = "timeout"
	ErrCodeNetwork          = "network"
	ErrCodeInvalidResponse  = "invalid_response"
	ErrCodeUnauthorized     = "unauthorized"
	ErrCodeForbidden        = "forbidden"
	ErrCodeRateLimited      = "rate_limited"
	ErrCodeServerError      = "server_error"
	ErrCodeBadRequest       = "bad_request"
	ErrCodeInputTooLong     = "input_too_long"
	ErrCodeInputUnsupported = "input_unsupported"
	ErrCodeConfig           = "config"
)

// ProviderError is a classified provider failure. Message must be safe to log:
// no credentials, no raw upstream body, no full URL.
type ProviderError struct {
	Provider   string
	HTTPStatus int
	Code       string
	Message    string
	RetryAfter time.Duration
}

func (e *ProviderError) Error() string {
	if e == nil {
		return ""
	}
	if e.HTTPStatus > 0 {
		return fmt.Sprintf("%s: %s (status %d)", e.Provider, e.Code, e.HTTPStatus)
	}
	if e.Message != "" {
		return fmt.Sprintf("%s: %s: %s", e.Provider, e.Code, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Provider, e.Code)
}

// NewProviderError builds a classified error.
func NewProviderError(provider string, status int, code, message string) *ProviderError {
	return &ProviderError{Provider: provider, HTTPStatus: status, Code: code, Message: message}
}

// AsProviderError extracts a *ProviderError from err.
func AsProviderError(err error) (*ProviderError, bool) {
	var pe *ProviderError
	if errors.As(err, &pe) {
		return pe, true
	}
	return nil, false
}

// ErrorCode returns the classified code for err.
func ErrorCode(err error) string {
	if err == nil {
		return ""
	}
	if pe, ok := AsProviderError(err); ok {
		return pe.Code
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return ErrCodeTimeout
	}
	return ErrCodeNetwork
}

// ErrorHTTPStatus returns the provider HTTP status, or 0 when unknown.
func ErrorHTTPStatus(err error) int {
	if pe, ok := AsProviderError(err); ok {
		return pe.HTTPStatus
	}
	return 0
}

// ErrorCooldown maps a provider failure to the legacy default cooldown.
func ErrorCooldown(err error) time.Duration {
	return errorCooldown(err, 30*time.Second, 60*time.Second, 300*time.Second, 0)
}

// ErrorCooldownWithConfig maps a provider failure to a cooldown using the
// global defaults and an optional per-channel override. A provider Retry-After
// wins for rate limits, capped by review_retry_after_max_sec.
func ErrorCooldownWithConfig(err error, set config.Settings, ch config.ReviewChannel) time.Duration {
	general := time.Duration(set.ReviewCooldownSec) * time.Second
	rate := time.Duration(set.ReviewCooldownRateLimitSec) * time.Second
	auth := time.Duration(set.ReviewCooldownAuthSec) * time.Second
	if ch.CooldownSec != nil {
		override := time.Duration(*ch.CooldownSec) * time.Second
		general, rate, auth = override, override, override
	}
	maxRetry := time.Duration(set.ReviewRetryAfterMaxSec) * time.Second
	return errorCooldown(err, general, rate, auth, maxRetry)
}

func errorCooldown(err error, general, rate, auth, maxRetry time.Duration) time.Duration {
	if err == nil {
		return 0
	}
	if pe, ok := AsProviderError(err); ok {
		switch pe.Code {
		case ErrCodeRateLimited:
			if pe.RetryAfter > 0 {
				if maxRetry > 0 && pe.RetryAfter > maxRetry {
					return maxRetry
				}
				return pe.RetryAfter
			}
			return rate
		case ErrCodeUnauthorized, ErrCodeForbidden:
			return auth
		case ErrCodeServerError, ErrCodeNetwork, ErrCodeTimeout, ErrCodeInvalidResponse:
			return general
		default:
			return 0
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return general
	}
	return general
}

// IsInputTooLong reports whether err is a request-specific input length error.
func IsInputTooLong(err error) bool {
	pe, ok := AsProviderError(err)
	return ok && pe.Code == ErrCodeInputTooLong
}

// IsInputUnsupported reports whether err is a request-specific capability error.
func IsInputUnsupported(err error) bool {
	pe, ok := AsProviderError(err)
	return ok && pe.Code == ErrCodeInputUnsupported
}

// ClassifyHTTPStatus maps a provider HTTP status to a ProviderError code.
func ClassifyHTTPStatus(status int) string {
	switch {
	case status == http.StatusUnauthorized:
		return ErrCodeUnauthorized
	case status == http.StatusForbidden:
		return ErrCodeForbidden
	case status == http.StatusTooManyRequests || status == 529:
		return ErrCodeRateLimited
	case status == http.StatusRequestEntityTooLarge:
		return ErrCodeInputTooLong
	case status >= 500:
		return ErrCodeServerError
	case status >= 400:
		return ErrCodeBadRequest
	default:
		return ErrCodeServerError
	}
}
