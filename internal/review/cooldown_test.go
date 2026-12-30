package review_test

import (
	"testing"
	"time"

	"safety-gateway/internal/config"
	"safety-gateway/internal/review"
)

func intPtr(v int) *int { return &v }

func TestErrorCooldownWithConfig(t *testing.T) {
	set := config.DefaultSettings()
	ch := config.ReviewChannel{}
	cases := []struct {
		name string
		err  error
		want time.Duration
	}{
		{"server error default", review.NewProviderError("typesafe", 500, review.ErrCodeServerError, "x"), 30 * time.Second},
		{"rate limit default", review.NewProviderError("typesafe", 429, review.ErrCodeRateLimited, "x"), 60 * time.Second},
		{"auth default", review.NewProviderError("typesafe", 401, review.ErrCodeUnauthorized, "x"), 300 * time.Second},
		{"bad request no cooldown", review.NewProviderError("typesafe", 400, review.ErrCodeBadRequest, "x"), 0},
	}
	for _, tc := range cases {
		if got := review.ErrorCooldownWithConfig(tc.err, set, ch); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}

	rl := review.NewProviderError("typesafe", 429, review.ErrCodeRateLimited, "x")
	rl.RetryAfter = 120 * time.Second
	if got := review.ErrorCooldownWithConfig(rl, set, ch); got != 120*time.Second {
		t.Errorf("retry-after got %v, want 120s", got)
	}
	rl.RetryAfter = 900 * time.Second
	if got := review.ErrorCooldownWithConfig(rl, set, ch); got != 600*time.Second {
		t.Errorf("retry-after cap got %v, want 600s", got)
	}

	override := config.ReviewChannel{CooldownSec: intPtr(45)}
	if got := review.ErrorCooldownWithConfig(review.NewProviderError("typesafe", 500, review.ErrCodeServerError, "x"), set, override); got != 45*time.Second {
		t.Errorf("channel override server got %v, want 45s", got)
	}
	if got := review.ErrorCooldownWithConfig(review.NewProviderError("typesafe", 429, review.ErrCodeRateLimited, "x"), set, override); got != 45*time.Second {
		t.Errorf("channel override rate limit got %v, want 45s", got)
	}
	if got := review.ErrorCooldownWithConfig(review.NewProviderError("typesafe", 403, review.ErrCodeForbidden, "x"), set, override); got != 45*time.Second {
		t.Errorf("channel override auth got %v, want 45s", got)
	}
	rl.RetryAfter = 10 * time.Second
	if got := review.ErrorCooldownWithConfig(rl, set, override); got != 10*time.Second {
		t.Errorf("retry-after should win over override: got %v, want 10s", got)
	}

	// Explicit channel 0 disables the global defaults instead of inheriting them.
	zero := config.ReviewChannel{CooldownSec: intPtr(0)}
	for _, err := range []error{
		review.NewProviderError("typesafe", 500, review.ErrCodeServerError, "x"),
		review.NewProviderError("typesafe", 429, review.ErrCodeRateLimited, "x"),
		review.NewProviderError("typesafe", 403, review.ErrCodeForbidden, "x"),
	} {
		if got := review.ErrorCooldownWithConfig(err, set, zero); got != 0 {
			t.Errorf("explicit zero cooldown for %v got %v, want 0", err, got)
		}
	}
	rl.RetryAfter = 10 * time.Second
	if got := review.ErrorCooldownWithConfig(rl, set, zero); got != 10*time.Second {
		t.Errorf("retry-after should win over explicit zero cooldown: got %v, want 10s", got)
	}

	set.ReviewCooldownSec = 0
	set.ReviewCooldownRateLimitSec = 0
	set.ReviewCooldownAuthSec = 0
	if got := review.ErrorCooldownWithConfig(review.NewProviderError("typesafe", 500, review.ErrCodeServerError, "x"), set, ch); got != 0 {
		t.Errorf("zero cooldown got %v, want 0", got)
	}
	if got := review.ErrorCooldownWithConfig(review.NewProviderError("typesafe", 500, review.ErrCodeServerError, "x"), set, zero); got != 0 {
		t.Errorf("explicit zero with global zero got %v, want 0", got)
	}
}
