package typesafe

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"safety-gateway/internal/review"
)

func TestReviewClassifiesScores(t *testing.T) {
	cases := []struct {
		score   float64
		risk    review.RiskLevel
		action  review.Action
		below   bool
		blockTh float64
		suspTh  float64
	}{
		{0.1, review.RiskRisky, review.ActionBlock, true, 0.5, 0.7},
		{0.6, review.RiskSuspicious, review.ActionObserve, true, 0.5, 0.7},
		{0.9, review.RiskNone, review.ActionAllow, true, 0.5, 0.7},
		{0.9, review.RiskRisky, review.ActionBlock, false, 0.5, 0.3},
		{0.4, review.RiskSuspicious, review.ActionObserve, false, 0.5, 0.3},
		{0.1, review.RiskNone, review.ActionAllow, false, 0.5, 0.3},
	}
	for _, tc := range cases {
		var gotBody map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/systemone" {
				t.Errorf("path = %q", r.URL.Path)
			}
			if r.Header.Get("Authorization") != "Bearer test-key" {
				t.Errorf("authorization = %q", r.Header.Get("Authorization"))
			}
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &gotBody)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "test",
				"answers": map[string]any{
					"safety": map[string]any{"type": "noul", "noul": tc.score},
				},
			})
		}))
		p := &Provider{http: srv.Client()}
		cfg := review.ChannelConfig{
			BaseURL: srv.URL, Model: "test-model", APIKey: "test-key",
			BlockThreshold: tc.blockTh, SuspiciousThreshold: tc.suspTh, BlockIfBelow: tc.below,
		}
		res, err := p.Review(context.Background(), cfg, review.ReviewRequest{Text: "hello"})
		srv.Close()
		if err != nil {
			t.Fatalf("score %v: %v", tc.score, err)
		}
		if res.RiskLevel != tc.risk || res.Action != tc.action {
			t.Errorf("score %v below=%v: got %s/%s, want %s/%s", tc.score, tc.below, res.RiskLevel, res.Action, tc.risk, tc.action)
		}
		if res.Score == nil || *res.Score != tc.score {
			t.Errorf("score = %v, want %v", res.Score, tc.score)
		}
		if gotBody["state"] != "hello" || gotBody["model"] != "test-model" {
			t.Errorf("request body = %v", gotBody)
		}
	}
}

func TestReviewErrors(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		code   string
	}{
		{"rate limited", 429, `{}`, review.ErrCodeRateLimited},
		{"server error", 500, `{}`, review.ErrCodeServerError},
		{"bad json", 200, `not json`, review.ErrCodeInvalidResponse},
		{"missing safety", 200, `{"answers":{}}`, review.ErrCodeInvalidResponse},
		{"out of range", 200, `{"answers":{"safety":{"noul":1.5}}}`, review.ErrCodeInvalidResponse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.status == 429 {
					w.Header().Set("Retry-After", "7")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			p := &Provider{http: srv.Client()}
			cfg := review.ChannelConfig{BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true}
			_, err := p.Review(context.Background(), cfg, review.ReviewRequest{Text: "hello"})
			if err == nil {
				t.Fatal("expected error")
			}
			if got := review.ErrorCode(err); got != tc.code {
				t.Errorf("code = %q, want %q (%v)", got, tc.code, err)
			}
			if tc.status == 429 {
				pe, _ := review.AsProviderError(err)
				if pe == nil || pe.RetryAfter.Seconds() != 7 {
					t.Errorf("retry after = %v, want 7s", pe)
				}
			}
		})
	}
}

func TestReviewEmptyTextIsInputUnsupported(t *testing.T) {
	p := &Provider{http: http.DefaultClient}
	_, err := p.Review(context.Background(), review.ChannelConfig{BaseURL: "http://example.invalid", Model: "m"}, review.ReviewRequest{})
	if review.ErrorCode(err) != review.ErrCodeInputUnsupported {
		t.Fatalf("code = %q, want input_unsupported", review.ErrorCode(err))
	}
}

func TestValidateConfig(t *testing.T) {
	p := &Provider{}
	if err := p.ValidateConfig(review.ChannelConfig{BaseURL: "https://x", Model: "m", BlockThreshold: 0.5}); err != nil {
		t.Errorf("valid config rejected: %v", err)
	}
	if err := p.ValidateConfig(review.ChannelConfig{Model: "m"}); err == nil {
		t.Error("missing base_url accepted")
	}
	if err := p.ValidateConfig(review.ChannelConfig{BaseURL: "https://x"}); err == nil {
		t.Error("missing model accepted")
	}
	if err := p.ValidateConfig(review.ChannelConfig{BaseURL: "https://x", Model: "m", BlockThreshold: 2}); err == nil {
		t.Error("out-of-range threshold accepted")
	}
}
