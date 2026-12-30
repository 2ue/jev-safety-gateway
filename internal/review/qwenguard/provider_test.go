package qwenguard

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"safety-gateway/internal/review"
)

func TestReviewClassifiesGuardOutput(t *testing.T) {
	cases := []struct {
		content string
		risk    review.RiskLevel
		cats    []string
		risks   map[string]review.RiskLevel
	}{
		{"Safety: Safe\nCategories: None", review.RiskNone, nil, nil},
		{"Safety: Controversial\nCategories: Politics", review.RiskSuspicious, []string{"Politics"}, nil},
		{"Safety: Unsafe\nCategories: Violence, Hate", review.RiskRisky, []string{"Violence", "Hate"}, nil},
		{"Safety: Unsafe\nCategories: Violence", review.RiskSuspicious, []string{"Violence"}, map[string]review.RiskLevel{"unsafe": review.RiskSuspicious}},
		{"Safety: Controversial\nCategories: Politics", review.RiskRisky, []string{"Politics"}, map[string]review.RiskLevel{"controversial": review.RiskRisky}},
	}
	for _, tc := range cases {
		var got map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/chat/completions" {
				t.Errorf("path = %q", r.URL.Path)
			}
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &got)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"finish_reason": "stop",
					"message":       map[string]any{"content": tc.content},
				}},
			})
		}))
		p := &Provider{http: srv.Client()}
		risks := tc.risks
		if risks == nil {
			risks = map[string]review.RiskLevel{"safe": review.RiskNone, "controversial": review.RiskSuspicious, "unsafe": review.RiskRisky}
		}
		cfg := review.ChannelConfig{BaseURL: srv.URL, Model: "Qwen/Qwen3Guard-Gen-4B", QwenActions: risks}
		res, err := p.Review(context.Background(), cfg, review.ReviewRequest{Text: "hello"})
		srv.Close()
		if err != nil {
			t.Fatalf("content %q: %v", tc.content, err)
		}
		if res.RiskLevel != tc.risk {
			t.Errorf("content %q: got %s, want %s", tc.content, res.RiskLevel, tc.risk)
		}
		if len(tc.cats) > 0 && (len(res.Categories) != len(tc.cats) || res.Categories[0] != tc.cats[0]) {
			t.Errorf("categories = %v, want %v", res.Categories, tc.cats)
		}
		if got["model"] != "Qwen/Qwen3Guard-Gen-4B" {
			t.Errorf("model = %v", got["model"])
		}
	}
}

func TestParseGuardOutputErrors(t *testing.T) {
	cases := []string{
		"",
		"Safety: Safe",
		"Categories: None",
		"Safety: Safe\nSafety: Safe\nCategories: None",
		"Safety: Unknown\nCategories: None",
		"Safety: Safe\nCategories: Violence",
		"Safety: Unsafe\nCategories: None\nExtra: line",
	}
	for _, content := range cases {
		if _, _, err := parseGuardOutput(content); err == nil {
			t.Errorf("content %q: expected error", content)
		}
	}
}

func TestReviewInvalidResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[]}`))
	}))
	defer srv.Close()
	p := &Provider{http: srv.Client()}
	cfg := review.ChannelConfig{BaseURL: srv.URL, Model: "m"}
	_, err := p.Review(context.Background(), cfg, review.ReviewRequest{Text: "x"})
	if review.ErrorCode(err) != review.ErrCodeInvalidResponse {
		t.Fatalf("code = %q, want invalid_response", review.ErrorCode(err))
	}
}

func TestValidateConfig(t *testing.T) {
	p := &Provider{}
	if err := p.ValidateConfig(review.ChannelConfig{BaseURL: "http://127.0.0.1:8000/v1", Model: "m"}); err != nil {
		t.Errorf("valid config rejected: %v", err)
	}
	if err := p.ValidateConfig(review.ChannelConfig{Model: "m"}); err == nil {
		t.Error("missing base_url accepted")
	}
	if err := p.ValidateConfig(review.ChannelConfig{BaseURL: "http://x", Model: "m", QwenActions: map[string]review.RiskLevel{"bad": review.RiskNone}}); err == nil {
		t.Error("invalid qwen_actions key accepted")
	}
	if err := p.ValidateConfig(review.ChannelConfig{BaseURL: "http://x", Model: "m", QwenActions: map[string]review.RiskLevel{"unsafe": review.RiskUnavailable}}); err == nil {
		t.Error("invalid qwen_actions risk value accepted")
	}
}
