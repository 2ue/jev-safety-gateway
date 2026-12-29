package openai

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"safety-gateway/internal/review"
)

func TestReviewTextAndThresholds(t *testing.T) {
	cases := []struct {
		name     string
		flagged  bool
		scores   map[string]float64
		cats     map[string]bool
		cfg      review.ChannelConfig
		wantRisk review.RiskLevel
		wantAct  review.Action
	}{
		{
			name: "clean", flagged: false, scores: map[string]float64{"violence": 0.01}, cats: map[string]bool{"violence": false},
			cfg:      review.ChannelConfig{BlockThreshold: 0.65, SuspiciousThreshold: 0.5},
			wantRisk: review.RiskNone, wantAct: review.ActionAllow,
		},
		{
			name: "flagged", flagged: true, scores: map[string]float64{"violence": 0.9}, cats: map[string]bool{"violence": true},
			cfg:      review.ChannelConfig{BlockThreshold: 0.65, SuspiciousThreshold: 0.5},
			wantRisk: review.RiskRisky, wantAct: review.ActionBlock,
		},
		{
			name: "score above block threshold", flagged: false, scores: map[string]float64{"hate": 0.7}, cats: map[string]bool{"hate": false},
			cfg:      review.ChannelConfig{BlockThreshold: 0.65, SuspiciousThreshold: 0.5},
			wantRisk: review.RiskRisky, wantAct: review.ActionBlock,
		},
		{
			name: "suspicious", flagged: false, scores: map[string]float64{"hate": 0.55}, cats: map[string]bool{"hate": false},
			cfg:      review.ChannelConfig{BlockThreshold: 0.65, SuspiciousThreshold: 0.5},
			wantRisk: review.RiskSuspicious, wantAct: review.ActionObserve,
		},
		{
			name: "category threshold override", flagged: false, scores: map[string]float64{"hate": 0.3}, cats: map[string]bool{"hate": false},
			cfg:      review.ChannelConfig{BlockThreshold: 0.65, SuspiciousThreshold: 0.5, CategoryThresholds: map[string]float64{"hate": 0.2}},
			wantRisk: review.RiskRisky, wantAct: review.ActionBlock,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/moderations" {
					t.Errorf("path = %q", r.URL.Path)
				}
				if r.Header.Get("Authorization") != "Bearer k" {
					t.Errorf("authorization = %q", r.Header.Get("Authorization"))
				}
				b, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(b, &got)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"results": []map[string]any{{
						"flagged": tc.flagged, "categories": tc.cats, "category_scores": tc.scores,
					}},
				})
			}))
			p := &Provider{http: srv.Client()}
			cfg := tc.cfg
			cfg.BaseURL = srv.URL
			cfg.Model = "omni-moderation-latest"
			cfg.APIKey = "k"
			res, err := p.Review(context.Background(), cfg, review.ReviewRequest{Text: "hello"})
			srv.Close()
			if err != nil {
				t.Fatalf("review: %v", err)
			}
			if res.RiskLevel != tc.wantRisk || res.Action != tc.wantAct {
				t.Errorf("got %s/%s, want %s/%s", res.RiskLevel, res.Action, tc.wantRisk, tc.wantAct)
			}
			if got["model"] != "omni-moderation-latest" || got["input"] != "hello" {
				t.Errorf("request = %v", got)
			}
		})
	}
}

func TestReviewImageInput(t *testing.T) {
	var got struct {
		Input []map[string]any `json:"input"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		_, _ = w.Write([]byte(`{"results":[{"flagged":false,"categories":{},"category_scores":{"violence":0.01}}]}`))
	}))
	defer srv.Close()
	p := &Provider{http: srv.Client()}
	cfg := review.ChannelConfig{
		BaseURL: srv.URL, Model: "omni-moderation-latest", SupportsImages: true,
		BlockThreshold: 0.65, SuspiciousThreshold: 0.5,
	}
	req := review.ReviewRequest{
		Text: "look",
		Images: []review.ImageRef{
			{Kind: review.ImageDataURI, MIME: "image/png", Data: "aGVsbG8="},
			{Kind: review.ImageURL, URL: "https://example.com/a.png"},
			{Kind: review.ImageURL, URL: "https://example.com/skip.png", Skipped: "too_many"},
		},
	}
	if _, err := p.Review(context.Background(), cfg, req); err != nil {
		t.Fatalf("review: %v", err)
	}
	if len(got.Input) != 3 {
		t.Fatalf("input parts = %d, want 3 (text + 2 usable images)", len(got.Input))
	}
	if got.Input[0]["type"] != "text" || got.Input[0]["text"] != "look" {
		t.Errorf("first part = %v", got.Input[0])
	}
	iu, _ := got.Input[1]["image_url"].(map[string]any)
	if iu["url"] != "data:image/png;base64,aGVsbG8=" {
		t.Errorf("data uri = %v", iu["url"])
	}
	iu2, _ := got.Input[2]["image_url"].(map[string]any)
	if iu2["url"] != "https://example.com/a.png" {
		t.Errorf("url = %v", iu2["url"])
	}
}

func TestReviewImageUnsupported(t *testing.T) {
	p := &Provider{http: http.DefaultClient}
	cfg := review.ChannelConfig{BaseURL: "http://example.invalid", Model: "text-moderation-latest", SupportsImages: false, BlockThreshold: 0.5}
	_, err := p.Review(context.Background(), cfg, review.ReviewRequest{Images: []review.ImageRef{{Kind: review.ImageURL, URL: "https://example.com/a.png"}}})
	if review.ErrorCode(err) != review.ErrCodeInputUnsupported {
		t.Fatalf("code = %q, want input_unsupported", review.ErrorCode(err))
	}
}

func TestReviewInvalidResponses(t *testing.T) {
	cases := []string{
		`not json`,
		`{"results":[]}`,
		`{"results":[{"categories":{},"category_scores":{}}]}`,
		`{"results":[{"flagged":false,"categories":{},"category_scores":{"x":2}}]}`,
		`{"results":[{"flagged":false,"categories":{},"category_scores":{}},{"flagged":false,"categories":{},"category_scores":{}}]}`,
	}
	for _, body := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		p := &Provider{http: srv.Client()}
		cfg := review.ChannelConfig{BaseURL: srv.URL, Model: "omni-moderation-latest", BlockThreshold: 0.65}
		_, err := p.Review(context.Background(), cfg, review.ReviewRequest{Text: "x"})
		srv.Close()
		if review.ErrorCode(err) != review.ErrCodeInvalidResponse {
			t.Errorf("body %s: code = %q, want invalid_response", body, review.ErrorCode(err))
		}
	}
}

func TestModerationURL(t *testing.T) {
	cases := map[string]string{
		"https://api.openai.com":                "https://api.openai.com/v1/moderations",
		"https://api.openai.com/v1":             "https://api.openai.com/v1/moderations",
		"https://api.openai.com/v1/moderations": "https://api.openai.com/v1/moderations",
		"https://proxy.example/base":            "https://proxy.example/base/v1/moderations",
	}
	for in, want := range cases {
		if got := moderationURL(in); got != want {
			t.Errorf("moderationURL(%q) = %q, want %q", in, got, want)
		}
	}
}
