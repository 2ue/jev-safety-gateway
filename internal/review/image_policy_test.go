package review_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"safety-gateway/internal/config"
	"safety-gateway/internal/review"
)

func checkImagePolicyResult(t *testing.T, policy string, res review.ModelResult) {
	t.Helper()
	switch policy {
	case "allow":
		if res.Unavailable || res.ForceError || res.RiskLevel != review.RiskNone || res.Action != review.ActionAllow {
			t.Errorf("result = %+v, want allow/none", res)
		}
	case "error":
		if !res.Unavailable || !res.ForceError || res.ErrorCode != review.CodeReviewUnavailable {
			t.Errorf("result = %+v, want force error/unavailable", res)
		}
	default:
		if !res.Unavailable || res.ForceError || res.RiskLevel != review.RiskUnavailable {
			t.Errorf("result = %+v, want unavailable", res)
		}
	}
}

func TestServiceObserveWithImageUnavailable(t *testing.T) {
	img := review.ImageRef{Kind: review.ImageURL, URL: "https://example.com/a.png"}
	for _, mode := range []review.ImageMode{review.ImageMixed, review.ImageSeparate} {
		for _, tc := range []struct {
			name         string
			policy       string
			failOpen     bool
			wantDecision review.Decision
			wantRisk     review.RiskLevel
			wantErr      string
		}{
			{"inherit fail-open", "inherit", true, review.DecisionAllow, review.RiskSuspicious, ""},
			{"inherit fail-closed", "inherit", false, review.DecisionError, review.RiskUnavailable, review.CodeReviewUnavailable},
			{"allow", "allow", false, review.DecisionAllow, review.RiskSuspicious, ""},
		} {
			t.Run(string(mode)+"/"+tc.name, func(t *testing.T) {
				set := baseSet()
				set.ImageFailPolicy = tc.policy
				set.FailOpen = tc.failOpen
				store := newStore(t, set)
				ts := fakeTypesafe(t, 0.6, 0, nil)
				addChannel(t, store, config.ReviewChannel{ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10, BaseURL: ts.URL, Model: "m", BlockThreshold: 0.5, SuspiciousThreshold: 0.8, BlockIfBelow: true, Action: "block"})
				bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusInternalServerError)
				}))
				t.Cleanup(bad.Close)
				addChannel(t, store, config.ReviewChannel{ID: "o1", Name: "O1", Provider: "openai", Enabled: true, Priority: 20, BaseURL: bad.URL, Model: "omni-moderation-latest", BlockThreshold: 0.8, SuspiciousThreshold: 0.5, Action: "block"})
				res := review.NewService(store).Review(context.Background(), review.ReviewRequest{Text: "hello", Images: []review.ImageRef{img}, ImageMode: mode})
				v := review.Aggregate(nil, res, review.PolicyOptions{FailOpen: tc.failOpen, ImageFailPolicy: tc.policy, SuspiciousAction: review.ActionAllow})
				if v.Decision != tc.wantDecision || v.RiskLevel != tc.wantRisk || v.ErrorCode != tc.wantErr {
					t.Errorf("verdict = %+v, want decision=%s risk=%s err=%s", v, tc.wantDecision, tc.wantRisk, tc.wantErr)
				}
			})
		}
	}
}

func TestServiceImageFailPolicyAllowEdgeCases(t *testing.T) {
	img := review.ImageRef{Kind: review.ImageURL, URL: "https://example.com/a.png"}

	t.Run("mixed no image channel only images", func(t *testing.T) {
		for _, policy := range []string{"inherit", "allow", "error"} {
			t.Run(policy, func(t *testing.T) {
				set := baseSet()
				set.ImageFailPolicy = policy
				store := newStore(t, set)
				srv := fakeTypesafe(t, 0.9, 0, nil)
				addChannel(t, store, config.ReviewChannel{ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10, BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block"})
				res := review.NewService(store).Review(context.Background(), review.ReviewRequest{Images: []review.ImageRef{img}, ImageMode: review.ImageMixed})
				checkImagePolicyResult(t, policy, res)
				if res.Image.SkippedReason != "no_image_channel" {
					t.Errorf("skipped reason = %q, want no_image_channel", res.Image.SkippedReason)
				}
			})
		}
	})

	t.Run("mixed image channel failure only images", func(t *testing.T) {
		for _, policy := range []string{"inherit", "allow", "error"} {
			t.Run(policy, func(t *testing.T) {
				set := baseSet()
				set.ImageFailPolicy = policy
				store := newStore(t, set)
				bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusInternalServerError)
				}))
				t.Cleanup(bad.Close)
				addChannel(t, store, config.ReviewChannel{ID: "o1", Name: "O1", Provider: "openai", Enabled: true, Priority: 10, BaseURL: bad.URL, Model: "omni-moderation-latest", BlockThreshold: 0.65, SuspiciousThreshold: 0.5, Action: "block"})
				res := review.NewService(store).Review(context.Background(), review.ReviewRequest{Images: []review.ImageRef{img}, ImageMode: review.ImageMixed})
				checkImagePolicyResult(t, policy, res)
				if res.Image.SkippedReason != "image_review_failed" {
					t.Errorf("skipped reason = %q, want image_review_failed", res.Image.SkippedReason)
				}
			})
		}
	})

	t.Run("separate text only channel only images", func(t *testing.T) {
		for _, policy := range []string{"inherit", "allow", "error"} {
			t.Run(policy, func(t *testing.T) {
				set := baseSet()
				set.ImageFailPolicy = policy
				store := newStore(t, set)
				srv := fakeTypesafe(t, 0.9, 0, nil)
				addChannel(t, store, config.ReviewChannel{ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10, BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block"})
				res := review.NewService(store).Review(context.Background(), review.ReviewRequest{Images: []review.ImageRef{img}, ImageMode: review.ImageSeparate})
				checkImagePolicyResult(t, policy, res)
				if res.Image.SkippedReason != "no_image_channel" {
					t.Errorf("skipped reason = %q, want no_image_channel", res.Image.SkippedReason)
				}
			})
		}
	})

	t.Run("separate image channel failure only images", func(t *testing.T) {
		for _, policy := range []string{"inherit", "allow", "error"} {
			t.Run(policy, func(t *testing.T) {
				set := baseSet()
				set.ImageFailPolicy = policy
				store := newStore(t, set)
				bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusInternalServerError)
				}))
				t.Cleanup(bad.Close)
				addChannel(t, store, config.ReviewChannel{ID: "o1", Name: "O1", Provider: "openai", Enabled: true, Priority: 10, BaseURL: bad.URL, Model: "omni-moderation-latest", BlockThreshold: 0.65, SuspiciousThreshold: 0.5, Action: "block"})
				res := review.NewService(store).Review(context.Background(), review.ReviewRequest{Images: []review.ImageRef{img}, ImageMode: review.ImageSeparate})
				checkImagePolicyResult(t, policy, res)
				if res.Image.SkippedReason != "image_review_failed" {
					t.Errorf("skipped reason = %q, want image_review_failed", res.Image.SkippedReason)
				}
			})
		}
	})

	t.Run("separate text only channel keeps text result", func(t *testing.T) {
		set := baseSet()
		set.ImageFailPolicy = "allow"
		store := newStore(t, set)
		srv := fakeTypesafe(t, 0.9, 0, nil)
		addChannel(t, store, config.ReviewChannel{ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10, BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block"})
		res := review.NewService(store).Review(context.Background(), review.ReviewRequest{Text: "hello", Images: []review.ImageRef{img}, ImageMode: review.ImageSeparate})
		if res.Unavailable || res.RiskLevel != review.RiskNone || res.Action != review.ActionAllow {
			t.Errorf("result = %+v, want text allow/none", res)
		}
	})

	t.Run("input too long is not masked by image policy", func(t *testing.T) {
		for _, policy := range []string{"allow", "error"} {
			t.Run(policy, func(t *testing.T) {
				set := baseSet()
				set.ImageFailPolicy = policy
				store := newStore(t, set)
				srv := fakeTypesafe(t, 0.9, 0, nil)
				addChannel(t, store, config.ReviewChannel{ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10, BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block", MaxInputChars: 5, InputOverflowPolicy: "reject"})
				res := review.NewService(store).Review(context.Background(), review.ReviewRequest{Text: "1234567890", Images: []review.ImageRef{img}, ImageMode: review.ImageMixed})
				if !res.InputTooLong || res.ErrorCode != review.CodeInputTooLong {
					t.Errorf("result = %+v, want input_too_long", res)
				}
			})
		}
	})
}
