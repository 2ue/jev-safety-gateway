package review_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"safety-gateway/internal/config"
	"safety-gateway/internal/review"
)

func contextRequest(history ...review.ConversationMessage) review.ReviewRequest {
	messages := append([]review.ConversationMessage{}, history...)
	messages = append(messages, review.ConversationMessage{Role: "user", Text: "latest"})
	return review.ReviewRequest{
		Text: "[latest_turn]\nlatest",
		ScopeTexts: map[review.Scope]string{
			review.ScopeLatestTurn:  "latest",
			review.ScopeCurrentUser: "latest",
		},
		Messages:  messages,
		Scopes:    []review.Scope{review.ScopeLatestTurn, review.ScopeCurrentUser},
		ImageMode: review.ImageExclude,
	}
}

func TestServiceRecentContextGlobalAndChannelOverrides(t *testing.T) {
	set := baseSet()
	set.ReviewContextMessages = 2
	store := newStore(t, set)
	var calls atomic.Int64
	var inputs []string
	srv := fakeOpenAI(t, &calls, &inputs)
	addChannel(t, store, config.ReviewChannel{
		ID: "o1", Name: "OpenAI", Provider: "openai", Enabled: true, Priority: 10,
		BaseURL: srv.URL, Model: "omni-moderation-latest", BlockThreshold: 0.65, SuspiciousThreshold: 0.5,
	})
	svc := review.NewService(store)

	history := []review.ConversationMessage{
		{Role: "user", Text: "earlier"},
		{Role: "assistant", Text: "prior"},
	}
	res := svc.Review(context.Background(), contextRequest(history...))
	if res.Unavailable || res.ChannelID != "o1" {
		t.Fatalf("global context result = %+v", res)
	}
	if len(inputs) != 1 {
		t.Fatalf("provider calls = %d, want 1", len(inputs))
	}
	var firstPayload struct {
		Input string `json:"input"`
	}
	if err := json.Unmarshal([]byte(inputs[0]), &firstPayload); err != nil {
		t.Fatalf("decode provider body: %v", err)
	}
	if !strings.Contains(firstPayload.Input, "[recent_context]") ||
		!strings.Contains(firstPayload.Input, "[assistant]\nprior") ||
		!strings.Contains(firstPayload.Input, "[latest_turn]\nlatest") {
		t.Fatalf("provider input missing context: %q", firstPayload.Input)
	}
	if strings.Contains(firstPayload.Input, "[current_user]") {
		t.Errorf("overlapping current_user scope should be deduped: %q", firstPayload.Input)
	}

	// Channel explicit 0 disables the global window.
	zero := intPtr(0)
	ch, _ := store.GetReviewChannel("o1")
	ch.ContextMessages = zero
	addChannel(t, store, ch)
	res = svc.Review(context.Background(), contextRequest(history...))
	if res.Unavailable {
		t.Fatalf("channel zero result = %+v", res)
	}
	if len(inputs) != 2 {
		t.Fatalf("provider calls = %d, want 2", len(inputs))
	}
	var secondPayload struct {
		Input string `json:"input"`
	}
	if err := json.Unmarshal([]byte(inputs[1]), &secondPayload); err != nil {
		t.Fatalf("decode provider body: %v", err)
	}
	if strings.Contains(secondPayload.Input, "[recent_context]") {
		t.Fatalf("explicit zero should disable context: %q", secondPayload.Input)
	}

	// Global off + channel explicit 2 enables it.
	set.ReviewContextMessages = 0
	if err := store.UpdateSettings(set); err != nil {
		t.Fatalf("update settings: %v", err)
	}
	ch.ContextMessages = intPtr(2)
	addChannel(t, store, ch)
	res = svc.Review(context.Background(), contextRequest(history...))
	if res.Unavailable {
		t.Fatalf("channel override result = %+v", res)
	}
	if len(inputs) != 3 {
		t.Fatalf("provider calls = %d, want 3", len(inputs))
	}
	var thirdPayload struct {
		Input string `json:"input"`
	}
	if err := json.Unmarshal([]byte(inputs[2]), &thirdPayload); err != nil {
		t.Fatalf("decode provider body: %v", err)
	}
	if !strings.Contains(thirdPayload.Input, "[recent_context]") {
		t.Fatalf("channel override should enable context: %q", thirdPayload.Input)
	}
}

func TestServiceRecentContextCacheKeyIncludesHistory(t *testing.T) {
	set := baseSet()
	set.DedupEnabled = true
	set.DedupWindowSec = 60
	set.ReviewContextMessages = 2
	store := newStore(t, set)
	var calls atomic.Int64
	var inputs []string
	srv := fakeOpenAI(t, &calls, &inputs)
	addChannel(t, store, config.ReviewChannel{
		ID: "o1", Name: "OpenAI", Provider: "openai", Enabled: true, Priority: 10,
		BaseURL: srv.URL, Model: "omni-moderation-latest", BlockThreshold: 0.65, SuspiciousThreshold: 0.5,
	})
	svc := review.NewService(store)

	first := svc.Review(context.Background(), contextRequest(
		review.ConversationMessage{Role: "assistant", Text: "history one"},
	))
	second := svc.Review(context.Background(), contextRequest(
		review.ConversationMessage{Role: "assistant", Text: "history two"},
	))
	if first.Unavailable || second.Unavailable {
		t.Fatalf("results = %+v / %+v", first, second)
	}
	if calls.Load() != 2 || len(inputs) != 2 {
		t.Fatalf("different recent context should miss cache: calls=%d inputs=%d", calls.Load(), len(inputs))
	}
	third := svc.Review(context.Background(), contextRequest(
		review.ConversationMessage{Role: "assistant", Text: "history two"},
	))
	if third.Unavailable || !third.Cached || calls.Load() != 2 {
		t.Fatalf("identical context should hit cache: result=%+v calls=%d", third, calls.Load())
	}
}

func TestServiceContextWindowRespectsInputOverflowPolicy(t *testing.T) {
	set := baseSet()
	set.ReviewContextMessages = 2
	store := newStore(t, set)
	var calls atomic.Int64
	srv := fakeTypesafe(t, 0.9, 0, &calls)
	addChannel(t, store, config.ReviewChannel{
		ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10,
		BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true,
		MaxInputChars: 40, InputOverflowPolicy: "reject",
	})
	svc := review.NewService(store)
	res := svc.Review(context.Background(), contextRequest(
		review.ConversationMessage{Role: "assistant", Text: "context that does not fit"},
	))
	if !res.InputTooLong || res.ErrorCode != review.CodeInputTooLong {
		t.Fatalf("reject context overflow result = %+v, want input_too_long", res)
	}
	if calls.Load() != 0 {
		t.Fatalf("provider calls = %d, want 0", calls.Load())
	}

	ch, _ := store.GetReviewChannel("c1")
	ch.InputOverflowPolicy = "clamp"
	addChannel(t, store, ch)
	res = svc.Review(context.Background(), contextRequest(
		review.ConversationMessage{Role: "assistant", Text: "context that does not fit"},
	))
	if res.Unavailable || res.InputTooLong || len(res.Attempts) != 1 || !res.Attempts[0].InputClamped {
		t.Fatalf("clamp context overflow result = %+v, attempts=%+v", res, res.Attempts)
	}
}

func TestServiceChannelContextOverrideCacheKeyIncludesHistory(t *testing.T) {
	set := baseSet()
	set.DedupEnabled = true
	set.DedupWindowSec = 60
	store := newStore(t, set)
	var calls atomic.Int64
	var inputs []string
	srv := fakeOpenAI(t, &calls, &inputs)
	addChannel(t, store, config.ReviewChannel{
		ID: "o1", Name: "OpenAI", Provider: "openai", Enabled: true, Priority: 10,
		BaseURL: srv.URL, Model: "omni-moderation-latest", BlockThreshold: 0.65, SuspiciousThreshold: 0.5,
		ContextMessages: intPtr(2),
	})
	svc := review.NewService(store)

	first := svc.Review(context.Background(), contextRequest(review.ConversationMessage{Role: "assistant", Text: "history one"}))
	second := svc.Review(context.Background(), contextRequest(review.ConversationMessage{Role: "assistant", Text: "history two"}))
	if first.Unavailable || second.Unavailable || calls.Load() != 2 {
		t.Fatalf("channel context cache: first=%+v second=%+v calls=%d", first, second, calls.Load())
	}
	third := svc.Review(context.Background(), contextRequest(review.ConversationMessage{Role: "assistant", Text: "history two"}))
	if third.Unavailable || !third.Cached || calls.Load() != 2 {
		t.Fatalf("identical channel context should hit cache: result=%+v calls=%d", third, calls.Load())
	}
}

func TestServiceContextDisabledKeepsExactCacheHit(t *testing.T) {
	set := baseSet()
	set.DedupEnabled = true
	set.DedupWindowSec = 60
	store := newStore(t, set)
	var calls atomic.Int64
	var inputs []string
	srv := fakeOpenAI(t, &calls, &inputs)
	addChannel(t, store, config.ReviewChannel{
		ID: "o1", Name: "OpenAI", Provider: "openai", Enabled: true, Priority: 10,
		BaseURL: srv.URL, Model: "omni-moderation-latest", BlockThreshold: 0.65, SuspiciousThreshold: 0.5,
	})
	svc := review.NewService(store)

	_ = svc.Review(context.Background(), contextRequest(review.ConversationMessage{Role: "assistant", Text: "history one"}))
	res := svc.Review(context.Background(), contextRequest(review.ConversationMessage{Role: "assistant", Text: "history two"}))
	if res.Unavailable || !res.Cached || calls.Load() != 1 {
		t.Fatalf("disabled context should keep exact cache hit: result=%+v calls=%d", res, calls.Load())
	}
}
