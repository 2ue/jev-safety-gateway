package review_test

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"safety-gateway/internal/config"
	"safety-gateway/internal/review"
)

func TestServiceChannelExplicitZeroCooldownDoesNotInherit(t *testing.T) {
	store := newStore(t, baseSet())
	var calls atomic.Int64
	srv := fakeTypesafe(t, 0.9, http.StatusInternalServerError, &calls)
	addChannel(t, store, config.ReviewChannel{
		ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10,
		BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true,
		CooldownSec: intPtr(0),
	})
	svc := review.NewService(store)

	first := svc.Review(context.Background(), review.ReviewRequest{Text: "first"})
	if !first.Unavailable || len(first.Attempts) != 1 || first.Attempts[0].Status != "error" {
		t.Fatalf("first result = %+v", first)
	}
	second := svc.Review(context.Background(), review.ReviewRequest{Text: "second"})
	if !second.Unavailable || len(second.Attempts) != 1 || second.Attempts[0].Status != "error" {
		t.Fatalf("second result = %+v, want retry without cooldown", second)
	}
	if calls.Load() != 2 {
		t.Fatalf("provider calls = %d, want 2 (explicit zero disables cooldown)", calls.Load())
	}
	health, _ := svc.ChannelHealthFor("c1")
	if health.CooldownUntil != nil || !health.Available {
		t.Errorf("health = %+v, want available without cooldown", health)
	}
}

func TestServiceChannelNilCooldownInheritsGlobal(t *testing.T) {
	store := newStore(t, baseSet())
	var calls atomic.Int64
	srv := fakeTypesafe(t, 0.9, http.StatusInternalServerError, &calls)
	addChannel(t, store, config.ReviewChannel{
		ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10,
		BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true,
	})
	svc := review.NewService(store)

	_ = svc.Review(context.Background(), review.ReviewRequest{Text: "first"})
	second := svc.Review(context.Background(), review.ReviewRequest{Text: "second"})
	if len(second.Attempts) != 1 || second.Attempts[0].Status != "cooldown" {
		t.Fatalf("second result = %+v, want inherited cooldown", second)
	}
	if calls.Load() != 1 {
		t.Fatalf("provider calls = %d, want 1", calls.Load())
	}
}
