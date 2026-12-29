package review_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"safety-gateway/internal/config"
	"safety-gateway/internal/review"
)

func TestServiceKeyPoolRotationAndCooldown(t *testing.T) {
	store := newStore(t, baseSet())
	var mu sync.Mutex
	var auths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		mu.Lock()
		auths = append(auths, auth)
		mu.Unlock()
		switch auth {
		case "Bearer sk-bad-key-123456":
			w.WriteHeader(http.StatusUnauthorized)
			return
		case "Bearer sk-rate-key-123456":
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"flagged":false,"categories":{},"category_scores":{"violence":0.01}}]}`))
	}))
	t.Cleanup(srv.Close)

	addChannel(t, store, config.ReviewChannel{
		ID: "oa", Name: "OpenAI pool", Provider: "openai", Enabled: true, Priority: 10,
		BaseURL: srv.URL, Model: "omni-moderation-latest",
		NewAPIKeys:     []string{"sk-bad-key-123456", "sk-rate-key-123456", "sk-good-key-123456"},
		BlockThreshold: 0.65, SuspiciousThreshold: 0.5, Action: "block",
	})
	svc := review.NewService(store)

	res := svc.Review(context.Background(), review.ReviewRequest{Text: "first"})
	if !res.Evaluated || res.Unavailable || res.ChannelID != "oa" || res.Action != review.ActionAllow {
		t.Fatalf("first result = %+v, want oa allow", res)
	}
	if len(res.Attempts) != 3 {
		t.Fatalf("attempts = %+v, want 3 key attempts", res.Attempts)
	}
	wantStatus := []string{"error", "error", "ok"}
	for i, a := range res.Attempts {
		if a.Status != wantStatus[i] {
			t.Errorf("attempt %d status = %q, want %q", i, a.Status, wantStatus[i])
		}
		if a.KeyMasked == "" || strings.Contains(a.KeyMasked, "sk-bad-key-123456") || strings.Contains(a.KeyMasked, "sk-good-key-123456") {
			t.Errorf("attempt %d key mask = %q", i, a.KeyMasked)
		}
	}
	if len(auths) != 3 || auths[0] != "Bearer sk-bad-key-123456" || auths[1] != "Bearer sk-rate-key-123456" || auths[2] != "Bearer sk-good-key-123456" {
		t.Fatalf("auth order = %v", auths)
	}

	h, ok := svc.ChannelHealthFor("oa")
	if !ok || len(h.Keys) != 3 {
		t.Fatalf("health = %+v, ok=%v", h, ok)
	}
	if h.Keys[0].Available || h.Keys[0].CooldownUntil == nil || h.Keys[0].Errors != 1 || h.Keys[0].LastErrorCode != review.ErrCodeUnauthorized {
		t.Errorf("bad key health = %+v", h.Keys[0])
	}
	if h.Keys[1].Available || h.Keys[1].CooldownUntil == nil || h.Keys[1].Errors != 1 || h.Keys[1].LastErrorCode != review.ErrCodeRateLimited {
		t.Errorf("rate key health = %+v", h.Keys[1])
	}
	if !h.Keys[2].Available || h.Keys[2].Succeeded != 1 {
		t.Errorf("good key health = %+v", h.Keys[2])
	}
	raw, _ := json.Marshal(h)
	if strings.Contains(string(raw), "sk-bad-key-123456") || strings.Contains(string(raw), "sk-good-key-123456") {
		t.Errorf("health leaked full key: %s", raw)
	}

	res = svc.Review(context.Background(), review.ReviewRequest{Text: "second"})
	if res.ChannelID != "oa" || res.Unavailable || len(res.Attempts) != 1 || res.Attempts[0].Status != "ok" {
		t.Fatalf("second result = %+v, want only good key", res)
	}
	if len(auths) != 4 || auths[3] != "Bearer sk-good-key-123456" {
		t.Errorf("second call auths = %v, want only good key", auths)
	}
}

func TestServiceChannelRateLimitFailover(t *testing.T) {
	store := newStore(t, baseSet())
	var c1Calls, c2Calls atomic.Int64
	c1 := fakeTypesafe(t, 0.9, 0, &c1Calls)
	c2 := fakeTypesafe(t, 0.9, 0, &c2Calls)
	addChannel(t, store, config.ReviewChannel{
		ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10,
		BaseURL: c1.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block",
		RateLimitRPS: 1, RateLimitBurst: 1,
	})
	addChannel(t, store, config.ReviewChannel{
		ID: "c2", Name: "C2", Provider: "typesafe", Enabled: true, Priority: 20,
		BaseURL: c2.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block",
	})
	svc := review.NewService(store)

	res := svc.Review(context.Background(), review.ReviewRequest{Text: "r1"})
	if res.ChannelID != "c1" || res.Unavailable {
		t.Fatalf("first result = %+v, want c1", res)
	}
	res = svc.Review(context.Background(), review.ReviewRequest{Text: "r2"})
	if res.ChannelID != "c2" || res.Unavailable || len(res.Attempts) != 2 {
		t.Fatalf("second result = %+v, want c1 rate_limited then c2", res)
	}
	if res.Attempts[0].ChannelID != "c1" || res.Attempts[0].Status != "rate_limited" || res.Attempts[0].ErrorCode != "rate_limited" {
		t.Errorf("first attempt = %+v, want local rate_limited", res.Attempts[0])
	}
	if res.Attempts[1].ChannelID != "c2" || res.Attempts[1].Status != "ok" {
		t.Errorf("second attempt = %+v, want c2 ok", res.Attempts[1])
	}
	res = svc.Review(context.Background(), review.ReviewRequest{Text: "r3"})
	if res.ChannelID != "c2" || res.Unavailable {
		t.Fatalf("third result = %+v, want c2", res)
	}
	if c1Calls.Load() != 1 || c2Calls.Load() != 2 {
		t.Errorf("provider calls = %d/%d, want 1/2", c1Calls.Load(), c2Calls.Load())
	}
	h, _ := svc.ChannelHealthFor("c1")
	if h.Errors != 0 || h.Succeeded != 1 || !h.Available {
		t.Errorf("rate-limited channel health = %+v, want healthy", h)
	}
}

func TestServiceHalfOpenProbeSingleRequest(t *testing.T) {
	store := newStore(t, baseSet())
	var c1Calls, c2Calls atomic.Int64
	entered := make(chan struct{})
	release := make(chan struct{})
	var enterOnce sync.Once
	c1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := c1Calls.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if n == 2 {
			enterOnce.Do(func() { close(entered) })
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"test","answers":{"safety":{"type":"noul","noul":0.9}}}`))
	}))
	t.Cleanup(c1.Close)
	c2 := fakeTypesafe(t, 0.9, 0, &c2Calls)
	addChannel(t, store, config.ReviewChannel{
		ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10,
		BaseURL: c1.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block",
		CooldownSec: 1,
	})
	addChannel(t, store, config.ReviewChannel{
		ID: "c2", Name: "C2", Provider: "typesafe", Enabled: true, Priority: 20,
		BaseURL: c2.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block",
	})
	svc := review.NewService(store)

	res := svc.Review(context.Background(), review.ReviewRequest{Text: "first"})
	if res.ChannelID != "c2" || len(res.Attempts) != 2 || res.Attempts[0].Status != "error" {
		t.Fatalf("first result = %+v, want c1 error then c2", res)
	}
	time.Sleep(1100 * time.Millisecond)

	probeDone := make(chan review.ModelResult, 1)
	go func() {
		probeDone <- svc.Review(context.Background(), review.ReviewRequest{Text: "probe"})
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("probe request did not reach c1")
	}

	res = svc.Review(context.Background(), review.ReviewRequest{Text: "during probe"})
	if res.ChannelID != "c2" || len(res.Attempts) != 2 || res.Attempts[0].Status != "half_open" {
		t.Fatalf("during-probe result = %+v, want c1 half_open then c2", res)
	}
	if c1Calls.Load() != 2 {
		t.Fatalf("c1 calls during probe = %d, want 2 (only the probe)", c1Calls.Load())
	}
	h, _ := svc.ChannelHealthFor("c1")
	if !h.HalfOpen || h.Available {
		t.Errorf("health during probe = %+v, want half_open unavailable", h)
	}

	close(release)
	var probeRes review.ModelResult
	select {
	case probeRes = <-probeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("probe request did not finish")
	}
	if probeRes.ChannelID != "c1" || probeRes.Unavailable {
		t.Fatalf("probe result = %+v, want c1 success", probeRes)
	}
	h, _ = svc.ChannelHealthFor("c1")
	if h.HalfOpen || !h.Available || h.CooldownUntil != nil {
		t.Errorf("health after probe success = %+v, want closed and available", h)
	}

	res = svc.Review(context.Background(), review.ReviewRequest{Text: "after"})
	if res.ChannelID != "c1" || res.Unavailable {
		t.Fatalf("after result = %+v, want c1", res)
	}
	if c1Calls.Load() != 3 {
		t.Errorf("c1 calls after recovery = %d, want 3", c1Calls.Load())
	}
}

func TestServiceHalfOpenProbeFailureReopensCooldown(t *testing.T) {
	store := newStore(t, baseSet())
	var c1Calls, c2Calls atomic.Int64
	c1 := fakeTypesafe(t, 0.9, http.StatusInternalServerError, &c1Calls)
	c2 := fakeTypesafe(t, 0.9, 0, &c2Calls)
	addChannel(t, store, config.ReviewChannel{
		ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10,
		BaseURL: c1.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block",
		CooldownSec: 1,
	})
	addChannel(t, store, config.ReviewChannel{
		ID: "c2", Name: "C2", Provider: "typesafe", Enabled: true, Priority: 20,
		BaseURL: c2.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block",
	})
	svc := review.NewService(store)

	_ = svc.Review(context.Background(), review.ReviewRequest{Text: "first"})
	if c1Calls.Load() != 1 {
		t.Fatalf("first c1 calls = %d, want 1", c1Calls.Load())
	}
	time.Sleep(1100 * time.Millisecond)

	res := svc.Review(context.Background(), review.ReviewRequest{Text: "probe fail"})
	if res.ChannelID != "c2" || len(res.Attempts) != 2 || res.Attempts[0].Status != "error" {
		t.Fatalf("probe fail result = %+v, want c1 error then c2", res)
	}
	if c1Calls.Load() != 2 {
		t.Fatalf("c1 calls after failed probe = %d, want 2", c1Calls.Load())
	}
	h, _ := svc.ChannelHealthFor("c1")
	if h.Available || h.HalfOpen || h.CooldownUntil == nil || !h.CooldownUntil.After(time.Now()) {
		t.Errorf("health after failed probe = %+v, want reopened cooldown", h)
	}
	res = svc.Review(context.Background(), review.ReviewRequest{Text: "during reopened cooldown"})
	if res.ChannelID != "c2" || res.Attempts[0].Status != "cooldown" {
		t.Fatalf("during reopened cooldown = %+v, want c1 cooldown then c2", res)
	}
	if c1Calls.Load() != 2 {
		t.Errorf("c1 calls during reopened cooldown = %d, want 2", c1Calls.Load())
	}
}
