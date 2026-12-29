package review_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"safety-gateway/internal/config"
	"safety-gateway/internal/review"
	_ "safety-gateway/internal/review/openai"
	_ "safety-gateway/internal/review/typesafe"
)

func newStore(t *testing.T, set config.Settings) *config.Store {
	t.Helper()
	store, err := config.Open(filepath.Join(t.TempDir(), "review.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.UpdateSettings(set); err != nil {
		t.Fatalf("update settings: %v", err)
	}
	return store
}

func baseSet() config.Settings {
	set := config.DefaultSettings()
	set.LLMReviewEnabled = true
	set.DedupEnabled = false
	set.ReviewMaxConcurrency = 8
	set.ReviewQueueTimeoutMS = 1000
	return set
}

func addChannel(t *testing.T, store *config.Store, ch config.ReviewChannel) {
	t.Helper()
	if _, err := store.UpsertReviewChannel(ch); err != nil {
		t.Fatalf("upsert channel %s: %v", ch.ID, err)
	}
}

func fakeTypesafe(t *testing.T, score float64, status int, calls *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls != nil {
			calls.Add(1)
		}
		if status != 0 && status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "test",
			"answers": map[string]any{
				"safety": map[string]any{"type": "noul", "noul": score},
			},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func fakeOpenAI(t *testing.T, calls *atomic.Int64, inputs *[]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls != nil {
			calls.Add(1)
		}
		b, _ := io.ReadAll(r.Body)
		if inputs != nil {
			*inputs = append(*inputs, string(b))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"flagged":false,"categories":{},"category_scores":{"violence":0.01}}]}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestServicePriorityFailoverAndCooldown(t *testing.T) {
	store := newStore(t, baseSet())
	var c1Calls, c2Calls atomic.Int64
	c1 := fakeTypesafe(t, 0.9, http.StatusInternalServerError, &c1Calls)
	c2 := fakeTypesafe(t, 0.9, 0, &c2Calls)
	addChannel(t, store, config.ReviewChannel{ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10, BaseURL: c1.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block"})
	addChannel(t, store, config.ReviewChannel{ID: "c2", Name: "C2", Provider: "typesafe", Enabled: true, Priority: 20, BaseURL: c2.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block"})

	svc := review.NewService(store)
	res := svc.Review(context.Background(), review.ReviewRequest{Text: "hello"})
	if !res.Evaluated || res.Unavailable || res.RiskLevel != review.RiskNone || res.Action != review.ActionAllow {
		t.Fatalf("result = %+v, want allow/none", res)
	}
	if res.ChannelID != "c2" || res.Source != "typesafe" {
		t.Errorf("channel/source = %q/%q, want c2/typesafe", res.ChannelID, res.Source)
	}
	if len(res.Attempts) != 2 || res.Attempts[0].ChannelID != "c1" || res.Attempts[0].Status != "error" || res.Attempts[1].Status != "ok" {
		t.Fatalf("attempts = %+v, want c1 error then c2 ok", res.Attempts)
	}
	if c1Calls.Load() != 1 || c2Calls.Load() != 1 {
		t.Errorf("calls = %d/%d, want 1/1", c1Calls.Load(), c2Calls.Load())
	}

	// Second request: c1 is cooling down and must be skipped.
	res = svc.Review(context.Background(), review.ReviewRequest{Text: "hello again"})
	if res.ChannelID != "c2" || len(res.Attempts) != 2 || res.Attempts[0].Status != "cooldown" {
		t.Fatalf("second result attempts = %+v, want c1 cooldown then c2 ok", res.Attempts)
	}
	if c1Calls.Load() != 1 || c2Calls.Load() != 2 {
		t.Errorf("calls after cooldown = %d/%d, want 1/2", c1Calls.Load(), c2Calls.Load())
	}

	health := svc.Health()
	if len(health) != 2 {
		t.Fatalf("health entries = %d, want 2", len(health))
	}
	byID := map[string]review.ChannelHealth{}
	for _, h := range health {
		byID[h.ChannelID] = h
	}
	if byID["c1"].Available || byID["c1"].Errors != 1 || byID["c1"].CooldownUntil == nil {
		t.Errorf("c1 health = %+v, want unavailable with cooldown", byID["c1"])
	}
	if !byID["c2"].Available || byID["c2"].Succeeded != 2 {
		t.Errorf("c2 health = %+v, want available with 2 successes", byID["c2"])
	}
}

func TestServiceDedupAndConfigHash(t *testing.T) {
	set := baseSet()
	set.DedupEnabled = true
	set.DedupWindowSec = 60
	store := newStore(t, set)
	var calls atomic.Int64
	srv := fakeTypesafe(t, 0.9, 0, &calls)
	addChannel(t, store, config.ReviewChannel{ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10, BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block"})
	svc := review.NewService(store)

	first := svc.Review(context.Background(), review.ReviewRequest{Text: "same"})
	if first.Cached {
		t.Error("first result unexpectedly cached")
	}
	second := svc.Review(context.Background(), review.ReviewRequest{Text: "same"})
	if !second.Cached || !strings.Contains(second.Reason, "命中相同内容缓存") {
		t.Errorf("second result = %+v, want cached with reuse marker", second)
	}
	if calls.Load() != 1 {
		t.Errorf("calls = %d, want 1", calls.Load())
	}
	_ = svc.Review(context.Background(), review.ReviewRequest{Text: "different"})
	if calls.Load() != 2 {
		t.Errorf("calls after different text = %d, want 2", calls.Load())
	}

	// Changing the channel configuration must change the cache key.
	addChannel(t, store, config.ReviewChannel{ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10, BaseURL: srv.URL, Model: "m", BlockThreshold: 0.95, BlockIfBelow: true, Action: "block"})
	_ = svc.Review(context.Background(), review.ReviewRequest{Text: "same"})
	if calls.Load() != 3 {
		t.Errorf("calls after config change = %d, want 3", calls.Load())
	}
}

func TestServiceInputTooLong(t *testing.T) {
	store := newStore(t, baseSet())
	var c1Calls, c2Calls atomic.Int64
	c1 := fakeTypesafe(t, 0.9, 0, &c1Calls)
	c2 := fakeTypesafe(t, 0.9, 0, &c2Calls)
	addChannel(t, store, config.ReviewChannel{ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10, BaseURL: c1.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block", MaxInputChars: 5, InputOverflowPolicy: "reject"})
	addChannel(t, store, config.ReviewChannel{ID: "c2", Name: "C2", Provider: "typesafe", Enabled: true, Priority: 20, BaseURL: c2.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block", MaxInputChars: 100, InputOverflowPolicy: "clamp"})
	svc := review.NewService(store)

	res := svc.Review(context.Background(), review.ReviewRequest{Text: "1234567890"})
	if res.ChannelID != "c2" || res.InputTooLong || res.Unavailable {
		t.Fatalf("result = %+v, want c2 success after c1 input_too_long", res)
	}
	if len(res.Attempts) != 2 || res.Attempts[0].Status != "input_too_long" {
		t.Errorf("attempts = %+v, want c1 input_too_long then c2 ok", res.Attempts)
	}
	if c1Calls.Load() != 0 || c2Calls.Load() != 1 {
		t.Errorf("calls = %d/%d, want 0/1", c1Calls.Load(), c2Calls.Load())
	}

	// Only the rejecting channel: all failures are input_too_long.
	store2 := newStore(t, baseSet())
	c3 := fakeTypesafe(t, 0.9, 0, nil)
	addChannel(t, store2, config.ReviewChannel{ID: "c3", Name: "C3", Provider: "typesafe", Enabled: true, Priority: 10, BaseURL: c3.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block", MaxInputChars: 5, InputOverflowPolicy: "reject"})
	res = review.NewService(store2).Review(context.Background(), review.ReviewRequest{Text: "1234567890"})
	if !res.InputTooLong || res.ErrorCode != review.CodeInputTooLong || res.RiskLevel != review.RiskNone {
		t.Fatalf("result = %+v, want input_too_long/none", res)
	}
}

func TestServiceNoChannelsUnavailable(t *testing.T) {
	store := newStore(t, baseSet())
	res := review.NewService(store).Review(context.Background(), review.ReviewRequest{Text: "hello"})
	if !res.Unavailable || res.ErrorCode != review.CodeReviewUnavailable || res.RiskLevel != review.RiskUnavailable {
		t.Fatalf("result = %+v, want unavailable/review_unavailable", res)
	}
}

func TestServiceImageModes(t *testing.T) {
	img := review.ImageRef{Kind: review.ImageDataURI, MIME: "image/png", Data: "aGVsbG8="}
	text := "hello"

	t.Run("exclude", func(t *testing.T) {
		store := newStore(t, baseSet())
		var calls atomic.Int64
		var inputs []string
		srv := fakeOpenAI(t, &calls, &inputs)
		addChannel(t, store, config.ReviewChannel{ID: "o1", Name: "O1", Provider: "openai", Enabled: true, Priority: 10, BaseURL: srv.URL, Model: "omni-moderation-latest", BlockThreshold: 0.65, SuspiciousThreshold: 0.5, Action: "block"})
		res := review.NewService(store).Review(context.Background(), review.ReviewRequest{Text: text, Images: []review.ImageRef{img}, ImageMode: review.ImageExclude})
		if res.Unavailable || res.RiskLevel != review.RiskNone {
			t.Fatalf("result = %+v", res)
		}
		if res.Image.Mode != review.ImageExclude || res.Image.Total != 1 || res.Image.Skipped != 1 || res.Image.Reviewed != 0 {
			t.Errorf("image summary = %+v", res.Image)
		}
		if calls.Load() != 1 || len(inputs) != 1 || !strings.Contains(inputs[0], `"input":"hello"`) {
			t.Errorf("provider calls/input = %d/%v, want text-only input", calls.Load(), inputs)
		}
	})

	t.Run("mixed", func(t *testing.T) {
		store := newStore(t, baseSet())
		var calls atomic.Int64
		var inputs []string
		srv := fakeOpenAI(t, &calls, &inputs)
		addChannel(t, store, config.ReviewChannel{ID: "o1", Name: "O1", Provider: "openai", Enabled: true, Priority: 10, BaseURL: srv.URL, Model: "omni-moderation-latest", BlockThreshold: 0.65, SuspiciousThreshold: 0.5, Action: "block"})
		res := review.NewService(store).Review(context.Background(), review.ReviewRequest{Text: text, Images: []review.ImageRef{img}, ImageMode: review.ImageMixed})
		if res.Unavailable || res.RiskLevel != review.RiskNone {
			t.Fatalf("result = %+v", res)
		}
		if res.Image.Mode != review.ImageMixed || res.Image.Total != 1 || res.Image.Reviewed != 1 || res.Image.Skipped != 0 {
			t.Errorf("image summary = %+v", res.Image)
		}
		if calls.Load() != 1 || len(inputs) != 1 || !strings.Contains(inputs[0], `"type":"image_url"`) || !strings.Contains(inputs[0], `"type":"text"`) {
			t.Errorf("provider calls/input = %d/%v, want text+image input", calls.Load(), inputs)
		}
	})

	t.Run("separate", func(t *testing.T) {
		store := newStore(t, baseSet())
		var calls atomic.Int64
		var inputs []string
		srv := fakeOpenAI(t, &calls, &inputs)
		addChannel(t, store, config.ReviewChannel{ID: "o1", Name: "O1", Provider: "openai", Enabled: true, Priority: 10, BaseURL: srv.URL, Model: "omni-moderation-latest", BlockThreshold: 0.65, SuspiciousThreshold: 0.5, Action: "block"})
		res := review.NewService(store).Review(context.Background(), review.ReviewRequest{Text: text, Images: []review.ImageRef{img}, ImageMode: review.ImageSeparate})
		if res.Unavailable || res.RiskLevel != review.RiskNone {
			t.Fatalf("result = %+v", res)
		}
		if res.Image.Mode != review.ImageSeparate || res.Image.Total != 1 || res.Image.Reviewed != 1 || res.Image.TextRisk != review.RiskNone || res.Image.ImageRisk != review.RiskNone {
			t.Errorf("image summary = %+v", res.Image)
		}
		if calls.Load() != 2 || len(inputs) != 2 {
			t.Fatalf("provider calls = %d, want 2 (text pass + image pass)", calls.Load())
		}
		if !strings.Contains(inputs[0], `"input":"hello"`) {
			t.Errorf("text pass input = %s", inputs[0])
		}
		if !strings.Contains(inputs[1], `"type":"image_url"`) || strings.Contains(inputs[1], `"type":"text"`) {
			t.Errorf("image pass input = %s, want image only", inputs[1])
		}
	})
}

func TestServiceImageFailPolicyWithTextOnlyChannel(t *testing.T) {
	img := review.ImageRef{Kind: review.ImageURL, URL: "https://example.com/a.png"}
	for _, policy := range []string{"inherit", "allow", "error"} {
		t.Run(policy, func(t *testing.T) {
			set := baseSet()
			set.ImageFailPolicy = policy
			store := newStore(t, set)
			srv := fakeTypesafe(t, 0.9, 0, nil)
			addChannel(t, store, config.ReviewChannel{ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10, BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block"})
			res := review.NewService(store).Review(context.Background(), review.ReviewRequest{Text: "hello", Images: []review.ImageRef{img}, ImageMode: review.ImageMixed})
			switch policy {
			case "error":
				if !res.Unavailable || !res.ForceError || res.ErrorCode != review.CodeReviewUnavailable {
					t.Errorf("result = %+v, want force error/unavailable", res)
				}
			case "allow":
				if res.Unavailable || res.RiskLevel != review.RiskNone {
					t.Errorf("result = %+v, want text result to stand", res)
				}
			default:
				if !res.Unavailable || res.RiskLevel != review.RiskUnavailable {
					t.Errorf("result = %+v, want unavailable", res)
				}
			}
			if res.Image.SkippedReason != "no_image_channel" {
				t.Errorf("skipped reason = %q, want no_image_channel", res.Image.SkippedReason)
			}
		})
	}
}

func TestServiceTestChannel(t *testing.T) {
	store := newStore(t, baseSet())
	srv := fakeTypesafe(t, 0.9, 0, nil)
	svc := review.NewService(store)
	ch := config.ReviewChannel{ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block"}
	res, err := svc.TestChannel(context.Background(), ch)
	if err != nil {
		t.Fatalf("test channel: %v", err)
	}
	if res.RiskLevel != review.RiskNone || res.Action != review.ActionAllow {
		t.Errorf("result = %+v, want allow/none", res)
	}
	if _, err := svc.TestChannel(context.Background(), config.ReviewChannel{ID: "bad", Name: "Bad", Provider: "nope"}); err == nil {
		t.Error("unknown provider accepted")
	}
}

func TestServiceDedupCoalescesConcurrentRequests(t *testing.T) {
	set := baseSet()
	set.DedupEnabled = true
	set.DedupWindowSec = 60
	store := newStore(t, set)
	var calls atomic.Int64
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		<-release
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "test",
			"answers": map[string]any{
				"safety": map[string]any{"type": "noul", "noul": 0.9},
			},
		})
	}))
	t.Cleanup(srv.Close)
	addChannel(t, store, config.ReviewChannel{ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10, BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block"})
	svc := review.NewService(store)

	const n = 20
	start := make(chan struct{})
	results := make(chan review.ModelResult, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- svc.Review(context.Background(), review.ReviewRequest{Text: "same concurrent"})
		}()
	}
	close(start)
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if calls.Load() == 0 {
		t.Fatal("provider was never called")
	}
	time.Sleep(50 * time.Millisecond)
	releaseAll()
	wg.Wait()
	close(results)

	if got := calls.Load(); got != 1 {
		t.Fatalf("provider calls = %d, want 1 (concurrent identical requests must coalesce)", got)
	}
	cached := 0
	for res := range results {
		if res.Unavailable || res.RiskLevel != review.RiskNone || res.Action != review.ActionAllow {
			t.Fatalf("result = %+v, want allow/none", res)
		}
		if res.Cached {
			cached++
		}
	}
	if cached != n-1 {
		t.Errorf("cached results = %d, want %d (leader fresh, waiters reused)", cached, n-1)
	}
}

func TestServiceDedupCoalescesConcurrentFailureWithoutCaching(t *testing.T) {
	set := baseSet()
	set.DedupEnabled = true
	set.DedupWindowSec = 60
	store := newStore(t, set)
	var calls atomic.Int64
	var fail atomic.Bool
	fail.Store(true)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		<-release
		if fail.Load() {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "test",
			"answers": map[string]any{
				"safety": map[string]any{"type": "noul", "noul": 0.9},
			},
		})
	}))
	t.Cleanup(srv.Close)
	addChannel(t, store, config.ReviewChannel{ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10, BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block"})
	svc := review.NewService(store)

	const n = 10
	start := make(chan struct{})
	results := make(chan review.ModelResult, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- svc.Review(context.Background(), review.ReviewRequest{Text: "same failing"})
		}()
	}
	close(start)
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if calls.Load() == 0 {
		t.Fatal("provider was never called")
	}
	time.Sleep(50 * time.Millisecond)
	releaseAll()
	wg.Wait()
	close(results)

	if got := calls.Load(); got != 1 {
		t.Fatalf("provider calls = %d, want 1 (concurrent identical failures coalesce)", got)
	}
	for res := range results {
		if !res.Unavailable || res.ErrorCode != review.CodeReviewUnavailable {
			t.Fatalf("result = %+v, want unavailable", res)
		}
	}

	// A failure must never be cached: once the provider recovers, the next
	// request must reach it and succeed.
	fail.Store(false)
	res := svc.Review(context.Background(), review.ReviewRequest{Text: "same failing"})
	if res.Unavailable || res.RiskLevel != review.RiskNone || res.Action != review.ActionAllow {
		t.Fatalf("recovered result = %+v, want allow/none", res)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("provider calls after recovery = %d, want 2", got)
	}
}

func TestServiceDedupWaiterTakesOverWhenLeaderCancels(t *testing.T) {
	set := baseSet()
	set.DedupEnabled = true
	set.DedupWindowSec = 60
	store := newStore(t, set)
	var calls atomic.Int64
	firstStarted := make(chan struct{})
	var firstOnce sync.Once
	releaseSecond := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(releaseSecond) }) }
	defer releaseAll()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			firstOnce.Do(func() { close(firstStarted) })
			select {
			case <-r.Context().Done():
			case <-time.After(200 * time.Millisecond):
			}
			return
		}
		<-releaseSecond
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "test",
			"answers": map[string]any{
				"safety": map[string]any{"type": "noul", "noul": 0.9},
			},
		})
	}))
	t.Cleanup(srv.Close)
	addChannel(t, store, config.ReviewChannel{ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10, BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block"})
	svc := review.NewService(store)

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderDone := make(chan review.ModelResult, 1)
	go func() {
		leaderDone <- svc.Review(leaderCtx, review.ReviewRequest{Text: "same cancel"})
	}()
	select {
	case <-firstStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("leader never reached provider")
	}
	followerDone := make(chan review.ModelResult, 1)
	go func() {
		followerDone <- svc.Review(context.Background(), review.ReviewRequest{Text: "same cancel"})
	}()
	time.Sleep(50 * time.Millisecond)
	cancelLeader()

	leaderRes := <-leaderDone
	if !leaderRes.Unavailable {
		t.Fatalf("leader result = %+v, want unavailable after cancel", leaderRes)
	}
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("provider calls = %d, want 2 (waiter must take over after leader cancel)", got)
	}
	releaseAll()
	followerRes := <-followerDone
	if followerRes.Unavailable || followerRes.RiskLevel != review.RiskNone || followerRes.Action != review.ActionAllow {
		t.Fatalf("follower result = %+v, want allow/none", followerRes)
	}
}

func TestServiceHealthReportsSaturation(t *testing.T) {
	store := newStore(t, baseSet())
	var calls atomic.Int64
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		<-release
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "test",
			"answers": map[string]any{
				"safety": map[string]any{"type": "noul", "noul": 0.9},
			},
		})
	}))
	t.Cleanup(srv.Close)
	addChannel(t, store, config.ReviewChannel{ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10, BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block", MaxConcurrency: 1})
	svc := review.NewService(store)

	done := make(chan review.ModelResult, 1)
	go func() {
		done <- svc.Review(context.Background(), review.ReviewRequest{Text: "busy"})
	}()
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if calls.Load() == 0 {
		t.Fatal("provider was never called")
	}
	h := svc.Health()[0]
	if h.Available || !h.Saturated || h.Active != 1 {
		t.Fatalf("saturated health = %+v, want available=false saturated=true active=1", h)
	}
	releaseAll()
	res := <-done
	if res.Unavailable || res.RiskLevel != review.RiskNone {
		t.Fatalf("result = %+v, want allow/none", res)
	}
	h = svc.Health()[0]
	if !h.Available || h.Saturated || h.Active != 0 {
		t.Fatalf("recovered health = %+v, want available=true saturated=false active=0", h)
	}
}

func TestServiceChannelInputLimitOverridesGlobalDefault(t *testing.T) {
	set := baseSet()
	set.MaxStateChars = 20
	set.DedupEnabled = false
	store := newStore(t, set)
	var mu sync.Mutex
	var states []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			State string `json:"state"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		states = append(states, body.State)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "test",
			"answers": map[string]any{
				"safety": map[string]any{"type": "noul", "noul": 0.9},
			},
		})
	}))
	t.Cleanup(srv.Close)
	addChannel(t, store, config.ReviewChannel{
		ID: "long", Name: "Long", Provider: "typesafe", Enabled: true, Priority: 10,
		BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block",
		MaxInputChars: 100000, InputOverflowPolicy: "clamp",
	})
	svc := review.NewService(store)

	reviewWith := func(textLen int) review.ModelResult {
		full := strings.Repeat("a", textLen)
		return svc.Review(context.Background(), review.ReviewRequest{
			Text:       strings.Repeat("a", 20),
			ScopeTexts: map[review.Scope]string{review.ScopeLatestTurn: full},
			Scopes:     []review.Scope{review.ScopeLatestTurn},
			ImageMode:  review.ImageExclude,
		})
	}

	scopeLabel := len("[latest_turn]\n")
	res := reviewWith(100000 - scopeLabel)
	if res.Unavailable || res.InputTooLong || len(res.Attempts) != 1 || res.Attempts[0].InputClamped {
		t.Fatalf("100k result = %+v, attempts=%+v", res, res.Attempts)
	}
	mu.Lock()
	if got := len(states[len(states)-1]); got != 100000 {
		t.Errorf("100k channel state len = %d, want 100000", got)
	}
	mu.Unlock()

	if _, err := store.UpsertReviewChannel(config.ReviewChannel{
		ID: "long", Name: "Long", Provider: "typesafe", Enabled: true, Priority: 10,
		BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block",
		MaxInputChars: 200000, InputOverflowPolicy: "clamp",
	}); err != nil {
		t.Fatalf("update channel: %v", err)
	}
	res = reviewWith(200000 - scopeLabel)
	if res.Unavailable || res.InputTooLong || len(res.Attempts) != 1 || res.Attempts[0].InputClamped {
		t.Fatalf("200k result = %+v, attempts=%+v", res, res.Attempts)
	}
	mu.Lock()
	if got := len(states[len(states)-1]); got != 200000 {
		t.Errorf("200k channel state len = %d, want 200000", got)
	}
	mu.Unlock()

	// Clamp below the channel limit is visible in the attempt.
	if _, err := store.UpsertReviewChannel(config.ReviewChannel{
		ID: "long", Name: "Long", Provider: "typesafe", Enabled: true, Priority: 10,
		BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block",
		MaxInputChars: 100, InputOverflowPolicy: "clamp",
	}); err != nil {
		t.Fatalf("update clamp channel: %v", err)
	}
	res = reviewWith(200)
	if res.Unavailable || res.InputTooLong || len(res.Attempts) != 1 || !res.Attempts[0].InputClamped {
		t.Fatalf("clamped result = %+v, attempts=%+v", res, res.Attempts)
	}
	mu.Lock()
	if got := len(states[len(states)-1]); got != 100 {
		t.Errorf("clamped channel state len = %d, want 100", got)
	}
	mu.Unlock()

	// Reject uses the same channel limit and reports input_too_long.
	if _, err := store.UpsertReviewChannel(config.ReviewChannel{
		ID: "long", Name: "Long", Provider: "typesafe", Enabled: true, Priority: 10,
		BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true, Action: "block",
		MaxInputChars: 100, InputOverflowPolicy: "reject",
	}); err != nil {
		t.Fatalf("update reject channel: %v", err)
	}
	res = reviewWith(200)
	if !res.InputTooLong || res.ErrorCode != review.CodeInputTooLong {
		t.Fatalf("reject result = %+v, want input_too_long", res)
	}
}
