package review_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"safety-gateway/internal/config"
	"safety-gateway/internal/review"
)

func stressIntEnv(t *testing.T, name string, fallback int) int {
	t.Helper()
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		t.Fatalf("invalid %s=%q", name, raw)
	}
	return v
}

func TestStressConcurrentCoalescing(t *testing.T) {
	set := baseSet()
	set.DedupEnabled = true
	set.DedupWindowSec = 60
	store := newStore(t, set)
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		time.Sleep(20 * time.Millisecond)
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
		ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10,
		BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true,
	})
	svc := review.NewService(store)

	const goroutines = 128
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res := svc.Review(context.Background(), review.ReviewRequest{Text: "same concurrent stress input"})
			if res.Unavailable || res.RiskLevel != review.RiskNone || !res.Evaluated {
				errs <- fmt.Errorf("unexpected result: %+v", res)
			}
		}()
	}
	started := time.Now()
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("provider calls = %d, want 1 coalesced call for %d concurrent identical requests", calls.Load(), goroutines)
	}
	t.Logf("coalesced %d concurrent requests into %d provider call in %v", goroutines, calls.Load(), time.Since(started))
}

func TestStressConcurrentUniqueReviews(t *testing.T) {
	workers := stressIntEnv(t, "STRESS_WORKERS", 16)
	perWorker := stressIntEnv(t, "STRESS_REQUESTS", 40)
	total := workers * perWorker

	set := baseSet()
	set.ReviewMaxConcurrency = 32
	set.ReviewQueueTimeoutMS = 10000
	store := newStore(t, set)
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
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
		ID: "c1", Name: "C1", Provider: "typesafe", Enabled: true, Priority: 10,
		BaseURL: srv.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true,
		MaxConcurrency: 64,
	})
	svc := review.NewService(store)

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, total)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			<-start
			for i := 0; i < perWorker; i++ {
				text := fmt.Sprintf("stress-%d-%d", worker, i)
				res := svc.Review(context.Background(), review.ReviewRequest{Text: text})
				if res.Unavailable || res.InputTooLong || res.RiskLevel != review.RiskNone || !res.Evaluated {
					errs <- fmt.Errorf("%s: unexpected result: %+v", text, res)
					return
				}
			}
		}(w)
	}
	started := time.Now()
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	elapsed := time.Since(started)
	if calls.Load() != int64(total) {
		t.Fatalf("provider calls = %d, want %d", calls.Load(), total)
	}
	t.Logf("stress: %d unique requests, %d workers, %v total, %.0f req/s", total, workers, elapsed, float64(total)/elapsed.Seconds())
}

func TestStressConcurrentFailover(t *testing.T) {
	workers := stressIntEnv(t, "STRESS_WORKERS", 16)
	perWorker := stressIntEnv(t, "STRESS_REQUESTS", 20)
	total := workers * perWorker

	set := baseSet()
	set.ReviewMaxConcurrency = 32
	set.ReviewQueueTimeoutMS = 10000
	store := newStore(t, set)
	var primaryCalls, backupCalls atomic.Int64
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(primary.Close)
	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backupCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "test",
			"answers": map[string]any{
				"safety": map[string]any{"type": "noul", "noul": 0.9},
			},
		})
	}))
	t.Cleanup(backup.Close)
	addChannel(t, store, config.ReviewChannel{
		ID: "primary", Name: "Primary", Provider: "typesafe", Enabled: true, Priority: 10,
		BaseURL: primary.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true,
	})
	addChannel(t, store, config.ReviewChannel{
		ID: "backup", Name: "Backup", Provider: "typesafe", Enabled: true, Priority: 20,
		BaseURL: backup.URL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true,
	})
	svc := review.NewService(store)

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, total)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			<-start
			for i := 0; i < perWorker; i++ {
				res := svc.Review(context.Background(), review.ReviewRequest{Text: fmt.Sprintf("failover-%d-%d", worker, i)})
				if res.Unavailable || res.ChannelID != "backup" {
					errs <- fmt.Errorf("failover result = %+v, want backup success", res)
					return
				}
			}
		}(w)
	}
	started := time.Now()
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if backupCalls.Load() != int64(total) {
		t.Fatalf("backup calls = %d, want %d", backupCalls.Load(), total)
	}
	if primaryCalls.Load() > int64(total) || primaryCalls.Load() < 1 {
		t.Fatalf("primary calls = %d, want 1..%d (cooldown should skip it)", primaryCalls.Load(), total)
	}
	t.Logf("failover stress: %d requests in %v, primary=%d backup=%d", total, time.Since(started), primaryCalls.Load(), backupCalls.Load())
}
