package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func contextIntPtr(v int) *int { return &v }

func TestProxyRecentContextWindow(t *testing.T) {
	var mu sync.Mutex
	var states []string
	reviewSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var payload struct {
			State string `json:"state"`
		}
		_ = json.Unmarshal(b, &payload)
		mu.Lock()
		states = append(states, payload.State)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"test","answers":{"safety":{"type":"noul","noul":0.9}}}`))
	}))
	defer reviewSrv.Close()

	set := baseSettings(t, reviewSrv.URL, newFakeUpstream(t, `{"ok":true}`))
	set.ReviewContextMessages = 2
	h, _ := newReviewHandler(t, set, typesafeChannel("ts1", reviewSrv.URL))
	body := `{"model":"test","messages":[
		{"role":"system","content":"system prompt"},
		{"role":"user","content":"earlier"},
		{"role":"assistant","content":"prior"},
		{"role":"user","content":"latest"}
	]}`
	rec := serve(t, h, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(states) != 1 {
		t.Fatalf("provider calls = %d, want 1", len(states))
	}
	want := "[recent_context]\n[user]\nearlier\n\n[assistant]\nprior\n\n[latest_turn]\nlatest"
	if states[0] != want {
		t.Fatalf("provider state = %q, want %q", states[0], want)
	}
}

func TestModerationRawBodyRecentContextWindow(t *testing.T) {
	var mu sync.Mutex
	var states []string
	reviewSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var payload struct {
			State string `json:"state"`
		}
		_ = json.Unmarshal(b, &payload)
		mu.Lock()
		states = append(states, payload.State)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"test","answers":{"safety":{"type":"noul","noul":0.9}}}`))
	}))
	defer reviewSrv.Close()

	set := baseSettings(t, reviewSrv.URL, "")
	set.LocalRulesEnabled = false
	set.LLMReviewEnabled = true
	set.ReviewContextMessages = 2
	ch := typesafeChannel("ts-mod", reviewSrv.URL)
	ch.Model = "test-model"
	m, _, _ := newModerationTestHandler(t, set, nil, ch)
	body := mustJSON(t, map[string]any{
		"path": "/v1/chat/completions",
		"body": map[string]any{
			"model": "test-model",
			"messages": []map[string]string{
				{"role": "user", "content": "earlier"},
				{"role": "assistant", "content": "prior"},
				{"role": "user", "content": "latest"},
			},
		},
	})
	rec := moderationCall(m, http.MethodPost, ModerationPath, "", "", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("moderation status = %d, body = %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(states) != 1 {
		t.Fatalf("provider calls = %d, want 1", len(states))
	}
	want := "[recent_context]\n[user]\nearlier\n\n[assistant]\nprior\n\n[latest_turn]\nlatest"
	if states[0] != want {
		t.Fatalf("provider state = %q, want %q", states[0], want)
	}
}

func TestProxyChannelContextOverrideZeroAndOverlapDedupe(t *testing.T) {
	var mu sync.Mutex
	var states []string
	reviewSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var payload struct {
			State string `json:"state"`
		}
		_ = json.Unmarshal(b, &payload)
		mu.Lock()
		states = append(states, payload.State)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"test","answers":{"safety":{"type":"noul","noul":0.9}}}`))
	}))
	defer reviewSrv.Close()

	set := baseSettings(t, reviewSrv.URL, newFakeUpstream(t, `{"ok":true}`))
	set.ReviewContextMessages = 3
	set.ReviewScopes = []string{"current_user", "latest_turn"}
	ch := typesafeChannel("ts1", reviewSrv.URL)
	ch.ContextMessages = contextIntPtr(0)
	h, _ := newReviewHandler(t, set, ch)
	body := `{"model":"test","messages":[
		{"role":"user","content":"earlier"},
		{"role":"assistant","content":"prior"},
		{"role":"user","content":"latest"}
	]}`
	rec := serve(t, h, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(states) != 1 {
		t.Fatalf("provider calls = %d, want 1", len(states))
	}
	if states[0] != "[latest_turn]\nlatest" {
		t.Fatalf("provider state = %q, want deduped latest_turn only", states[0])
	}
	if strings.Contains(states[0], "[recent_context]") {
		t.Fatalf("explicit channel 0 should disable context: %q", states[0])
	}
}
