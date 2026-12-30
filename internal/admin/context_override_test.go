package admin

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestAdminSettingsContextWindowAPI(t *testing.T) {
	h, _ := newFeatureHandler(t)
	token := loginToken(t, h)

	w := doJSON(t, h, http.MethodPut, "/api/settings", token, map[string]any{
		"review_context_messages": 4,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("update context setting status = %d, body = %s", w.Code, w.Body.String())
	}
	var got struct {
		ReviewContextMessages int `json:"review_context_messages"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.ReviewContextMessages != 4 {
		t.Fatalf("context setting = %d err=%v", got.ReviewContextMessages, err)
	}
	w = doJSON(t, h, http.MethodPut, "/api/settings", token, map[string]any{
		"review_context_messages": 21,
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid context setting status = %d, want 400", w.Code)
	}
}

func TestAdminChannelNullableOverridesAPI(t *testing.T) {
	h, store := newFeatureHandler(t)
	token := loginToken(t, h)
	base := map[string]any{
		"id": "ts1", "name": "TypeSafe", "provider": "typesafe",
		"base_url": "https://api.typesafe.ai", "model": "jev-latest",
		"block_threshold": 0.5, "block_if_below": true,
	}

	w := doJSON(t, h, http.MethodPost, "/api/review-channels", token, base)
	if w.Code != http.StatusOK {
		t.Fatalf("create status = %d, body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"cooldown_sec":null`) || !strings.Contains(w.Body.String(), `"context_messages":null`) {
		t.Fatalf("create response missing null overrides: %s", w.Body.String())
	}
	stored, _ := store.GetReviewChannel("ts1")
	if stored.CooldownSec != nil || stored.ContextMessages != nil {
		t.Fatalf("stored defaults = %+v / %+v, want nil", stored.CooldownSec, stored.ContextMessages)
	}

	update := map[string]any{}
	for k, v := range base {
		update[k] = v
	}
	update["cooldown_sec"] = 0
	update["context_messages"] = 0
	w = doJSON(t, h, http.MethodPut, "/api/review-channels/ts1", token, update)
	if w.Code != http.StatusOK {
		t.Fatalf("update explicit zero status = %d, body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"cooldown_sec":0`) || !strings.Contains(w.Body.String(), `"context_messages":0`) {
		t.Fatalf("update response missing explicit zero: %s", w.Body.String())
	}
	stored, _ = store.GetReviewChannel("ts1")
	if stored.CooldownSec == nil || *stored.CooldownSec != 0 || stored.ContextMessages == nil || *stored.ContextMessages != 0 {
		t.Fatalf("stored explicit zero = %+v / %+v", stored.CooldownSec, stored.ContextMessages)
	}

	update["cooldown_sec"] = 45
	update["context_messages"] = 3
	w = doJSON(t, h, http.MethodPut, "/api/review-channels/ts1", token, update)
	if w.Code != http.StatusOK {
		t.Fatalf("update override status = %d, body = %s", w.Code, w.Body.String())
	}
	stored, _ = store.GetReviewChannel("ts1")
	if stored.CooldownSec == nil || *stored.CooldownSec != 45 || stored.ContextMessages == nil || *stored.ContextMessages != 3 {
		t.Fatalf("stored overrides = %+v / %+v", stored.CooldownSec, stored.ContextMessages)
	}

	update["context_messages"] = 21
	if w := doJSON(t, h, http.MethodPut, "/api/review-channels/ts1", token, update); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid context override status = %d, want 400", w.Code)
	}
	update["context_messages"] = 3
	update["cooldown_sec"] = -1
	if w := doJSON(t, h, http.MethodPut, "/api/review-channels/ts1", token, update); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid cooldown override status = %d, want 400", w.Code)
	}
}
