package admin

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"safety-gateway/internal/config"
)

func TestSettingsModerationConfigAndKeys(t *testing.T) {
	h, store := newTestHandler(t)
	token := loginToken(t, h)

	// Defaults are returned in the settings view without raw key fields.
	w := doJSON(t, h, http.MethodGet, "/api/settings", token, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET settings = %d %s", w.Code, w.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if got["moderation_api_enabled"] != false || got["moderation_api_addr"] != config.DefaultModerationAPIAddr {
		t.Fatalf("moderation defaults = %v / %v", got["moderation_api_enabled"], got["moderation_api_addr"])
	}
	if _, ok := got["moderation_api_keys"]; ok {
		t.Fatalf("settings leaked raw moderation keys: %v", got)
	}
	if masked, ok := got["moderation_api_keys_masked"].([]any); !ok || len(masked) != 0 {
		t.Fatalf("masked keys = %#v, want empty array", got["moderation_api_keys_masked"])
	}
	if got["moderation_api_key_configured"] != false {
		t.Fatalf("configured = %v, want false", got["moderation_api_key_configured"])
	}

	// Enabling, setting the address, and adding keys works in one patch.
	w = doJSON(t, h, http.MethodPut, "/api/settings", token, map[string]any{
		"moderation_api_enabled":  true,
		"moderation_api_addr":     "127.0.0.1:18082",
		"new_moderation_api_keys": []string{"key-one-1234567890", "key-two-1234567890", "key-one-1234567890"},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("PUT settings = %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "key-one-1234567890") || strings.Contains(w.Body.String(), "key-two-1234567890") {
		t.Fatalf("PUT response leaked raw key: %s", w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode updated settings: %v", err)
	}
	if got["moderation_api_enabled"] != true || got["moderation_api_addr"] != "127.0.0.1:18082" || got["moderation_api_key_configured"] != true {
		t.Fatalf("updated settings = %v", got)
	}
	masked, ok := got["moderation_api_keys_masked"].([]any)
	if !ok || len(masked) != 2 || masked[0] == "key-one-1234567890" || masked[1] == "key-two-1234567890" {
		t.Fatalf("masked keys = %#v", got["moderation_api_keys_masked"])
	}
	if keys := store.ModerationAPIKeys(); len(keys) != 2 || keys[0] != "key-one-1234567890" || keys[1] != "key-two-1234567890" {
		t.Fatalf("stored keys = %v", keys)
	}

	// /api/state uses the same masked view.
	w = doJSON(t, h, http.MethodGet, "/api/state", token, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET state = %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "key-one-1234567890") {
		t.Fatalf("state leaked raw moderation key: %s", w.Body.String())
	}
	var state struct {
		Settings map[string]any `json:"settings"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &state); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if state.Settings["moderation_api_key_configured"] != true {
		t.Fatalf("state settings = %v", state.Settings)
	}

	// Remove one key by index, then add another key.
	w = doJSON(t, h, http.MethodPut, "/api/settings", token, map[string]any{
		"remove_moderation_api_keys": []int{0},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("remove key = %d %s", w.Code, w.Body.String())
	}
	if keys := store.ModerationAPIKeys(); len(keys) != 1 || keys[0] != "key-two-1234567890" {
		t.Fatalf("keys after remove = %v", keys)
	}
	w = doJSON(t, h, http.MethodPut, "/api/settings", token, map[string]any{
		"new_moderation_api_keys": []string{"key-three-1234567890"},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("add key = %d %s", w.Code, w.Body.String())
	}
	if keys := store.ModerationAPIKeys(); len(keys) != 2 || keys[1] != "key-three-1234567890" {
		t.Fatalf("keys after add = %v", keys)
	}

	// Clear all keys.
	w = doJSON(t, h, http.MethodPut, "/api/settings", token, map[string]any{
		"clear_moderation_api_keys": true,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("clear keys = %d %s", w.Code, w.Body.String())
	}
	if keys := store.ModerationAPIKeys(); len(keys) != 0 {
		t.Fatalf("keys after clear = %v", keys)
	}

	// Validation errors leave the stored configuration intact.
	for _, patch := range []map[string]any{
		{"moderation_api_addr": "not-an-address"},
		{"moderation_api_addr": "127.0.0.1:99999"},
		{"moderation_api_addr": "127.0.0.1:8082 extra"},
		{"new_moderation_api_keys": []string{"contains space"}},
		{"new_moderation_api_keys": []string{strings.Repeat("k", 513)}},
		{"clear_moderation_api_keys": "yes"},
		{"remove_moderation_api_keys": "0"},
		{"unknown_field": true},
	} {
		w = doJSON(t, h, http.MethodPut, "/api/settings", token, patch)
		if w.Code != http.StatusBadRequest {
			t.Errorf("patch %v status = %d, want 400, body = %s", patch, w.Code, w.Body.String())
		}
	}
	if keys := store.ModerationAPIKeys(); len(keys) != 0 {
		t.Fatalf("invalid patches changed keys: %v", keys)
	}
	if set := store.Settings(); set.ModerationAPIAddr != "127.0.0.1:18082" || !set.ModerationAPIEnabled {
		t.Fatalf("invalid patches changed settings: %+v", set)
	}
}

func TestVersionLiveModerationStatus(t *testing.T) {
	h, _ := newVersionHandler(t, &Info{Version: "dev"})
	h.SetModerationStatus(func() (string, string) {
		return "127.0.0.1:18082", "listen tcp: address already in use"
	})
	w := getWithToken(t, h, "/api/version", "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/version = %d", w.Code)
	}
	var got map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode version: %v", err)
	}
	if got["moderation_addr"] != "127.0.0.1:18082" || got["moderation_error"] != "listen tcp: address already in use" {
		t.Fatalf("live moderation status = %q / %q", got["moderation_addr"], got["moderation_error"])
	}
}

func TestLocalRulePreviewPerRuleScopesAndDefaults(t *testing.T) {
	h, store := newTestHandler(t)
	token := loginToken(t, h)
	for _, rule := range []config.LocalRule{
		{
			ID: "r-system", Name: "System secret", Enabled: true, RiskLevel: "risky", MatchType: "keywords",
			Scopes: []string{"system"}, KeywordGroups: [][]string{{"system secret"}}, WindowChars: 400, MinMatches: 1,
		},
		{
			ID: "r-latest", Name: "Latest secret", Enabled: true, RiskLevel: "risky", MatchType: "keywords",
			Scopes: []string{"latest_turn"}, KeywordGroups: [][]string{{"latest secret"}}, WindowChars: 400, MinMatches: 1,
		},
	} {
		if _, err := store.UpsertLocalRule(rule); err != nil {
			t.Fatalf("upsert %s: %v", rule.ID, err)
		}
	}
	body := `{"model":"m","messages":[{"role":"system","content":"system secret"},{"role":"user","content":"hello"},{"role":"tool","content":"latest secret"}]}`
	type previewResult struct {
		Hits []struct {
			RuleID string `json:"rule_id"`
			Scope  string `json:"scope"`
		} `json:"hits"`
	}
	run := func(scopes []string) previewResult {
		t.Helper()
		payload := map[string]any{"body": body, "path": "/v1/chat/completions"}
		if scopes != nil {
			payload["scopes"] = scopes
		}
		w := doJSON(t, h, http.MethodPost, "/api/local-rules/preview", token, payload)
		if w.Code != http.StatusOK {
			t.Fatalf("preview scopes=%v = %d %s", scopes, w.Code, w.Body.String())
		}
		var out previewResult
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode preview: %v", err)
		}
		return out
	}
	if got := run(nil); len(got.Hits) != 1 || got.Hits[0].RuleID != "r-latest" || got.Hits[0].Scope != "latest_turn" {
		t.Fatalf("default preview scopes = latest_turn should hit r-latest: %+v", got.Hits)
	}
	if got := run([]string{"current_user"}); len(got.Hits) != 0 {
		t.Fatalf("current_user preview should not hit latest_turn rule: %+v", got.Hits)
	}
	if got := run([]string{"latest_turn"}); len(got.Hits) != 1 || got.Hits[0].RuleID != "r-latest" || got.Hits[0].Scope != "latest_turn" {
		t.Fatalf("latest_turn preview = %+v", got.Hits)
	}
	if got := run([]string{"system"}); len(got.Hits) != 1 || got.Hits[0].RuleID != "r-system" || got.Hits[0].Scope != "system" {
		t.Fatalf("system preview = %+v", got.Hits)
	}
	if got := run([]string{"latest_turn", "system"}); len(got.Hits) != 2 {
		t.Fatalf("combined preview = %+v, want 2 hits", got.Hits)
	}
	// Invalid scopes are ignored; valid ones remain usable, matching model preview behavior.
	if got := run([]string{"bogus", "system"}); len(got.Hits) != 1 || got.Hits[0].RuleID != "r-system" {
		t.Fatalf("mixed preview = %+v", got.Hits)
	}
}

func TestLocalRulesAPIScopesValidation(t *testing.T) {
	h, _ := newFeatureHandler(t)
	token := loginToken(t, h)
	base := map[string]any{
		"id": "scope-rule", "name": "Scope rule", "enabled": true, "risk_level": "risky",
		"match_type": "keywords", "scopes": []string{"latest_turn", "system"},
		"keyword_groups": [][]string{{"secret"}},
	}
	w := doJSON(t, h, http.MethodPost, "/api/local-rules", token, base)
	if w.Code != http.StatusOK {
		t.Fatalf("create = %d %s", w.Code, w.Body.String())
	}
	var created config.LocalRule
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if len(created.Scopes) != 2 || created.Scopes[0] != "latest_turn" || created.Scopes[1] != "system" {
		t.Fatalf("created scopes = %v", created.Scopes)
	}
	for _, bad := range [][]string{{}, {"bogus"}, {"system", "system"}} {
		payload := map[string]any{
			"id": "bad-scope", "name": "Bad", "enabled": true, "risk_level": "risky",
			"match_type": "keywords", "scopes": bad, "keyword_groups": [][]string{{"secret"}},
		}
		if bad == nil || len(bad) == 0 {
			// Missing/empty scopes normalize to latest_turn; explicit empty is allowed as a default.
			w = doJSON(t, h, http.MethodPost, "/api/local-rules", token, payload)
			if w.Code != http.StatusOK {
				t.Fatalf("empty scopes create = %d %s", w.Code, w.Body.String())
			}
			var emptyCreated config.LocalRule
			if err := json.Unmarshal(w.Body.Bytes(), &emptyCreated); err != nil {
				t.Fatalf("decode empty scopes rule: %v", err)
			}
			if len(emptyCreated.Scopes) != 1 || emptyCreated.Scopes[0] != "latest_turn" {
				t.Fatalf("empty scopes normalized to %v, want [latest_turn]", emptyCreated.Scopes)
			}
			continue
		}
		w = doJSON(t, h, http.MethodPost, "/api/local-rules", token, payload)
		if w.Code != http.StatusBadRequest {
			t.Errorf("bad scopes %v = %d %s, want 400", bad, w.Code, w.Body.String())
		}
	}
}
