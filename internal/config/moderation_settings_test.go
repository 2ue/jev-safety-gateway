package config

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestModerationAPISettingsAndKeyStorage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "moderation-settings.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	def := s.Settings()
	if def.ModerationAPIEnabled || def.ModerationAPIAddr != DefaultModerationAPIAddr {
		t.Fatalf("moderation defaults = %+v", def)
	}
	if keys := s.ModerationAPIKeys(); len(keys) != 0 {
		t.Fatalf("default keys = %v", keys)
	}

	next, err := s.PatchSettings(map[string]json.RawMessage{
		"moderation_api_enabled":  json.RawMessage(`true`),
		"moderation_api_addr":     json.RawMessage(`"127.0.0.1:18082"`),
		"new_moderation_api_keys": json.RawMessage(`["key-one-1234567890","key-two-1234567890","key-one-1234567890"]`),
	})
	if err != nil {
		t.Fatalf("patch moderation settings: %v", err)
	}
	if !next.ModerationAPIEnabled || next.ModerationAPIAddr != "127.0.0.1:18082" {
		t.Fatalf("patched settings = %+v", next)
	}
	if keys := s.ModerationAPIKeys(); len(keys) != 2 || keys[0] != "key-one-1234567890" || keys[1] != "key-two-1234567890" {
		t.Fatalf("stored keys = %v", keys)
	}
	// Raw keys live outside the settings JSON blob.
	raw, err := s.getSetting("settings")
	if err != nil {
		t.Fatalf("read settings row: %v", err)
	}
	if strings.Contains(raw, "key-one-1234567890") || strings.Contains(raw, "key-two-1234567890") {
		t.Fatalf("settings blob contains raw moderation key: %s", raw)
	}
	select {
	case <-s.SettingsChanged():
	default:
		t.Fatal("settings change was not signalled")
	}

	// Persistence across reopen.
	_ = s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	if set := s2.Settings(); !set.ModerationAPIEnabled || set.ModerationAPIAddr != "127.0.0.1:18082" {
		t.Fatalf("reloaded settings = %+v", set)
	}
	if keys := s2.ModerationAPIKeys(); len(keys) != 2 || keys[0] != "key-one-1234567890" {
		t.Fatalf("reloaded keys = %v", keys)
	}

	// Remove by index and clear.
	if _, err := s2.PatchSettings(map[string]json.RawMessage{"remove_moderation_api_keys": json.RawMessage(`[0]`)}); err != nil {
		t.Fatalf("remove key: %v", err)
	}
	if keys := s2.ModerationAPIKeys(); len(keys) != 1 || keys[0] != "key-two-1234567890" {
		t.Fatalf("keys after remove = %v", keys)
	}
	if _, err := s2.PatchSettings(map[string]json.RawMessage{"clear_moderation_api_keys": json.RawMessage(`true`)}); err != nil {
		t.Fatalf("clear keys: %v", err)
	}
	if keys := s2.ModerationAPIKeys(); len(keys) != 0 {
		t.Fatalf("keys after clear = %v", keys)
	}

	// Invalid addresses/keys are rejected without changing persisted state.
	for _, patch := range []map[string]json.RawMessage{
		{"moderation_api_addr": json.RawMessage(`""`)},
		{"moderation_api_addr": json.RawMessage(`"127.0.0.1"`)},
		{"moderation_api_addr": json.RawMessage(`"127.0.0.1:0"`)},
		{"moderation_api_addr": json.RawMessage(`"127.0.0.1:70000"`)},
		{"new_moderation_api_keys": json.RawMessage(`["has space"]`)},
		{"new_moderation_api_keys": json.RawMessage(`["` + strings.Repeat("k", 513) + `"]`)},
	} {
		if _, err := s2.PatchSettings(patch); err == nil {
			t.Errorf("invalid patch accepted: %v", patch)
		}
	}
	if set := s2.Settings(); set.ModerationAPIAddr != "127.0.0.1:18082" || !set.ModerationAPIEnabled {
		t.Fatalf("invalid patches changed settings: %+v", set)
	}
	if keys := s2.ModerationAPIKeys(); len(keys) != 0 {
		t.Fatalf("invalid patches changed keys: %v", keys)
	}
}

func TestLocalRuleScopesPersistenceAndValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rule-scopes.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	rule := LocalRule{
		ID: "r-scopes", Name: "Scoped rule", Enabled: true, RiskLevel: "risky", MatchType: "keywords",
		Scopes: []string{"latest_turn", "system"}, KeywordGroups: [][]string{{"secret"}},
		WindowChars: 400, MinMatches: 1,
	}
	if _, err := s.UpsertLocalRule(rule); err != nil {
		t.Fatalf("upsert rule: %v", err)
	}
	_ = s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	got, ok := s2.GetLocalRule("r-scopes")
	if !ok {
		t.Fatal("rule missing after reopen")
	}
	if len(got.Scopes) != 2 || got.Scopes[0] != "latest_turn" || got.Scopes[1] != "system" {
		t.Fatalf("reloaded scopes = %v", got.Scopes)
	}
	for _, bad := range [][]string{{"bogus"}, {"system", "system"}} {
		badRule := rule
		badRule.ID = "r-bad"
		badRule.Scopes = bad
		if _, err := s2.UpsertLocalRule(badRule); err == nil {
			t.Errorf("invalid scopes %v accepted", bad)
		}
	}
}
