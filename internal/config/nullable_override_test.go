package config

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestReviewChannelNullableOverridesRoundTrip(t *testing.T) {
	s := openFeatureStore(t)
	base := ReviewChannel{
		ID: "nullable", Name: "Nullable", Provider: "typesafe", Enabled: true,
		BaseURL: "https://api.typesafe.ai", Model: "jev-latest", BlockThreshold: 0.5, BlockIfBelow: true,
	}

	ch, err := s.UpsertReviewChannel(base)
	if err != nil {
		t.Fatalf("upsert nil overrides: %v", err)
	}
	if ch.CooldownSec != nil || ch.ContextMessages != nil {
		t.Fatalf("nil overrides = %+v / %+v, want nil", ch.CooldownSec, ch.ContextMessages)
	}
	raw, _ := json.Marshal(ch)
	if !strings.Contains(string(raw), `"cooldown_sec":null`) || !strings.Contains(string(raw), `"context_messages":null`) {
		t.Errorf("nil overrides JSON = %s, want null fields", raw)
	}

	zero := intPtr(0)
	base.CooldownSec = zero
	base.ContextMessages = zero
	ch, err = s.UpsertReviewChannel(base)
	if err != nil {
		t.Fatalf("upsert zero overrides: %v", err)
	}
	if ch.CooldownSec == nil || *ch.CooldownSec != 0 || ch.ContextMessages == nil || *ch.ContextMessages != 0 {
		t.Fatalf("zero overrides = %+v / %+v, want explicit 0", ch.CooldownSec, ch.ContextMessages)
	}
	got, ok := s.GetReviewChannel("nullable")
	if !ok || got.CooldownSec == nil || *got.CooldownSec != 0 || got.ContextMessages == nil || *got.ContextMessages != 0 {
		t.Fatalf("reloaded zero overrides = %+v ok=%v", got, ok)
	}
	raw, _ = json.Marshal(ch)
	if !strings.Contains(string(raw), `"cooldown_sec":0`) || !strings.Contains(string(raw), `"context_messages":0`) {
		t.Errorf("zero overrides JSON = %s, want explicit 0 fields", raw)
	}

	base.CooldownSec = intPtr(45)
	base.ContextMessages = intPtr(4)
	ch, err = s.UpsertReviewChannel(base)
	if err != nil {
		t.Fatalf("upsert non-zero overrides: %v", err)
	}
	if ch.CooldownSec == nil || *ch.CooldownSec != 45 || ch.ContextMessages == nil || *ch.ContextMessages != 4 {
		t.Fatalf("non-zero overrides = %+v / %+v", ch.CooldownSec, ch.ContextMessages)
	}

	base.ID = "bad"
	for _, bad := range []*int{intPtr(-1), intPtr(86401)} {
		base.CooldownSec = bad
		base.ContextMessages = nil
		if _, err := s.UpsertReviewChannel(base); err == nil {
			t.Errorf("accepted invalid cooldown override %d", *bad)
		}
	}
	base.CooldownSec = nil
	for _, bad := range []*int{intPtr(-1), intPtr(MaxReviewContextMessages + 1)} {
		base.ContextMessages = bad
		if _, err := s.UpsertReviewChannel(base); err == nil {
			t.Errorf("accepted invalid context override %d", *bad)
		}
	}
}

func TestReviewContextMessagesSettingValidation(t *testing.T) {
	s := openFeatureStore(t)
	if got := s.Settings().ReviewContextMessages; got != 0 {
		t.Fatalf("default review_context_messages = %d, want 0", got)
	}
	next, err := s.PatchSettings(map[string]json.RawMessage{
		"review_context_messages": json.RawMessage(`4`),
	})
	if err != nil {
		t.Fatalf("patch review_context_messages: %v", err)
	}
	if next.ReviewContextMessages != 4 {
		t.Fatalf("patched review_context_messages = %d, want 4", next.ReviewContextMessages)
	}
	for _, raw := range []string{`-1`, `21`, `"x"`} {
		if _, err := s.PatchSettings(map[string]json.RawMessage{
			"review_context_messages": json.RawMessage(raw),
		}); err == nil {
			t.Errorf("accepted invalid review_context_messages %s", raw)
		}
	}

	path := filepath.Join(t.TempDir(), "reload.db")
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("open reload store: %v", err)
	}
	if _, err := s2.PatchSettings(map[string]json.RawMessage{
		"review_context_messages": json.RawMessage(`3`),
	}); err != nil {
		t.Fatalf("patch reload store: %v", err)
	}
	_ = s2.Close()
	s3, err := Open(path)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer s3.Close()
	if got := s3.Settings().ReviewContextMessages; got != 3 {
		t.Fatalf("reloaded review_context_messages = %d, want 3", got)
	}
}

func TestMigrationLegacyReviewChannelsCooldownNullable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	_, err = db.Exec(`CREATE TABLE review_channels (
		id                    TEXT PRIMARY KEY,
		name                  TEXT NOT NULL,
		provider              TEXT NOT NULL,
		enabled               INTEGER NOT NULL DEFAULT 1,
		priority              INTEGER NOT NULL DEFAULT 100,
		weight                INTEGER NOT NULL DEFAULT 1,
		max_concurrency       INTEGER NOT NULL DEFAULT 0,
		timeout_ms            INTEGER NOT NULL DEFAULT 5000,
		base_url              TEXT NOT NULL DEFAULT '',
		model                 TEXT NOT NULL DEFAULT '',
		api_keys              TEXT NOT NULL DEFAULT '[]',
		access_key_id         TEXT NOT NULL DEFAULT '',
		access_key_secret     TEXT NOT NULL DEFAULT '',
		region                TEXT NOT NULL DEFAULT '',
		instruction           TEXT NOT NULL DEFAULT '',
		block_threshold       REAL NOT NULL DEFAULT 0.5,
		suspicious_threshold  REAL NOT NULL DEFAULT 0,
		block_if_below        INTEGER NOT NULL DEFAULT 1,
		category_thresholds   TEXT NOT NULL DEFAULT '{}',
		qwen_actions          TEXT NOT NULL DEFAULT '',
		scopes                TEXT NOT NULL DEFAULT '[]',
		supports_images       INTEGER NOT NULL DEFAULT 0,
		max_input_chars       INTEGER NOT NULL DEFAULT 0,
		input_overflow_policy TEXT NOT NULL DEFAULT 'clamp',
		cooldown_sec          INTEGER NOT NULL DEFAULT 0,
		rate_limit_rps        REAL NOT NULL DEFAULT 0,
		rate_limit_burst      INTEGER NOT NULL DEFAULT 0,
		created_at            INTEGER NOT NULL,
		updated_at            INTEGER NOT NULL
	)`)
	if err != nil {
		t.Fatalf("create legacy table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO review_channels
		(id,name,provider,enabled,priority,weight,max_concurrency,timeout_ms,base_url,model,api_keys,
		 access_key_id,access_key_secret,region,instruction,block_threshold,suspicious_threshold,block_if_below,
		 category_thresholds,qwen_actions,scopes,supports_images,max_input_chars,input_overflow_policy,
		 cooldown_sec,rate_limit_rps,rate_limit_burst,created_at,updated_at)
		VALUES
		('inherit','Inherit','typesafe',1,10,1,0,5000,'https://api.typesafe.ai','m','[]',
		 '','','','',0.5,0,1,'{}','','[]',0,0,'clamp',0,0,0,1,1),
		('override','Override','typesafe',1,20,1,0,5000,'https://api.typesafe.ai','m','[]',
		 '','','','',0.5,0,1,'{}','','[]',0,0,'clamp',45,0,0,1,1)`); err != nil {
		t.Fatalf("seed legacy rows: %v", err)
	}
	_ = db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open migrated store: %v", err)
	}
	inherit, ok := s.GetReviewChannel("inherit")
	if !ok || inherit.CooldownSec != nil || inherit.ContextMessages != nil {
		t.Fatalf("legacy inherit row = %+v ok=%v, want nil overrides", inherit, ok)
	}
	override, ok := s.GetReviewChannel("override")
	if !ok || override.CooldownSec == nil || *override.CooldownSec != 45 || override.ContextMessages != nil {
		t.Fatalf("legacy override row = %+v ok=%v, want cooldown 45", override, ok)
	}
	// Explicit zero must persist after migration.
	inherit.CooldownSec = intPtr(0)
	inherit.ContextMessages = intPtr(0)
	if _, err := s.UpsertReviewChannel(inherit); err != nil {
		t.Fatalf("upsert explicit zero after migration: %v", err)
	}
	_ = s.Close()

	s2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen migrated store: %v", err)
	}
	defer s2.Close()
	got, ok := s2.GetReviewChannel("inherit")
	if !ok || got.CooldownSec == nil || *got.CooldownSec != 0 || got.ContextMessages == nil || *got.ContextMessages != 0 {
		t.Fatalf("explicit zero after reopen = %+v ok=%v", got, ok)
	}
}
