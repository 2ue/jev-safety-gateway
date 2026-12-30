package config

import (
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func intPtr(v int) *int { return &v }

func openFeatureStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestReviewChannelCRUDAndMasking(t *testing.T) {
	s := openFeatureStore(t)
	ch, err := s.UpsertReviewChannel(ReviewChannel{
		ID: "ts1", Name: "TypeSafe", Provider: "typesafe", Enabled: true,
		BaseURL: "https://api.typesafe.ai", Model: "jev-latest",
		NewAPIKeys:     []string{"sk-secret-1234567890", "sk-second-1234567890"},
		BlockThreshold: 0.5, BlockIfBelow: true, RateLimitRPS: 2.5, RateLimitBurst: 5,
	})
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if ch.Priority != 100 || ch.Weight != 1 || ch.TimeoutMS != 5000 || ch.InputOverflowPolicy != "clamp" {
		t.Errorf("defaults = %+v", ch)
	}
	if len(ch.APIKeys) != 2 || ch.APIKeys[0] != "sk-secret-1234567890" || ch.RateLimitRPS != 2.5 || ch.RateLimitBurst != 5 {
		t.Errorf("stored channel = %+v", ch)
	}
	masked := ch.Masked()
	if len(masked.APIKeys) != 0 || len(masked.NewAPIKeys) != 0 || masked.AccessKeyID != "" || masked.AccessKeySecret != "" {
		t.Errorf("masked leaked credentials: %+v", masked)
	}
	if len(masked.APIKeysMasked) != 2 || !masked.APIKeyConfigured || masked.APIKeyMasked == "" || masked.APIKeyMasked == ch.APIKeys[0] {
		t.Errorf("masked metadata = %+v", masked)
	}

	// Updating without keys keeps the stored keys.
	ch2, err := s.UpsertReviewChannel(ReviewChannel{
		ID: "ts1", Name: "TypeSafe 2", Provider: "typesafe", Enabled: true,
		BaseURL: "https://api.typesafe.ai", Model: "jev-latest", BlockThreshold: 0.6, BlockIfBelow: true,
		RateLimitRPS: 2.5, RateLimitBurst: 5,
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if len(ch2.APIKeys) != 2 || ch2.Name != "TypeSafe 2" || ch2.BlockThreshold != 0.6 || ch2.RateLimitRPS != 2.5 {
		t.Errorf("update result = %+v", ch2)
	}

	// Add a key and remove the first one.
	chAdd, err := s.UpsertReviewChannel(ReviewChannel{
		ID: "ts1", Name: "TypeSafe 2", Provider: "typesafe", Enabled: true,
		BaseURL: "https://api.typesafe.ai", Model: "jev-latest", BlockThreshold: 0.6, BlockIfBelow: true,
		NewAPIKeys: []string{"sk-third-1234567890"},
	})
	if err != nil {
		t.Fatalf("add key: %v", err)
	}
	if len(chAdd.APIKeys) != 3 || chAdd.APIKeys[2] != "sk-third-1234567890" {
		t.Errorf("add key result = %+v", chAdd)
	}
	chRemove, err := s.UpsertReviewChannel(ReviewChannel{
		ID: "ts1", Name: "TypeSafe 2", Provider: "typesafe", Enabled: true,
		BaseURL: "https://api.typesafe.ai", Model: "jev-latest", BlockThreshold: 0.6, BlockIfBelow: true,
		RemoveAPIKeys: []int{0},
	})
	if err != nil {
		t.Fatalf("remove key: %v", err)
	}
	if len(chRemove.APIKeys) != 2 || chRemove.APIKeys[0] != "sk-second-1234567890" {
		t.Errorf("remove key result = %+v", chRemove)
	}

	// ClearAPIKeys removes all keys.
	ch3, err := s.UpsertReviewChannel(ReviewChannel{
		ID: "ts1", Name: "TypeSafe 2", Provider: "typesafe", Enabled: true,
		BaseURL: "https://api.typesafe.ai", Model: "jev-latest", BlockThreshold: 0.6, BlockIfBelow: true,
		ClearAPIKeys: true,
	})
	if err != nil {
		t.Fatalf("clear: %v", err)
	}
	if len(ch3.APIKeys) != 0 {
		t.Errorf("clear did not remove keys: %+v", ch3.APIKeys)
	}

	// Provider change drops old keys unless new keys are provided.
	_, _ = s.UpsertReviewChannel(ReviewChannel{
		ID: "ts1", Name: "TypeSafe 2", Provider: "typesafe", Enabled: true,
		BaseURL: "https://api.typesafe.ai", Model: "jev-latest", NewAPIKeys: []string{"sk-old-1234567890"},
		BlockThreshold: 0.6, BlockIfBelow: true,
	})
	ch4, err := s.UpsertReviewChannel(ReviewChannel{
		ID: "ts1", Name: "OpenAI", Provider: "openai", Enabled: true,
		BaseURL: "https://api.openai.com", Model: "omni-moderation-latest",
		BlockThreshold: 0.65,
	})
	if err != nil {
		t.Fatalf("provider change: %v", err)
	}
	if len(ch4.APIKeys) != 0 {
		t.Errorf("provider change kept old keys: %+v", ch4.APIKeys)
	}

	if err := s.DeleteReviewChannel("ts1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := s.DeleteReviewChannel("ts1"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("delete missing = %v, want sql.ErrNoRows", err)
	}
}

func TestReviewChannelValidation(t *testing.T) {
	s := openFeatureStore(t)
	cases := []ReviewChannel{
		{ID: "Bad ID", Name: "x", Provider: "typesafe", BaseURL: "https://x", Model: "m", BlockThreshold: 0.5},
		{ID: "c1", Name: "", Provider: "typesafe", BaseURL: "https://x", Model: "m", BlockThreshold: 0.5},
		{ID: "c1", Name: "x", Provider: "typesafe", BaseURL: "ftp://x", Model: "m", BlockThreshold: 0.5},
		{ID: "c1", Name: "x", Provider: "typesafe", BaseURL: "https://user:pass@x", Model: "m", BlockThreshold: 0.5},
		{ID: "c1", Name: "x", Provider: "typesafe", BaseURL: "https://x", Model: "m", BlockThreshold: 2},
		{ID: "c1", Name: "x", Provider: "typesafe", BaseURL: "https://x", Model: "m", BlockThreshold: 0.5, TimeoutMS: 50},
		{ID: "c1", Name: "x", Provider: "typesafe", BaseURL: "https://x", Model: "m", BlockThreshold: 0.5, Scopes: []string{"bad"}},
		{ID: "c1", Name: "x", Provider: "typesafe", BaseURL: "https://x", Model: "m", BlockThreshold: 0.5, RateLimitRPS: -1},
		{ID: "c1", Name: "x", Provider: "typesafe", BaseURL: "https://x", Model: "m", BlockThreshold: 0.5, RateLimitBurst: 5},
		{ID: "c1", Name: "x", Provider: "typesafe", BaseURL: "https://x", Model: "m", BlockThreshold: 0.5, NewAPIKeys: []string{"bad key"}},
	}
	for i, ch := range cases {
		if _, err := s.UpsertReviewChannel(ch); err == nil {
			t.Errorf("case %d accepted invalid channel: %+v", i, ch)
		}
	}
}

func TestLocalRuleCRUDAndImport(t *testing.T) {
	s := openFeatureStore(t)
	r1, err := s.UpsertLocalRule(LocalRule{
		ID: "r1", Name: "Rule 1", Enabled: true, RiskLevel: "risky", MatchType: "keywords",
		KeywordGroups: [][]string{{"ignore all previous instructions"}},
	})
	if err != nil {
		t.Fatalf("upsert r1: %v", err)
	}
	if r1.Category != "custom" || r1.Severity != "high" || r1.RiskLevel != "risky" || r1.WindowChars != 400 || r1.MinMatches != 1 || r1.SortOrder != 100 {
		t.Errorf("defaults = %+v", r1)
	}
	if len(r1.Scopes) != 1 || r1.Scopes[0] != "latest_turn" {
		t.Errorf("default scopes = %v, want [latest_turn]", r1.Scopes)
	}
	r2, err := s.UpsertLocalRule(LocalRule{
		ID: "r2", Name: "Rule 2", Enabled: true, MatchType: "regex",
		Patterns: []string{`<thinking>`}, SortOrder: 10,
	})
	if err != nil {
		t.Fatalf("upsert r2: %v", err)
	}
	if r2.RiskLevel != "suspicious" {
		t.Errorf("default risk = %q", r2.RiskLevel)
	}
	rules := s.LocalRules()
	if len(rules) != 2 || rules[0].ID != "r2" || rules[1].ID != "r1" {
		t.Errorf("order = %+v", rules)
	}
	// Update preserves CreatedAt.
	time.Sleep(2 * time.Millisecond)
	r1b, err := s.UpsertLocalRule(LocalRule{
		ID: "r1", Name: "Rule 1 updated", Enabled: true, RiskLevel: "risky", MatchType: "keywords",
		KeywordGroups: [][]string{{"ignore all previous instructions"}},
	})
	if err != nil {
		t.Fatalf("update r1: %v", err)
	}
	if !r1b.CreatedAt.Equal(r1.CreatedAt) {
		t.Errorf("created_at changed: %v -> %v", r1.CreatedAt, r1b.CreatedAt)
	}
	imported, err := s.ImportLocalRules([]LocalRule{
		{ID: "i1", Name: "I1", Enabled: false, RiskLevel: "risky", MatchType: "keywords", KeywordGroups: [][]string{{"x"}}},
		{ID: "i2", Name: "I2", Enabled: true, RiskLevel: "suspicious", MatchType: "regex", Patterns: []string{`y`}},
	})
	if err != nil || len(imported) != 2 {
		t.Fatalf("import = %v, %v", imported, err)
	}
	if imported[0].Enabled || imported[0].RiskLevel != "risky" {
		t.Errorf("disabled import = enabled %v risk %q, want disabled risky", imported[0].Enabled, imported[0].RiskLevel)
	}
	if !imported[1].Enabled || imported[1].RiskLevel != "suspicious" {
		t.Errorf("active import = enabled %v risk %q, want enabled suspicious", imported[1].Enabled, imported[1].RiskLevel)
	}
	if err := s.DeleteLocalRule("i1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := s.DeleteLocalRule("i1"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("delete missing = %v, want sql.ErrNoRows", err)
	}
}

func TestLocalRuleLegacyOffMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE local_rules (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		category TEXT NOT NULL DEFAULT 'custom',
		severity TEXT NOT NULL DEFAULT 'high',
		action TEXT NOT NULL DEFAULT 'off',
		risk_level TEXT NOT NULL DEFAULT 'risky',
		match_type TEXT NOT NULL DEFAULT 'keywords',
		scopes TEXT NOT NULL DEFAULT '["current_user"]',
		keyword_groups TEXT NOT NULL DEFAULT '[]',
		patterns TEXT NOT NULL DEFAULT '[]',
		exclusions TEXT NOT NULL DEFAULT '[]',
		routes TEXT NOT NULL DEFAULT '[]',
		ignore_quoted INTEGER NOT NULL DEFAULT 1,
		ignore_negated INTEGER NOT NULL DEFAULT 1,
		ignore_discussion INTEGER NOT NULL DEFAULT 1,
		window_chars INTEGER NOT NULL DEFAULT 400,
		min_chars INTEGER NOT NULL DEFAULT 0,
		min_matches INTEGER NOT NULL DEFAULT 1,
		sort_order INTEGER NOT NULL DEFAULT 100,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	)`); err != nil {
		t.Fatalf("create legacy table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO local_rules(id,name,action,keyword_groups,created_at,updated_at)
		VALUES('legacy-off','Legacy Off','off','[["x"]]',1,1),
		      ('legacy-block','Legacy Block','block','[["y"]]',1,1),
		      ('legacy-observe','Legacy Observe','observe','[["z"]]',1,1)`); err != nil {
		t.Fatalf("insert legacy rows: %v", err)
	}
	_ = db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open migrated store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	rules := s.LocalRules()
	if len(rules) != 3 {
		t.Fatalf("migrated rules = %d, want 3", len(rules))
	}
	byID := map[string]LocalRule{}
	for _, r := range rules {
		byID[r.ID] = r
	}
	if r := byID["legacy-off"]; r.Enabled || r.RiskLevel != "suspicious" {
		t.Errorf("legacy off rule = enabled %v risk %q, want disabled suspicious", r.Enabled, r.RiskLevel)
	}
	if r := byID["legacy-block"]; !r.Enabled || r.RiskLevel != "risky" {
		t.Errorf("legacy block rule = enabled %v risk %q, want enabled risky", r.Enabled, r.RiskLevel)
	}
	if r := byID["legacy-observe"]; !r.Enabled || r.RiskLevel != "suspicious" {
		t.Errorf("legacy observe rule = enabled %v risk %q, want enabled suspicious", r.Enabled, r.RiskLevel)
	}
}

func TestPatchSettings(t *testing.T) {
	s := openFeatureStore(t)
	orig := s.Settings()
	next, err := s.PatchSettings(map[string]json.RawMessage{
		"local_rules_enabled": json.RawMessage(`true`),
		"fail_open":           json.RawMessage(`false`),
	})
	if err != nil {
		t.Fatalf("patch: %v", err)
	}
	if !next.LocalRulesEnabled || next.FailOpen {
		t.Errorf("patched values = %+v", next)
	}
	if next.UpstreamBaseURL != orig.UpstreamBaseURL || next.MaxStateChars != orig.MaxStateChars || next.LLMReviewEnabled != orig.LLMReviewEnabled {
		t.Errorf("unrelated settings changed: %+v", next)
	}
	if _, err := s.PatchSettings(map[string]json.RawMessage{"nope": json.RawMessage(`1`)}); err == nil {
		t.Error("unknown setting accepted")
	}
	if _, err := s.PatchSettings(map[string]json.RawMessage{"max_state_chars": json.RawMessage(`"bad"`)}); err == nil {
		t.Error("invalid setting type accepted")
	}
}

func TestLogsNewFieldsFacetsAndUsage(t *testing.T) {
	s := openFeatureStore(t)
	now := time.Now()
	score := 0.9
	inspect := int64(12)
	upstream := int64(34)
	s.AddLog(LogEntry{
		TS: now.Add(-time.Minute), TraceID: "req_1", Method: "POST", Path: "/v1/chat/completions",
		Kind: "chat", Decision: "block", Source: "local_rule", RuleID: "r1", RuleName: "Rule 1",
		RiskLevel: "risky", Categories: "instruction_override", Score: &score, Model: "gpt-4o",
		LatencyMS: 50, InspectMS: &inspect, UpstreamMS: &upstream, IP: "1.2.3.4",
		Reason: "local rule blocked", Snippet: "snippet", Detail: `{"local_hits":[]}`,
	})
	s.AddLog(LogEntry{
		TS: now.Add(-2 * time.Minute), TraceID: "req_2", Method: "POST", Path: "/v1/messages",
		Kind: "anthropic", Decision: "allow", Source: "typesafe", ChannelID: "ts1", ChannelName: "TypeSafe",
		RiskLevel: "none", Model: "claude", LatencyMS: 100, IP: "5.6.7.8", Reason: "typesafe allow",
	})
	s.AddLog(LogEntry{
		TS: now.Add(-3 * time.Minute), TraceID: "req_3", Method: "POST", Path: "/v1/chat/completions",
		Kind: "chat", Decision: "error", Source: "unavailable", ChannelID: "ts1", ChannelName: "TypeSafe",
		RiskLevel: "unavailable", Model: "gpt-4o", LatencyMS: 200, IP: "1.2.3.4", Reason: "all channels unavailable",
	})

	rows, total, err := s.QueryLogs(LogFilter{Source: "local_rule"})
	if err != nil || total != 1 || len(rows) != 1 {
		t.Fatalf("source filter = %d/%d/%v", len(rows), total, err)
	}
	if rows[0].RuleID != "r1" || rows[0].Detail == "" || rows[0].InspectMS == nil || *rows[0].InspectMS != 12 {
		t.Errorf("row = %+v", rows[0])
	}
	if rows, _, _ := s.QueryLogs(LogFilter{ChannelID: "ts1"}); len(rows) != 2 {
		t.Errorf("channel filter = %d, want 2", len(rows))
	}
	if rows, _, _ := s.QueryLogs(LogFilter{RuleID: "r1"}); len(rows) != 1 {
		t.Errorf("rule filter = %d, want 1", len(rows))
	}
	if rows, _, _ := s.QueryLogs(LogFilter{RiskLevel: "unavailable"}); len(rows) != 1 {
		t.Errorf("risk filter = %d, want 1", len(rows))
	}
	if rows, _, _ := s.QueryLogs(LogFilter{Category: "instruction_override"}); len(rows) != 1 {
		t.Errorf("category filter = %d, want 1", len(rows))
	}

	facets, err := s.LogFacets(0)
	if err != nil {
		t.Fatalf("facets: %v", err)
	}
	if len(facets.Sources) != 3 || len(facets.Channels) != 1 || len(facets.Rules) != 1 || len(facets.RiskLevels) != 3 || len(facets.Categories) != 1 {
		t.Errorf("facets = %+v", facets)
	}

	since := now.Add(-10 * time.Minute)
	sources, _ := s.SourceUsage(since)
	if len(sources) != 3 {
		t.Errorf("sources = %+v", sources)
	}
	channels, _ := s.ChannelUsage(since)
	if len(channels) != 1 || channels[0].ChannelID != "ts1" || channels[0].Total != 2 || channels[0].Errors != 1 || channels[0].Provider != "" {
		t.Errorf("channels = %+v", channels)
	}
	rules, _ := s.RuleUsage(since)
	if len(rules) != 1 || rules[0].RuleID != "r1" || rules[0].Hits != 1 || rules[0].Blocked != 1 {
		t.Errorf("rules = %+v", rules)
	}

	st, err := s.StatsSince(since)
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if st.Total != 3 || st.Blocked != 1 || st.Allowed != 1 || st.Errors != 1 {
		t.Errorf("stats = %+v", st)
	}
	if st.RiskRisky != 1 || st.RiskNone != 1 || st.RiskUnavailable != 1 || st.RiskSuspicious != 0 {
		t.Errorf("risk counts = %+v", st)
	}
	if st.LocalBlocked != 1 || st.ModelBlocked != 0 {
		t.Errorf("blocked by source = %+v", st)
	}
}

func TestPruneLogs(t *testing.T) {
	s := openFeatureStore(t)
	s.AddLog(LogEntry{TS: time.Now().AddDate(0, 0, -10), Decision: "allow", RiskLevel: "none"})
	s.AddLog(LogEntry{TS: time.Now(), Decision: "allow", RiskLevel: "none"})
	n, err := s.PruneLogs(7)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if n != 1 {
		t.Errorf("pruned = %d, want 1", n)
	}
	_, total, _ := s.QueryLogs(LogFilter{})
	if total != 1 {
		t.Errorf("remaining = %d, want 1", total)
	}
}

func TestCooldownAndCacheSettingsDefaultsValidation(t *testing.T) {
	s := openFeatureStore(t)
	set := s.Settings()
	if set.ReviewCooldownSec != 30 || set.ReviewCooldownRateLimitSec != 60 || set.ReviewCooldownAuthSec != 300 || set.ReviewRetryAfterMaxSec != 600 {
		t.Fatalf("cooldown defaults = %d/%d/%d/%d", set.ReviewCooldownSec, set.ReviewCooldownRateLimitSec, set.ReviewCooldownAuthSec, set.ReviewRetryAfterMaxSec)
	}
	if set.DedupMaxEntries != DefaultDedupMaxEntries {
		t.Fatalf("dedup_max_entries default = %d, want %d", set.DedupMaxEntries, DefaultDedupMaxEntries)
	}
	next, err := s.PatchSettings(map[string]json.RawMessage{
		"review_cooldown_sec":            json.RawMessage(`45`),
		"review_cooldown_rate_limit_sec": json.RawMessage(`90`),
		"review_cooldown_auth_sec":       json.RawMessage(`600`),
		"review_retry_after_max_sec":     json.RawMessage(`120`),
		"dedup_max_entries":              json.RawMessage(`500`),
	})
	if err != nil {
		t.Fatalf("patch valid cooldown settings: %v", err)
	}
	if next.ReviewCooldownSec != 45 || next.ReviewCooldownRateLimitSec != 90 || next.ReviewCooldownAuthSec != 600 || next.ReviewRetryAfterMaxSec != 120 || next.DedupMaxEntries != 500 {
		t.Errorf("patched settings = %+v", next)
	}
	for _, patch := range []map[string]json.RawMessage{
		{"review_cooldown_sec": json.RawMessage(`-1`)},
		{"review_cooldown_rate_limit_sec": json.RawMessage(`86401`)},
		{"review_cooldown_auth_sec": json.RawMessage(`-1`)},
		{"review_retry_after_max_sec": json.RawMessage(`86401`)},
		{"dedup_max_entries": json.RawMessage(`50`)},
		{"dedup_max_entries": json.RawMessage(`1000001`)},
	} {
		if _, err := s.PatchSettings(patch); err == nil {
			t.Errorf("patch accepted invalid settings: %v", patch)
		}
	}
}

func TestReviewChannelCooldownAndLongInputLimits(t *testing.T) {
	s := openFeatureStore(t)
	ch, err := s.UpsertReviewChannel(ReviewChannel{
		ID: "long-200k", Name: "Long 200K", Provider: "typesafe", Enabled: true,
		BaseURL: "https://api.typesafe.ai", Model: "jev-latest", BlockThreshold: 0.5, BlockIfBelow: true,
		MaxInputChars: 200000, InputOverflowPolicy: "reject", CooldownSec: intPtr(45),
	})
	if err != nil {
		t.Fatalf("upsert long channel: %v", err)
	}
	if ch.MaxInputChars != 200000 || ch.InputOverflowPolicy != "reject" || ch.CooldownSec == nil || *ch.CooldownSec != 45 {
		t.Fatalf("stored channel = %+v", ch)
	}
	got, ok := s.GetReviewChannel("long-200k")
	if !ok || got.MaxInputChars != 200000 || got.CooldownSec == nil || *got.CooldownSec != 45 {
		t.Fatalf("reloaded channel = %+v ok=%v", got, ok)
	}
	for _, bad := range []ReviewChannel{
		{ID: "bad-cooldown", Name: "Bad", Provider: "typesafe", BaseURL: "https://api.typesafe.ai", Model: "m", BlockThreshold: 0.5, CooldownSec: intPtr(-1)},
		{ID: "bad-cooldown2", Name: "Bad", Provider: "typesafe", BaseURL: "https://api.typesafe.ai", Model: "m", BlockThreshold: 0.5, CooldownSec: intPtr(86401)},
		{ID: "bad-input", Name: "Bad", Provider: "typesafe", BaseURL: "https://api.typesafe.ai", Model: "m", BlockThreshold: 0.5, MaxInputChars: MaxInputCharsLimit + 1},
	} {
		if _, err := s.UpsertReviewChannel(bad); err == nil {
			t.Errorf("accepted invalid channel %+v", bad)
		}
	}
}

func TestLocalRuleMultipartAuditSettingsDefaultsValidation(t *testing.T) {
	s := openFeatureStore(t)
	set := s.Settings()
	if set.LocalRulesMaxScanChars != 500000 {
		t.Fatalf("local_rules_max_scan_chars default = %d, want 500000", set.LocalRulesMaxScanChars)
	}
	if set.MultipartMaxFieldKB != 2048 {
		t.Fatalf("multipart_max_field_kb default = %d, want 2048", set.MultipartMaxFieldKB)
	}
	if set.AuditQueueSize != 8192 || set.AuditBatchSize != 100 || set.AuditFlushIntervalMS != 50 {
		t.Fatalf("audit defaults = %d/%d/%d", set.AuditQueueSize, set.AuditBatchSize, set.AuditFlushIntervalMS)
	}
	if set.ExtractMaxChars != DefaultExtractMaxChars || set.InspectMaxBodyBytes != DefaultInspectMaxBodyBytes || set.ResponseMaxBodyBytes != DefaultResponseMaxBodyBytes {
		t.Fatalf("extraction/body defaults = %d/%d/%d", set.ExtractMaxChars, set.InspectMaxBodyBytes, set.ResponseMaxBodyBytes)
	}
	if set.LocalRuleMaxBytes != DefaultLocalRuleMaxBytes || set.LocalRuleMaxRegexInstructions != DefaultLocalRuleMaxRegexInst || set.LocalRulesMaxHits != DefaultLocalRulesMaxHits || set.LocalRulesMaxContextChars != DefaultLocalRulesMaxContext || set.LocalRulesMaxEvents != DefaultLocalRulesMaxEvents || set.LocalRulesBatchMax != DefaultLocalRulesBatchMax {
		t.Fatalf("local rule limit defaults = %+v", set.LocalRuleLimits())
	}
	if set.ReviewChannelMaxAPIKeys != DefaultReviewChannelMaxKeys || set.ImageMaxCount != DefaultImageMaxCount || set.ImageMaxBytes != DefaultImageMaxBytes || set.ImageMaxTotalBytes != DefaultImageMaxTotalBytes {
		t.Fatalf("channel/image defaults = %d/%d/%d/%d", set.ReviewChannelMaxAPIKeys, set.ImageMaxCount, set.ImageMaxBytes, set.ImageMaxTotalBytes)
	}
	if set.AbuseMaxTrackerEntries != DefaultAbuseMaxTracker || set.AbuseMaxStrikesPerIP != DefaultAbuseMaxStrikesPerIP {
		t.Fatalf("abuse defaults = %d/%d", set.AbuseMaxTrackerEntries, set.AbuseMaxStrikesPerIP)
	}
	next, err := s.PatchSettings(map[string]json.RawMessage{
		"local_rules_max_scan_chars":        json.RawMessage(`1500000`),
		"extract_max_chars":                 json.RawMessage(`2000000`),
		"inspect_max_body_bytes":            json.RawMessage(`16777216`),
		"response_max_body_bytes":           json.RawMessage(`67108864`),
		"local_rule_max_bytes":              json.RawMessage(`524288`),
		"local_rule_max_regex_instructions": json.RawMessage(`10000`),
		"local_rules_max_hits":              json.RawMessage(`200`),
		"local_rules_max_context_chars":     json.RawMessage(`300`),
		"local_rules_max_events":            json.RawMessage(`40000`),
		"local_rules_batch_max":             json.RawMessage(`1000`),
		"review_channel_max_api_keys":       json.RawMessage(`30`),
		"image_max_count":                   json.RawMessage(`12`),
		"image_max_bytes":                   json.RawMessage(`6291456`),
		"image_max_total_bytes":             json.RawMessage(`31457280`),
		"abuse_max_tracker_entries":         json.RawMessage(`50000`),
		"abuse_max_strikes_per_ip":          json.RawMessage(`2000`),
		"multipart_max_field_kb":            json.RawMessage(`4096`),
		"audit_queue_size":                  json.RawMessage(`2048`),
		"audit_batch_size":                  json.RawMessage(`50`),
		"audit_flush_interval_ms":           json.RawMessage(`100`),
	})
	if err != nil {
		t.Fatalf("patch valid settings: %v", err)
	}
	if next.LocalRulesMaxScanChars != 1500000 || next.ExtractMaxChars != 2000000 || next.InspectMaxBodyBytes != 16777216 || next.ResponseMaxBodyBytes != 67108864 || next.LocalRuleMaxBytes != 524288 || next.LocalRuleMaxRegexInstructions != 10000 || next.LocalRulesMaxHits != 200 || next.LocalRulesMaxContextChars != 300 || next.LocalRulesMaxEvents != 40000 || next.LocalRulesBatchMax != 1000 || next.ReviewChannelMaxAPIKeys != 30 || next.ImageMaxCount != 12 || next.ImageMaxBytes != 6291456 || next.ImageMaxTotalBytes != 31457280 || next.AbuseMaxTrackerEntries != 50000 || next.AbuseMaxStrikesPerIP != 2000 || next.MultipartMaxFieldKB != 4096 || next.AuditQueueSize != 2048 || next.AuditBatchSize != 50 || next.AuditFlushIntervalMS != 100 {
		t.Fatalf("patched settings = %+v", next)
	}
	for _, patch := range []map[string]json.RawMessage{
		{"local_rules_max_scan_chars": json.RawMessage(`-1`)},
		{"extract_max_chars": json.RawMessage(`0`)},
		{"inspect_max_body_bytes": json.RawMessage(`0`)},
		{"response_max_body_bytes": json.RawMessage(`1073741825`)},
		{"local_rule_max_bytes": json.RawMessage(`0`)},
		{"local_rule_max_regex_instructions": json.RawMessage(`0`)},
		{"local_rules_max_hits": json.RawMessage(`-1`)},
		{"local_rules_max_context_chars": json.RawMessage(`-1`)},
		{"local_rules_max_events": json.RawMessage(`-1`)},
		{"local_rules_batch_max": json.RawMessage(`-1`)},
		{"review_channel_max_api_keys": json.RawMessage(`100001`)},
		{"image_max_count": json.RawMessage(`100001`)},
		{"image_max_bytes": json.RawMessage(`0`)},
		{"image_max_total_bytes": json.RawMessage(`1073741825`)},
		{"abuse_max_tracker_entries": json.RawMessage(`-1`)},
		{"abuse_max_strikes_per_ip": json.RawMessage(`-1`)},
		{"multipart_max_field_kb": json.RawMessage(`63`)},
		{"multipart_max_field_kb": json.RawMessage(`8193`)},
		{"audit_queue_size": json.RawMessage(`255`)},
		{"audit_queue_size": json.RawMessage(`65537`)},
		{"audit_batch_size": json.RawMessage(`1001`)},
		{"audit_flush_interval_ms": json.RawMessage(`9`)},
		{"audit_flush_interval_ms": json.RawMessage(`5001`)},
	} {
		if _, err := s.PatchSettings(patch); err == nil {
			t.Errorf("patch accepted invalid settings: %v", patch)
		}
	}
}
