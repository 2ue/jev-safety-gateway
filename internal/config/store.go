package config

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

// Store is a thread-safe SQLite-backed configuration and log store.
type Store struct {
	db                *sql.DB
	mu                sync.RWMutex
	set               Settings
	moderationAPIKeys []string
	channels          []ReviewChannel
	localRules        []LocalRule
	localRulesVersion uint64
	ipRules           []parsedRule
	settingsChanged   chan struct{}
	onSettingsChanged func()
}

// Open opens (creating if needed) the SQLite database at path and initializes
// the schema and default rows.
func Open(path string) (*Store, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create data dir: %w", err)
		}
	}
	dsn := path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(NORMAL)&_pragma=cache_size(-20000)&_pragma=temp_store(MEMORY)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	_ = os.Chmod(path, 0o600)
	s := &Store{db: db, moderationAPIKeys: []string{}, settingsChanged: make(chan struct{}, 1)}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		_ = os.Chmod(p, 0o600)
	}
	if err := s.load(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.reloadReviewChannels(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.reloadLocalRules(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.reloadIPRules(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS settings (
			key   TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS review_channels (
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
			cooldown_sec          INTEGER,
			context_messages      INTEGER,
			rate_limit_rps        REAL NOT NULL DEFAULT 0,
			rate_limit_burst      INTEGER NOT NULL DEFAULT 0,
			created_at            INTEGER NOT NULL,
			updated_at            INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS local_rules (
			id                TEXT PRIMARY KEY,
			name              TEXT NOT NULL,
			category          TEXT NOT NULL DEFAULT 'custom',
			severity          TEXT NOT NULL DEFAULT 'high',
			enabled           INTEGER NOT NULL DEFAULT 1,
			risk_level        TEXT NOT NULL DEFAULT 'suspicious',
			match_type        TEXT NOT NULL DEFAULT 'keywords',
			scopes            TEXT NOT NULL DEFAULT '["latest_turn"]',
			keyword_groups    TEXT NOT NULL DEFAULT '[]',
			patterns          TEXT NOT NULL DEFAULT '[]',
			exclusions        TEXT NOT NULL DEFAULT '[]',
			routes            TEXT NOT NULL DEFAULT '[]',
			ignore_quoted     INTEGER NOT NULL DEFAULT 1,
			ignore_negated    INTEGER NOT NULL DEFAULT 1,
			ignore_discussion INTEGER NOT NULL DEFAULT 1,
			window_chars      INTEGER NOT NULL DEFAULT 400,
			min_chars         INTEGER NOT NULL DEFAULT 0,
			min_matches       INTEGER NOT NULL DEFAULT 1,
			sort_order        INTEGER NOT NULL DEFAULT 100,
			created_at        INTEGER NOT NULL,
			updated_at        INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS logs (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			ts           INTEGER NOT NULL,
			trace_id     TEXT NOT NULL DEFAULT '',
			method       TEXT NOT NULL,
			path         TEXT NOT NULL,
			kind         TEXT NOT NULL,
			decision     TEXT NOT NULL,
			source       TEXT NOT NULL DEFAULT '',
			channel_id   TEXT NOT NULL DEFAULT '',
			channel_name TEXT NOT NULL DEFAULT '',
			rule_id      TEXT NOT NULL DEFAULT '',
			rule_name    TEXT NOT NULL DEFAULT '',
			risk_level   TEXT NOT NULL DEFAULT '',
			categories   TEXT NOT NULL DEFAULT '',
			score        REAL,
			model        TEXT NOT NULL DEFAULT '',
			latency_ms   INTEGER NOT NULL DEFAULT 0,
			inspect_ms   INTEGER,
			upstream_ms  INTEGER,
			ip           TEXT NOT NULL DEFAULT '',
			reason       TEXT NOT NULL DEFAULT '',
			snippet      TEXT NOT NULL DEFAULT '',
			detail       TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(ts DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_logs_ts_latency ON logs(ts DESC, latency_ms)`,
		`CREATE INDEX IF NOT EXISTS idx_logs_ts_source ON logs(ts DESC, source)`,
		`CREATE INDEX IF NOT EXISTS idx_logs_source_ts ON logs(source, ts DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_logs_ip_ts ON logs(ip, ts DESC)`,
		`CREATE TABLE IF NOT EXISTS ip_rules (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			pattern    TEXT NOT NULL,
			is_cidr    INTEGER NOT NULL DEFAULT 0,
			kind       TEXT NOT NULL,
			expires_at INTEGER,
			reason     TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_ip_rules_pattern_kind ON ip_rules(pattern, kind)`,
		// New project: old tables are not part of the schema.
		`DROP TABLE IF EXISTS jev_keys`,
		`DROP TABLE IF EXISTS kv`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	additive := []struct{ table, column, ddl string }{
		{"logs", "trace_id", `ALTER TABLE logs ADD COLUMN trace_id TEXT NOT NULL DEFAULT ''`},
		{"logs", "inspect_ms", `ALTER TABLE logs ADD COLUMN inspect_ms INTEGER`},
		{"logs", "upstream_ms", `ALTER TABLE logs ADD COLUMN upstream_ms INTEGER`},
		{"logs", "source", `ALTER TABLE logs ADD COLUMN source TEXT NOT NULL DEFAULT ''`},
		{"logs", "channel_id", `ALTER TABLE logs ADD COLUMN channel_id TEXT NOT NULL DEFAULT ''`},
		{"logs", "channel_name", `ALTER TABLE logs ADD COLUMN channel_name TEXT NOT NULL DEFAULT ''`},
		{"logs", "rule_id", `ALTER TABLE logs ADD COLUMN rule_id TEXT NOT NULL DEFAULT ''`},
		{"logs", "rule_name", `ALTER TABLE logs ADD COLUMN rule_name TEXT NOT NULL DEFAULT ''`},
		{"logs", "risk_level", `ALTER TABLE logs ADD COLUMN risk_level TEXT NOT NULL DEFAULT ''`},
		{"logs", "categories", `ALTER TABLE logs ADD COLUMN categories TEXT NOT NULL DEFAULT ''`},
		{"logs", "detail", `ALTER TABLE logs ADD COLUMN detail TEXT NOT NULL DEFAULT ''`},
		{"review_channels", "cooldown_sec", `ALTER TABLE review_channels ADD COLUMN cooldown_sec INTEGER`},
		{"review_channels", "context_messages", `ALTER TABLE review_channels ADD COLUMN context_messages INTEGER`},
		{"review_channels", "api_keys", `ALTER TABLE review_channels ADD COLUMN api_keys TEXT NOT NULL DEFAULT '[]'`},
		{"review_channels", "rate_limit_rps", `ALTER TABLE review_channels ADD COLUMN rate_limit_rps REAL NOT NULL DEFAULT 0`},
		{"review_channels", "rate_limit_burst", `ALTER TABLE review_channels ADD COLUMN rate_limit_burst INTEGER NOT NULL DEFAULT 0`},
		{"local_rules", "enabled", `ALTER TABLE local_rules ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1`},
		{"local_rules", "scopes", `ALTER TABLE local_rules ADD COLUMN scopes TEXT NOT NULL DEFAULT '["latest_turn"]'`},
	}
	for _, c := range additive {
		has, err := s.hasColumn(c.table, c.column)
		if err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
		if has {
			continue
		}
		if _, err := s.db.Exec(c.ddl); err != nil {
			return fmt.Errorf("migrate %s.%s: %w", c.table, c.column, err)
		}
	}
	if err := s.migrateReviewChannelsNullable(); err != nil {
		return fmt.Errorf("migrate review_channels: %w", err)
	}
	hasAction, err := s.hasColumn("local_rules", "action")
	if err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	if hasAction {
		if _, err := s.db.Exec(`UPDATE local_rules SET risk_level='risky' WHERE action='block'`); err != nil {
			return fmt.Errorf("migrate local_rules.action: %w", err)
		}
		if _, err := s.db.Exec(`UPDATE local_rules SET risk_level='suspicious' WHERE action IN ('observe','off')`); err != nil {
			return fmt.Errorf("migrate local_rules.action: %w", err)
		}
		if _, err := s.db.Exec(`UPDATE local_rules SET enabled=0 WHERE action='off'`); err != nil {
			return fmt.Errorf("migrate local_rules.action: %w", err)
		}
	}
	if _, err := s.getSetting("settings"); errors.Is(err, sql.ErrNoRows) {
		if err := s.saveSettings(DefaultSettings()); err != nil {
			return err
		}
	}
	if _, err := s.getSetting("schema_version"); errors.Is(err, sql.ErrNoRows) {
		_ = s.setSetting("schema_version", "1")
	}
	return nil
}

// migrateReviewChannelsNullable converts the legacy NOT NULL cooldown_sec
// column into the nullable override representation: legacy 0 meant inherit
// and becomes NULL, while >0 remains an explicit override.
func (s *Store) migrateReviewChannelsNullable() error {
	notNull, err := s.columnNotNull("review_channels", "cooldown_sec")
	if err != nil {
		return err
	}
	if !notNull {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`ALTER TABLE review_channels RENAME TO review_channels_legacy`); err != nil {
		return err
	}
	if _, err := tx.Exec(`CREATE TABLE review_channels (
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
		cooldown_sec          INTEGER,
		context_messages      INTEGER,
		rate_limit_rps        REAL NOT NULL DEFAULT 0,
		rate_limit_burst      INTEGER NOT NULL DEFAULT 0,
		created_at            INTEGER NOT NULL,
		updated_at            INTEGER NOT NULL
	)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO review_channels (
		id,name,provider,enabled,priority,weight,max_concurrency,timeout_ms,base_url,model,api_keys,
		access_key_id,access_key_secret,region,instruction,block_threshold,suspicious_threshold,block_if_below,
		category_thresholds,qwen_actions,scopes,supports_images,max_input_chars,input_overflow_policy,
		cooldown_sec,context_messages,rate_limit_rps,rate_limit_burst,created_at,updated_at)
		SELECT id,name,provider,enabled,priority,weight,max_concurrency,timeout_ms,base_url,model,api_keys,
		access_key_id,access_key_secret,region,instruction,block_threshold,suspicious_threshold,block_if_below,
		category_thresholds,qwen_actions,scopes,supports_images,max_input_chars,input_overflow_policy,
		CASE WHEN cooldown_sec IS NULL OR cooldown_sec = 0 THEN NULL ELSE cooldown_sec END,
		context_messages,rate_limit_rps,rate_limit_burst,created_at,updated_at
		FROM review_channels_legacy`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DROP TABLE review_channels_legacy`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) columnNotNull(table, column string) (bool, error) {
	rows, err := s.db.Query(`SELECT "notnull" FROM pragma_table_info(?) WHERE name=?`, table, column)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return false, rows.Err()
	}
	var notNull int
	if err := rows.Scan(&notNull); err != nil {
		return false, err
	}
	return notNull == 1, rows.Err()
}

func (s *Store) hasColumn(table, column string) (bool, error) {
	rows, err := s.db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

func (s *Store) load() error {
	raw, err := s.getSetting("settings")
	if err != nil {
		return err
	}
	set := DefaultSettings()
	if err := json.Unmarshal([]byte(raw), &set); err != nil {
		return fmt.Errorf("decode settings: %w", err)
	}
	normalizeSettings(&set)
	keys := []string{}
	keysRaw, err := s.getSetting("moderation_api_keys")
	switch {
	case err == nil:
		if err := json.Unmarshal([]byte(keysRaw), &keys); err != nil {
			return fmt.Errorf("decode moderation api keys: %w", err)
		}
	case errors.Is(err, sql.ErrNoRows):
	default:
		return err
	}
	keys = normalizeAPIKeys(keys)
	s.mu.Lock()
	s.set = set
	s.moderationAPIKeys = keys
	s.mu.Unlock()
	return nil
}

// --- settings kv helpers ---

func (s *Store) getSetting(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	return v, err
}

func (s *Store) setSetting(key, value string) error {
	_, err := s.db.Exec(
		`INSERT INTO settings(key,value) VALUES(?,?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// --- settings ---

// Settings returns a copy of the cached settings.
func (s *Store) Settings() Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.set
	out.ReviewScopes = append([]string(nil), s.set.ReviewScopes...)
	return out
}

func (s *Store) saveSettings(set Settings) error {
	return s.saveSettingsWithKeys(set, nil, false)
}

func (s *Store) saveSettingsWithKeys(set Settings, keys []string, updateKeys bool) error {
	b, err := json.Marshal(set)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(
		`INSERT INTO settings(key,value) VALUES(?,?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value`, "settings", string(b)); err != nil {
		return err
	}
	if updateKeys {
		kb, err := json.Marshal(keys)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(
			`INSERT INTO settings(key,value) VALUES(?,?)
			 ON CONFLICT(key) DO UPDATE SET value=excluded.value`, "moderation_api_keys", string(kb)); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.mu.Lock()
	s.set = set
	if updateKeys {
		s.moderationAPIKeys = append([]string{}, keys...)
	}
	s.mu.Unlock()
	s.notifySettingsChanged()
	return nil
}

// SettingsChanged receives a signal whenever settings are persisted. The
// buffered channel coalesces rapid updates; consumers re-read Settings().
func (s *Store) SettingsChanged() <-chan struct{} {
	return s.settingsChanged
}

// SetOnSettingsChanged installs a synchronous hook invoked after settings are
// persisted, before the save call returns. The server uses it to reconcile the
// moderation listener so /api/version reflects the new state immediately.
func (s *Store) SetOnSettingsChanged(fn func()) {
	s.mu.Lock()
	s.onSettingsChanged = fn
	s.mu.Unlock()
}

func (s *Store) notifySettingsChanged() {
	s.mu.RLock()
	hook := s.onSettingsChanged
	s.mu.RUnlock()
	if hook != nil {
		hook()
	}
	if s.settingsChanged == nil {
		return
	}
	select {
	case s.settingsChanged <- struct{}{}:
	default:
	}
}

// ModerationAPIKeys returns a copy of the standalone moderation API keys.
// Keys are stored separately from the settings JSON and are never returned by
// the settings API in plaintext.
func (s *Store) ModerationAPIKeys() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string{}, s.moderationAPIKeys...)
}

// SetModerationAPIKeys replaces the moderation API key list.
func (s *Store) SetModerationAPIKeys(keys []string) error {
	keys = normalizeAPIKeys(keys)
	if err := validateModerationAPIKeys(keys); err != nil {
		return err
	}
	return s.saveSettingsWithKeys(s.Settings(), keys, true)
}

func normalizeSettings(set *Settings) {
	if len(set.ReviewScopes) == 0 {
		set.ReviewScopes = []string{"latest_turn"}
	}
	if set.ImageReviewMode == "" {
		set.ImageReviewMode = "exclude"
	}
	if set.ImageFailPolicy == "" {
		set.ImageFailPolicy = "inherit"
	}
	if set.SuspiciousAction == "" {
		set.SuspiciousAction = "allow"
	}
	if set.MaxStateChars <= 0 {
		set.MaxStateChars = DefaultMaxStateChars
	}
	if set.DedupMaxEntries <= 0 {
		set.DedupMaxEntries = DefaultDedupMaxEntries
	}
	if set.MultipartMaxFieldKB <= 0 {
		set.MultipartMaxFieldKB = DefaultMultipartMaxFieldKB
	}
	if set.ExtractMaxChars == 0 {
		set.ExtractMaxChars = DefaultExtractMaxChars
	}
	if set.InspectMaxBodyBytes == 0 {
		set.InspectMaxBodyBytes = DefaultInspectMaxBodyBytes
	}
	if set.ResponseMaxBodyBytes == 0 {
		set.ResponseMaxBodyBytes = DefaultResponseMaxBodyBytes
	}
	if set.LocalRulesMaxScanChars == 0 {
		set.LocalRulesMaxScanChars = DefaultLocalRulesMaxScanChars
	}
	if set.LocalRuleMaxBytes == 0 {
		set.LocalRuleMaxBytes = DefaultLocalRuleMaxBytes
	}
	if set.LocalRuleMaxRegexInstructions == 0 {
		set.LocalRuleMaxRegexInstructions = DefaultLocalRuleMaxRegexInst
	}
	if set.LocalRulesMaxHits == 0 {
		set.LocalRulesMaxHits = DefaultLocalRulesMaxHits
	}
	if set.LocalRulesMaxContextChars == 0 {
		set.LocalRulesMaxContextChars = DefaultLocalRulesMaxContext
	}
	if set.LocalRulesMaxEvents == 0 {
		set.LocalRulesMaxEvents = DefaultLocalRulesMaxEvents
	}
	if set.LocalRulesBatchMax == 0 {
		set.LocalRulesBatchMax = DefaultLocalRulesBatchMax
	}
	if set.ReviewChannelMaxAPIKeys == 0 {
		set.ReviewChannelMaxAPIKeys = DefaultReviewChannelMaxKeys
	}
	if set.ImageMaxCount == 0 {
		set.ImageMaxCount = DefaultImageMaxCount
	}
	if set.ImageMaxBytes == 0 {
		set.ImageMaxBytes = DefaultImageMaxBytes
	}
	if set.ImageMaxTotalBytes == 0 {
		set.ImageMaxTotalBytes = DefaultImageMaxTotalBytes
	}
	if set.AbuseMaxTrackerEntries == 0 {
		set.AbuseMaxTrackerEntries = DefaultAbuseMaxTracker
	}
	if set.AbuseMaxStrikesPerIP == 0 {
		set.AbuseMaxStrikesPerIP = DefaultAbuseMaxStrikesPerIP
	}
	if set.AuditQueueSize <= 0 {
		set.AuditQueueSize = DefaultAuditQueueSize
	}
	if set.AuditBatchSize <= 0 {
		set.AuditBatchSize = DefaultAuditBatchSize
	}
	if set.AuditFlushIntervalMS <= 0 {
		set.AuditFlushIntervalMS = DefaultAuditFlushIntervalMS
	}
	if set.ReviewQueueTimeoutMS <= 0 {
		set.ReviewQueueTimeoutMS = 2000
	}
	if set.DedupEnabled && set.DedupWindowSec <= 0 {
		set.DedupWindowSec = 60
	}
	if set.AbuseEnabled {
		if set.AbuseWindowSec <= 0 {
			set.AbuseWindowSec = 60
		}
		if set.AbuseMaxHarmful <= 0 {
			set.AbuseMaxHarmful = 5
		}
		if set.AbuseBanSec <= 0 {
			set.AbuseBanSec = 300
		}
	}
	if set.BlockMessage == "" {
		set.BlockMessage = DefaultSettings().BlockMessage
	}
	set.ModerationAPIAddr = strings.TrimSpace(set.ModerationAPIAddr)
	if set.ModerationAPIAddr == "" {
		set.ModerationAPIAddr = DefaultModerationAPIAddr
	}
	if set.PathAllowlistEnabled {
		set.PathAllowlistPrefixes = strings.Join(set.PathPrefixList(), ",")
	}
	set.TrustedProxies = strings.TrimSpace(set.TrustedProxies)
}

func validateSettings(set Settings) error {
	if set.MaxStateChars < 1 || set.MaxStateChars > MaxInputCharsLimit {
		return fmt.Errorf("max_state_chars must be between 1 and %d", MaxInputCharsLimit)
	}
	if set.ReviewContextMessages < 0 || set.ReviewContextMessages > MaxReviewContextMessages {
		return fmt.Errorf("review_context_messages must be between 0 and %d", MaxReviewContextMessages)
	}
	if set.DedupMaxEntries < 100 || set.DedupMaxEntries > MaxDedupMaxEntries {
		return fmt.Errorf("dedup_max_entries must be between 100 and %d", MaxDedupMaxEntries)
	}
	if set.ReviewCooldownSec < 0 || set.ReviewCooldownSec > 86400 {
		return errors.New("review_cooldown_sec must be between 0 and 86400")
	}
	if set.ReviewCooldownRateLimitSec < 0 || set.ReviewCooldownRateLimitSec > 86400 {
		return errors.New("review_cooldown_rate_limit_sec must be between 0 and 86400")
	}
	if set.ReviewCooldownAuthSec < 0 || set.ReviewCooldownAuthSec > 86400 {
		return errors.New("review_cooldown_auth_sec must be between 0 and 86400")
	}
	if set.ReviewRetryAfterMaxSec < 0 || set.ReviewRetryAfterMaxSec > 86400 {
		return errors.New("review_retry_after_max_sec must be between 0 and 86400")
	}
	if set.ReviewMaxConcurrency < 0 || set.ReviewMaxConcurrency > 10000 {
		return errors.New("review_max_concurrency must be between 0 and 10000")
	}
	if set.ReviewQueueTimeoutMS < 0 || set.ReviewQueueTimeoutMS > 60000 {
		return errors.New("review_queue_timeout_ms must be between 0 and 60000")
	}
	if set.InspectMaxConcurrency < 0 || set.InspectMaxConcurrency > 10000 {
		return errors.New("inspect_max_concurrency must be between 0 and 10000")
	}
	if set.InspectMaxBytes < 0 || set.InspectMaxBytes > 1<<30 {
		return errors.New("inspect_max_bytes must be between 0 and 1073741824")
	}
	if set.MultipartMaxFieldKB < MinMultipartMaxFieldKB || set.MultipartMaxFieldKB > MaxMultipartMaxFieldKB {
		return fmt.Errorf("multipart_max_field_kb must be between %d and %d", MinMultipartMaxFieldKB, MaxMultipartMaxFieldKB)
	}
	if set.ExtractMaxChars < 1 {
		return errors.New("extract_max_chars must be at least 1")
	}
	if set.InspectMaxBodyBytes < 1 || set.InspectMaxBodyBytes > 1<<30 {
		return errors.New("inspect_max_body_bytes must be between 1 and 1073741824")
	}
	if set.ResponseMaxBodyBytes < 1 || set.ResponseMaxBodyBytes > 1<<30 {
		return errors.New("response_max_body_bytes must be between 1 and 1073741824")
	}
	if set.LocalRulesMaxScanChars < 1 {
		return errors.New("local_rules_max_scan_chars must be at least 1")
	}
	if set.LocalRuleMaxBytes < 1 || set.LocalRuleMaxBytes > 1<<30 {
		return errors.New("local_rule_max_bytes must be between 1 and 1073741824")
	}
	if set.LocalRuleMaxRegexInstructions < 1 {
		return errors.New("local_rule_max_regex_instructions must be at least 1")
	}
	if set.LocalRulesMaxHits < 1 {
		return errors.New("local_rules_max_hits must be at least 1")
	}
	if set.LocalRulesMaxContextChars < 1 {
		return errors.New("local_rules_max_context_chars must be at least 1")
	}
	if set.LocalRulesMaxEvents < 1 {
		return errors.New("local_rules_max_events must be at least 1")
	}
	if set.LocalRulesBatchMax < 1 {
		return errors.New("local_rules_batch_max must be at least 1")
	}
	if set.ReviewChannelMaxAPIKeys < 1 || set.ReviewChannelMaxAPIKeys > 100000 {
		return errors.New("review_channel_max_api_keys must be between 1 and 100000")
	}
	if set.ImageMaxCount < 1 || set.ImageMaxCount > 100000 {
		return errors.New("image_max_count must be between 1 and 100000")
	}
	if set.ImageMaxBytes < 1 || set.ImageMaxBytes > 1<<30 {
		return errors.New("image_max_bytes must be between 1 and 1073741824")
	}
	if set.ImageMaxTotalBytes < 1 || set.ImageMaxTotalBytes > 1<<30 {
		return errors.New("image_max_total_bytes must be between 1 and 1073741824")
	}
	if set.AbuseMaxTrackerEntries < 1 {
		return errors.New("abuse_max_tracker_entries must be at least 1")
	}
	if set.AbuseMaxStrikesPerIP < 1 {
		return errors.New("abuse_max_strikes_per_ip must be at least 1")
	}
	if set.AuditQueueSize < MinAuditQueueSize || set.AuditQueueSize > MaxAuditQueueSize {
		return fmt.Errorf("audit_queue_size must be between %d and %d", MinAuditQueueSize, MaxAuditQueueSize)
	}
	if set.AuditBatchSize < MinAuditBatchSize || set.AuditBatchSize > MaxAuditBatchSize {
		return fmt.Errorf("audit_batch_size must be between %d and %d", MinAuditBatchSize, MaxAuditBatchSize)
	}
	if set.AuditFlushIntervalMS < MinAuditFlushIntervalMS || set.AuditFlushIntervalMS > MaxAuditFlushIntervalMS {
		return fmt.Errorf("audit_flush_interval_ms must be between %d and %d", MinAuditFlushIntervalMS, MaxAuditFlushIntervalMS)
	}
	switch set.ImageReviewMode {
	case "exclude", "mixed", "separate":
	default:
		return errors.New("image_review_mode must be exclude, mixed or separate")
	}
	switch set.ImageFailPolicy {
	case "inherit", "allow", "error":
	default:
		return errors.New("image_fail_policy must be inherit, allow or error")
	}
	switch set.SuspiciousAction {
	case "allow", "block":
	default:
		return errors.New("suspicious_action must be allow or block")
	}
	if err := validateScopeList(set.ReviewScopes, true); err != nil {
		return fmt.Errorf("review_scopes: %w", err)
	}
	if set.LogRetentionDays < 0 || set.LogRetentionDays > 3650 {
		return errors.New("log_retention_days must be between 0 and 3650")
	}
	if set.AbuseEnabled {
		if set.AbuseWindowSec < 1 || set.AbuseWindowSec > 86400 {
			return errors.New("abuse_window_sec must be between 1 and 86400")
		}
		if set.AbuseMaxHarmful < 1 || set.AbuseMaxHarmful > 1000 {
			return errors.New("abuse_max_harmful must be between 1 and 1000")
		}
		if set.AbuseBanSec < 1 || set.AbuseBanSec > 2592000 {
			return errors.New("abuse_ban_sec must be between 1 and 2592000")
		}
	}
	if set.DedupEnabled && (set.DedupWindowSec < 1 || set.DedupWindowSec > 86400) {
		return errors.New("dedup_window_sec must be between 1 and 86400")
	}
	if len([]rune(set.BlockMessage)) > 2000 {
		return errors.New("block_message must be at most 2000 characters")
	}
	if set.UpstreamBaseURL != "" {
		if err := ValidateBaseURL(set.UpstreamBaseURL); err != nil {
			return fmt.Errorf("upstream_base_url: %w", err)
		}
	}
	if err := ValidateListenAddr(set.ModerationAPIAddr); err != nil {
		return fmt.Errorf("moderation_api_addr: %w", err)
	}
	prefixes := set.PathPrefixList()
	if len(prefixes) > 64 {
		return errors.New("path_allowlist_prefixes must have at most 64 entries")
	}
	for _, p := range prefixes {
		if len([]rune(p)) > 256 {
			return errors.New("each path prefix must be at most 256 characters")
		}
	}
	if set.TrustedProxies != "" {
		for _, part := range strings.Split(set.TrustedProxies, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if strings.Contains(part, "/") {
				if _, err := netip.ParsePrefix(part); err != nil {
					return fmt.Errorf("invalid trusted_proxies CIDR %q", part)
				}
			} else if _, err := netip.ParseAddr(part); err != nil {
				return fmt.Errorf("invalid trusted_proxies address %q", part)
			}
		}
	}
	return nil
}

// UpdateSettings validates and persists new settings.
func (s *Store) UpdateSettings(set Settings) error {
	normalizeSettings(&set)
	if err := validateSettings(set); err != nil {
		return err
	}
	return s.saveSettings(set)
}

// PatchSettings merges a JSON object onto the current settings and validates
// the result. Unknown keys are rejected so a typo cannot silently do nothing.
func (s *Store) PatchSettings(patch map[string]json.RawMessage) (Settings, error) {
	work := make(map[string]json.RawMessage, len(patch))
	for k, v := range patch {
		work[k] = v
	}
	delete(work, "moderation_api_keys_masked")
	delete(work, "moderation_api_key_configured")

	keys := s.ModerationAPIKeys()
	keysChanged := false
	if raw, ok := work["clear_moderation_api_keys"]; ok {
		var clear bool
		if err := json.Unmarshal(raw, &clear); err != nil {
			return Settings{}, fmt.Errorf("invalid clear_moderation_api_keys: %w", err)
		}
		if clear {
			keys = []string{}
			keysChanged = true
		}
		delete(work, "clear_moderation_api_keys")
	}
	if raw, ok := work["remove_moderation_api_keys"]; ok {
		var remove []int
		if err := json.Unmarshal(raw, &remove); err != nil {
			return Settings{}, fmt.Errorf("invalid remove_moderation_api_keys: %w", err)
		}
		keys = removeAPIKeyIndexes(keys, remove)
		keysChanged = true
		delete(work, "remove_moderation_api_keys")
	}
	if raw, ok := work["new_moderation_api_keys"]; ok {
		var add []string
		if err := json.Unmarshal(raw, &add); err != nil {
			return Settings{}, fmt.Errorf("invalid new_moderation_api_keys: %w", err)
		}
		keys = mergeAPIKeys(keys, add)
		keysChanged = true
		delete(work, "new_moderation_api_keys")
	}
	if err := validateModerationAPIKeys(keys); err != nil {
		return Settings{}, err
	}

	current := s.Settings()
	raw, err := json.Marshal(current)
	if err != nil {
		return Settings{}, err
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return Settings{}, err
	}
	for k, v := range work {
		if _, ok := fields[k]; !ok {
			return Settings{}, fmt.Errorf("unknown setting %q", k)
		}
		fields[k] = v
	}
	merged, err := json.Marshal(fields)
	if err != nil {
		return Settings{}, err
	}
	var next Settings
	if err := json.Unmarshal(merged, &next); err != nil {
		return Settings{}, fmt.Errorf("invalid settings: %w", err)
	}
	if err := validateSettings(next); err != nil {
		return Settings{}, err
	}
	normalizeSettings(&next)
	if err := s.saveSettingsWithKeys(next, keys, keysChanged); err != nil {
		return Settings{}, err
	}
	return s.Settings(), nil
}

// ValidateListenAddr checks a host:port listen address (empty host is allowed,
// e.g. :8082). Port 0 is rejected because it is not useful as persisted config.
func ValidateListenAddr(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return errors.New("listen address is required")
	}
	if strings.IndexFunc(addr, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return errors.New("listen address must not contain whitespace or control characters")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("listen address must be host:port")
	}
	if strings.ContainsAny(host, "/\\") {
		return errors.New("invalid listen host")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("listen port must be between 1 and 65535")
	}
	return nil
}

// --- admin password ---

// AdminHash returns the stored bcrypt hash, or "" if unset.
func (s *Store) AdminHash() string {
	v, err := s.getSetting("admin_hash")
	if err != nil {
		return ""
	}
	return v
}

// SetAdminHash stores the bcrypt hash of the admin password.
func (s *Store) SetAdminHash(hash string) error { return s.setSetting("admin_hash", hash) }

// SetAdminHashIfEmpty atomically sets the admin hash only when none is stored.
func (s *Store) SetAdminHashIfEmpty(hash string) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var cur string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key='admin_hash'`).Scan(&cur)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES('admin_hash',?)`, hash); err != nil {
			return false, err
		}
	case err != nil:
		return false, err
	case cur != "":
		return false, nil
	default:
		if _, err := tx.Exec(`UPDATE settings SET value=? WHERE key='admin_hash'`, hash); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// SetAdminPasswordPlain hashes and stores a plaintext admin password.
func (s *Store) SetAdminPasswordPlain(pw string) error {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	return s.SetAdminHash(string(b))
}

func truncateRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// --- logs ---

const logColumns = `id,ts,trace_id,method,path,kind,decision,source,channel_id,channel_name,rule_id,rule_name,risk_level,categories,score,model,latency_ms,inspect_ms,upstream_ms,ip,reason,snippet,detail`

// AddLog appends a request outcome and returns the new row id (0 on failure).
func (s *Store) AddLog(e LogEntry) int64 {
	if e.TS.IsZero() {
		e.TS = time.Now()
	}
	res, err := s.db.Exec(
		`INSERT INTO logs(ts,trace_id,method,path,kind,decision,source,channel_id,channel_name,
		                  rule_id,rule_name,risk_level,categories,score,model,latency_ms,inspect_ms,
		                  upstream_ms,ip,reason,snippet,detail)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.TS.UnixMilli(), e.TraceID, e.Method, e.Path, e.Kind, e.Decision, e.Source,
		e.ChannelID, e.ChannelName, e.RuleID, e.RuleName, e.RiskLevel, e.Categories,
		nullFloat(e.Score), e.Model, e.LatencyMS, nullInt(e.InspectMS), nullInt(e.UpstreamMS),
		e.IP, e.Reason, e.Snippet, e.Detail)
	if err != nil {
		return 0
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0
	}
	return id
}

// UpdateLogForward completes a log row once the upstream leg is known.
func (s *Store) UpdateLogForward(id int64, upstreamMS, totalMS int64) {
	if id <= 0 {
		return
	}
	_, _ = s.db.Exec(`UPDATE logs SET upstream_ms=?,latency_ms=? WHERE id=?`,
		upstreamMS, totalMS, id)
}

// UpdateLogForwardByTrace completes a log row by trace id (used by the async
// audit writer, which does not know the row id at enqueue time).
func (s *Store) UpdateLogForwardByTrace(traceID string, upstreamMS, totalMS int64) {
	if traceID == "" {
		return
	}
	_, _ = s.db.Exec(`UPDATE logs SET upstream_ms=?,latency_ms=? WHERE trace_id=?`,
		upstreamMS, totalMS, traceID)
}

func nullFloat(f *float64) interface{} {
	if f == nil {
		return nil
	}
	return *f
}

func nullInt(v *int64) interface{} {
	if v == nil {
		return nil
	}
	return *v
}

func scanLog(sc interface{ Scan(...any) error }) (LogEntry, error) {
	var e LogEntry
	var ts int64
	var score sql.NullFloat64
	var inspect, upstream sql.NullInt64
	if err := sc.Scan(&e.ID, &ts, &e.TraceID, &e.Method, &e.Path, &e.Kind, &e.Decision,
		&e.Source, &e.ChannelID, &e.ChannelName, &e.RuleID, &e.RuleName, &e.RiskLevel,
		&e.Categories, &score, &e.Model, &e.LatencyMS, &inspect, &upstream, &e.IP,
		&e.Reason, &e.Snippet, &e.Detail); err != nil {
		return e, err
	}
	e.TS = time.UnixMilli(ts)
	if score.Valid {
		v := score.Float64
		e.Score = &v
	}
	if inspect.Valid {
		v := inspect.Int64
		e.InspectMS = &v
	}
	if upstream.Valid {
		v := upstream.Int64
		e.UpstreamMS = &v
	}
	return e, nil
}

// LogFilter describes filtering and pagination for a log query.
type LogFilter struct {
	Limit     int
	Offset    int
	Decision  string
	Source    string
	ChannelID string
	RuleID    string
	RiskLevel string
	Category  string
	Model     string
	Path      string
	IP        string
	Query     string
	Since     int64
}

func logWhere(f LogFilter) (string, []interface{}) {
	where := ""
	args := []interface{}{}
	add := func(cond string, val interface{}) {
		if where == "" {
			where = " WHERE "
		} else {
			where += " AND "
		}
		where += cond
		args = append(args, val)
	}
	if f.Decision != "" {
		add("decision=?", f.Decision)
	}
	if f.Source != "" {
		add("source=?", f.Source)
	}
	if f.ChannelID != "" {
		add("channel_id=?", f.ChannelID)
	}
	if f.RuleID != "" {
		add("rule_id=?", f.RuleID)
	}
	if f.RiskLevel != "" {
		add("risk_level=?", f.RiskLevel)
	}
	if f.Category != "" {
		add("(','||categories||',') LIKE ? ESCAPE '\\'", "%,"+likeEscape(f.Category)+",%")
	}
	if f.Model != "" {
		add("model=?", f.Model)
	}
	if f.Path != "" {
		add("path LIKE ? ESCAPE '\\'", "%"+likeEscape(f.Path)+"%")
	}
	if f.IP != "" {
		if prefix := ipPrefix(f.IP); prefix != "" {
			add("ip LIKE ? ESCAPE '\\'", likeEscape(prefix)+"%")
		}
	}
	if f.Query != "" {
		kw := "%" + likeEscape(f.Query) + "%"
		add("(path LIKE ? ESCAPE '\\' OR model LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\' OR reason LIKE ? ESCAPE '\\' OR snippet LIKE ? ESCAPE '\\' OR source LIKE ? ESCAPE '\\' OR channel_name LIKE ? ESCAPE '\\' OR rule_name LIKE ? ESCAPE '\\' OR categories LIKE ? ESCAPE '\\')", kw)
		args = append(args, kw, kw, kw, kw, kw, kw, kw, kw)
	}
	if f.Since > 0 {
		add("ts>=?", f.Since)
	}
	return where, args
}

// QueryLogs returns a page of log entries matching filter (newest first) plus
// the total number of matching entries ignoring Limit/Offset.
func (s *Store) QueryLogs(f LogFilter) ([]LogEntry, int64, error) {
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 50
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	where, args := logWhere(f)
	var total int64
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM logs`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	pageArgs := append(append([]interface{}{}, args...), limit, offset)
	rows, err := s.db.Query(
		`SELECT `+logColumns+` FROM logs`+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []LogEntry{}
	for rows.Next() {
		e, err := scanLog(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

// StreamLogs calls fn for every log entry matching filter, oldest first.
func (s *Store) StreamLogs(f LogFilter, fn func(LogEntry) error) error {
	where, args := logWhere(f)
	rows, err := s.db.Query(
		`SELECT `+logColumns+` FROM logs`+where+` ORDER BY id ASC`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		e, err := scanLog(rows)
		if err != nil {
			return err
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return rows.Err()
}

const modelChoicesMax = 200

// LogModels returns the model values present in the log with their counts.
func (s *Store) LogModels(since int64) ([]ModelCount, error) {
	where := " WHERE model<>''"
	args := []interface{}{}
	if since > 0 {
		where += " AND ts>=?"
		args = append(args, since)
	}
	args = append(args, modelChoicesMax)
	rows, err := s.db.Query(
		`SELECT model, COUNT(*) FROM logs`+where+
			` GROUP BY model ORDER BY COUNT(*) DESC, model ASC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ModelCount{}
	for rows.Next() {
		var m ModelCount
		if err := rows.Scan(&m.Value, &m.Count); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// LogFacets returns distinct filter values for the audit console.
func (s *Store) LogFacets(since int64) (LogFacets, error) {
	f := LogFacets{
		Sources:    []string{},
		Channels:   []string{},
		Rules:      []string{},
		RiskLevels: []string{},
		Categories: []string{},
	}
	where := " WHERE 1=1"
	args := []interface{}{}
	if since > 0 {
		where += " AND ts>=?"
		args = append(args, since)
	}
	query := func(col string, limit int) ([]string, error) {
		rows, err := s.db.Query(`SELECT DISTINCT `+col+` FROM logs`+where+
			` AND `+col+`<>'' ORDER BY `+col+` ASC LIMIT ?`, append(append([]interface{}{}, args...), limit)...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := []string{}
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, rows.Err()
	}
	var err error
	if f.Sources, err = query("source", 100); err != nil {
		return f, err
	}
	if f.Channels, err = query("channel_id", 100); err != nil {
		return f, err
	}
	if f.Rules, err = query("rule_id", 100); err != nil {
		return f, err
	}
	if f.RiskLevels, err = query("risk_level", 20); err != nil {
		return f, err
	}
	rawCats, err := query("categories", 500)
	if err != nil {
		return f, err
	}
	seen := map[string]bool{}
	for _, raw := range rawCats {
		for _, c := range strings.Split(raw, ",") {
			c = strings.TrimSpace(c)
			if c != "" && !seen[c] {
				seen[c] = true
				f.Categories = append(f.Categories, c)
			}
		}
	}
	slices.Sort(f.Categories)
	if len(f.Categories) > 200 {
		f.Categories = f.Categories[:200]
	}
	return f, nil
}

func likeEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func ipPrefix(s string) string {
	return strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "*"))
}

// --- stats ---

// StatsSince aggregates decisions since the given time.
func (s *Store) StatsSince(since time.Time) (Stats, error) {
	return s.statsBetween(since.UnixMilli(), 0)
}

// StatsBetween aggregates decisions in the half-open interval [from, to).
func (s *Store) StatsBetween(from, to time.Time) (Stats, error) {
	return s.statsBetween(from.UnixMilli(), to.UnixMilli())
}

func (s *Store) statsBetween(fromMS, toMS int64) (Stats, error) {
	var st Stats
	q := `SELECT decision, risk_level, source, COUNT(*) FROM logs WHERE ts>=?`
	args := []interface{}{fromMS}
	if toMS > 0 {
		q += ` AND ts<?`
		args = append(args, toMS)
	}
	q += ` GROUP BY decision, risk_level, source`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var d, risk, source string
		var n int64
		if err := rows.Scan(&d, &risk, &source, &n); err != nil {
			return st, err
		}
		st.Total += n
		switch d {
		case "allow":
			st.Allowed += n
		case "block":
			st.Blocked += n
			if source == "local_rule" {
				st.LocalBlocked += n
			} else if isModelSource(source) {
				st.ModelBlocked += n
			}
		case "skip":
			st.Skipped += n
		case "error":
			st.Errors += n
		}
		switch risk {
		case "none":
			st.RiskNone += n
		case "suspicious":
			st.RiskSuspicious += n
		case "risky":
			st.RiskRisky += n
		case "unavailable":
			st.RiskUnavailable += n
		}
	}
	return st, rows.Err()
}

func isModelSource(source string) bool {
	switch source {
	case "typesafe", "openai", "aliyun", "qwenguard", "bailian":
		return true
	}
	return false
}

// SourceUsage returns request counts grouped by source.
func (s *Store) SourceUsage(since time.Time) ([]SourceCount, error) {
	rows, err := s.db.Query(
		`SELECT source, COUNT(*) FROM logs WHERE ts>=? AND source<>'' GROUP BY source ORDER BY COUNT(*) DESC, source ASC`,
		since.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SourceCount{}
	for rows.Next() {
		var sc SourceCount
		if err := rows.Scan(&sc.Source, &sc.Count); err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// ChannelUsage returns per-channel usage over the window.
func (s *Store) ChannelUsage(since time.Time) ([]ChannelUsage, error) {
	rows, err := s.db.Query(
		`SELECT channel_id, channel_name, COUNT(*),
		        SUM(CASE WHEN decision='block' THEN 1 ELSE 0 END),
		        SUM(CASE WHEN decision='error' THEN 1 ELSE 0 END),
		        AVG(latency_ms)
		 FROM logs WHERE ts>=? AND channel_id<>''
		 GROUP BY channel_id, channel_name ORDER BY COUNT(*) DESC, channel_id ASC LIMIT 100`,
		since.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	providers := map[string]string{}
	for _, ch := range s.ReviewChannels() {
		providers[ch.ID] = ch.Provider
	}
	out := []ChannelUsage{}
	for rows.Next() {
		var u ChannelUsage
		if err := rows.Scan(&u.ChannelID, &u.ChannelName, &u.Total, &u.Blocked, &u.Errors, &u.AvgLatencyMS); err != nil {
			return nil, err
		}
		u.Provider = providers[u.ChannelID]
		out = append(out, u)
	}
	return out, rows.Err()
}

// RuleUsage returns per-local-rule usage over the window.
func (s *Store) RuleUsage(since time.Time) ([]RuleUsage, error) {
	rows, err := s.db.Query(
		`SELECT rule_id, rule_name, COUNT(*),
		        SUM(CASE WHEN decision='block' THEN 1 ELSE 0 END)
		 FROM logs WHERE ts>=? AND rule_id<>''
		 GROUP BY rule_id, rule_name ORDER BY COUNT(*) DESC, rule_id ASC LIMIT 100`,
		since.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cats := map[string]string{}
	for _, r := range s.LocalRules() {
		cats[r.ID] = r.Category
	}
	out := []RuleUsage{}
	for rows.Next() {
		var u RuleUsage
		if err := rows.Scan(&u.RuleID, &u.RuleName, &u.Hits, &u.Blocked); err != nil {
			return nil, err
		}
		u.Category = cats[u.RuleID]
		out = append(out, u)
	}
	return out, rows.Err()
}

// PeakPPS returns the busiest single second in [from, to].
func (s *Store) PeakPPS(from, to time.Time) (int64, error) {
	var peak int64
	err := s.db.QueryRow(
		`SELECT COALESCE(MAX(c), 0) FROM (
		   SELECT COUNT(*) AS c FROM logs WHERE ts>=? AND ts<=? GROUP BY ts/1000)`,
		from.UnixMilli(), to.UnixMilli()).Scan(&peak)
	return peak, err
}

const latencySampleLimit = 20000

// LatencySince returns the latency distribution over the logs of the window.
func (s *Store) LatencySince(since time.Time) (LatencyStats, error) {
	return s.latencySince(since, latencySampleLimit)
}

func (s *Store) latencySince(since time.Time, limit int) (LatencyStats, error) {
	var st LatencyStats
	sinceMS := since.UnixMilli()
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM logs WHERE ts>=?`, sinceMS).Scan(&st.Count); err != nil {
		return st, err
	}
	if st.Count == 0 {
		return st, nil
	}
	rows, err := s.db.Query(
		`SELECT latency_ms FROM logs WHERE ts>=? ORDER BY ts DESC LIMIT ?`,
		sinceMS, limit)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	vals := make([]int64, 0, min(int(st.Count), limit))
	for rows.Next() {
		var ms int64
		if err := rows.Scan(&ms); err != nil {
			return st, err
		}
		vals = append(vals, ms)
	}
	if err := rows.Err(); err != nil {
		return st, err
	}
	if len(vals) == 0 {
		return st, nil
	}
	slices.Sort(vals)
	st.Sampled = st.Count > int64(len(vals))
	st.Min, st.Max = vals[0], vals[len(vals)-1]
	var sum int64
	for _, v := range vals {
		sum += v
	}
	st.Avg = float64(sum) / float64(len(vals))
	st.P50 = percentile(vals, 50)
	st.P90 = percentile(vals, 90)
	st.P95 = percentile(vals, 95)
	st.P99 = percentile(vals, 99)
	return st, nil
}

func percentile(sorted []int64, p int) float64 {
	if len(sorted) == 0 {
		return 0
	}
	rank := (p*len(sorted) + 99) / 100
	if rank < 1 {
		rank = 1
	}
	if rank > len(sorted) {
		rank = len(sorted)
	}
	return float64(sorted[rank-1])
}

// BucketSeconds derives the trend-series bucket size from the requested window.
func BucketSeconds(hours int) int {
	switch {
	case hours <= 6:
		return 5 * 60
	case hours <= 24:
		return 15 * 60
	case hours <= 72:
		return 60 * 60
	case hours <= 168:
		return 3 * 60 * 60
	default:
		return 24 * 60 * 60
	}
}

// StatsSeries returns one StatBucket per bucket spanning [since, until].
func (s *Store) StatsSeries(since, until time.Time, bucketSeconds int) ([]StatBucket, error) {
	if bucketSeconds <= 0 {
		bucketSeconds = BucketSeconds(24)
	}
	step := int64(bucketSeconds) * 1000
	sinceMS := since.UnixMilli()
	untilMS := until.UnixMilli()
	if untilMS < sinceMS {
		return []StatBucket{}, nil
	}
	start := sinceMS - sinceMS%step
	count := int((untilMS-start)/step) + 1
	series := make([]StatBucket, count)
	for i := range series {
		series[i].TS = start + int64(i)*step
	}
	rows, err := s.db.Query(
		`SELECT ts, decision, risk_level FROM logs WHERE ts>=? AND ts<=?`,
		sinceMS, untilMS)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ts int64
		var decision, risk string
		if err := rows.Scan(&ts, &decision, &risk); err != nil {
			return nil, err
		}
		idx := int((ts - start) / step)
		if idx < 0 || idx >= len(series) {
			continue
		}
		b := &series[idx]
		b.Total++
		switch decision {
		case "allow":
			b.Allowed++
		case "block":
			b.Blocked++
		}
		switch risk {
		case "none":
			b.RiskNone++
		case "suspicious":
			b.RiskSuspicious++
		case "risky":
			b.RiskRisky++
		case "unavailable":
			b.RiskUnavailable++
		}
	}
	return series, rows.Err()
}

// ScoreHistogram buckets the numeric risk score of evaluated records.
func (s *Store) ScoreHistogram(since time.Time) (ScoreHistogram, error) {
	h := ScoreHistogram{Counts: make([]int64, ScoreSlots)}
	rows, err := s.db.Query(
		`SELECT CASE
			WHEN score IS NULL THEN -1
			WHEN score < 0.2 THEN 0
			WHEN score < 0.4 THEN 1
			WHEN score < 0.6 THEN 2
			WHEN score < 0.8 THEN 3
			ELSE 4
		 END AS slot, COUNT(*)
		 FROM logs WHERE ts>=? AND decision IN ('allow','block','error') GROUP BY slot`,
		since.UnixMilli())
	if err != nil {
		return h, err
	}
	defer rows.Close()
	for rows.Next() {
		var slot int
		var n int64
		if err := rows.Scan(&slot, &n); err != nil {
			return h, err
		}
		if slot < 0 || slot >= ScoreSlots {
			h.Unscored += n
			continue
		}
		h.Counts[slot] = n
	}
	return h, rows.Err()
}

// PruneLogs deletes audit rows older than days. It returns the number of rows
// removed. days <= 0 is a no-op.
func (s *Store) PruneLogs(days int) (int64, error) {
	if days <= 0 {
		return 0, nil
	}
	cutoff := time.Now().AddDate(0, 0, -days).UnixMilli()
	var total int64
	for {
		res, err := s.db.Exec(
			`DELETE FROM logs WHERE id IN (SELECT id FROM logs WHERE ts<? LIMIT 5000)`, cutoff)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
		if n < 5000 {
			break
		}
	}
	return total, nil
}
