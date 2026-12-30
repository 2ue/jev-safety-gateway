package config

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
)

var (
	channelIDRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	providerNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
)

// MaskSecret returns a display-safe mask for a credential.
func MaskSecret(s string) string {
	if s == "" {
		return ""
	}
	r := []rune(s)
	if len(r) <= 12 {
		return "****"
	}
	return string(r[:4]) + "…" + string(r[len(r)-4:])
}

func normalizeAPIKeys(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, k := range in {
		k = strings.TrimSpace(k)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

func mergeAPIKeys(base, add []string) []string {
	out := append([]string{}, base...)
	out = append(out, add...)
	return normalizeAPIKeys(out)
}

func removeAPIKeyIndexes(keys []string, remove []int) []string {
	if len(remove) == 0 {
		return append([]string{}, keys...)
	}
	drop := map[int]bool{}
	for _, i := range remove {
		if i >= 0 && i < len(keys) {
			drop[i] = true
		}
	}
	out := make([]string, 0, len(keys))
	for i, k := range keys {
		if !drop[i] {
			out = append(out, k)
		}
	}
	return out
}

func validateAPIKeyList(keys []string, maxKeys int) error {
	if maxKeys <= 0 {
		maxKeys = DefaultReviewChannelMaxKeys
	}
	if len(keys) > maxKeys {
		return fmt.Errorf("at most %d api keys are allowed per channel", maxKeys)
	}
	for _, k := range keys {
		if len([]rune(k)) > 512 {
			return errors.New("api key must be at most 512 characters")
		}
		if strings.IndexFunc(k, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return errors.New("api key must not contain whitespace or control characters")
		}
	}
	return nil
}

// NormalizeReviewChannel trims fields and fills provider-neutral defaults.
// Provider-specific defaults are applied by the registered review provider via
// review.NormalizeChannel or review.ChannelConfigFrom.
func NormalizeReviewChannel(ch *ReviewChannel) {
	ch.ID = strings.TrimSpace(ch.ID)
	ch.Name = strings.TrimSpace(ch.Name)
	ch.Provider = strings.ToLower(strings.TrimSpace(ch.Provider))
	ch.BaseURL = strings.TrimRight(strings.TrimSpace(ch.BaseURL), "/")
	ch.Model = strings.TrimSpace(ch.Model)
	ch.Region = strings.TrimSpace(ch.Region)
	ch.InputOverflowPolicy = strings.ToLower(strings.TrimSpace(ch.InputOverflowPolicy))
	ch.Instruction = strings.TrimSpace(ch.Instruction)

	if ch.Priority == 0 {
		ch.Priority = 100
	}
	if ch.Weight == 0 {
		ch.Weight = 1
	}
	if ch.TimeoutMS == 0 {
		ch.TimeoutMS = 5000
	}
	if ch.InputOverflowPolicy == "" {
		ch.InputOverflowPolicy = "clamp"
	}
	if ch.Scopes == nil {
		ch.Scopes = []string{}
	}
	if ch.CategoryThresholds == nil {
		ch.CategoryThresholds = map[string]float64{}
	}
	if ch.QwenActions == nil {
		ch.QwenActions = map[string]string{}
	}
	ch.APIKeys = normalizeAPIKeys(ch.APIKeys)
	ch.NewAPIKeys = normalizeAPIKeys(ch.NewAPIKeys)
}

// ValidateReviewChannel checks common channel fields and provider-specific
// constraints using the default API-key limit.
func ValidateReviewChannel(ch ReviewChannel) error {
	return ValidateReviewChannelWithLimit(ch, DefaultReviewChannelMaxKeys)
}

// ValidateReviewChannelWithLimit checks provider-neutral channel fields using
// maxAPIKeys for the per-channel key pool. Provider registration and
// provider-specific validation are handled by internal/review.
func ValidateReviewChannelWithLimit(ch ReviewChannel, maxAPIKeys int) error {
	if !channelIDRe.MatchString(ch.ID) {
		return errors.New("id must match ^[a-z0-9][a-z0-9_-]{0,63}$")
	}
	if ch.Name == "" || len([]rune(ch.Name)) > 80 {
		return errors.New("name is required and must be at most 80 characters")
	}
	if !providerNameRe.MatchString(ch.Provider) {
		return errors.New("provider is required and must match ^[a-z][a-z0-9_-]{0,63}$")
	}
	if ch.Priority < 1 || ch.Priority > 1000 {
		return errors.New("priority must be between 1 and 1000")
	}
	if ch.Weight < 1 || ch.Weight > 1000 {
		return errors.New("weight must be between 1 and 1000")
	}
	if ch.MaxConcurrency < 0 || ch.MaxConcurrency > 1000 {
		return errors.New("max_concurrency must be between 0 and 1000")
	}
	if ch.TimeoutMS < 100 || ch.TimeoutMS > 30000 {
		return errors.New("timeout_ms must be between 100 and 30000")
	}
	if ch.InputOverflowPolicy != "clamp" && ch.InputOverflowPolicy != "reject" {
		return errors.New("input_overflow_policy must be clamp or reject")
	}
	if ch.BlockThreshold < 0 || ch.BlockThreshold > 1 {
		return errors.New("block_threshold must be between 0 and 1")
	}
	if ch.SuspiciousThreshold < 0 || ch.SuspiciousThreshold > 1 {
		return errors.New("suspicious_threshold must be between 0 and 1")
	}
	if ch.MaxInputChars < 0 || ch.MaxInputChars > MaxInputCharsLimit {
		return fmt.Errorf("max_input_chars must be between 0 and %d", MaxInputCharsLimit)
	}
	if ch.CooldownSec != nil && (*ch.CooldownSec < 0 || *ch.CooldownSec > 86400) {
		return errors.New("cooldown_sec must be between 0 and 86400")
	}
	if ch.ContextMessages != nil && (*ch.ContextMessages < 0 || *ch.ContextMessages > MaxReviewContextMessages) {
		return fmt.Errorf("context_messages must be between 0 and %d", MaxReviewContextMessages)
	}
	if ch.RateLimitRPS < 0 || ch.RateLimitRPS > 10000 {
		return errors.New("rate_limit_rps must be between 0 and 10000")
	}
	if ch.RateLimitBurst < 0 || ch.RateLimitBurst > 100000 {
		return errors.New("rate_limit_burst must be between 0 and 100000")
	}
	if ch.RateLimitRPS == 0 && ch.RateLimitBurst > 0 {
		return errors.New("rate_limit_burst requires rate_limit_rps > 0")
	}
	if err := validateAPIKeyList(ch.APIKeys, maxAPIKeys); err != nil {
		return err
	}
	if err := validateAPIKeyList(ch.NewAPIKeys, maxAPIKeys); err != nil {
		return err
	}
	if err := validateScopeList(ch.Scopes, false); err != nil {
		return err
	}
	if ch.BaseURL != "" {
		if err := ValidateBaseURL(ch.BaseURL); err != nil {
			return err
		}
	}
	return nil
}

// ValidateBaseURL checks an http(s) base URL with no credentials, query or
// fragment.
func ValidateBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid base_url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("base_url must use http or https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("base_url must include a host")
	}
	if u.User != nil {
		return errors.New("base_url must not include userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("base_url must not include query or fragment")
	}
	return nil
}

func validScopeString(s string) bool {
	switch s {
	case "latest_turn", "current_user", "system", "user_history", "tool_results":
		return true
	}
	return false
}

func validateScopeList(scopes []string, required bool) error {
	if len(scopes) == 0 {
		if required {
			return errors.New("at least one scope is required")
		}
		return nil
	}
	seen := map[string]bool{}
	for _, s := range scopes {
		if !validScopeString(s) {
			return fmt.Errorf("invalid scope %q", s)
		}
		if seen[s] {
			return fmt.Errorf("duplicate scope %q", s)
		}
		seen[s] = true
	}
	return nil
}

func validateModerationAPIKeys(keys []string) error {
	for _, k := range keys {
		if len([]rune(k)) > 512 {
			return errors.New("moderation api key must be at most 512 characters")
		}
		if strings.IndexFunc(k, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return errors.New("moderation api key must not contain whitespace or control characters")
		}
	}
	return nil
}

// reloadReviewChannels rebuilds the in-memory channel cache from SQLite.
func (s *Store) reloadReviewChannels() error {
	rows, err := s.db.Query(`SELECT id,name,provider,enabled,priority,weight,max_concurrency,timeout_ms,
		base_url,model,api_keys,access_key_id,access_key_secret,region,instruction,
		block_threshold,suspicious_threshold,block_if_below,category_thresholds,qwen_actions,
		scopes,supports_images,max_input_chars,input_overflow_policy,cooldown_sec,context_messages,rate_limit_rps,rate_limit_burst,created_at,updated_at
		FROM review_channels ORDER BY priority ASC, id ASC`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var out []ReviewChannel
	for rows.Next() {
		ch, err := scanReviewChannel(rows)
		if err != nil {
			return err
		}
		out = append(out, ch)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	s.channels = out
	s.mu.Unlock()
	return nil
}

func scanReviewChannel(sc interface{ Scan(...any) error }) (ReviewChannel, error) {
	var ch ReviewChannel
	var enabled, blockIfBelow, supportsImages int
	var catJSON, qwenJSON, scopesJSON, keysJSON string
	var created, updated int64
	var cooldown, contextMessages sql.NullInt64
	if err := sc.Scan(&ch.ID, &ch.Name, &ch.Provider, &enabled, &ch.Priority, &ch.Weight,
		&ch.MaxConcurrency, &ch.TimeoutMS, &ch.BaseURL, &ch.Model, &keysJSON,
		&ch.AccessKeyID, &ch.AccessKeySecret, &ch.Region, &ch.Instruction,
		&ch.BlockThreshold, &ch.SuspiciousThreshold, &blockIfBelow, &catJSON, &qwenJSON,
		&scopesJSON, &supportsImages, &ch.MaxInputChars, &ch.InputOverflowPolicy, &cooldown, &contextMessages,
		&ch.RateLimitRPS, &ch.RateLimitBurst, &created, &updated); err != nil {
		return ch, err
	}
	if cooldown.Valid {
		v := int(cooldown.Int64)
		ch.CooldownSec = &v
	}
	if contextMessages.Valid {
		v := int(contextMessages.Int64)
		ch.ContextMessages = &v
	}
	ch.Enabled = enabled == 1
	ch.BlockIfBelow = blockIfBelow == 1
	ch.SupportsImages = supportsImages == 1
	ch.CategoryThresholds = map[string]float64{}
	ch.QwenActions = map[string]string{}
	ch.Scopes = []string{}
	ch.APIKeys = []string{}
	_ = json.Unmarshal([]byte(catJSON), &ch.CategoryThresholds)
	_ = json.Unmarshal([]byte(qwenJSON), &ch.QwenActions)
	_ = json.Unmarshal([]byte(scopesJSON), &ch.Scopes)
	_ = json.Unmarshal([]byte(keysJSON), &ch.APIKeys)
	ch.CreatedAt = time.UnixMilli(created)
	ch.UpdatedAt = time.UnixMilli(updated)
	return ch, nil
}

// ReviewChannels returns a copy of the cached channel list.
func (s *Store) ReviewChannels() []ReviewChannel {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ReviewChannel, len(s.channels))
	copy(out, s.channels)
	return out
}

// GetReviewChannel returns one channel by id.
func (s *Store) GetReviewChannel(id string) (ReviewChannel, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, ch := range s.channels {
		if ch.ID == id {
			return ch, true
		}
	}
	return ReviewChannel{}, false
}

// UpsertReviewChannel creates or updates a channel. Empty credential fields on
// update keep the stored value unless the provider/base_url changed or an
// explicit clear flag was set.
func (s *Store) UpsertReviewChannel(ch ReviewChannel) (ReviewChannel, error) {
	NormalizeReviewChannel(&ch)
	existing, hasExisting := s.GetReviewChannel(ch.ID)
	if hasExisting {
		providerChanged := existing.Provider != ch.Provider || existing.BaseURL != ch.BaseURL
		if providerChanged || ch.ClearAPIKeys {
			ch.APIKeys = nil
		} else {
			ch.APIKeys = removeAPIKeyIndexes(existing.APIKeys, ch.RemoveAPIKeys)
		}
		ch.APIKeys = mergeAPIKeys(ch.APIKeys, ch.NewAPIKeys)
		if ch.ClearAliyunAccessKey {
			ch.AccessKeyID, ch.AccessKeySecret = "", ""
		} else if ch.AccessKeyID == "" && ch.AccessKeySecret == "" && !providerChanged {
			ch.AccessKeyID, ch.AccessKeySecret = existing.AccessKeyID, existing.AccessKeySecret
		} else {
			if ch.AccessKeyID == "" && !providerChanged {
				ch.AccessKeyID = existing.AccessKeyID
			}
			if ch.AccessKeySecret == "" && !providerChanged {
				ch.AccessKeySecret = existing.AccessKeySecret
			}
		}
	} else {
		ch.APIKeys = mergeAPIKeys(ch.APIKeys, ch.NewAPIKeys)
	}
	if err := ValidateReviewChannelWithLimit(ch, s.Settings().ReviewChannelMaxAPIKeys); err != nil {
		return ReviewChannel{}, err
	}
	catJSON, _ := json.Marshal(ch.CategoryThresholds)
	qwenJSON, _ := json.Marshal(ch.QwenActions)
	scopesJSON, _ := json.Marshal(ch.Scopes)
	keysJSON, _ := json.Marshal(ch.APIKeys)
	now := time.Now().UnixMilli()
	created := now
	if hasExisting && !existing.CreatedAt.IsZero() {
		created = existing.CreatedAt.UnixMilli()
	}
	enabled, blockIfBelow, supportsImages := 0, 0, 0
	if ch.Enabled {
		enabled = 1
	}
	if ch.BlockIfBelow {
		blockIfBelow = 1
	}
	if ch.SupportsImages {
		supportsImages = 1
	}
	_, err := s.db.Exec(`INSERT INTO review_channels(
		id,name,provider,enabled,priority,weight,max_concurrency,timeout_ms,
		base_url,model,api_keys,access_key_id,access_key_secret,region,instruction,
		block_threshold,suspicious_threshold,block_if_below,category_thresholds,qwen_actions,
		scopes,supports_images,max_input_chars,input_overflow_policy,cooldown_sec,context_messages,rate_limit_rps,rate_limit_burst,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		name=excluded.name,provider=excluded.provider,enabled=excluded.enabled,
		priority=excluded.priority,weight=excluded.weight,max_concurrency=excluded.max_concurrency,
		timeout_ms=excluded.timeout_ms,base_url=excluded.base_url,model=excluded.model,
		api_keys=excluded.api_keys,access_key_id=excluded.access_key_id,access_key_secret=excluded.access_key_secret,
		region=excluded.region,instruction=excluded.instruction,block_threshold=excluded.block_threshold,
		suspicious_threshold=excluded.suspicious_threshold,block_if_below=excluded.block_if_below,
		category_thresholds=excluded.category_thresholds,qwen_actions=excluded.qwen_actions,
		scopes=excluded.scopes,supports_images=excluded.supports_images,
		max_input_chars=excluded.max_input_chars,input_overflow_policy=excluded.input_overflow_policy,
		cooldown_sec=excluded.cooldown_sec,context_messages=excluded.context_messages,
		rate_limit_rps=excluded.rate_limit_rps,
		rate_limit_burst=excluded.rate_limit_burst,updated_at=excluded.updated_at`,
		ch.ID, ch.Name, ch.Provider, enabled, ch.Priority, ch.Weight, ch.MaxConcurrency, ch.TimeoutMS,
		ch.BaseURL, ch.Model, string(keysJSON), ch.AccessKeyID, ch.AccessKeySecret, ch.Region, ch.Instruction,
		ch.BlockThreshold, ch.SuspiciousThreshold, blockIfBelow, string(catJSON), string(qwenJSON),
		string(scopesJSON), supportsImages, ch.MaxInputChars, ch.InputOverflowPolicy,
		nullableIntArg(ch.CooldownSec), nullableIntArg(ch.ContextMessages), ch.RateLimitRPS, ch.RateLimitBurst, created, now)
	if err != nil {
		return ReviewChannel{}, err
	}
	if err := s.reloadReviewChannels(); err != nil {
		return ReviewChannel{}, err
	}
	ch.CreatedAt = time.UnixMilli(created)
	ch.UpdatedAt = time.UnixMilli(now)
	return ch, nil
}

func nullableIntArg(v *int) any {
	if v == nil {
		return nil
	}
	return int64(*v)
}

// DeleteReviewChannel removes a channel and refreshes the cache.
func (s *Store) DeleteReviewChannel(id string) error {
	res, err := s.db.Exec(`DELETE FROM review_channels WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return s.reloadReviewChannels()
}
