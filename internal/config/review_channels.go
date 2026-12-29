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
	channelIDRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	aliyunEndpointRe = regexp.MustCompile(`^green-cip(?:-vpc)?\.[a-z0-9]+(?:-[a-z0-9]+)+\.aliyuncs\.com$`)
	aliyunCredRe     = regexp.MustCompile(`^[A-Za-z0-9]{1,128}$`)
)

// SupportedProviders lists the provider names implemented in this build.
var SupportedProviders = []string{"typesafe", "openai", "aliyun", "qwenguard"}

// MaskSecret returns a display-safe mask for a credential.
func MaskSecret(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 12 {
		return "****"
	}
	return s[:4] + "…" + s[len(s)-4:]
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

// NormalizeReviewChannel fills provider defaults and trims fields. It does not
// validate; call ValidateReviewChannel afterwards.
func NormalizeReviewChannel(ch *ReviewChannel) {
	ch.ID = strings.TrimSpace(ch.ID)
	ch.Name = strings.TrimSpace(ch.Name)
	ch.Provider = strings.ToLower(strings.TrimSpace(ch.Provider))
	ch.BaseURL = strings.TrimRight(strings.TrimSpace(ch.BaseURL), "/")
	ch.Model = strings.TrimSpace(ch.Model)
	ch.Region = strings.TrimSpace(ch.Region)
	ch.Action = strings.ToLower(strings.TrimSpace(ch.Action))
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
	if ch.Action == "" {
		ch.Action = "block"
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

	blockDefaulted := ch.BlockThreshold == 0
	switch ch.Provider {
	case "typesafe":
		if ch.BaseURL == "" {
			ch.BaseURL = "https://api.typesafe.ai"
		}
		if ch.Model == "" {
			ch.Model = "jev-latest"
		}
		if blockDefaulted {
			ch.BlockThreshold = 0.5
		}
		if ch.SuspiciousThreshold < 0 {
			ch.SuspiciousThreshold = 0
		}
		ch.SupportsImages = false
	case "openai":
		if ch.BaseURL == "" {
			ch.BaseURL = "https://api.openai.com"
		}
		if ch.Model == "" {
			ch.Model = "omni-moderation-latest"
		}
		if blockDefaulted {
			ch.BlockThreshold = 0.65
			if ch.SuspiciousThreshold == 0 {
				ch.SuspiciousThreshold = 0.5
			}
		}
		if !ch.SupportsImages {
			ch.SupportsImages = strings.HasPrefix(ch.Model, "omni-moderation")
		}
	case "aliyun":
		if ch.Region == "" {
			ch.Region = "cn-beijing"
		}
		if ch.Model == "" {
			ch.Model = "query_security_check_pro"
		}
		if !ch.SupportsImages {
			ch.SupportsImages = ch.Model == "text_img_security_check"
		}
	case "qwenguard":
		if ch.BaseURL == "" {
			ch.BaseURL = "http://127.0.0.1:8000/v1"
		}
		if ch.Model == "" {
			ch.Model = "Qwen/Qwen3Guard-Gen-4B"
		}
		if len(ch.QwenActions) == 0 {
			ch.QwenActions = map[string]string{
				"safe":          "allow",
				"controversial": "observe",
				"unsafe":        "block",
			}
		}
		ch.SupportsImages = false
	}
}

// ValidateReviewChannel checks common channel fields and provider-specific
// constraints using the default API-key limit.
func ValidateReviewChannel(ch ReviewChannel) error {
	return ValidateReviewChannelWithLimit(ch, DefaultReviewChannelMaxKeys)
}

// ValidateReviewChannelWithLimit checks common channel fields and
// provider-specific constraints, using maxAPIKeys for the per-channel key pool.
func ValidateReviewChannelWithLimit(ch ReviewChannel, maxAPIKeys int) error {
	if !channelIDRe.MatchString(ch.ID) {
		return errors.New("id must match ^[a-z0-9][a-z0-9_-]{0,63}$")
	}
	if ch.Name == "" || len([]rune(ch.Name)) > 80 {
		return errors.New("name is required and must be at most 80 characters")
	}
	if !containsString(SupportedProviders, ch.Provider) {
		return fmt.Errorf("unsupported provider %q", ch.Provider)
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
	if ch.Action != "block" && ch.Action != "observe" {
		return errors.New("action must be block or observe")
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
	if ch.CooldownSec < 0 || ch.CooldownSec > 86400 {
		return errors.New("cooldown_sec must be between 0 and 86400")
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
	for _, s := range ch.Scopes {
		if !validScopeString(s) {
			return fmt.Errorf("invalid scope %q", s)
		}
	}
	if ch.Provider == "aliyun" {
		if ch.BaseURL != "" {
			if err := validateAliyunEndpoint(ch.BaseURL); err != nil {
				return err
			}
		} else if ch.Region == "" {
			return errors.New("region is required for aliyun when base_url is empty")
		}
		if ch.AccessKeyID != "" || ch.AccessKeySecret != "" {
			if !aliyunCredRe.MatchString(ch.AccessKeyID) || !aliyunCredRe.MatchString(ch.AccessKeySecret) {
				return errors.New("aliyun access_key_id and access_key_secret must match ^[A-Za-z0-9]{1,128}$")
			}
		}
	} else if ch.BaseURL != "" {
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

func validateAliyunEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid aliyun base_url: %w", err)
	}
	if u.Scheme != "https" {
		return errors.New("aliyun base_url must use https")
	}
	if u.Host != u.Hostname() || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("aliyun base_url must not include userinfo, query or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return errors.New("aliyun base_url must not include a path")
	}
	if !aliyunEndpointRe.MatchString(u.Host) {
		return errors.New("aliyun base_url must be green-cip[.region].aliyuncs.com")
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

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// reloadReviewChannels rebuilds the in-memory channel cache from SQLite.
func (s *Store) reloadReviewChannels() error {
	rows, err := s.db.Query(`SELECT id,name,provider,enabled,priority,weight,max_concurrency,timeout_ms,
		base_url,model,api_keys,access_key_id,access_key_secret,region,instruction,
		block_threshold,suspicious_threshold,block_if_below,category_thresholds,qwen_actions,
		action,scopes,supports_images,max_input_chars,input_overflow_policy,cooldown_sec,rate_limit_rps,rate_limit_burst,created_at,updated_at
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
	if err := sc.Scan(&ch.ID, &ch.Name, &ch.Provider, &enabled, &ch.Priority, &ch.Weight,
		&ch.MaxConcurrency, &ch.TimeoutMS, &ch.BaseURL, &ch.Model, &keysJSON,
		&ch.AccessKeyID, &ch.AccessKeySecret, &ch.Region, &ch.Instruction,
		&ch.BlockThreshold, &ch.SuspiciousThreshold, &blockIfBelow, &catJSON, &qwenJSON,
		&ch.Action, &scopesJSON, &supportsImages, &ch.MaxInputChars, &ch.InputOverflowPolicy, &ch.CooldownSec,
		&ch.RateLimitRPS, &ch.RateLimitBurst, &created, &updated); err != nil {
		return ch, err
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
		action,scopes,supports_images,max_input_chars,input_overflow_policy,cooldown_sec,rate_limit_rps,rate_limit_burst,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		name=excluded.name,provider=excluded.provider,enabled=excluded.enabled,
		priority=excluded.priority,weight=excluded.weight,max_concurrency=excluded.max_concurrency,
		timeout_ms=excluded.timeout_ms,base_url=excluded.base_url,model=excluded.model,
		api_keys=excluded.api_keys,access_key_id=excluded.access_key_id,access_key_secret=excluded.access_key_secret,
		region=excluded.region,instruction=excluded.instruction,block_threshold=excluded.block_threshold,
		suspicious_threshold=excluded.suspicious_threshold,block_if_below=excluded.block_if_below,
		category_thresholds=excluded.category_thresholds,qwen_actions=excluded.qwen_actions,
		action=excluded.action,scopes=excluded.scopes,supports_images=excluded.supports_images,
		max_input_chars=excluded.max_input_chars,input_overflow_policy=excluded.input_overflow_policy,
		cooldown_sec=excluded.cooldown_sec,rate_limit_rps=excluded.rate_limit_rps,
		rate_limit_burst=excluded.rate_limit_burst,updated_at=excluded.updated_at`,
		ch.ID, ch.Name, ch.Provider, enabled, ch.Priority, ch.Weight, ch.MaxConcurrency, ch.TimeoutMS,
		ch.BaseURL, ch.Model, string(keysJSON), ch.AccessKeyID, ch.AccessKeySecret, ch.Region, ch.Instruction,
		ch.BlockThreshold, ch.SuspiciousThreshold, blockIfBelow, string(catJSON), string(qwenJSON),
		ch.Action, string(scopesJSON), supportsImages, ch.MaxInputChars, ch.InputOverflowPolicy, ch.CooldownSec, ch.RateLimitRPS, ch.RateLimitBurst, created, now)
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
