package config

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
	"time"
)

var localRuleIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// NormalizeLocalRule fills defaults and trims fields.
func NormalizeLocalRule(r *LocalRule) {
	r.ID = strings.TrimSpace(r.ID)
	r.Name = strings.TrimSpace(r.Name)
	r.Category = strings.TrimSpace(r.Category)
	r.Severity = strings.ToLower(strings.TrimSpace(r.Severity))
	r.Action = strings.ToLower(strings.TrimSpace(r.Action))
	r.RiskLevel = strings.ToLower(strings.TrimSpace(r.RiskLevel))
	r.MatchType = strings.ToLower(strings.TrimSpace(r.MatchType))
	if r.Category == "" {
		r.Category = "custom"
	}
	if r.Severity == "" {
		r.Severity = "high"
	}
	if r.Action == "" {
		r.Action = "off"
	}
	if r.RiskLevel == "" {
		if r.Action == "observe" {
			r.RiskLevel = "suspicious"
		} else {
			r.RiskLevel = "risky"
		}
	}
	if r.MatchType == "" {
		r.MatchType = "keywords"
	}
	if len(r.Scopes) == 0 {
		r.Scopes = []string{"current_user"}
	}
	if r.KeywordGroups == nil {
		r.KeywordGroups = [][]string{}
	}
	if r.Patterns == nil {
		r.Patterns = []string{}
	}
	if r.Exclusions == nil {
		r.Exclusions = []string{}
	}
	if r.Routes == nil {
		r.Routes = []string{}
	}
	if r.WindowChars == 0 {
		r.WindowChars = 400
	}
	if r.MinMatches == 0 {
		r.MinMatches = 1
	}
	if r.SortOrder == 0 {
		r.SortOrder = 100
	}
}

// LocalRuleLimits controls the configurable resource guards applied when a
// local rule is validated. Structural product limits (keyword count, pattern
// length, window size, etc.) are intentionally not capped here.
type LocalRuleLimits struct {
	MaxBytes             int
	MaxRegexInstructions int
}

// DefaultLocalRuleLimits returns the default validation limits.
func DefaultLocalRuleLimits() LocalRuleLimits {
	return LocalRuleLimits{MaxBytes: DefaultLocalRuleMaxBytes, MaxRegexInstructions: DefaultLocalRuleMaxRegexInst}
}

// LocalRuleLimits returns the configured local-rule validation limits.
func (s Settings) LocalRuleLimits() LocalRuleLimits {
	l := LocalRuleLimits{MaxBytes: s.LocalRuleMaxBytes, MaxRegexInstructions: s.LocalRuleMaxRegexInstructions}
	if l.MaxBytes <= 0 {
		l.MaxBytes = DefaultLocalRuleMaxBytes
	}
	if l.MaxRegexInstructions <= 0 {
		l.MaxRegexInstructions = DefaultLocalRuleMaxRegexInst
	}
	return l
}

// ValidateLocalRule checks the rule's structural constraints using default
// resource limits. Regex semantics are validated by internal/localrules.
func ValidateLocalRule(r LocalRule) error {
	return ValidateLocalRuleWithLimits(r, DefaultLocalRuleLimits())
}

// ValidateLocalRuleWithLimits checks the rule's structural constraints and
// configurable resource guards.
func ValidateLocalRuleWithLimits(r LocalRule, limits LocalRuleLimits) error {
	if limits.MaxBytes <= 0 {
		limits.MaxBytes = DefaultLocalRuleMaxBytes
	}
	if limits.MaxRegexInstructions <= 0 {
		limits.MaxRegexInstructions = DefaultLocalRuleMaxRegexInst
	}
	if !localRuleIDRe.MatchString(r.ID) {
		return errors.New("id must match ^[a-zA-Z0-9_-]{1,64}$")
	}
	if strings.TrimSpace(r.Name) == "" {
		return errors.New("name is required")
	}
	switch r.Severity {
	case "low", "medium", "high", "critical":
	default:
		return errors.New("severity must be low, medium, high or critical")
	}
	switch r.Action {
	case "off", "observe", "block":
	default:
		return errors.New("action must be off, observe or block")
	}
	switch r.RiskLevel {
	case "suspicious", "risky":
	default:
		return errors.New("risk_level must be suspicious or risky")
	}
	switch r.MatchType {
	case "keywords", "regex":
	default:
		return errors.New("match_type must be keywords or regex")
	}
	if len(r.Scopes) == 0 {
		return errors.New("at least one scope is required")
	}
	for _, s := range r.Scopes {
		if !validScopeString(s) {
			return fmt.Errorf("invalid scope %q", s)
		}
	}
	for _, g := range r.KeywordGroups {
		for _, kw := range g {
			if strings.TrimSpace(kw) == "" {
				return errors.New("keywords must be non-empty")
			}
		}
	}
	for _, p := range r.Patterns {
		if strings.TrimSpace(p) == "" {
			return errors.New("patterns must be non-empty")
		}
		re, err := syntax.Parse(p, syntax.Perl)
		if err != nil {
			return fmt.Errorf("invalid regex %q: %v", p, err)
		}
		prog, err := syntax.Compile(re.Simplify())
		if err != nil {
			return fmt.Errorf("invalid regex %q: %v", p, err)
		}
		if len(prog.Inst) > limits.MaxRegexInstructions {
			return fmt.Errorf("regex %q exceeds max instructions %d", p, limits.MaxRegexInstructions)
		}
	}
	for _, rt := range r.Routes {
		if strings.TrimSpace(rt) == "" {
			return errors.New("routes must be non-empty")
		}
	}
	if r.WindowChars < 0 {
		return errors.New("window_chars must be non-negative")
	}
	if r.MinChars < 0 {
		return errors.New("min_chars must be non-negative")
	}
	if r.MinMatches < 1 {
		return errors.New("min_matches must be at least 1")
	}
	b, err := json.Marshal(r)
	if err == nil && len(b) > limits.MaxBytes {
		return fmt.Errorf("rule JSON exceeds %d bytes", limits.MaxBytes)
	}
	return nil
}

func (s *Store) reloadLocalRules() error {
	rows, err := s.db.Query(`SELECT id,name,category,severity,action,risk_level,match_type,scopes,
		keyword_groups,patterns,exclusions,routes,ignore_quoted,ignore_negated,ignore_discussion,
		window_chars,min_chars,min_matches,sort_order,created_at,updated_at
		FROM local_rules ORDER BY sort_order ASC, id ASC`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var out []LocalRule
	for rows.Next() {
		r, err := scanLocalRule(rows)
		if err != nil {
			return err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	s.localRules = out
	s.localRulesVersion++
	s.mu.Unlock()
	return nil
}

func scanLocalRule(sc interface{ Scan(...any) error }) (LocalRule, error) {
	var r LocalRule
	var scopesJSON, groupsJSON, patternsJSON, exclusionsJSON, routesJSON string
	var ignoreQuoted, ignoreNegated, ignoreDiscussion int
	var created, updated int64
	if err := sc.Scan(&r.ID, &r.Name, &r.Category, &r.Severity, &r.Action, &r.RiskLevel, &r.MatchType,
		&scopesJSON, &groupsJSON, &patternsJSON, &exclusionsJSON, &routesJSON,
		&ignoreQuoted, &ignoreNegated, &ignoreDiscussion, &r.WindowChars, &r.MinChars, &r.MinMatches,
		&r.SortOrder, &created, &updated); err != nil {
		return r, err
	}
	r.IgnoreQuoted = ignoreQuoted == 1
	r.IgnoreNegated = ignoreNegated == 1
	r.IgnoreDiscussion = ignoreDiscussion == 1
	r.Scopes = []string{}
	r.KeywordGroups = [][]string{}
	r.Patterns = []string{}
	r.Exclusions = []string{}
	r.Routes = []string{}
	_ = json.Unmarshal([]byte(scopesJSON), &r.Scopes)
	_ = json.Unmarshal([]byte(groupsJSON), &r.KeywordGroups)
	_ = json.Unmarshal([]byte(patternsJSON), &r.Patterns)
	_ = json.Unmarshal([]byte(exclusionsJSON), &r.Exclusions)
	_ = json.Unmarshal([]byte(routesJSON), &r.Routes)
	r.CreatedAt = time.UnixMilli(created)
	r.UpdatedAt = time.UnixMilli(updated)
	return r, nil
}

// LocalRules returns a copy of the cached local rule list.
func (s *Store) LocalRules() []LocalRule {
	out, _ := s.LocalRulesSnapshot()
	return out
}

// LocalRulesSnapshot returns a copy of the cached local rule list together
// with a cache key that changes whenever the rule list is reloaded.
func (s *Store) LocalRulesSnapshot() ([]LocalRule, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]LocalRule, len(s.localRules))
	copy(out, s.localRules)
	return out, fmt.Sprintf("%p:%d", s, s.localRulesVersion)
}

// GetLocalRule returns one rule by id.
func (s *Store) GetLocalRule(id string) (LocalRule, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.localRules {
		if r.ID == id {
			return r, true
		}
	}
	return LocalRule{}, false
}

type localRuleExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func upsertLocalRuleExec(ex localRuleExecer, r *LocalRule, created, now int64) error {
	scopesJSON, _ := json.Marshal(r.Scopes)
	groupsJSON, _ := json.Marshal(r.KeywordGroups)
	patternsJSON, _ := json.Marshal(r.Patterns)
	exclusionsJSON, _ := json.Marshal(r.Exclusions)
	routesJSON, _ := json.Marshal(r.Routes)
	iq, in, id := 0, 0, 0
	if r.IgnoreQuoted {
		iq = 1
	}
	if r.IgnoreNegated {
		in = 1
	}
	if r.IgnoreDiscussion {
		id = 1
	}
	_, err := ex.Exec(`INSERT INTO local_rules(
		id,name,category,severity,action,risk_level,match_type,scopes,keyword_groups,patterns,
		exclusions,routes,ignore_quoted,ignore_negated,ignore_discussion,window_chars,min_chars,
		min_matches,sort_order,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		name=excluded.name,category=excluded.category,severity=excluded.severity,action=excluded.action,
		risk_level=excluded.risk_level,match_type=excluded.match_type,scopes=excluded.scopes,
		keyword_groups=excluded.keyword_groups,patterns=excluded.patterns,exclusions=excluded.exclusions,
		routes=excluded.routes,ignore_quoted=excluded.ignore_quoted,ignore_negated=excluded.ignore_negated,
		ignore_discussion=excluded.ignore_discussion,window_chars=excluded.window_chars,
		min_chars=excluded.min_chars,min_matches=excluded.min_matches,sort_order=excluded.sort_order,
		updated_at=excluded.updated_at`,
		r.ID, r.Name, r.Category, r.Severity, r.Action, r.RiskLevel, r.MatchType, string(scopesJSON),
		string(groupsJSON), string(patternsJSON), string(exclusionsJSON), string(routesJSON),
		iq, in, id, r.WindowChars, r.MinChars, r.MinMatches, r.SortOrder, created, now)
	if err != nil {
		return err
	}
	r.CreatedAt = time.UnixMilli(created)
	r.UpdatedAt = time.UnixMilli(now)
	return nil
}

// UpsertLocalRule creates or updates a rule and refreshes the cache.
func (s *Store) UpsertLocalRule(r LocalRule) (LocalRule, error) {
	NormalizeLocalRule(&r)
	if err := ValidateLocalRuleWithLimits(r, s.Settings().LocalRuleLimits()); err != nil {
		return LocalRule{}, err
	}
	existing, hasExisting := s.GetLocalRule(r.ID)
	now := time.Now().UnixMilli()
	created := now
	if hasExisting && !existing.CreatedAt.IsZero() {
		created = existing.CreatedAt.UnixMilli()
	}
	if err := upsertLocalRuleExec(s.db, &r, created, now); err != nil {
		return LocalRule{}, err
	}
	if err := s.reloadLocalRules(); err != nil {
		return LocalRule{}, err
	}
	return r, nil
}

// BatchUpsertLocalRules validates and upserts every rule in one transaction,
// then refreshes the cache once. It stops at the first invalid rule.
func (s *Store) BatchUpsertLocalRules(rules []LocalRule) ([]LocalRule, error) {
	if len(rules) == 0 {
		return []LocalRule{}, nil
	}
	normalized := make([]LocalRule, len(rules))
	limits := s.Settings().LocalRuleLimits()
	for i, r := range rules {
		NormalizeLocalRule(&r)
		if err := ValidateLocalRuleWithLimits(r, limits); err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.ID, err)
		}
		normalized[i] = r
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now().UnixMilli()
	for i := range normalized {
		created := now
		var existingCreated int64
		err := tx.QueryRow(`SELECT created_at FROM local_rules WHERE id=?`, normalized[i].ID).Scan(&existingCreated)
		if err == nil && existingCreated > 0 {
			created = existingCreated
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if err := upsertLocalRuleExec(tx, &normalized[i], created, now); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if err := s.reloadLocalRules(); err != nil {
		return nil, err
	}
	return normalized, nil
}

// BatchDeleteLocalRules deletes the given ids in one transaction and returns
// the number of deleted rows plus any ids that did not exist.
func (s *Store) BatchDeleteLocalRules(ids []string) (int, []string, error) {
	if len(ids) == 0 {
		return 0, nil, errors.New("ids is required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback()
	deleted := 0
	missing := make([]string, 0)
	for _, id := range ids {
		res, err := tx.Exec(`DELETE FROM local_rules WHERE id=?`, id)
		if err != nil {
			return 0, nil, err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			missing = append(missing, id)
			continue
		}
		deleted += int(n)
	}
	if err := tx.Commit(); err != nil {
		return 0, nil, err
	}
	if deleted > 0 {
		if err := s.reloadLocalRules(); err != nil {
			return 0, nil, err
		}
	}
	return deleted, missing, nil
}

// DeleteLocalRule removes a rule and refreshes the cache.
func (s *Store) DeleteLocalRule(id string) error {
	res, err := s.db.Exec(`DELETE FROM local_rules WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return s.reloadLocalRules()
}

// ImportLocalRules validates and upserts every rule, returning the imported
// rules. It stops at the first invalid rule.
func (s *Store) ImportLocalRules(rules []LocalRule) ([]LocalRule, error) {
	return s.BatchUpsertLocalRules(rules)
}
