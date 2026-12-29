package localrules

import (
	"errors"
	"fmt"

	"safety-gateway/internal/config"
)

// ValidateRule normalizes a copy of the rule and checks every structural and
// regex-complexity constraint using default limits.
func ValidateRule(r config.LocalRule) error {
	return ValidateRuleWithLimits(r, config.DefaultLocalRuleLimits())
}

// ValidateRuleWithLimits normalizes a copy of the rule and checks every
// structural and regex-complexity constraint using caller-provided limits.
func ValidateRuleWithLimits(r config.LocalRule, limits config.LocalRuleLimits) error {
	config.NormalizeLocalRule(&r)
	if err := config.ValidateLocalRuleWithLimits(r, limits); err != nil {
		return err
	}
	for _, s := range r.Scopes {
		switch s {
		case "current_user", "system", "user_history", "tool_results":
		default:
			return fmt.Errorf("invalid local rule scope %q", s)
		}
	}
	switch r.MatchType {
	case "keywords":
		if len(r.KeywordGroups) == 0 {
			return errors.New("keyword_groups must contain at least one group")
		}
		for i, g := range r.KeywordGroups {
			if len(g) == 0 {
				return fmt.Errorf("keyword_groups[%d] must contain at least one keyword", i)
			}
		}
	case "regex":
		if len(r.Patterns) == 0 {
			return errors.New("patterns must contain at least one regex")
		}
	}
	return nil
}
