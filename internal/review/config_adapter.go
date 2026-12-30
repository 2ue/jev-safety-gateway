package review

import (
	"strings"

	"safety-gateway/internal/config"
)

// ChannelConfigFrom converts a persisted channel into the provider-neutral form
// and lets the registered provider fill its own defaults.
func ChannelConfigFrom(ch config.ReviewChannel) ChannelConfig {
	qwen := map[string]RiskLevel{}
	for k, v := range ch.QwenActions {
		if r := qwenRiskFromString(v); r != "" {
			qwen[k] = r
		}
	}
	apiKey := ""
	if len(ch.APIKeys) > 0 {
		apiKey = ch.APIKeys[0]
	}
	cfg := ChannelConfig{
		ID:                  ch.ID,
		Name:                ch.Name,
		Provider:            ch.Provider,
		Enabled:             ch.Enabled,
		Priority:            ch.Priority,
		Weight:              ch.Weight,
		MaxConcurrency:      ch.MaxConcurrency,
		TimeoutMS:           ch.TimeoutMS,
		BaseURL:             ch.BaseURL,
		Model:               ch.Model,
		APIKey:              apiKey,
		APIKeys:             append([]string(nil), ch.APIKeys...),
		AccessKeyID:         ch.AccessKeyID,
		AccessKeySecret:     ch.AccessKeySecret,
		Region:              ch.Region,
		Instruction:         ch.Instruction,
		BlockThreshold:      ch.BlockThreshold,
		SuspiciousThreshold: ch.SuspiciousThreshold,
		BlockIfBelow:        ch.BlockIfBelow,
		CategoryThresholds:  ch.CategoryThresholds,
		QwenActions:         qwen,
		Scopes:              scopesFromStrings(ch.Scopes),
		SupportsImages:      ch.SupportsImages,
		MaxInputChars:       ch.MaxInputChars,
		InputOverflowPolicy: ch.InputOverflowPolicy,
		RateLimitRPS:        ch.RateLimitRPS,
		RateLimitBurst:      ch.RateLimitBurst,
	}
	if provider, ok := GetProvider(ch.Provider); ok {
		provider.NormalizeConfig(&cfg)
	}
	return cfg
}

// NormalizeChannel applies generic defaults and the registered provider's
// defaults to a persisted channel before it is validated or saved.
func NormalizeChannel(ch *config.ReviewChannel) {
	config.NormalizeReviewChannel(ch)
	cfg := ChannelConfigFrom(*ch)
	ch.BaseURL = cfg.BaseURL
	ch.Model = cfg.Model
	ch.Region = cfg.Region
	ch.BlockThreshold = cfg.BlockThreshold
	ch.SuspiciousThreshold = cfg.SuspiciousThreshold
	ch.BlockIfBelow = cfg.BlockIfBelow
	ch.CategoryThresholds = cfg.CategoryThresholds
	qwen := make(map[string]string, len(cfg.QwenActions))
	for k, v := range cfg.QwenActions {
		if v != "" {
			qwen[k] = string(v)
		}
	}
	ch.QwenActions = qwen
	ch.SupportsImages = cfg.SupportsImages
	ch.MaxInputChars = cfg.MaxInputChars
	ch.InputOverflowPolicy = cfg.InputOverflowPolicy
	ch.TimeoutMS = cfg.TimeoutMS
}

// ChannelConfigsFrom converts a slice of persisted channels.
func ChannelConfigsFrom(chs []config.ReviewChannel) []ChannelConfig {
	out := make([]ChannelConfig, 0, len(chs))
	for _, ch := range chs {
		out = append(out, ChannelConfigFrom(ch))
	}
	return out
}

func qwenRiskFromString(s string) RiskLevel {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "none", "allow":
		return RiskNone
	case "suspicious", "observe":
		return RiskSuspicious
	case "risky", "block":
		return RiskRisky
	default:
		return ""
	}
}

func scopesFromStrings(in []string) []Scope {
	out := make([]Scope, 0, len(in))
	for _, s := range in {
		sc := Scope(s)
		if ValidScope(sc) {
			out = append(out, sc)
		}
	}
	return out
}
