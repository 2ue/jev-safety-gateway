package review

import "safety-gateway/internal/config"

// ChannelConfigFrom converts a persisted channel into the provider-neutral form.
func ChannelConfigFrom(ch config.ReviewChannel) ChannelConfig {
	action := ActionBlock
	if ch.Action != "" {
		action = NormalizeAction(ch.Action)
	}
	qwen := map[string]Action{}
	for k, v := range ch.QwenActions {
		qwen[k] = NormalizeAction(v)
	}
	apiKey := ""
	if len(ch.APIKeys) > 0 {
		apiKey = ch.APIKeys[0]
	}
	return ChannelConfig{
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
		Action:              action,
		Scopes:              scopesFromStrings(ch.Scopes),
		SupportsImages:      ch.SupportsImages,
		MaxInputChars:       ch.MaxInputChars,
		InputOverflowPolicy: ch.InputOverflowPolicy,
		RateLimitRPS:        ch.RateLimitRPS,
		RateLimitBurst:      ch.RateLimitBurst,
	}
}

// ChannelConfigsFrom converts a slice of persisted channels.
func ChannelConfigsFrom(chs []config.ReviewChannel) []ChannelConfig {
	out := make([]ChannelConfig, 0, len(chs))
	for _, ch := range chs {
		out = append(out, ChannelConfigFrom(ch))
	}
	return out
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
