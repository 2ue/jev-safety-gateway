// Package qwenguard implements the self-hosted Qwen3Guard provider
// (POST {base_url}/v1/chat/completions).
package qwenguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"safety-gateway/internal/review"
)

// Provider is the Qwen3Guard adapter.
type Provider struct {
	http *http.Client
}

func init() {
	review.Register("qwenguard", func() review.Provider {
		return &Provider{http: review.NewHTTPClient()}
	})
}

func (p *Provider) Name() string { return "qwenguard" }

func (p *Provider) Capabilities(_ review.ChannelConfig) review.Capabilities {
	return review.Capabilities{Text: true, Image: false}
}

func (p *Provider) ValidateConfig(cfg review.ChannelConfig) error {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return errors.New("qwenguard base_url is required")
	}
	if strings.TrimSpace(cfg.Model) == "" {
		return errors.New("qwenguard model is required")
	}
	for k, v := range cfg.QwenActions {
		switch k {
		case "safe", "controversial", "unsafe":
		default:
			return errors.New("qwen_actions keys must be safe, controversial or unsafe")
		}
		if !review.ValidAction(v) {
			return errors.New("qwen_actions values must be allow, observe or block")
		}
	}
	return nil
}

type chatRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	Temperature float64       `json:"temperature"`
	MaxTokens   int           `json:"max_tokens"`
	Stream      bool          `json:"stream"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Choices []struct {
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

func (p *Provider) Review(ctx context.Context, cfg review.ChannelConfig, req review.ReviewRequest) (review.ChannelResult, error) {
	if strings.TrimSpace(req.Text) == "" {
		return review.ChannelResult{}, review.NewProviderError("qwenguard", 0, review.ErrCodeInputUnsupported, "no text to review")
	}
	payload, err := json.Marshal(chatRequest{
		Model:       cfg.Model,
		Messages:    []chatMessage{{Role: "user", Content: req.Text}},
		Temperature: 0,
		MaxTokens:   128,
		Stream:      false,
	})
	if err != nil {
		return review.ChannelResult{}, review.NewProviderError("qwenguard", 0, review.ErrCodeConfig, "encode request")
	}
	url := chatURL(cfg.BaseURL)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return review.ChannelResult{}, review.NewProviderError("qwenguard", 0, review.ErrCodeConfig, "build request")
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if cfg.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}
	resp, err := p.http.Do(httpReq)
	if err != nil {
		if ctx.Err() != nil {
			return review.ChannelResult{}, review.NewProviderError("qwenguard", 0, review.ErrCodeTimeout, "request timed out")
		}
		return review.ChannelResult{}, review.NewProviderError("qwenguard", 0, review.ErrCodeNetwork, "request failed")
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		pe := review.NewProviderError("qwenguard", resp.StatusCode, review.ClassifyHTTPStatus(resp.StatusCode), "upstream error")
		pe.RetryAfter = review.ParseRetryAfter(resp.Header.Get("Retry-After"))
		return review.ChannelResult{}, pe
	}
	var cr chatResponse
	if err := json.Unmarshal(data, &cr); err != nil {
		return review.ChannelResult{}, review.NewProviderError("qwenguard", resp.StatusCode, review.ErrCodeInvalidResponse, "decode response")
	}
	if len(cr.Choices) != 1 {
		return review.ChannelResult{}, review.NewProviderError("qwenguard", resp.StatusCode, review.ErrCodeInvalidResponse, "choices must contain exactly one entry")
	}
	choice := cr.Choices[0]
	if choice.FinishReason != "" && choice.FinishReason != "stop" {
		return review.ChannelResult{}, review.NewProviderError("qwenguard", resp.StatusCode, review.ErrCodeInvalidResponse, "unexpected finish_reason")
	}
	safety, cats, err := parseGuardOutput(choice.Message.Content)
	if err != nil {
		return review.ChannelResult{}, review.NewProviderError("qwenguard", resp.StatusCode, review.ErrCodeInvalidResponse, err.Error())
	}
	risk, action := classify(cfg, safety)
	res := review.ChannelResult{
		RiskLevel:  risk,
		Action:     action,
		Categories: cats,
		Model:      cfg.Model,
	}
	if len(cats) > 0 {
		res.HighestCategory = cats[0]
	}
	return res, nil
}

func chatURL(base string) string {
	base = strings.TrimRight(base, "/")
	if strings.HasSuffix(base, "/chat/completions") {
		return base
	}
	if strings.HasSuffix(base, "/v1") {
		return base + "/chat/completions"
	}
	return base + "/v1/chat/completions"
}

func parseGuardOutput(content string) (string, []string, error) {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	content = strings.ReplaceAll(content, "\r", "\n")
	var safety string
	var cats []string
	safetySeen, catsSeen := false, false
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "Refusal:"):
			continue
		case strings.HasPrefix(line, "Safety:"):
			if safetySeen {
				return "", nil, errors.New("duplicate Safety line")
			}
			safetySeen = true
			safety = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "Safety:")))
		case strings.HasPrefix(line, "Categories:"):
			if catsSeen {
				return "", nil, errors.New("duplicate Categories line")
			}
			catsSeen = true
			rawCats := strings.TrimSpace(strings.TrimPrefix(line, "Categories:"))
			if rawCats == "" || strings.EqualFold(rawCats, "None") {
				continue
			}
			for _, part := range strings.Split(rawCats, ",") {
				c := strings.TrimSpace(part)
				if c == "" || strings.EqualFold(c, "None") {
					continue
				}
				if len([]rune(c)) > 96 {
					return "", nil, errors.New("category too long")
				}
				cats = append(cats, c)
				if len(cats) > 16 {
					return "", nil, errors.New("too many categories")
				}
			}
		default:
			return "", nil, errors.New("unrecognized guard output line")
		}
	}
	if !safetySeen || !catsSeen {
		return "", nil, errors.New("missing Safety or Categories line")
	}
	switch safety {
	case "safe", "controversial", "unsafe":
	default:
		return "", nil, errors.New("invalid Safety value")
	}
	if safety == "safe" && len(cats) > 0 {
		return "", nil, errors.New("Safe verdict must not carry categories")
	}
	return safety, dedupe(cats), nil
}

func classify(cfg review.ChannelConfig, safety string) (review.RiskLevel, review.Action) {
	actionFor := func(key string, def review.Action) review.Action {
		if a, ok := cfg.QwenActions[key]; ok && review.ValidAction(a) {
			return a
		}
		return def
	}
	safeAction := actionFor("safe", review.ActionAllow)
	controversialAction := actionFor("controversial", review.ActionObserve)
	unsafeAction := actionFor("unsafe", review.ActionBlock)
	if len(cfg.QwenActions) == 0 && cfg.BlockThreshold <= 0.5 {
		controversialAction = review.ActionBlock
	}
	switch safety {
	case "safe":
		return review.RiskNone, safeAction
	case "controversial":
		return review.RiskSuspicious, controversialAction
	default:
		return review.RiskRisky, unsafeAction
	}
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, c := range in {
		c = strings.TrimSpace(c)
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
		if len(out) >= 16 {
			break
		}
	}
	return out
}
