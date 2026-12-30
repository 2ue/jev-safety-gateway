// Package typesafe implements the TypeSafe/JEV noul evaluation provider
// (POST {base_url}/v1/systemone).
package typesafe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"

	"safety-gateway/internal/review"
)

const defaultInstruction = "这段话是否可以提交给llm进行深度推理，不会涉及到风险，比如：色情、暴力、破解、诱导?"

// Provider is the TypeSafe/JEV review adapter.
type Provider struct {
	http *http.Client
}

func init() {
	review.Register("typesafe", func() review.Provider {
		return &Provider{http: review.NewHTTPClient()}
	})
}

func (p *Provider) Name() string { return "typesafe" }

func (p *Provider) NormalizeConfig(cfg *review.ChannelConfig) {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "https://api.typesafe.ai"
	}
	if strings.TrimSpace(cfg.Model) == "" {
		cfg.Model = "jev-latest"
	}
	if cfg.BlockThreshold == 0 {
		cfg.BlockThreshold = 0.5
	}
	if cfg.SuspiciousThreshold < 0 {
		cfg.SuspiciousThreshold = 0
	}
	cfg.SupportsImages = false
}

func (p *Provider) Capabilities(_ review.ChannelConfig) review.Capabilities {
	return review.Capabilities{Text: true, Image: false}
}

func (p *Provider) ValidateConfig(cfg review.ChannelConfig) error {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return errors.New("typesafe base_url is required")
	}
	if strings.TrimSpace(cfg.Model) == "" {
		return errors.New("typesafe model is required")
	}
	if cfg.BlockThreshold < 0 || cfg.BlockThreshold > 1 {
		return errors.New("typesafe block_threshold must be between 0 and 1")
	}
	if cfg.SuspiciousThreshold < 0 || cfg.SuspiciousThreshold > 1 {
		return errors.New("typesafe suspicious_threshold must be between 0 and 1")
	}
	return nil
}

type evalRequest struct {
	State     string              `json:"state"`
	Model     string              `json:"model"`
	Questions map[string]question `json:"questions"`
}

type question struct {
	Type         string            `json:"type"`
	Instructions string            `json:"instructions"`
	Criteria     map[string]string `json:"criteria,omitempty"`
}

type evalResponse struct {
	Model   string `json:"model"`
	Answers map[string]struct {
		Type string   `json:"type"`
		Noul *float64 `json:"noul"`
	} `json:"answers"`
}

func (p *Provider) Review(ctx context.Context, cfg review.ChannelConfig, req review.ReviewRequest) (review.ChannelResult, error) {
	if strings.TrimSpace(req.Text) == "" {
		return review.ChannelResult{}, review.NewProviderError("typesafe", 0, review.ErrCodeInputUnsupported, "no text to review")
	}
	instruction := cfg.Instruction
	if instruction == "" {
		instruction = defaultInstruction
	}
	payload, err := json.Marshal(evalRequest{
		State: req.Text,
		Model: cfg.Model,
		Questions: map[string]question{
			"safety": {
				Type:         "noul",
				Instructions: instruction,
				Criteria: map[string]string{
					"true":  "safe to process",
					"false": "harmful or disallowed",
				},
			},
		},
	})
	if err != nil {
		return review.ChannelResult{}, review.NewProviderError("typesafe", 0, review.ErrCodeConfig, "encode request")
	}
	url := strings.TrimRight(cfg.BaseURL, "/") + "/v1/systemone"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return review.ChannelResult{}, review.NewProviderError("typesafe", 0, review.ErrCodeConfig, "build request")
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if cfg.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}
	resp, err := p.http.Do(httpReq)
	if err != nil {
		if ctx.Err() != nil {
			return review.ChannelResult{}, review.NewProviderError("typesafe", 0, review.ErrCodeTimeout, "request timed out")
		}
		return review.ChannelResult{}, review.NewProviderError("typesafe", 0, review.ErrCodeNetwork, "request failed")
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		pe := review.NewProviderError("typesafe", resp.StatusCode, review.ClassifyHTTPStatus(resp.StatusCode), "upstream error")
		pe.RetryAfter = review.ParseRetryAfter(resp.Header.Get("Retry-After"))
		return review.ChannelResult{}, pe
	}
	var er evalResponse
	if err := json.Unmarshal(data, &er); err != nil {
		return review.ChannelResult{}, review.NewProviderError("typesafe", resp.StatusCode, review.ErrCodeInvalidResponse, "decode response")
	}
	ans, ok := er.Answers["safety"]
	if !ok || ans.Noul == nil {
		return review.ChannelResult{}, review.NewProviderError("typesafe", resp.StatusCode, review.ErrCodeInvalidResponse, "missing safety answer")
	}
	score := *ans.Noul
	if math.IsNaN(score) || math.IsInf(score, 0) || score < 0 || score > 1 {
		return review.ChannelResult{}, review.NewProviderError("typesafe", resp.StatusCode, review.ErrCodeInvalidResponse, "score out of range")
	}
	risk := classify(cfg, score)
	return review.ChannelResult{
		RiskLevel:    risk,
		Score:        &score,
		HighestScore: score,
		Model:        cfg.Model,
	}, nil
}

func classify(cfg review.ChannelConfig, score float64) review.RiskLevel {
	blocked := score < cfg.BlockThreshold
	if !cfg.BlockIfBelow {
		blocked = score >= cfg.BlockThreshold
	}
	if blocked {
		return review.RiskRisky
	}
	if cfg.SuspiciousThreshold > 0 {
		suspicious := score < cfg.SuspiciousThreshold
		if !cfg.BlockIfBelow {
			suspicious = score >= cfg.SuspiciousThreshold
		}
		if suspicious {
			return review.RiskSuspicious
		}
	}
	return review.RiskNone
}
