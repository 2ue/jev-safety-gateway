// Package openai implements the OpenAI Moderations provider
// (POST {base_url}/v1/moderations), including text + image_url input.
package openai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"sort"
	"strings"

	"safety-gateway/internal/review"
)

// Provider is the OpenAI Moderations adapter.
type Provider struct {
	http *http.Client
}

func init() {
	review.Register("openai", func() review.Provider {
		return &Provider{http: review.NewHTTPClient()}
	})
}

func (p *Provider) Name() string { return "openai" }

func (p *Provider) NormalizeConfig(cfg *review.ChannelConfig) {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "https://api.openai.com"
	}
	if strings.TrimSpace(cfg.Model) == "" {
		cfg.Model = "omni-moderation-latest"
	}
	if cfg.BlockThreshold == 0 {
		cfg.BlockThreshold = 0.65
		if cfg.SuspiciousThreshold == 0 {
			cfg.SuspiciousThreshold = 0.5
		}
	}
	if !cfg.SupportsImages {
		cfg.SupportsImages = strings.HasPrefix(cfg.Model, "omni-moderation")
	}
}

func (p *Provider) Capabilities(cfg review.ChannelConfig) review.Capabilities {
	return review.Capabilities{Text: true, Image: cfg.SupportsImages}
}

func (p *Provider) ValidateConfig(cfg review.ChannelConfig) error {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return errors.New("openai base_url is required")
	}
	if strings.TrimSpace(cfg.Model) == "" {
		return errors.New("openai model is required")
	}
	if cfg.BlockThreshold < 0 || cfg.BlockThreshold > 1 {
		return errors.New("openai block_threshold must be between 0 and 1")
	}
	if cfg.SuspiciousThreshold < 0 || cfg.SuspiciousThreshold > 1 {
		return errors.New("openai suspicious_threshold must be between 0 and 1")
	}
	for name, th := range cfg.CategoryThresholds {
		if strings.TrimSpace(name) == "" || len([]rune(name)) > 96 {
			return errors.New("openai category_thresholds has an invalid category name")
		}
		if th < 0 || th > 1 {
			return errors.New("openai category_thresholds values must be between 0 and 1")
		}
	}
	return nil
}

type moderationResponse struct {
	Results []struct {
		Flagged        *bool              `json:"flagged"`
		Categories     map[string]bool    `json:"categories"`
		CategoryScores map[string]float64 `json:"category_scores"`
	} `json:"results"`
}

func (p *Provider) Review(ctx context.Context, cfg review.ChannelConfig, req review.ReviewRequest) (review.ChannelResult, error) {
	text := strings.TrimSpace(req.Text)
	images := make([]review.ImageRef, 0, len(req.Images))
	for _, img := range req.Images {
		if img.Skipped == "" {
			images = append(images, img)
		}
	}
	if len(images) > 0 && !cfg.SupportsImages {
		return review.ChannelResult{}, review.NewProviderError("openai", 0, review.ErrCodeInputUnsupported, "channel does not support images")
	}
	if text == "" && len(images) == 0 {
		return review.ChannelResult{}, review.NewProviderError("openai", 0, review.ErrCodeInputUnsupported, "no input to review")
	}

	var input any
	if len(images) == 0 {
		input = text
	} else {
		parts := make([]any, 0, len(images)+1)
		if text != "" {
			parts = append(parts, map[string]any{"type": "text", "text": text})
		}
		for _, img := range images {
			url := imageURL(img)
			if url == "" {
				continue
			}
			parts = append(parts, map[string]any{
				"type":      "image_url",
				"image_url": map[string]any{"url": url},
			})
		}
		if len(parts) == 0 {
			return review.ChannelResult{}, review.NewProviderError("openai", 0, review.ErrCodeInputUnsupported, "no usable image input")
		}
		input = parts
	}
	payload, err := json.Marshal(map[string]any{"model": cfg.Model, "input": input})
	if err != nil {
		return review.ChannelResult{}, review.NewProviderError("openai", 0, review.ErrCodeConfig, "encode request")
	}
	url := moderationURL(cfg.BaseURL)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return review.ChannelResult{}, review.NewProviderError("openai", 0, review.ErrCodeConfig, "build request")
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if cfg.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}
	resp, err := p.http.Do(httpReq)
	if err != nil {
		if ctx.Err() != nil {
			return review.ChannelResult{}, review.NewProviderError("openai", 0, review.ErrCodeTimeout, "request timed out")
		}
		return review.ChannelResult{}, review.NewProviderError("openai", 0, review.ErrCodeNetwork, "request failed")
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		pe := review.NewProviderError("openai", resp.StatusCode, review.ClassifyHTTPStatus(resp.StatusCode), "upstream error")
		pe.RetryAfter = review.ParseRetryAfter(resp.Header.Get("Retry-After"))
		return review.ChannelResult{}, pe
	}
	var mr moderationResponse
	if err := json.Unmarshal(data, &mr); err != nil {
		return review.ChannelResult{}, review.NewProviderError("openai", resp.StatusCode, review.ErrCodeInvalidResponse, "decode response")
	}
	if len(mr.Results) != 1 {
		return review.ChannelResult{}, review.NewProviderError("openai", resp.StatusCode, review.ErrCodeInvalidResponse, "results must contain exactly one entry")
	}
	r := mr.Results[0]
	if r.Flagged == nil {
		return review.ChannelResult{}, review.NewProviderError("openai", resp.StatusCode, review.ErrCodeInvalidResponse, "missing flagged")
	}
	if r.CategoryScores == nil {
		return review.ChannelResult{}, review.NewProviderError("openai", resp.StatusCode, review.ErrCodeInvalidResponse, "missing category_scores")
	}
	if len(r.CategoryScores) > 64 {
		return review.ChannelResult{}, review.NewProviderError("openai", resp.StatusCode, review.ErrCodeInvalidResponse, "too many category_scores")
	}
	for name, score := range r.CategoryScores {
		if strings.TrimSpace(name) == "" || len([]rune(name)) > 96 {
			return review.ChannelResult{}, review.NewProviderError("openai", resp.StatusCode, review.ErrCodeInvalidResponse, "invalid category name")
		}
		if math.IsNaN(score) || math.IsInf(score, 0) || score < 0 || score > 1 {
			return review.ChannelResult{}, review.NewProviderError("openai", resp.StatusCode, review.ErrCodeInvalidResponse, "category score out of range")
		}
	}
	if len(r.Categories) > 64 {
		return review.ChannelResult{}, review.NewProviderError("openai", resp.StatusCode, review.ErrCodeInvalidResponse, "too many categories")
	}
	for name := range r.Categories {
		if strings.TrimSpace(name) == "" || len([]rune(name)) > 96 {
			return review.ChannelResult{}, review.NewProviderError("openai", resp.StatusCode, review.ErrCodeInvalidResponse, "invalid category name")
		}
	}

	highestCategory, highestScore := highest(r.CategoryScores)
	threshold := func(name string) float64 {
		if th, ok := cfg.CategoryThresholds[name]; ok && th > 0 {
			return th
		}
		return cfg.BlockThreshold
	}
	flagged := *r.Flagged
	var cats []string
	for name, on := range r.Categories {
		if on {
			flagged = true
			cats = append(cats, name)
		}
	}
	for name, score := range r.CategoryScores {
		if score >= threshold(name) {
			flagged = true
			cats = append(cats, name)
		}
	}
	if flagged {
		return review.ChannelResult{
			RiskLevel:       review.RiskRisky,
			Categories:      dedupe(cats),
			Scores:          r.CategoryScores,
			HighestCategory: highestCategory,
			HighestScore:    highestScore,
			Score:           &highestScore,
			Model:           cfg.Model,
		}, nil
	}
	if cfg.SuspiciousThreshold > 0 {
		var suspiciousCats []string
		for name, score := range r.CategoryScores {
			if score >= cfg.SuspiciousThreshold {
				suspiciousCats = append(suspiciousCats, name)
			}
		}
		if len(suspiciousCats) > 0 {
			return review.ChannelResult{
				RiskLevel:       review.RiskSuspicious,
				Categories:      dedupe(suspiciousCats),
				Scores:          r.CategoryScores,
				HighestCategory: highestCategory,
				HighestScore:    highestScore,
				Score:           &highestScore,
				Model:           cfg.Model,
				ReviewSuggested: true,
			}, nil
		}
	}
	return review.ChannelResult{
		RiskLevel:       review.RiskNone,
		Scores:          r.CategoryScores,
		HighestCategory: highestCategory,
		HighestScore:    highestScore,
		Score:           &highestScore,
		Model:           cfg.Model,
	}, nil
}

func moderationURL(base string) string {
	base = strings.TrimRight(base, "/")
	if strings.HasSuffix(base, "/moderations") {
		return base
	}
	if strings.HasSuffix(base, "/v1") {
		return base + "/moderations"
	}
	return base + "/v1/moderations"
}

func imageURL(img review.ImageRef) string {
	if img.Kind == review.ImageDataURI {
		if img.Data == "" {
			return ""
		}
		mime := img.MIME
		if mime == "" {
			mime = "image/png"
		}
		return "data:" + mime + ";base64," + img.Data
	}
	return img.URL
}

func highest(scores map[string]float64) (string, float64) {
	names := make([]string, 0, len(scores))
	for name := range scores {
		names = append(names, name)
	}
	sort.Strings(names)
	bestName := ""
	best := 0.0
	for _, name := range names {
		if scores[name] > best {
			best = scores[name]
			bestName = name
		}
	}
	return bestName, best
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	sort.Strings(in)
	for _, c := range in {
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
