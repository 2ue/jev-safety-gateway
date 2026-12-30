// Package aliyun implements the Aliyun AI safety guardrail provider
// (MultiModalGuard, ACS3-HMAC-SHA256). It supports text services and the
// text_img_security_check image/mixed service.
package aliyun

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"safety-gateway/internal/review"
)

const (
	actionName    = "MultiModalGuard"
	apiVersion    = "2022-03-02"
	contentType   = "application/x-www-form-urlencoded"
	defaultRegion = "cn-beijing"
)

var (
	credRe     = regexp.MustCompile(`^[A-Za-z0-9]{1,128}$`)
	endpointRe = regexp.MustCompile(`^green-cip(?:-vpc)?\.[a-z0-9]+(?:-[a-z0-9]+)+\.aliyuncs\.com$`)
)

// Provider is the Aliyun guardrail adapter.
type Provider struct {
	http  *http.Client
	now   func() time.Time
	nonce func() string
}

func newProvider() *Provider {
	return &Provider{
		http:  review.NewHTTPClient(),
		now:   time.Now,
		nonce: randomNonce,
	}
}

func init() {
	review.Register("aliyun", func() review.Provider { return newProvider() })
}

func (p *Provider) Name() string { return "aliyun" }

func (p *Provider) NormalizeConfig(cfg *review.ChannelConfig) {
	if strings.TrimSpace(cfg.Region) == "" {
		cfg.Region = defaultRegion
	}
	if strings.TrimSpace(cfg.Model) == "" {
		cfg.Model = "query_security_check_pro"
	}
	if !cfg.SupportsImages {
		cfg.SupportsImages = cfg.Model == "text_img_security_check"
	}
}

func (p *Provider) Capabilities(cfg review.ChannelConfig) review.Capabilities {
	return review.Capabilities{
		Text:  true,
		Image: cfg.SupportsImages && cfg.Model == "text_img_security_check",
	}
}

func (p *Provider) ValidateConfig(cfg review.ChannelConfig) error {
	if cfg.BaseURL == "" {
		if strings.TrimSpace(cfg.Region) == "" {
			return errors.New("aliyun region is required when base_url is empty")
		}
	} else if err := validateEndpoint(cfg.BaseURL); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Model) == "" {
		return errors.New("aliyun model/service is required")
	}
	if cfg.AccessKeyID == "" || cfg.AccessKeySecret == "" {
		return errors.New("aliyun access_key_id and access_key_secret are required")
	}
	if !credRe.MatchString(cfg.AccessKeyID) || !credRe.MatchString(cfg.AccessKeySecret) {
		return errors.New("aliyun credentials must match ^[A-Za-z0-9]{1,128}$")
	}
	return nil
}

func validateEndpoint(raw string) error {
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
	if !endpointRe.MatchString(u.Host) {
		return errors.New("aliyun base_url must be green-cip[.region].aliyuncs.com")
	}
	return nil
}

type serviceParameters struct {
	Content   string   `json:"content,omitempty"`
	ImageURLs []string `json:"imageUrls,omitempty"`
}

type response struct {
	Code json.RawMessage `json:"Code"`
	Data struct {
		Suggestion string `json:"Suggestion"`
		Level      string `json:"Level"`
		Result     []struct {
			Label      string  `json:"Label"`
			Confidence float64 `json:"Confidence"`
			Level      string  `json:"Level"`
		} `json:"Result"`
	} `json:"Data"`
}

func (p *Provider) Review(ctx context.Context, cfg review.ChannelConfig, req review.ReviewRequest) (review.ChannelResult, error) {
	service := cfg.Model
	if service == "" {
		service = "query_security_check_pro"
	}
	text := strings.TrimSpace(req.Text)
	var imageURLs []string
	skippedImages := 0
	for _, img := range req.Images {
		if img.Skipped != "" {
			skippedImages++
			continue
		}
		if img.Kind != review.ImageURL || strings.TrimSpace(img.URL) == "" {
			skippedImages++
			continue
		}
		imageURLs = append(imageURLs, img.URL)
	}
	if len(imageURLs) > 0 && service != "text_img_security_check" {
		return review.ChannelResult{}, review.NewProviderError("aliyun", 0, review.ErrCodeInputUnsupported, "aliyun service does not support images")
	}
	if text == "" && len(imageURLs) == 0 {
		return review.ChannelResult{}, review.NewProviderError("aliyun", 0, review.ErrCodeInputUnsupported, "no usable input for aliyun")
	}
	params := serviceParameters{Content: text, ImageURLs: imageURLs}
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		return review.ChannelResult{}, review.NewProviderError("aliyun", 0, review.ErrCodeConfig, "encode service parameters")
	}
	body := url.Values{
		"Service":           {service},
		"ServiceParameters": {string(paramsJSON)},
	}.Encode()

	endpoint, err := endpointURL(cfg)
	if err != nil {
		return review.ChannelResult{}, review.NewProviderError("aliyun", 0, review.ErrCodeConfig, "invalid endpoint")
	}
	u, _ := url.Parse(endpoint)
	date := p.now().UTC().Format("2006-01-02T15:04:05Z")
	nonce := p.nonce()
	payloadHash := sha256Hex([]byte(body))
	auth := signRequest(cfg.AccessKeyID, cfg.AccessKeySecret, u.Host, date, nonce, payloadHash)

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader([]byte(body)))
	if err != nil {
		return review.ChannelResult{}, review.NewProviderError("aliyun", 0, review.ErrCodeConfig, "build request")
	}
	httpReq.Header.Set("Content-Type", contentType)
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("Host", u.Host)
	httpReq.Header.Set("x-acs-action", actionName)
	httpReq.Header.Set("x-acs-version", apiVersion)
	httpReq.Header.Set("x-acs-date", date)
	httpReq.Header.Set("x-acs-signature-nonce", nonce)
	httpReq.Header.Set("x-acs-content-sha256", payloadHash)
	httpReq.Header.Set("Authorization", auth)

	resp, err := p.http.Do(httpReq)
	if err != nil {
		if ctx.Err() != nil {
			return review.ChannelResult{}, review.NewProviderError("aliyun", 0, review.ErrCodeTimeout, "request timed out")
		}
		return review.ChannelResult{}, review.NewProviderError("aliyun", 0, review.ErrCodeNetwork, "request failed")
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		pe := review.NewProviderError("aliyun", resp.StatusCode, review.ClassifyHTTPStatus(resp.StatusCode), "upstream error")
		pe.RetryAfter = review.ParseRetryAfter(resp.Header.Get("Retry-After"))
		return review.ChannelResult{}, pe
	}
	var r response
	if err := json.Unmarshal(data, &r); err != nil {
		return review.ChannelResult{}, review.NewProviderError("aliyun", resp.StatusCode, review.ErrCodeInvalidResponse, "decode response")
	}
	code, err := parseCode(r.Code)
	if err != nil {
		return review.ChannelResult{}, review.NewProviderError("aliyun", resp.StatusCode, review.ErrCodeInvalidResponse, "missing or invalid code")
	}
	if code != 200 {
		pe := review.NewProviderError("aliyun", code, review.ClassifyHTTPStatus(code), "aliyun error code")
		return review.ChannelResult{}, pe
	}
	suggestion := strings.ToLower(strings.TrimSpace(r.Data.Suggestion))
	switch suggestion {
	case "pass", "watch", "block", "mask":
	default:
		return review.ChannelResult{}, review.NewProviderError("aliyun", resp.StatusCode, review.ErrCodeInvalidResponse, "invalid suggestion")
	}
	level := strings.ToLower(strings.TrimSpace(r.Data.Level))
	var cats []string
	for _, item := range r.Data.Result {
		label := strings.TrimSpace(item.Label)
		if label == "" || strings.EqualFold(label, "nonLabel") || len([]rune(label)) > 96 {
			continue
		}
		cats = append(cats, label)
	}
	risk := classify(suggestion, level)
	if risk != review.RiskNone {
		cats = append(cats, suggestion)
	}
	cats = dedupe(cats)
	res := review.ChannelResult{
		RiskLevel:     risk,
		Categories:    cats,
		Model:         service,
		SkippedImages: skippedImages,
	}
	if len(cats) > 0 {
		res.HighestCategory = cats[0]
	}
	return res, nil
}

func classify(suggestion, level string) review.RiskLevel {
	switch suggestion {
	case "block", "mask":
		return review.RiskRisky
	case "watch":
		return review.RiskSuspicious
	default: // pass
		if level == "medium" || level == "high" {
			return review.RiskSuspicious
		}
		return review.RiskNone
	}
}

func parseCode(raw json.RawMessage) (int, error) {
	if len(raw) == 0 {
		return 0, errors.New("empty code")
	}
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		return n, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strconv.Atoi(strings.TrimSpace(s))
	}
	return 0, errors.New("invalid code")
}

func endpointURL(cfg review.ChannelConfig) (string, error) {
	if cfg.BaseURL != "" {
		if err := validateEndpoint(cfg.BaseURL); err != nil {
			return "", err
		}
		return strings.TrimRight(cfg.BaseURL, "/") + "/", nil
	}
	region := cfg.Region
	if region == "" {
		region = defaultRegion
	}
	return "https://green-cip." + region + ".aliyuncs.com/", nil
}

func randomNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// signRequest builds the ACS3-HMAC-SHA256 Authorization header. It signs the
// seven headers used by the Aliyun MultiModalGuard API; Accept is sent but not
// signed.
func signRequest(accessKeyID, secret, host, date, nonce, payloadHash string) string {
	headers := map[string]string{
		"content-type":          contentType,
		"host":                  host,
		"x-acs-action":          actionName,
		"x-acs-content-sha256":  payloadHash,
		"x-acs-date":            date,
		"x-acs-signature-nonce": nonce,
		"x-acs-version":         apiVersion,
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	var ch strings.Builder
	for _, name := range names {
		ch.WriteString(name)
		ch.WriteByte(':')
		ch.WriteString(headers[name])
		ch.WriteByte('\n')
	}
	signedHeaders := strings.Join(names, ";")
	canonical := "POST\n/\n\n" + ch.String() + "\n" + signedHeaders + "\n" + payloadHash
	stringToSign := "ACS3-HMAC-SHA256\n" + sha256Hex([]byte(canonical))
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(stringToSign))
	signature := hex.EncodeToString(mac.Sum(nil))
	return "ACS3-HMAC-SHA256 Credential=" + accessKeyID + ",SignedHeaders=" + signedHeaders + ",Signature=" + signature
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
