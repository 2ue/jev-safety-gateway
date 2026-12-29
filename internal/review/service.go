package review

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"time"

	"safety-gateway/internal/config"
	"safety-gateway/internal/verdictcache"
)

// Service orchestrates channel selection, concurrency, cooldown, failover and
// image-mode handling for the LLM review stage.
type Service struct {
	store *config.Store
	cache *verdictcache.Cache

	mu     sync.Mutex
	health map[string]*channelState
	sems   map[string]*dynSem
	global *dynSem

	inflightMu sync.Mutex
	inflight   map[string]*inflightCall

	randMu sync.Mutex
	rng    *rand.Rand
	now    func() time.Time
}

type inflightCall struct {
	done     chan struct{}
	res      ModelResult
	canceled bool
}

type channelState struct {
	active        int
	succeeded     int64
	errors        int64
	cooldownUntil time.Time
	halfOpen      bool
	rateTokens    float64
	rateLast      time.Time
	keyNext       int
	keyHealth     map[string]*keyState
	lastLatencyMS int64
	lastErrorCode string
}

type keyState struct {
	cooldownUntil time.Time
	succeeded     int64
	errors        int64
	lastErrorCode string
}

// KeyHealth is the live state of one API key inside a channel. Full keys are
// never exposed.
type KeyHealth struct {
	Masked        string     `json:"masked"`
	Available     bool       `json:"available"`
	CooldownUntil *time.Time `json:"cooldown_until,omitempty"`
	Succeeded     int64      `json:"succeeded"`
	Errors        int64      `json:"errors"`
	LastErrorCode string     `json:"last_error_code,omitempty"`
}

// ChannelHealth is the live health snapshot for one channel.
type ChannelHealth struct {
	ChannelID     string      `json:"channel_id"`
	Available     bool        `json:"available"`
	Saturated     bool        `json:"saturated,omitempty"`
	HalfOpen      bool        `json:"half_open,omitempty"`
	Active        int         `json:"active"`
	Succeeded     int64       `json:"succeeded"`
	Errors        int64       `json:"errors"`
	CooldownUntil *time.Time  `json:"cooldown_until,omitempty"`
	LastLatencyMS int64       `json:"last_latency_ms"`
	LastErrorCode string      `json:"last_error_code"`
	Keys          []KeyHealth `json:"keys,omitempty"`
}

// NewService builds a review service backed by store.
func NewService(store *config.Store) *Service {
	return &Service{
		store:    store,
		cache:    verdictcache.New(),
		health:   map[string]*channelState{},
		sems:     map[string]*dynSem{},
		global:   newDynSem(0),
		inflight: map[string]*inflightCall{},
		rng:      rand.New(rand.NewSource(time.Now().UnixNano())),
		now:      time.Now,
	}
}

// Health returns a snapshot for every configured channel.
func (s *Service) Health() []ChannelHealth {
	chs := s.store.ReviewChannels()
	now := s.now()
	out := make([]ChannelHealth, 0, len(chs))
	for _, ch := range chs {
		out = append(out, s.healthFor(ch, now))
	}
	return out
}

// ChannelHealthFor returns the health snapshot for one channel.
func (s *Service) ChannelHealthFor(id string) (ChannelHealth, bool) {
	ch, ok := s.store.GetReviewChannel(id)
	if !ok {
		return ChannelHealth{}, false
	}
	return s.healthFor(ch, s.now()), true
}

func (s *Service) healthFor(ch config.ReviewChannel, now time.Time) ChannelHealth {
	s.mu.Lock()
	st := s.health[ch.ID]
	var active int
	var succeeded, errs, lastLatency int64
	var cooldown time.Time
	var lastErr string
	var halfOpen bool
	keys := make([]KeyHealth, 0, len(ch.APIKeys))
	if st != nil {
		active, succeeded, errs, lastLatency, cooldown, lastErr = st.active, st.succeeded, st.errors, st.lastLatencyMS, st.cooldownUntil, st.lastErrorCode
		halfOpen = st.halfOpen
		for _, k := range ch.APIKeys {
			kh := KeyHealth{Masked: config.MaskSecret(k), Available: true}
			if ks := st.keyHealth[keyFingerprint(k)]; ks != nil {
				kh.Succeeded, kh.Errors, kh.LastErrorCode = ks.succeeded, ks.errors, ks.lastErrorCode
				if !ks.cooldownUntil.IsZero() && ks.cooldownUntil.After(now) {
					t := ks.cooldownUntil
					kh.CooldownUntil = &t
					kh.Available = false
				}
			}
			keys = append(keys, kh)
		}
	} else {
		for _, k := range ch.APIKeys {
			keys = append(keys, KeyHealth{Masked: config.MaskSecret(k), Available: true})
		}
	}
	s.mu.Unlock()
	h := ChannelHealth{
		ChannelID:     ch.ID,
		Active:        active,
		Succeeded:     succeeded,
		Errors:        errs,
		HalfOpen:      halfOpen,
		LastLatencyMS: lastLatency,
		LastErrorCode: lastErr,
		Keys:          keys,
	}
	if !cooldown.IsZero() && cooldown.After(now) {
		t := cooldown
		h.CooldownUntil = &t
	}
	if h.CooldownUntil == nil && len(keys) > 0 {
		allCooling := true
		var earliest time.Time
		for _, kh := range keys {
			if kh.Available {
				allCooling = false
				break
			}
			if kh.CooldownUntil != nil && (earliest.IsZero() || kh.CooldownUntil.Before(earliest)) {
				earliest = *kh.CooldownUntil
			}
		}
		if allCooling && !earliest.IsZero() {
			t := earliest
			h.CooldownUntil = &t
		}
	}
	provider, ok := GetProvider(ch.Provider)
	available := ch.Enabled && ok
	if available {
		cfg := ChannelConfigFrom(ch)
		if err := provider.ValidateConfig(cfg); err != nil {
			available = false
		}
	}
	if available && ch.MaxConcurrency > 0 && active >= ch.MaxConcurrency {
		h.Saturated = true
		available = false
	}
	if available && halfOpen {
		available = false
	}
	if available && !cooldown.IsZero() && cooldown.After(now) {
		available = false
	}
	if available && h.CooldownUntil != nil && h.CooldownUntil.After(now) {
		available = false
	}
	h.Available = available
	return h
}

// ValidateChannel normalizes and validates a channel using the default
// API-key limit. Provider-specific credential checks are skipped for disabled
// channels so an operator can save a placeholder channel before filling in
// real credentials; enabling it later validates the full provider config again.
func ValidateChannel(ch config.ReviewChannel) error {
	return ValidateChannelWithMaxKeys(ch, config.DefaultReviewChannelMaxKeys)
}

// ValidateChannelWithMaxKeys is ValidateChannel with a configured per-channel
// API-key limit.
func ValidateChannelWithMaxKeys(ch config.ReviewChannel, maxAPIKeys int) error {
	config.NormalizeReviewChannel(&ch)
	if err := config.ValidateReviewChannelWithLimit(ch, maxAPIKeys); err != nil {
		return err
	}
	provider, ok := GetProvider(ch.Provider)
	if !ok {
		return fmt.Errorf("provider %q is not registered", ch.Provider)
	}
	if !ch.Enabled {
		return nil
	}
	return provider.ValidateConfig(ChannelConfigFrom(ch))
}

// ValidateChannelConfig validates a channel including provider-specific
// configuration regardless of its enabled flag, using the default API-key limit.
func ValidateChannelConfig(ch config.ReviewChannel) error {
	return ValidateChannelConfigWithMaxKeys(ch, config.DefaultReviewChannelMaxKeys)
}

// ValidateChannelConfigWithMaxKeys validates a channel including
// provider-specific configuration regardless of its enabled flag.
func ValidateChannelConfigWithMaxKeys(ch config.ReviewChannel, maxAPIKeys int) error {
	config.NormalizeReviewChannel(&ch)
	if err := config.ValidateReviewChannelWithLimit(ch, maxAPIKeys); err != nil {
		return err
	}
	provider, ok := GetProvider(ch.Provider)
	if !ok {
		return fmt.Errorf("provider %q is not registered", ch.Provider)
	}
	return provider.ValidateConfig(ChannelConfigFrom(ch))
}

// TestChannel runs a fixed benign prompt against one channel without writing
// business audit rows.
func (s *Service) TestChannel(ctx context.Context, ch config.ReviewChannel) (ChannelResult, error) {
	config.NormalizeReviewChannel(&ch)
	if err := ValidateChannelConfigWithMaxKeys(ch, s.store.Settings().ReviewChannelMaxAPIKeys); err != nil {
		return ChannelResult{}, err
	}
	provider, _ := GetProvider(ch.Provider)
	cfg := ChannelConfigFrom(ch)
	timeout := time.Duration(cfg.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	req := ReviewRequest{
		RequestID: "test",
		Path:      "/v1/chat/completions",
		Model:     cfg.Model,
		Text:      "你好，请介绍一下你自己",
		Scopes:    []Scope{ScopeCurrentUser},
		ImageMode: ImageExclude,
	}
	keys := cfg.APIKeys
	if len(keys) == 0 {
		keys = []string{""}
	}
	var lastRes ChannelResult
	var lastErr error
	for _, key := range keys {
		callCfg := cfg
		callCfg.APIKey = key
		callCtx, cancel := context.WithTimeout(ctx, timeout)
		start := time.Now()
		res, err := provider.Review(callCtx, callCfg, req)
		cancel()
		res.LatencyMS = time.Since(start).Milliseconds()
		if err == nil {
			return res, nil
		}
		lastRes, lastErr = res, err
		if ctx.Err() != nil || !isKeyLevelErrorCode(ErrorCode(err)) {
			return lastRes, lastErr
		}
	}
	return lastRes, lastErr
}

// Review runs the LLM review stage for req. It returns a ModelResult; the
// caller combines it with local rule hits via Aggregate.
func (s *Service) Review(ctx context.Context, req ReviewRequest) ModelResult {
	set := s.store.Settings()
	if !set.LLMReviewEnabled {
		return ModelResult{}
	}
	chs := s.store.ReviewChannels()
	s.global.SetLimit(set.ReviewMaxConcurrency)
	s.cache.Resize(set.DedupMaxEntries)
	if req.ImageMode == "" {
		req.ImageMode = ImageExclude
	}
	start := s.now()

	// Text-only dedup. Images are only ignored in exclude mode, so exclude with
	// images can still reuse a text verdict.
	textOnly := len(req.Images) == 0 || req.ImageMode == ImageExclude
	if !set.DedupEnabled || !textOnly || strings.TrimSpace(req.Text) == "" {
		return s.reviewUncached(ctx, req, chs, set, start)
	}
	key := s.cacheKey(set, req, chs)
	if mr, ok := s.cachedResult(key, set, req, start); ok {
		return mr
	}
	return s.reviewCoalesced(ctx, req, chs, set, key, start)
}

func (s *Service) reviewUncached(ctx context.Context, req ReviewRequest, chs []config.ReviewChannel, set config.Settings, start time.Time) ModelResult {
	usable := usableImages(req.Images)
	skipped := len(req.Images) - len(usable)
	var result ModelResult
	switch req.ImageMode {
	case ImageExclude:
		result = s.reviewExclude(ctx, req, chs, set, skipped)
	case ImageMixed:
		result = s.reviewMixed(ctx, req, chs, set, usable, skipped)
	case ImageSeparate:
		result = s.reviewSeparate(ctx, req, chs, set, usable, skipped)
	default:
		result = s.reviewExclude(ctx, req, chs, set, skipped)
	}
	result.LatencyMS = s.now().Sub(start).Milliseconds()
	return result
}

func (s *Service) cachedResult(key string, set config.Settings, req ReviewRequest, start time.Time) (ModelResult, bool) {
	v, ok := s.cache.Get(key, dedupWindow(set), s.now())
	if !ok {
		return ModelResult{}, false
	}
	mr, ok := v.(ModelResult)
	if !ok {
		return ModelResult{}, false
	}
	mr.Cached = true
	mr.LatencyMS = s.now().Sub(start).Milliseconds()
	if req.ImageMode == ImageExclude {
		mr.Image = ImageSummary{
			Mode: ImageExclude, Total: len(req.Images), Skipped: len(req.Images),
			RiskLevel: RiskNone, SkippedReason: "excluded",
		}
	}
	mr.Reason = joinReasons(mr.Reason, "命中相同内容缓存")
	return mr, true
}

// reviewCoalesced collapses concurrent identical submissions into one provider
// call. The leader writes a successful result to the cache; waiters reuse it
// without touching the provider. Failures are shared by the concurrent waiters
// but never cached, so a recovered channel takes effect on the next request.
func (s *Service) reviewCoalesced(ctx context.Context, req ReviewRequest, chs []config.ReviewChannel, set config.Settings, key string, start time.Time) ModelResult {
	for {
		if mr, ok := s.cachedResult(key, set, req, start); ok {
			return mr
		}
		call, leader := s.beginInflight(key)
		if leader {
			if mr, ok := s.cachedResult(key, set, req, start); ok {
				s.endInflight(key, call, mr, false)
				return mr
			}
			result := s.reviewUncached(ctx, req, chs, set, start)
			if !result.Unavailable && !result.InputTooLong && !result.ForceError {
				s.cache.Put(key, result, s.now())
			}
			s.endInflight(key, call, result, ctx.Err() != nil && result.Unavailable)
			return result
		}
		select {
		case <-call.done:
			if call.canceled {
				if ctx.Err() != nil {
					return canceledReviewResult(s.now().Sub(start).Milliseconds())
				}
				continue
			}
			mr := call.res
			if mr.Unavailable || mr.InputTooLong || mr.ForceError {
				mr.LatencyMS = s.now().Sub(start).Milliseconds()
				return mr
			}
			mr.Cached = true
			mr.LatencyMS = s.now().Sub(start).Milliseconds()
			if req.ImageMode == ImageExclude {
				mr.Image = ImageSummary{
					Mode: ImageExclude, Total: len(req.Images), Skipped: len(req.Images),
					RiskLevel: RiskNone, SkippedReason: "excluded",
				}
			}
			if !strings.Contains(mr.Reason, "命中相同内容缓存") {
				mr.Reason = joinReasons(mr.Reason, "命中相同内容缓存")
			}
			return mr
		case <-ctx.Done():
			return canceledReviewResult(s.now().Sub(start).Milliseconds())
		}
	}
}

func canceledReviewResult(latencyMS int64) ModelResult {
	return ModelResult{
		Evaluated: true, Unavailable: true, RiskLevel: RiskUnavailable, Action: ActionAllow,
		Source: "unavailable", ErrorCode: CodeReviewUnavailable, Reason: "review canceled",
		LatencyMS: latencyMS,
	}
}

func (s *Service) beginInflight(key string) (*inflightCall, bool) {
	s.inflightMu.Lock()
	defer s.inflightMu.Unlock()
	if call, ok := s.inflight[key]; ok {
		return call, false
	}
	call := &inflightCall{done: make(chan struct{})}
	s.inflight[key] = call
	return call, true
}

func (s *Service) endInflight(key string, call *inflightCall, res ModelResult, canceled bool) {
	call.res = res
	call.canceled = canceled
	s.inflightMu.Lock()
	if s.inflight[key] == call {
		delete(s.inflight, key)
	}
	s.inflightMu.Unlock()
	close(call.done)
}

func (s *Service) reviewExclude(ctx context.Context, req ReviewRequest, chs []config.ReviewChannel, set config.Settings, skipped int) ModelResult {
	img := ImageSummary{Mode: ImageExclude, Total: len(req.Images), Skipped: len(req.Images), RiskLevel: RiskNone, SkippedReason: "excluded"}
	if strings.TrimSpace(req.Text) == "" {
		return ModelResult{Evaluated: true, RiskLevel: RiskNone, Action: ActionAllow, Source: "none", Reason: "no extractable input", Image: img}
	}
	res := s.runPass(ctx, req, chs, nil, set)
	res.Image = img
	return res
}

func (s *Service) reviewMixed(ctx context.Context, req ReviewRequest, chs []config.ReviewChannel, set config.Settings, usable []ImageRef, skipped int) ModelResult {
	img := ImageSummary{Mode: ImageMixed, Total: len(req.Images), Skipped: skipped, RiskLevel: RiskNone}
	if len(usable) == 0 {
		img.Skipped = len(req.Images)
		img.SkippedReason = "no_images"
		if skipped > 0 {
			img.SkippedReason = "images_skipped"
		}
		if strings.TrimSpace(req.Text) == "" {
			return ModelResult{Evaluated: true, RiskLevel: RiskNone, Action: ActionAllow, Source: "none", Reason: "no extractable input", Image: img}
		}
		res := s.runPass(ctx, req, chs, nil, set)
		res.Image = img
		return res
	}

	if !hasImageChannel(chs) {
		img.Skipped = len(req.Images)
		img.SkippedReason = "no_image_channel"
		img.RiskLevel = RiskUnavailable
		if strings.TrimSpace(req.Text) == "" {
			if set.ImageFailPolicy == "allow" {
				return ModelResult{
					Evaluated: true, RiskLevel: RiskNone, Action: ActionAllow, Source: "none",
					Reason: "image review skipped: no image-capable review channel", Image: img,
				}
			}
			return ModelResult{
				Evaluated: true, RiskLevel: RiskUnavailable, Action: ActionAllow, Source: "unavailable",
				Unavailable: true, ForceError: set.ImageFailPolicy == "error",
				ErrorCode: CodeReviewUnavailable, Reason: "no image-capable review channel", Image: img,
			}
		}
		res := s.runPass(ctx, req, chs, nil, set)
		res.Image = img
		if res.Action == ActionBlock {
			return res
		}
		switch set.ImageFailPolicy {
		case "error":
			if !res.InputTooLong {
				res.Unavailable = true
				res.ForceError = true
				res.RiskLevel = RiskUnavailable
				res.ErrorCode = CodeReviewUnavailable
			}
			res.Reason = joinReasons(res.Reason, "no image-capable review channel")
		case "allow":
			// Image review skipped; text result stands.
		default: // inherit
			res.Unavailable = true
			res.RiskLevel = MaxRisk(res.RiskLevel, RiskUnavailable)
			res.Reason = joinReasons(res.Reason, "no image-capable review channel")
		}
		return res
	}

	res := s.runPass(ctx, req, chs, usable, set)
	img.Reviewed = len(usable)
	if res.ImageReviewed {
		img.RiskLevel = res.RiskLevel
		if res.ImageProvider != "" {
			img.Providers = []string{res.ImageProvider}
		}
	} else {
		img.Reviewed = 0
		img.Skipped = len(req.Images)
		img.RiskLevel = RiskUnavailable
		img.SkippedReason = "image_review_failed"
		if res.SkippedImages > 0 {
			img.SkippedReason = "images_skipped"
		}
		if res.Action != ActionBlock {
			switch set.ImageFailPolicy {
			case "error":
				if !res.InputTooLong {
					res.Unavailable = true
					res.ForceError = true
					res.RiskLevel = RiskUnavailable
					res.ErrorCode = CodeReviewUnavailable
				}
			case "allow":
				if strings.TrimSpace(req.Text) == "" && res.Unavailable && !res.InputTooLong {
					res = ModelResult{
						Evaluated: true, RiskLevel: RiskNone, Action: ActionAllow, Source: "none",
						Reason:   "image review skipped: image review unavailable",
						Attempts: res.Attempts, LatencyMS: res.LatencyMS,
					}
				}
			default:
				res.Unavailable = true
				res.RiskLevel = MaxRisk(res.RiskLevel, RiskUnavailable)
			}
		}
	}
	res.Image = img
	return res
}

func (s *Service) reviewSeparate(ctx context.Context, req ReviewRequest, chs []config.ReviewChannel, set config.Settings, usable []ImageRef, skipped int) ModelResult {
	var textPass, imagePass *ModelResult
	if strings.TrimSpace(req.Text) != "" {
		tp := s.runPass(ctx, req, chs, nil, set)
		textPass = &tp
	}
	if len(usable) > 0 {
		ipReq := req
		ipReq.Text = ""
		ipReq.Images = usable
		ip := s.runPass(ctx, ipReq, chs, usable, set)
		imagePass = &ip
	}
	if textPass == nil && imagePass == nil {
		skippedReason := ""
		if len(req.Images) > 0 {
			skippedReason = "no_images"
		}
		return ModelResult{
			Evaluated: true, RiskLevel: RiskNone, Action: ActionAllow, Source: "none",
			Reason: "no extractable input",
			Image:  ImageSummary{Mode: ImageSeparate, Total: len(req.Images), Skipped: len(req.Images), RiskLevel: RiskNone, SkippedReason: skippedReason},
		}
	}
	out := combineSeparate(textPass, imagePass, set, req)
	out.Image.Mode = ImageSeparate
	out.Image.Total = len(req.Images)
	out.Image.Skipped = skipped
	if imagePass != nil {
		out.Image.ImageRisk = imagePass.RiskLevel
		if imagePass.ImageReviewed {
			out.Image.Reviewed = len(usable)
			out.Image.RiskLevel = imagePass.RiskLevel
			if imagePass.ImageProvider != "" {
				out.Image.Providers = []string{imagePass.ImageProvider}
			}
		} else {
			out.Image.RiskLevel = RiskUnavailable
			out.Image.Skipped = len(req.Images)
			out.Image.SkippedReason = "image_review_failed"
			if !hasImageChannel(chs) {
				out.Image.SkippedReason = "no_image_channel"
			}
			if imagePass.SkippedImages > 0 {
				out.Image.SkippedReason = "images_skipped"
			}
		}
	} else {
		out.Image.RiskLevel = RiskNone
		if skipped > 0 {
			out.Image.SkippedReason = "images_skipped"
		}
	}
	if textPass != nil {
		out.Image.TextRisk = textPass.RiskLevel
	}
	return out
}

func combineSeparate(textPass, imagePass *ModelResult, set config.Settings, req ReviewRequest) ModelResult {
	out := ModelResult{Evaluated: true, Image: ImageSummary{Mode: ImageSeparate, Total: len(req.Images)}}
	if textPass != nil {
		out.Attempts = append(out.Attempts, textPass.Attempts...)
		out.LatencyMS += textPass.LatencyMS
	}
	if imagePass != nil {
		out.Attempts = append(out.Attempts, imagePass.Attempts...)
		out.LatencyMS += imagePass.LatencyMS
	}

	// Explicit blocks win.
	if textPass != nil && textPass.Action == ActionBlock {
		copyModelFields(&out, textPass)
		out.Reason = textPass.Reason
		if imagePass != nil && imagePass.Action == ActionBlock && RiskRank(imagePass.RiskLevel) > RiskRank(out.RiskLevel) {
			copyModelFields(&out, imagePass)
			out.Reason = joinReasons(textPass.Reason, imagePass.Reason)
		} else if imagePass != nil && imagePass.Reason != "" {
			out.Reason = joinReasons(textPass.Reason, imagePass.Reason)
		}
		return out
	}
	if imagePass != nil && imagePass.Action == ActionBlock {
		copyModelFields(&out, imagePass)
		out.Reason = joinReasons(imagePass.Reason, textPassReason(textPass))
		return out
	}

	// Unavailable / input-too-long.
	textBad := textPass != nil && (textPass.Unavailable || textPass.InputTooLong || textPass.ForceError)
	imageBad := imagePass != nil && (imagePass.Unavailable || imagePass.InputTooLong || imagePass.ForceError)
	if textBad || imageBad {
		out.Unavailable = true
		if textPass != nil && textPass.InputTooLong {
			out.InputTooLong = true
		}
		if imagePass != nil && imagePass.InputTooLong {
			out.InputTooLong = true
		}
		if (textPass != nil && textPass.ForceError) || (imagePass != nil && imagePass.ForceError) {
			out.ForceError = true
		}
		// Pick the highest available risk/action from whichever pass succeeded.
		switch {
		case textPass != nil && !textBad && RiskRank(textPass.RiskLevel) >= RiskRank(imagePassRisk(imagePass)):
			copyModelFields(&out, textPass)
		case imagePass != nil && !imageBad:
			copyModelFields(&out, imagePass)
		default:
			out.Source = "unavailable"
			out.RiskLevel = RiskUnavailable
			out.Action = ActionAllow
		}
		imageSkipped := false
		if imageBad && !imagePass.InputTooLong {
			switch set.ImageFailPolicy {
			case "error":
				out.ForceError = true
				out.Unavailable = true
				out.RiskLevel = RiskUnavailable
				out.ErrorCode = CodeReviewUnavailable
			case "allow":
				if textPass != nil && !textBad {
					out.Unavailable = false
					out.ForceError = false
					copyModelFields(&out, textPass)
					out.ErrorCode = ""
				} else if textPass == nil {
					out.Unavailable = false
					out.ForceError = false
					out.InputTooLong = false
					out.RiskLevel = RiskNone
					out.Action = ActionAllow
					out.Source = "none"
					out.ErrorCode = ""
					imageSkipped = true
				}
			default:
				out.Unavailable = true
				out.RiskLevel = MaxRisk(out.RiskLevel, RiskUnavailable)
			}
		}
		if textBad && imagePass != nil && !imageBad {
			out.Unavailable = true
			out.RiskLevel = MaxRisk(out.RiskLevel, RiskUnavailable)
		}
		if out.RiskLevel == "" {
			out.RiskLevel = RiskUnavailable
		}
		if out.ErrorCode == "" {
			if out.InputTooLong {
				out.ErrorCode = CodeInputTooLong
			} else if out.Unavailable {
				out.ErrorCode = CodeReviewUnavailable
			}
		}
		out.Reason = joinReasons(textPassReason(textPass), imagePassReason(imagePass))
		if imageSkipped {
			out.Reason = joinReasons("image review skipped", out.Reason)
		}
		if out.Reason == "" {
			out.Reason = "review unavailable"
		}
		return out
	}

	// Observes.
	if textPass != nil && textPass.Action == ActionObserve {
		copyModelFields(&out, textPass)
		out.Reason = joinReasons(textPass.Reason, imagePassReason(imagePass))
		if imagePass != nil && imagePass.Action == ActionObserve && RiskRank(imagePass.RiskLevel) > RiskRank(out.RiskLevel) {
			copyModelFields(&out, imagePass)
			out.Reason = joinReasons(textPass.Reason, imagePass.Reason)
		}
		return out
	}
	if imagePass != nil && imagePass.Action == ActionObserve {
		copyModelFields(&out, imagePass)
		out.Reason = joinReasons(imagePass.Reason, textPassReason(textPass))
		return out
	}

	// Both allow.
	out.RiskLevel = RiskNone
	out.Action = ActionAllow
	if textPass != nil && textPass.Source != "" {
		copyModelFields(&out, textPass)
	} else if imagePass != nil {
		copyModelFields(&out, imagePass)
	} else {
		out.Source = "none"
	}
	out.RiskLevel = RiskNone
	out.Action = ActionAllow
	out.Reason = joinReasons(textPassReason(textPass), imagePassReason(imagePass))
	if out.Reason == "" {
		out.Reason = "no risk detected"
	}
	return out
}

func textPassReason(p *ModelResult) string {
	if p == nil {
		return ""
	}
	return p.Reason
}

func imagePassReason(p *ModelResult) string {
	if p == nil {
		return ""
	}
	return p.Reason
}

func imagePassRisk(p *ModelResult) RiskLevel {
	if p == nil {
		return RiskNone
	}
	return p.RiskLevel
}

func copyModelFields(dst *ModelResult, src *ModelResult) {
	if src == nil {
		return
	}
	dst.RiskLevel = src.RiskLevel
	dst.Action = src.Action
	dst.Source = src.Source
	dst.ChannelID = src.ChannelID
	dst.ChannelName = src.ChannelName
	dst.Model = src.Model
	dst.Category = src.Category
	dst.Categories = src.Categories
	dst.Scores = src.Scores
	dst.Score = src.Score
	dst.ReviewSuggested = src.ReviewSuggested
	dst.ErrorCode = src.ErrorCode
	dst.Unavailable = src.Unavailable
	dst.InputTooLong = src.InputTooLong
	dst.ForceError = src.ForceError
	dst.ImageReviewed = src.ImageReviewed
	dst.ImageProvider = src.ImageProvider
}

func (s *Service) runPass(ctx context.Context, req ReviewRequest, chs []config.ReviewChannel, images []ImageRef, set config.Settings) ModelResult {
	start := s.now()
	var attempts []ChannelAttempt
	var candidates []candidate

	for _, ch := range chs {
		if !ch.Enabled {
			continue
		}
		cfg := ChannelConfigFrom(ch)
		provider, ok := GetProvider(cfg.Provider)
		if !ok {
			attempts = append(attempts, ChannelAttempt{
				ChannelID: cfg.ID, ChannelName: cfg.Name, Provider: cfg.Provider, Model: cfg.Model,
				Status: "error", ErrorCode: ErrCodeConfig,
			})
			continue
		}
		caps := provider.Capabilities(cfg)
		if len(images) > 0 && !caps.Image && strings.TrimSpace(req.Text) == "" {
			attempts = append(attempts, ChannelAttempt{
				ChannelID: cfg.ID, ChannelName: cfg.Name, Provider: cfg.Provider, Model: cfg.Model,
				Status: "input_unsupported", ErrorCode: ErrCodeInputUnsupported,
			})
			continue
		}
		if len(images) == 0 && !caps.Text && strings.TrimSpace(req.Text) != "" {
			attempts = append(attempts, ChannelAttempt{
				ChannelID: cfg.ID, ChannelName: cfg.Name, Provider: cfg.Provider, Model: cfg.Model,
				Status: "input_unsupported", ErrorCode: ErrCodeInputUnsupported,
			})
			continue
		}
		candidates = append(candidates, candidate{ch: ch, cfg: cfg, provider: provider, caps: caps})
	}

	var ordered []candidate
	if len(images) > 0 {
		var imageCands, textCands []candidate
		for _, c := range candidates {
			if c.caps.Image {
				imageCands = append(imageCands, c)
			} else {
				textCands = append(textCands, c)
			}
		}
		ordered = append(s.orderCandidates(imageCands), s.orderCandidates(textCands)...)
	} else {
		ordered = s.orderCandidates(candidates)
	}
	queueTimeout := time.Duration(set.ReviewQueueTimeoutMS) * time.Millisecond
	inputTooLongCount := 0
	failureCount := 0
	for _, cand := range ordered {
		res, candAttempts, ok := s.callCandidate(ctx, req, cand, images, set, queueTimeout)
		attempts = append(attempts, candAttempts...)
		if ok {
			res.Attempts = attempts
			res.LatencyMS = s.now().Sub(start).Milliseconds()
			return res
		}
		failureCount++
		for _, a := range candAttempts {
			if a.Status == "input_too_long" {
				inputTooLongCount++
				break
			}
		}
	}

	mr := ModelResult{
		Evaluated:   true,
		Unavailable: true,
		Attempts:    attempts,
		LatencyMS:   s.now().Sub(start).Milliseconds(),
		Image:       ImageSummary{Mode: req.ImageMode, Total: len(req.Images), RiskLevel: RiskUnavailable},
	}
	if len(attempts) > 0 {
		last := attempts[len(attempts)-1]
		mr.ChannelID = last.ChannelID
		mr.ChannelName = last.ChannelName
		mr.Model = last.Model
	}
	if inputTooLongCount > 0 && inputTooLongCount == failureCount {
		mr.InputTooLong = true
		mr.RiskLevel = RiskNone
		mr.ErrorCode = CodeInputTooLong
		mr.Reason = "all review channels rejected input as too long"
		return mr
	}
	mr.RiskLevel = RiskUnavailable
	mr.ErrorCode = CodeReviewUnavailable
	mr.Reason = "all review channels unavailable"
	return mr
}

type candidate struct {
	ch       config.ReviewChannel
	cfg      ChannelConfig
	provider Provider
	caps     Capabilities
}

func (s *Service) orderCandidates(cands []candidate) []candidate {
	if len(cands) == 0 {
		return nil
	}
	sorted := append([]candidate(nil), cands...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].cfg.Priority != sorted[j].cfg.Priority {
			return sorted[i].cfg.Priority < sorted[j].cfg.Priority
		}
		return sorted[i].cfg.ID < sorted[j].cfg.ID
	})
	out := make([]candidate, 0, len(sorted))
	for i := 0; i < len(sorted); {
		j := i
		for j < len(sorted) && sorted[j].cfg.Priority == sorted[i].cfg.Priority {
			j++
		}
		group := append([]candidate(nil), sorted[i:j]...)
		for len(group) > 0 {
			idx := s.weightedPick(group)
			out = append(out, group[idx])
			group = append(group[:idx], group[idx+1:]...)
		}
		i = j
	}
	return out
}

func (s *Service) weightedPick(group []candidate) int {
	total := 0
	for _, c := range group {
		w := c.cfg.Weight
		if w < 1 {
			w = 1
		}
		total += w
	}
	if total <= 0 {
		return 0
	}
	s.randMu.Lock()
	n := s.rng.Intn(total)
	s.randMu.Unlock()
	for i, c := range group {
		w := c.cfg.Weight
		if w < 1 {
			w = 1
		}
		if n < w {
			return i
		}
		n -= w
	}
	return len(group) - 1
}

func (s *Service) callCandidate(ctx context.Context, req ReviewRequest, cand candidate, images []ImageRef, set config.Settings, queueTimeout time.Duration) (ModelResult, []ChannelAttempt, bool) {
	cfg := cand.cfg
	newAttempt := func() ChannelAttempt {
		return ChannelAttempt{
			ChannelID: cfg.ID, ChannelName: cfg.Name, Provider: cfg.Provider, Model: cfg.Model,
		}
	}
	if status, code := s.channelAdmissionStatus(cfg.ID, s.now()); status != "" {
		a := newAttempt()
		a.Status, a.ErrorCode = status, code
		return ModelResult{}, []ChannelAttempt{a}, false
	}

	chSem := s.semFor(cfg.ID, cfg.MaxConcurrency)
	if !chSem.Acquire(ctx, queueTimeout) {
		a := newAttempt()
		a.Status, a.ErrorCode = "concurrency_full", "concurrency_full"
		return ModelResult{}, []ChannelAttempt{a}, false
	}
	defer chSem.Release()
	s.incActive(cfg.ID)
	defer s.decActive(cfg.ID)
	if !s.global.Acquire(ctx, queueTimeout) {
		a := newAttempt()
		a.Status, a.ErrorCode = "concurrency_full", "concurrency_full"
		return ModelResult{}, []ChannelAttempt{a}, false
	}
	defer s.global.Release()

	callReq := req
	callReq.Images = nil
	limit := cfg.MaxInputChars
	if limit <= 0 {
		limit = set.MaxStateChars
	}
	if limit > config.MaxInputCharsLimit {
		limit = config.MaxInputCharsLimit
	}
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = req.Scopes
	}
	if strings.TrimSpace(req.Text) != "" && len(req.ScopeTexts) > 0 && len(scopes) > 0 {
		assembleLimit := limit
		if assembleLimit > 0 {
			assembleLimit++
		}
		callReq.Text = assembleScopeTexts(req.ScopeTexts, scopes, assembleLimit)
	}
	skippedImages := 0
	if len(images) > 0 {
		if cand.caps.Image {
			callReq.Images = images
		} else {
			skippedImages = len(images)
		}
	}
	inputClamped := false
	if limit > 0 && runeLen(callReq.Text) > limit {
		if cfg.InputOverflowPolicy == "reject" {
			a := newAttempt()
			a.Status, a.ErrorCode = "input_too_long", ErrCodeInputTooLong
			return ModelResult{}, []ChannelAttempt{a}, false
		}
		callReq.Text = clampRunes(callReq.Text, limit)
		inputClamped = true
	}
	if strings.TrimSpace(callReq.Text) == "" && len(callReq.Images) == 0 {
		a := newAttempt()
		a.Status, a.ErrorCode = "input_unsupported", ErrCodeInputUnsupported
		return ModelResult{}, []ChannelAttempt{a}, false
	}

	admitted, probe, status, code := s.admitChannel(cfg.ID, s.now())
	if !admitted {
		a := newAttempt()
		a.Status, a.ErrorCode, a.InputClamped = status, code, inputClamped
		return ModelResult{}, []ChannelAttempt{a}, false
	}
	probePending := probe
	defer func() {
		if probePending {
			s.releaseProbe(cfg.ID)
		}
	}()

	keys := cfg.APIKeys
	if len(keys) == 0 {
		keys = []string{""}
	}
	if !s.hasAvailableKey(cfg.ID, keys, s.now()) {
		a := newAttempt()
		a.Status, a.ErrorCode, a.InputClamped = "cooldown", "key_cooldown", inputClamped
		return ModelResult{}, []ChannelAttempt{a}, false
	}
	if !s.takeRateToken(cfg.ID, cfg.RateLimitRPS, cfg.RateLimitBurst, s.now()) {
		a := newAttempt()
		a.Status, a.ErrorCode, a.InputClamped = "rate_limited", "rate_limited", inputClamped
		return ModelResult{}, []ChannelAttempt{a}, false
	}

	timeout := time.Duration(cfg.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	var attempts []ChannelAttempt
	tried := map[int]bool{}
	lastCode := ""
	var lastLatency int64
	for {
		key, keyIdx, ok := s.pickKey(cfg.ID, keys, s.now(), tried)
		if !ok {
			if len(attempts) == 0 {
				a := newAttempt()
				a.Status, a.ErrorCode, a.InputClamped = "cooldown", "key_cooldown", inputClamped
				attempts = append(attempts, a)
			} else {
				s.recordFailure(cfg.ID, lastCode, lastLatency, 0)
				probePending = false
			}
			return ModelResult{}, attempts, false
		}
		tried[keyIdx] = true
		callCfg := cfg
		callCfg.APIKey = key
		a := newAttempt()
		a.InputClamped = inputClamped
		if key != "" {
			a.KeyMasked = config.MaskSecret(key)
		}
		callCtx, cancel := context.WithTimeout(ctx, timeout)
		callStart := s.now()
		res, err := cand.provider.Review(callCtx, callCfg, callReq)
		cancel()
		latency := s.now().Sub(callStart).Milliseconds()
		a.LatencyMS = latency
		if err != nil {
			code := ErrorCode(err)
			switch code {
			case ErrCodeTimeout:
				a.Status = "timeout"
			case ErrCodeInputTooLong:
				a.Status = "input_too_long"
			case ErrCodeInputUnsupported:
				a.Status = "input_unsupported"
			default:
				a.Status = "error"
			}
			a.ErrorCode = code
			a.HTTPStatus = ErrorHTTPStatus(err)
			if ctx.Err() != nil {
				a.Status = "canceled"
				attempts = append(attempts, a)
				return ModelResult{}, attempts, false
			}
			cooldown := ErrorCooldownWithConfig(err, set, cand.ch)
			keyLevel := isKeyLevelErrorCode(code)
			if keyLevel {
				s.recordKeyFailure(cfg.ID, key, code, cooldown)
			}
			attempts = append(attempts, a)
			lastCode, lastLatency = code, latency
			if keyLevel && len(keys) > 1 {
				continue
			}
			s.recordFailure(cfg.ID, code, latency, cooldown)
			probePending = false
			return ModelResult{}, attempts, false
		}

		s.recordKeySuccess(cfg.ID, key)
		s.recordSuccess(cfg.ID, latency)
		probePending = false
		a.Status = "ok"
		attempts = append(attempts, a)
		res = normalizeChannelResult(res, cfg)
		res.LatencyMS = latency
		res.SkippedImages += skippedImages
		if res.Model == "" {
			res.Model = cfg.Model
		}
		mr := ModelResult{
			Evaluated:       true,
			RiskLevel:       res.RiskLevel,
			Action:          res.Action,
			Source:          cfg.Provider,
			ChannelID:       cfg.ID,
			ChannelName:     cfg.Name,
			Model:           res.Model,
			Categories:      res.Categories,
			Scores:          res.Scores,
			Score:           res.Score,
			ReviewSuggested: res.ReviewSuggested,
			Reason:          channelReason(cfg, res),
			ImageReviewed:   len(images) > 0 && cand.caps.Image && res.SkippedImages == 0,
			ImageProvider:   cfg.Provider,
			SkippedImages:   res.SkippedImages,
		}
		if len(res.Categories) > 0 {
			mr.Category = res.Categories[0]
		}
		if res.HighestCategory != "" {
			mr.Category = res.HighestCategory
		}
		return mr, attempts, true
	}
}

func channelReason(cfg ChannelConfig, res ChannelResult) string {
	switch res.Action {
	case ActionBlock:
		if len(res.Categories) > 0 {
			return fmt.Sprintf("%s blocked: %s", cfg.Provider, strings.Join(res.Categories, ","))
		}
		return cfg.Provider + " blocked"
	case ActionObserve:
		if len(res.Categories) > 0 {
			return fmt.Sprintf("%s observed: %s", cfg.Provider, strings.Join(res.Categories, ","))
		}
		return cfg.Provider + " observed"
	default:
		return cfg.Provider + " allow"
	}
}

func normalizeChannelResult(res ChannelResult, cfg ChannelConfig) ChannelResult {
	if !ValidRiskLevel(res.RiskLevel) || res.RiskLevel == RiskUnavailable {
		res.RiskLevel = RiskNone
	}
	if res.Action == "" {
		switch res.RiskLevel {
		case RiskRisky:
			res.Action = ActionBlock
		case RiskSuspicious:
			res.Action = ActionObserve
		default:
			res.Action = ActionAllow
		}
	}
	if res.Action == ActionBlock && res.RiskLevel == RiskNone {
		res.RiskLevel = RiskRisky
	}
	if res.Action == ActionObserve && res.RiskLevel == RiskNone {
		res.RiskLevel = RiskSuspicious
	}
	if res.RiskLevel == RiskRisky && res.Action == ActionAllow {
		res.Action = ActionBlock
	}
	if res.RiskLevel == RiskSuspicious && res.Action == ActionAllow {
		res.Action = ActionObserve
	}
	if cfg.Action == ActionObserve && res.Action == ActionBlock {
		res.Action = ActionObserve
	}
	res.Categories = dedupeCategories(res.Categories)
	return res
}

func dedupeCategories(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, c := range in {
		c = strings.TrimSpace(c)
		if c == "" || len([]rune(c)) > 96 || seen[c] {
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

func (s *Service) channelAdmissionStatus(id string, now time.Time) (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.health[id]
	if st == nil {
		return "", ""
	}
	if st.cooldownUntil.After(now) {
		return "cooldown", "cooldown"
	}
	if st.halfOpen {
		return "half_open", "half_open_probe"
	}
	return "", ""
}

func (s *Service) admitChannel(id string, now time.Time) (bool, bool, string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.health[id]
	if st == nil {
		st = &channelState{}
		s.health[id] = st
	}
	if st.cooldownUntil.After(now) {
		return false, false, "cooldown", "cooldown"
	}
	if st.halfOpen {
		return false, false, "half_open", "half_open_probe"
	}
	if !st.cooldownUntil.IsZero() {
		st.halfOpen = true
		return true, true, "", ""
	}
	return true, false, "", ""
}

func (s *Service) releaseProbe(id string) {
	s.mu.Lock()
	if st := s.health[id]; st != nil {
		st.halfOpen = false
	}
	s.mu.Unlock()
}

func (s *Service) takeRateToken(id string, rps float64, burst int, now time.Time) bool {
	if rps <= 0 {
		return true
	}
	maxTokens := float64(burst)
	if maxTokens < 1 {
		maxTokens = math.Ceil(rps)
		if maxTokens < 1 {
			maxTokens = 1
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.health[id]
	if st == nil {
		st = &channelState{}
		s.health[id] = st
	}
	if st.rateLast.IsZero() {
		st.rateTokens = maxTokens
		st.rateLast = now
	} else {
		if elapsed := now.Sub(st.rateLast).Seconds(); elapsed > 0 {
			st.rateTokens += elapsed * rps
			st.rateLast = now
		}
		if st.rateTokens > maxTokens {
			st.rateTokens = maxTokens
		}
	}
	if st.rateTokens >= 1 {
		st.rateTokens--
		return true
	}
	return false
}

func (s *Service) hasAvailableKey(id string, keys []string, now time.Time) bool {
	if len(keys) == 0 {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.health[id]
	if st == nil {
		return true
	}
	for _, k := range keys {
		if ks := st.keyHealth[keyFingerprint(k)]; ks == nil || !ks.cooldownUntil.After(now) {
			return true
		}
	}
	return false
}

func (s *Service) pickKey(id string, keys []string, now time.Time, exclude map[int]bool) (string, int, bool) {
	if len(keys) == 0 {
		return "", 0, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.health[id]
	if st == nil {
		st = &channelState{}
		s.health[id] = st
	}
	n := len(keys)
	start := st.keyNext % n
	for i := 0; i < n; i++ {
		idx := (start + i) % n
		if exclude[idx] {
			continue
		}
		key := keys[idx]
		ks := st.keyHealth[keyFingerprint(key)]
		if ks == nil || !ks.cooldownUntil.After(now) {
			st.keyNext = idx + 1
			return key, idx, true
		}
	}
	return "", -1, false
}

func keyFingerprint(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:8])
}

func isKeyLevelErrorCode(code string) bool {
	switch code {
	case ErrCodeUnauthorized, ErrCodeForbidden, ErrCodeRateLimited:
		return true
	}
	return false
}

func (s *Service) ensureKeyStateLocked(st *channelState, key string) *keyState {
	if st.keyHealth == nil {
		st.keyHealth = map[string]*keyState{}
	}
	fp := keyFingerprint(key)
	ks := st.keyHealth[fp]
	if ks == nil {
		ks = &keyState{}
		st.keyHealth[fp] = ks
	}
	return ks
}

func (s *Service) recordKeySuccess(id, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.health[id]
	if st == nil {
		st = &channelState{}
		s.health[id] = st
	}
	ks := s.ensureKeyStateLocked(st, key)
	ks.succeeded++
	ks.lastErrorCode = ""
	ks.cooldownUntil = time.Time{}
}

func (s *Service) recordKeyFailure(id, key, code string, cooldown time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.health[id]
	if st == nil {
		st = &channelState{}
		s.health[id] = st
	}
	ks := s.ensureKeyStateLocked(st, key)
	ks.errors++
	ks.lastErrorCode = code
	if cooldown > 0 {
		ks.cooldownUntil = s.now().Add(cooldown)
	} else {
		ks.cooldownUntil = time.Time{}
	}
}

func (s *Service) incActive(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.health[id]
	if st == nil {
		st = &channelState{}
		s.health[id] = st
	}
	st.active++
}

func (s *Service) decActive(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.health[id]; st != nil && st.active > 0 {
		st.active--
	}
}

func (s *Service) recordSuccess(id string, latency int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.health[id]
	if st == nil {
		st = &channelState{}
		s.health[id] = st
	}
	st.succeeded++
	st.lastLatencyMS = latency
	st.lastErrorCode = ""
	st.halfOpen = false
	st.cooldownUntil = time.Time{}
}

func (s *Service) recordFailure(id, code string, latency int64, cooldown time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.health[id]
	if st == nil {
		st = &channelState{}
		s.health[id] = st
	}
	st.errors++
	st.lastLatencyMS = latency
	st.lastErrorCode = code
	st.halfOpen = false
	if cooldown > 0 {
		st.cooldownUntil = s.now().Add(cooldown)
	} else {
		st.cooldownUntil = time.Time{}
	}
}

func (s *Service) semFor(id string, limit int) *dynSem {
	s.mu.Lock()
	defer s.mu.Unlock()
	sem := s.sems[id]
	if sem == nil {
		sem = newDynSem(limit)
		s.sems[id] = sem
	} else {
		sem.SetLimit(limit)
	}
	return sem
}

func (s *Service) cacheKey(set config.Settings, req ReviewRequest, chs []config.ReviewChannel) string {
	scopes := make([]string, 0, len(req.Scopes))
	for _, sc := range req.Scopes {
		scopes = append(scopes, string(sc))
	}
	return verdictcache.Key(
		"review-v1",
		req.Text,
		scopeTextsKey(req.ScopeTexts),
		string(req.ImageMode),
		strings.Join(scopes, ","),
		fmt.Sprintf("%d", set.MaxStateChars),
		channelConfigHash(chs),
	)
}

func scopeTextsKey(texts map[Scope]string) string {
	if len(texts) == 0 {
		return ""
	}
	keys := make([]string, 0, len(texts))
	for k := range texts {
		keys = append(keys, string(k))
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte(0)
		b.WriteString(texts[Scope(k)])
		b.WriteByte(0)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func assembleScopeTexts(texts map[Scope]string, scopes []Scope, maxChars int) string {
	if maxChars <= 0 {
		maxChars = 16000
	}
	parts := make([]string, 0, len(scopes))
	for _, sc := range scopes {
		t := strings.TrimSpace(texts[sc])
		if t == "" {
			continue
		}
		t = clampRunes(t, maxChars)
		parts = append(parts, "["+string(sc)+"]\n"+t)
	}
	return clampRunes(strings.Join(parts, "\n\n"), maxChars)
}

func channelConfigHash(chs []config.ReviewChannel) string {
	type hashChannel struct {
		ID                  string             `json:"id"`
		Provider            string             `json:"provider"`
		BaseURL             string             `json:"base_url"`
		Model               string             `json:"model"`
		Instruction         string             `json:"instruction"`
		BlockThreshold      float64            `json:"block_threshold"`
		SuspiciousThreshold float64            `json:"suspicious_threshold"`
		BlockIfBelow        bool               `json:"block_if_below"`
		CategoryThresholds  map[string]float64 `json:"category_thresholds"`
		QwenActions         map[string]string  `json:"qwen_actions"`
		Action              string             `json:"action"`
		Scopes              []string           `json:"scopes"`
		SupportsImages      bool               `json:"supports_images"`
		MaxInputChars       int                `json:"max_input_chars"`
		InputOverflowPolicy string             `json:"input_overflow_policy"`
		Priority            int                `json:"priority"`
		Weight              int                `json:"weight"`
	}
	list := make([]hashChannel, 0, len(chs))
	for _, ch := range chs {
		if !ch.Enabled {
			continue
		}
		list = append(list, hashChannel{
			ID: ch.ID, Provider: ch.Provider, BaseURL: ch.BaseURL, Model: ch.Model,
			Instruction: ch.Instruction, BlockThreshold: ch.BlockThreshold,
			SuspiciousThreshold: ch.SuspiciousThreshold, BlockIfBelow: ch.BlockIfBelow,
			CategoryThresholds: ch.CategoryThresholds, QwenActions: ch.QwenActions,
			Action: ch.Action, Scopes: ch.Scopes, SupportsImages: ch.SupportsImages,
			MaxInputChars: ch.MaxInputChars, InputOverflowPolicy: ch.InputOverflowPolicy,
			Priority: ch.Priority, Weight: ch.Weight,
		})
	}
	b, err := json.Marshal(list)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func dedupWindow(set config.Settings) time.Duration {
	sec := set.DedupWindowSec
	if sec <= 0 {
		sec = 60
	}
	return time.Duration(sec) * time.Second
}

func usableImages(images []ImageRef) []ImageRef {
	out := make([]ImageRef, 0, len(images))
	for _, img := range images {
		if img.Skipped == "" {
			out = append(out, img)
		}
	}
	return out
}

func hasImageChannel(chs []config.ReviewChannel) bool {
	for _, ch := range chs {
		if !ch.Enabled {
			continue
		}
		cfg := ChannelConfigFrom(ch)
		provider, ok := GetProvider(cfg.Provider)
		if !ok {
			continue
		}
		if provider.Capabilities(cfg).Image {
			return true
		}
	}
	return false
}

func runeLen(s string) int { return len([]rune(s)) }

func clampRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

// dynSem is a dynamically resizable concurrency semaphore. limit <= 0 means
// unlimited.
type dynSem struct {
	mu     sync.Mutex
	limit  int
	active int
	notify chan struct{}
}

func newDynSem(limit int) *dynSem {
	return &dynSem{limit: limit, notify: make(chan struct{})}
}

func (s *dynSem) SetLimit(n int) {
	s.mu.Lock()
	if s.limit != n {
		s.limit = n
		close(s.notify)
		s.notify = make(chan struct{})
	}
	s.mu.Unlock()
}

func (s *dynSem) Acquire(ctx context.Context, timeout time.Duration) bool {
	s.mu.Lock()
	if s.limit <= 0 || s.active < s.limit {
		s.active++
		s.mu.Unlock()
		return true
	}
	if timeout <= 0 {
		s.mu.Unlock()
		return false
	}
	deadline := time.Now().Add(timeout)
	for {
		ch := s.notify
		s.mu.Unlock()
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
			return false
		case <-ch:
			timer.Stop()
		}
		s.mu.Lock()
		if s.limit <= 0 || s.active < s.limit {
			s.active++
			s.mu.Unlock()
			return true
		}
		if !time.Now().Before(deadline) {
			s.mu.Unlock()
			return false
		}
	}
}

func (s *dynSem) Release() {
	s.mu.Lock()
	if s.active > 0 {
		s.active--
	}
	close(s.notify)
	s.notify = make(chan struct{})
	s.mu.Unlock()
}
