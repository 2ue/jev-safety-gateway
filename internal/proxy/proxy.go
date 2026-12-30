// Package proxy implements the filtering reverse proxy: it reads the request
// body, extracts review scopes and images, runs local rules, asks the review
// service, aggregates the verdict and forwards allowed requests upstream.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"safety-gateway/internal/abuse"
	"safety-gateway/internal/audit"
	"safety-gateway/internal/config"
	"safety-gateway/internal/extract"
	"safety-gateway/internal/localrules"
	"safety-gateway/internal/logx"
	"safety-gateway/internal/review"
	"safety-gateway/internal/textenc"
)

// Handler is the filtering reverse proxy HTTP handler.
type Handler struct {
	store     *config.Store
	reviewer  *review.Service
	abuse     *abuse.Tracker
	audit     audit.Sink
	http      *http.Client
	transport *http.Transport

	inspectSem   *dynSem
	inspectBytes *byteSem

	trustedMu  sync.Mutex
	trustedRaw string
	trusted    []netip.Prefix
}

// New builds the proxy handler. reviewer and sink may be nil; defaults are
// created from store.
func New(store *config.Store, reviewer *review.Service, sink audit.Sink) *Handler {
	if reviewer == nil {
		reviewer = review.NewService(store)
	}
	if sink == nil {
		sink = audit.NewSync(store)
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   50,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &Handler{
		store:        store,
		reviewer:     reviewer,
		abuse:        abuse.New(),
		audit:        sink,
		http:         &http.Client{Transport: tr, Timeout: 10 * time.Minute},
		transport:    tr,
		inspectSem:   newDynSem(0),
		inspectBytes: newByteSem(0),
	}
}

// Abuse exposes the live abuse tracker for the admin console.
func (h *Handler) Abuse() *abuse.Tracker { return h.abuse }

// Close drains the audit sink.
func (h *Handler) Close() { h.audit.Close() }

type auditQueueStats interface {
	Dropped() int64
	QueueLen() int
	QueueCap() int
}

// AuditStats returns the async audit queue drop count, current length and
// capacity. Synchronous sinks report zeros.
func (h *Handler) AuditStats() (dropped int64, queueLen, queueCap int) {
	if s, ok := h.audit.(auditQueueStats); ok {
		return s.Dropped(), s.QueueLen(), s.QueueCap()
	}
	return 0, 0, 0
}

const (
	maxInspectBody  = 8 << 20
	maxResponseBody = 32 << 20
)

type requestBody struct {
	prefix  []byte
	rest    io.ReadCloser
	inspect bool
	size    int64
}

func drainSmallBody(r *http.Request) {
	if r.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 64<<10))
	_ = r.Body.Close()
}

func readBody(r *http.Request, maxInspect int64) (*requestBody, error) {
	if maxInspect <= 0 {
		maxInspect = maxInspectBody
	}
	b := &requestBody{size: r.ContentLength}
	if r.ContentLength > maxInspect {
		b.rest = r.Body
		return b, nil
	}
	prefix, err := io.ReadAll(io.LimitReader(r.Body, maxInspect))
	if err != nil {
		_ = r.Body.Close()
		return nil, err
	}
	b.prefix = prefix
	if r.ContentLength < 0 && int64(len(prefix)) == maxInspect {
		b.rest = r.Body
		return b, nil
	}
	_ = r.Body.Close()
	b.inspect = true
	return b, nil
}

func (b *requestBody) oversize() bool { return b.rest != nil }

func (b *requestBody) describe() string {
	if b.size < 0 {
		return "unknown length"
	}
	return strconv.FormatInt(b.size, 10) + " bytes"
}

func (b *requestBody) reader() io.ReadCloser {
	if b.rest == nil {
		return io.NopCloser(bytes.NewReader(b.prefix))
	}
	return struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(b.prefix), b.rest), b.rest}
}

type evalResult struct {
	verdict     review.Verdict
	kind        string
	extractKind string
	targetPath  string
	model       string
	snippet     string
	stateText   string
	localHits   []review.LocalRuleHit
	scopes      []review.Scope
	scopeChars  map[string]int
	skip        bool
	reason      string
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	traceID := newTraceID()
	w.Header().Set(review.HeaderRequestID, traceID)
	w.Header().Set(review.HeaderContractVersion, review.ContractVersion)
	set := h.store.Settings()
	ip := h.clientIP(r, set)
	logx.Debugf("→ %s %s ip=%s ct=%q trace=%s", r.Method, r.URL.Path, ip, r.Header.Get("Content-Type"), traceID)

	if set.UpstreamBaseURL == "" {
		drainSmallBody(r)
		h.logSimple(start, r, traceID, ip, "upstream", "error", "none", "none", "upstream not configured")
		h.writeSimpleError(w, review.CodeUpstreamNotConfigured, traceID, nil, "", "")
		return
	}

	if !set.Enabled {
		body := &requestBody{rest: r.Body, size: r.ContentLength}
		row := h.audit.Add(config.LogEntry{
			TS: start, TraceID: traceID, Method: r.Method, Path: r.URL.Path, Kind: "disabled",
			Decision: "skip", Source: "none", RiskLevel: "none", IP: ip,
			Reason: "gateway disabled", LatencyMS: time.Since(start).Milliseconds(),
		})
		h.forward(w, r, set, body, row, nil, traceID, ip, false, 0)
		return
	}

	allowlisted := false
	allow, blocked, until, permanent := h.store.MatchIPRules(ip, start)
	allowlisted = allow
	if !allow && blocked {
		reason := "IP 处于永久封禁名单，请求被拒绝"
		if !permanent {
			reason = "IP 处于封禁名单，封禁至 " + until.Format("15:04:05")
		}
		drainSmallBody(r)
		h.logSimple(start, r, traceID, ip, "iprule", "block", "iprule", "none", reason)
		h.writeRuleBanned(w, traceID, permanent, until)
		return
	}

	if set.AbuseEnabled && !allowlisted {
		if banned, until := h.abuse.Banned(ip, start); banned {
			drainSmallBody(r)
			h.logSimple(start, r, traceID, ip, "abuse", "block", "abuse", "none", "IP 因滥用被临时封禁至 "+until.Format("15:04:05"))
			h.writeBanned(w, traceID, until)
			return
		}
	}

	if set.PathAllowlistEnabled && !isKnownPath(set, r.URL.Path) {
		reason := "请求路径不在白名单内，未送检直接拒绝"
		if set.AbuseEnabled && set.AbuseCountUnknownPath && !allowlisted {
			if tripped, until := h.abuse.StrikeWithLimits(ip, start, set.AbuseWindowSec, set.AbuseMaxHarmful, set.AbuseBanSec, set.AbuseMaxTrackerEntries, set.AbuseMaxStrikesPerIP); tripped {
				reason += "；已触发滥用封禁至 " + until.Format("15:04:05")
			}
		}
		drainSmallBody(r)
		h.logSimple(start, r, traceID, ip, "path", "block", "path", "none", reason)
		h.writeNotFound(w, traceID)
		return
	}

	if !h.acquireInspect(r, set) {
		if set.FailOpen {
			body := &requestBody{rest: r.Body, size: r.ContentLength}
			row := h.audit.Add(config.LogEntry{
				TS: start, TraceID: traceID, Method: r.Method, Path: r.URL.Path, Kind: "inspect_busy",
				Decision: "skip", Source: "none", RiskLevel: "none", IP: ip,
				Reason: "inspection capacity busy, fail-open", LatencyMS: time.Since(start).Milliseconds(),
			})
			h.forward(w, r, set, body, row, &review.Verdict{Decision: review.DecisionAllow, RiskLevel: review.RiskNone, Source: "none"}, traceID, ip, true, 0)
			return
		}
		drainSmallBody(r)
		h.logSimple(start, r, traceID, ip, "inspect", "error", "unavailable", "unavailable", "inspection capacity busy")
		h.writeReviewUnavailable(w, traceID)
		return
	}
	defer h.releaseInspect(r, set)

	body, err := readBody(r, set.InspectMaxBodyBytes)
	if err != nil {
		h.logSimple(start, r, traceID, ip, "body", "error", "none", "none", "failed to read request body")
		h.writeBadRequest(w, traceID)
		return
	}
	logx.Debugf("  body=%d bytes inspect=%v", len(body.prefix), body.inspect)

	if body.oversize() && set.RejectOversizeBody {
		h.logSimple(start, r, traceID, ip, "oversize", "error", "none", "none", "oversize body rejected")
		h.writeTooLarge(w, traceID)
		return
	}

	var eval evalResult
	if body.oversize() {
		eval = evalResult{
			verdict: review.Verdict{Decision: review.DecisionAllow, RiskLevel: review.RiskNone, Source: "none"},
			kind:    "oversize", model: peekModel(body.prefix), skip: true,
			reason: "body too large to inspect (" + body.describe() + ")",
		}
	} else if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch {
		eval = evalResult{
			verdict: review.Verdict{Decision: review.DecisionAllow, RiskLevel: review.RiskNone, Source: "none"},
			kind:    "non-write", skip: true, reason: "non-write method",
		}
	} else {
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		if !strings.Contains(ct, "json") && !strings.HasPrefix(ct, "multipart/form-data") {
			eval = evalResult{
				verdict: review.Verdict{Decision: review.DecisionAllow, RiskLevel: review.RiskNone, Source: "none"},
				kind:    "non-json", skip: true, reason: "uninspectable content-type",
			}
		} else {
			eval = h.evaluate(r, set, body, traceID)
		}
	}

	// Abuse strikes: any content block (local rule or model) counts.
	if set.AbuseEnabled && !allowlisted && eval.verdict.Decision == review.DecisionBlock {
		if tripped, until := h.abuse.StrikeWithLimits(ip, start, set.AbuseWindowSec, set.AbuseMaxHarmful, set.AbuseBanSec, set.AbuseMaxTrackerEntries, set.AbuseMaxStrikesPerIP); tripped {
			eval.verdict.Reason += "；已触发滥用封禁至 " + until.Format("15:04:05")
			if set.AbuseBanPermanent {
				rule, err := h.store.AddIPRule(ip, config.IPRuleBlock,
					"滥用自动封禁（永久）：窗口内 "+strconv.Itoa(set.AbuseMaxHarmful)+" 次有害内容", nil)
				if err != nil {
					log.Printf("permanent abuse ban failed for %s: %v", ip, err)
					eval.verdict.Reason += "；写入永久封禁规则失败：" + err.Error()
				} else {
					eval.verdict.Reason += "；已写入永久封禁规则（解封：「IP 风险分析」页删除该规则）"
					logx.Debugf("  permanent abuse ban rule created for %s (rule %d)", ip, rule.ID)
				}
			}
		}
	}

	inspectMS := time.Since(start).Milliseconds()
	decisionWord := "allow"
	if eval.skip {
		decisionWord = "skip"
	} else {
		switch eval.verdict.Decision {
		case review.DecisionBlock:
			decisionWord = "block"
		case review.DecisionError:
			decisionWord = "error"
		}
	}
	modelName := eval.model
	if eval.verdict.Model != "" {
		modelName = eval.verdict.Model
	}
	entry := config.LogEntry{
		TS: start, TraceID: traceID, Method: r.Method, Path: r.URL.Path, Kind: eval.kind,
		Decision: decisionWord, Source: eval.verdict.Source, ChannelID: eval.verdict.ChannelID,
		ChannelName: eval.verdict.ChannelName, RuleID: eval.verdict.RuleID, RuleName: eval.verdict.RuleName,
		RiskLevel: string(eval.verdict.RiskLevel), Categories: strings.Join(eval.verdict.Categories, ","),
		Score: eval.verdict.Score, Model: modelName, LatencyMS: inspectMS, InspectMS: &inspectMS,
		IP: ip, Reason: eval.verdict.Reason, Snippet: auditSnippet(set, eval.snippet),
		Detail: buildDetail(set, eval),
	}
	if eval.skip {
		entry.Source = "none"
		entry.RiskLevel = "none"
		entry.Reason = eval.reason
	}
	row := h.audit.Add(entry)
	logx.Debugf("  decision=%s source=%s risk=%s model=%q score=%s reason=%q snippet=%s",
		decisionWord, entry.Source, entry.RiskLevel, modelName, scoreStr(eval.verdict.Score), entry.Reason, debugSnippet(set, eval.snippet))

	if eval.verdict.Decision == review.DecisionBlock {
		h.writeVerdictError(w, set, eval.verdict, traceID)
		return
	}
	if eval.verdict.Decision == review.DecisionError {
		h.writeVerdictError(w, set, eval.verdict, traceID)
		return
	}

	if set.CheckResponse {
		h.forwardChecked(w, r, set, body, row, eval.verdict, traceID, ip, inspectMS, start)
		return
	}
	h.forward(w, r, set, body, row, &eval.verdict, traceID, ip, true, inspectMS)
}

func (h *Handler) evaluate(r *http.Request, set config.Settings, body *requestBody, traceID string) evalResult {
	scopes := parseScopes(set.ReviewScopes)
	ext := extract.ExtractScopesWithOptions(r.URL.Path, r.Header.Get("Content-Type"), body.prefix, set.ExpandBase64, scopes, extract.ScopeOptions{
		MaxFormFieldBytes:  set.MultipartMaxFieldKB << 10,
		MaxExtractChars:    set.ExtractMaxChars,
		ImageMaxCount:      set.ImageMaxCount,
		ImageMaxBytes:      set.ImageMaxBytes,
		ImageMaxTotalBytes: set.ImageMaxTotalBytes,
	})
	return h.evaluateExtracted(r.Context(), r.URL.Path, scopes, ext, set, traceID, body.prefix)
}

// evaluateExtracted runs local rules, LLM review and policy aggregation over an
// already-extracted request. Both the reverse proxy and the standalone
// moderation API share this path so they observe identical verdicts.
func (h *Handler) evaluateExtracted(ctx context.Context, path string, scopes []review.Scope, ext extract.ScopesResult, set config.Settings, traceID string, rawBody []byte) evalResult {
	model := ext.Model
	if model == "" {
		model = peekModel(rawBody)
	}
	kind := ext.Kind
	if kind == "" {
		kind = "generic"
	}
	stateText := review.AssembleReviewText(ext.Texts, scopes, ext.Messages, set.ReviewContextMessages, set.MaxStateChars)
	scopeChars := map[string]int{}
	for _, sc := range scopes {
		if t := ext.Texts[sc]; t != "" {
			scopeChars[string(sc)] = len([]rune(t))
		}
	}
	snippet := preview(stateText, 200)
	opts := policyOpts(set)
	var localHits []review.LocalRuleHit
	if set.LocalRulesEnabled {
		rules, key := h.store.LocalRulesSnapshot()
		engine := localrules.NewEngineWithKey(key, rules)
		localHits = engine.EvaluateWithOptions(ext.Raw, path, localrules.EvalOptions{
			MaxScanChars:    set.LocalRulesMaxScanChars,
			MaxHits:         set.LocalRulesMaxHits,
			MaxContextChars: set.LocalRulesMaxContextChars,
			MaxEvents:       set.LocalRulesMaxEvents,
		})
	}
	if hasRiskyHit(localHits) {
		verdict := review.Aggregate(localHits, review.ModelResult{}, opts)
		return evalResult{
			verdict: verdict, kind: kind, model: model, snippet: snippet, stateText: stateText,
			localHits: localHits, scopes: scopes, scopeChars: scopeChars,
		}
	}
	if !ext.Checkable || (strings.TrimSpace(stateText) == "" && len(ext.Images) == 0) {
		if len(localHits) > 0 {
			verdict := review.Aggregate(localHits, review.ModelResult{}, opts)
			return evalResult{
				verdict: verdict, kind: kind, model: model, snippet: snippet, stateText: stateText,
				localHits: localHits, scopes: scopes, scopeChars: scopeChars,
			}
		}
		reason := "no extractable input"
		if ext.Stripped {
			reason = "no extractable input, client-injected context only"
		}
		return evalResult{
			verdict: review.Verdict{Decision: review.DecisionAllow, RiskLevel: review.RiskNone, Source: "none"},
			kind:    kind, model: model, skip: true, reason: reason, scopes: scopes, scopeChars: scopeChars,
		}
	}

	if !set.LocalRulesEnabled && !set.LLMReviewEnabled {
		return evalResult{
			verdict: review.Verdict{Decision: review.DecisionAllow, RiskLevel: review.RiskNone, Source: "none"},
			kind:    "review-disabled", model: model, skip: true, reason: "review disabled",
			stateText: stateText, snippet: snippet, scopes: scopes, scopeChars: scopeChars,
		}
	}

	var modelRes review.ModelResult
	if set.LLMReviewEnabled {
		req := review.ReviewRequest{
			RequestID: traceID, Path: path, Model: model, Text: stateText,
			ScopeTexts: ext.Texts, Messages: ext.Messages,
			Images: ext.Images, Scopes: scopes, ImageMode: review.ImageMode(set.ImageReviewMode),
		}
		modelRes = h.reviewer.Review(ctx, req)
	}
	verdict := review.Aggregate(localHits, modelRes, opts)
	return evalResult{
		verdict: verdict, kind: kind, model: model, snippet: snippet, stateText: stateText,
		localHits: localHits, scopes: scopes, scopeChars: scopeChars,
	}
}

func hasRiskyHit(hits []review.LocalRuleHit) bool {
	for _, h := range hits {
		if h.Risk == review.RiskRisky {
			return true
		}
	}
	return false
}

func policyOpts(set config.Settings) review.PolicyOptions {
	return review.PolicyOptions{
		SuspiciousAction: set.SuspiciousAction,
		FailOpen:         set.FailOpen,
		ImageFailPolicy:  set.ImageFailPolicy,
		ExposeDetails:    set.ExposeReviewDetails,
	}
}

func parseScopes(in []string) []review.Scope {
	out := make([]review.Scope, 0, len(in))
	for _, s := range in {
		sc := review.Scope(s)
		if review.ValidScope(sc) {
			out = append(out, sc)
		}
	}
	if len(out) == 0 {
		out = []review.Scope{review.ScopeLatestTurn}
	}
	return out
}

func isKnownPath(set config.Settings, path string) bool {
	if extract.KnownPath(path) {
		return true
	}
	for _, prefix := range set.PathPrefixList() {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// --- audit detail ---

type scopeDetail struct {
	Scope string `json:"scope"`
	Chars int    `json:"chars"`
}

type auditDetail struct {
	LocalHits   []review.LocalRuleHit   `json:"local_hits,omitempty"`
	Attempts    []review.ChannelAttempt `json:"attempts,omitempty"`
	Images      *review.ImageSummary    `json:"images,omitempty"`
	Scopes      []scopeDetail           `json:"scopes,omitempty"`
	TargetPath  string                  `json:"target_path,omitempty"`
	ExtractKind string                  `json:"extract_kind,omitempty"`
	Cached      bool                    `json:"cached,omitempty"`
	Unavailable bool                    `json:"unavailable,omitempty"`
	ErrorCode   string                  `json:"error_code,omitempty"`
}

func buildDetail(set config.Settings, eval evalResult) string {
	d := auditDetail{
		TargetPath:  eval.targetPath,
		ExtractKind: eval.extractKind,
		Cached:      eval.verdict.Cached,
		Unavailable: eval.verdict.RiskLevel == review.RiskUnavailable,
		ErrorCode:   eval.verdict.ErrorCode,
	}
	if d.ErrorCode == "" && d.Unavailable {
		d.ErrorCode = review.CodeReviewUnavailable
	}
	if len(eval.localHits) > 0 {
		hits := eval.localHits
		if len(hits) > 16 {
			hits = hits[:16]
		}
		for _, hit := range hits {
			hit.Matched = localrules.Redact(hit.Matched)
			if set.RecordSnippet {
				hit.Context = localrules.Redact(hit.Context)
			} else {
				hit.Context = ""
			}
			d.LocalHits = append(d.LocalHits, hit)
		}
	}
	if len(eval.verdict.Attempts) > 0 {
		attempts := eval.verdict.Attempts
		if len(attempts) > 16 {
			attempts = attempts[:16]
		}
		d.Attempts = attempts
	}
	if eval.verdict.Image.Mode != "" || eval.verdict.Image.Total > 0 {
		img := eval.verdict.Image
		d.Images = &img
	}
	for _, sc := range eval.scopes {
		if n := eval.scopeChars[string(sc)]; n > 0 {
			d.Scopes = append(d.Scopes, scopeDetail{Scope: string(sc), Chars: n})
		}
	}
	b, err := json.Marshal(d)
	if err != nil {
		return ""
	}
	if len(b) > 4096 {
		return `{"truncated":true}`
	}
	return string(b)
}

// --- error writers ---

func (h *Handler) writeVerdictError(w http.ResponseWriter, set config.Settings, v review.Verdict, traceID string) {
	code := v.ErrorCode
	if code == "" {
		if v.Decision == review.DecisionBlock {
			if v.RiskLevel == review.RiskSuspicious {
				code = review.CodeContentSuspicious
			} else {
				code = review.CodeContentBlocked
			}
		} else {
			code = review.CodeReviewUnavailable
		}
	}
	spec := review.SpecFor(code)
	message := spec.Message
	if review.IsContentCode(code) {
		message = set.BlockMessage
	}
	var cats []string
	if set.ExposeReviewDetails {
		cats = v.Categories
		if len(cats) > 16 {
			cats = cats[:16]
		}
	}
	review.SetSafetyHeaders(w.Header(), traceID, spec.Decision, spec.RiskLevel, review.GatewayHeaderFor(code), v.Score)
	if spec.Decision == review.DecisionError && code == review.CodeReviewUnavailable {
		if ra := h.reviewRetryAfter(set, v); ra != "" {
			w.Header().Set(review.HeaderRetryAfter, ra)
		}
	}
	review.WriteErrorWithMessage(w, spec, traceID, message, cats)
}

func (h *Handler) reviewRetryAfter(set config.Settings, v review.Verdict) string {
	minSecs := 0
	if h.reviewer != nil {
		for _, a := range v.Attempts {
			hh, ok := h.reviewer.ChannelHealthFor(a.ChannelID)
			if !ok || hh.CooldownUntil == nil {
				continue
			}
			secs := int(time.Until(*hh.CooldownUntil).Seconds())
			if secs < 1 {
				secs = 1
			}
			if minSecs == 0 || secs < minSecs {
				minSecs = secs
			}
		}
	}
	if minSecs > 0 {
		return strconv.Itoa(minSecs)
	}
	for _, a := range v.Attempts {
		if a.Status == "concurrency_full" {
			secs := (set.ReviewQueueTimeoutMS + 999) / 1000
			if secs < 1 {
				secs = 1
			}
			return strconv.Itoa(secs)
		}
	}
	return ""
}

func (h *Handler) writeSimpleError(w http.ResponseWriter, code, traceID string, retryable *bool, retryAfter, message string) {
	spec := review.SpecFor(code)
	if retryable != nil {
		spec.Retryable = *retryable
	}
	if message != "" {
		spec.Message = message
	}
	review.SetSafetyHeaders(w.Header(), traceID, spec.Decision, spec.RiskLevel, review.GatewayHeaderFor(code), nil)
	if retryAfter != "" {
		w.Header().Set(review.HeaderRetryAfter, retryAfter)
	}
	review.WriteError(w, spec, traceID, nil)
}

func (h *Handler) writeBanned(w http.ResponseWriter, traceID string, until time.Time) {
	spec := review.SpecFor(review.CodeIPTemporarilyBanned)
	review.SetSafetyHeaders(w.Header(), traceID, spec.Decision, spec.RiskLevel, review.GatewayHeaderFor(spec.Code), nil)
	w.Header().Set(review.HeaderRetryAfter, formatRetryAfter(until))
	review.WriteError(w, spec, traceID, nil)
}

func (h *Handler) writeRuleBanned(w http.ResponseWriter, traceID string, permanent bool, until time.Time) {
	spec := review.SpecFor(review.CodeIPBlockedByRule)
	if permanent {
		spec.Retryable = false
	}
	review.SetSafetyHeaders(w.Header(), traceID, spec.Decision, spec.RiskLevel, review.GatewayHeaderFor(spec.Code), nil)
	if !permanent {
		w.Header().Set(review.HeaderRetryAfter, formatRetryAfter(until))
	}
	review.WriteError(w, spec, traceID, nil)
}

func (h *Handler) writeTooLarge(w http.ResponseWriter, traceID string) {
	h.writeSimpleError(w, review.CodeRequestTooLarge, traceID, nil, "", "")
}

func (h *Handler) writeReviewUnavailable(w http.ResponseWriter, traceID string) {
	h.writeSimpleError(w, review.CodeReviewUnavailable, traceID, nil, "1", "")
}

func (h *Handler) writeBadRequest(w http.ResponseWriter, traceID string) {
	h.writeSimpleError(w, review.CodeBadRequest, traceID, nil, "", "")
}

func (h *Handler) writeNotFound(w http.ResponseWriter, traceID string) {
	spec := review.SpecFor(review.CodeNotFound)
	// Deliberately no X-Safety-Gateway/Decision/Risk: the path gate hides the
	// gateway fingerprint. Request id and contract version were set at the top.
	review.WriteError(w, spec, traceID, nil)
}

func (h *Handler) logSimple(start time.Time, r *http.Request, traceID, ip, kind, decision, source, risk, reason string) {
	h.audit.Add(config.LogEntry{
		TS: start, TraceID: traceID, Method: r.Method, Path: r.URL.Path, Kind: kind,
		Decision: decision, Source: source, RiskLevel: risk, IP: ip, Reason: reason,
		LatencyMS: time.Since(start).Milliseconds(),
	})
}

func formatRetryAfter(until time.Time) string {
	secs := int(time.Until(until).Seconds())
	if secs < 1 {
		secs = 1
	}
	return strconv.Itoa(secs)
}

// --- forwarding ---

func (h *Handler) forward(w http.ResponseWriter, r *http.Request, set config.Settings, body *requestBody, row audit.Row, verdict *review.Verdict, traceID, ip string, safetyHeaders bool, inspectMS int64) {
	target, err := url.Parse(set.UpstreamBaseURL)
	if err != nil || target.Scheme == "" || target.Host == "" {
		h.writeSimpleError(w, review.CodeUpstreamNotConfigured, traceID, nil, "", "")
		return
	}
	var forwardStart time.Time
	rp := &httputil.ReverseProxy{
		FlushInterval: 100 * time.Millisecond,
		Transport:     h.transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
			pr.Out.Body = body.reader()
			pr.Out.ContentLength = body.size
			for k := range pr.Out.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-safety-") {
					delete(pr.Out.Header, k)
				}
			}
			if ip != "" {
				pr.Out.Header.Set("X-Forwarded-For", ip)
				pr.Out.Header.Set("X-Real-IP", ip)
			}
			forwardStart = time.Now()
		},
		ModifyResponse: func(resp *http.Response) error {
			for k := range resp.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-safety-") {
					delete(resp.Header, k)
				}
			}
			if safetyHeaders && verdict != nil {
				review.SetSafetyHeaders(resp.Header, traceID, review.DecisionAllow, verdict.RiskLevel, "allow", verdict.Score)
			} else {
				resp.Header.Set(review.HeaderRequestID, traceID)
				resp.Header.Set(review.HeaderContractVersion, review.ContractVersion)
			}
			logx.Debugf("  ← upstream %d %s (stream passthrough)", resp.StatusCode, resp.Request.URL)
			ttfb := time.Since(forwardStart).Milliseconds()
			h.audit.Complete(row, ttfb, inspectMS+ttfb)
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, err error) {
			log.Printf("upstream proxy error: %v", err)
			h.writeSimpleError(rw, review.CodeUpstreamUnavailable, traceID, nil, "", "")
		},
	}
	logx.Debugf("  → forwarding to %s (stream)", singleJoin(target.String(), r.URL.Path))
	// Headers set at the start of ServeHTTP are for early error paths. Clear
	// them before ReverseProxy copies the upstream response headers, otherwise
	// Request-Id / Contract-Version would be appended twice.
	for k := range w.Header() {
		if strings.HasPrefix(strings.ToLower(k), "x-safety-") {
			delete(w.Header(), k)
		}
	}
	rp.ServeHTTP(w, r)
}

var hopHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
}

func copyHeaders(dst, src http.Header) {
	skip := map[string]bool{}
	for _, v := range src.Values("Connection") {
		for _, f := range strings.Split(v, ",") {
			if f = strings.ToLower(strings.TrimSpace(f)); f != "" {
				skip[f] = true
			}
		}
	}
	for k, vs := range src {
		lk := strings.ToLower(k)
		if hopHeaders[lk] || skip[lk] || strings.HasPrefix(lk, "x-safety-") {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

func (h *Handler) forwardChecked(w http.ResponseWriter, r *http.Request, set config.Settings, body *requestBody, row audit.Row, reqVerdict review.Verdict, traceID, ip string, inspectMS int64, start time.Time) {
	target, err := url.Parse(set.UpstreamBaseURL)
	if err != nil || target.Scheme == "" || target.Host == "" {
		h.writeSimpleError(w, review.CodeUpstreamNotConfigured, traceID, nil, "", "")
		return
	}
	outURL := *target
	outURL.Path = singleJoin(target.Path, r.URL.Path)
	outURL.RawQuery = r.URL.RawQuery
	out, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), body.reader())
	if err != nil {
		h.writeSimpleError(w, review.CodeUpstreamUnavailable, traceID, nil, "", "")
		return
	}
	copyHeaders(out.Header, r.Header)
	out.Host = target.Host
	out.ContentLength = body.size
	if ip != "" {
		out.Header.Set("X-Forwarded-For", ip)
		out.Header.Set("X-Real-IP", ip)
	}

	forwardStart := time.Now()
	resp, err := h.http.Do(out)
	if err != nil {
		log.Printf("upstream request error: %v", err)
		h.writeSimpleError(w, review.CodeUpstreamUnavailable, traceID, nil, "", "")
		return
	}
	defer resp.Body.Close()
	maxResp := set.ResponseMaxBodyBytes
	if maxResp <= 0 {
		maxResp = maxResponseBody
	}
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResp+1))
	if readErr != nil || int64(len(respBody)) > maxResp {
		h.writeSimpleError(w, review.CodeUpstreamUnavailable, traceID, nil, "", "")
		return
	}
	respForwardMS := time.Since(forwardStart).Milliseconds()
	h.audit.Complete(row, respForwardMS, inspectMS+respForwardMS)
	logx.Debugf("  ← upstream %d %s resp=%d bytes (buffered for audit)", resp.StatusCode, outURL.String(), len(respBody))

	finalVerdict := reqVerdict
	if set.LLMReviewEnabled && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		res := extract.Output(resp.Header.Get("Content-Type"), respBody)
		if res.Checkable {
			auditStart := time.Now()
			stateText := extract.Clamp(res.Text, set.MaxStateChars)
			modelRes := h.reviewer.Review(r.Context(), review.ReviewRequest{
				RequestID: traceID, Path: r.URL.Path, Model: peekModel(body.prefix), Text: stateText,
				ScopeTexts: map[review.Scope]string{review.ScopeLatestTurn: stateText},
				Scopes:     []review.Scope{review.ScopeLatestTurn}, ImageMode: review.ImageExclude,
			})
			respVerdict := review.Aggregate(nil, modelRes, policyOpts(set))
			auditMS := time.Since(auditStart).Milliseconds()
			decisionWord := "allow"
			if respVerdict.Decision == review.DecisionBlock {
				decisionWord = "block"
			} else if respVerdict.Decision == review.DecisionError {
				decisionWord = "error"
			}
			h.audit.Add(config.LogEntry{
				TS: start, TraceID: traceID, Method: r.Method, Path: r.URL.Path, Kind: "response",
				Decision: decisionWord, Source: respVerdict.Source, ChannelID: respVerdict.ChannelID,
				ChannelName: respVerdict.ChannelName, RuleID: respVerdict.RuleID, RuleName: respVerdict.RuleName,
				RiskLevel: string(respVerdict.RiskLevel), Categories: strings.Join(respVerdict.Categories, ","),
				Score: respVerdict.Score, Model: respVerdict.Model, LatencyMS: auditMS + respForwardMS,
				InspectMS: &auditMS, UpstreamMS: &respForwardMS, IP: ip, Reason: respVerdict.Reason,
				Snippet: auditSnippet(set, preview(res.Text, 200)),
				Detail:  buildDetail(set, evalResult{verdict: respVerdict, scopes: []review.Scope{review.ScopeLatestTurn}, scopeChars: map[string]int{"latest_turn": len([]rune(stateText))}}),
			})
			if respVerdict.Decision == review.DecisionBlock || respVerdict.Decision == review.DecisionError {
				h.writeVerdictError(w, set, respVerdict, traceID)
				return
			}
			finalVerdict.RiskLevel = review.MaxRisk(reqVerdict.RiskLevel, respVerdict.RiskLevel)
			if finalVerdict.Score == nil {
				finalVerdict.Score = respVerdict.Score
			}
		}
	}

	copyHeaders(w.Header(), resp.Header)
	w.Header().Del("Content-Length")
	review.SetSafetyHeaders(w.Header(), traceID, review.DecisionAllow, finalVerdict.RiskLevel, "allow", finalVerdict.Score)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

// --- helpers ---

func singleJoin(a, b string) string {
	a = strings.TrimSuffix(a, "/")
	if a == "" {
		return b
	}
	if !strings.HasPrefix(b, "/") {
		b = "/" + b
	}
	return a + b
}

func peekModel(body []byte) string {
	var m struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(textenc.Decode(body, ""), &m)
	return m.Model
}

func preview(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}

const snippetSuppressed = "<未记录：已关闭送检摘要记录>"

func auditSnippet(set config.Settings, snippet string) string {
	if !set.RecordSnippet {
		return ""
	}
	return snippet
}

func debugSnippet(set config.Settings, snippet string) string {
	if !set.RecordSnippet && snippet != "" {
		return strconv.Quote(snippetSuppressed)
	}
	return strconv.Quote(snippet)
}

func formatScore(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

func scoreStr(f *float64) string {
	if f == nil {
		return "-"
	}
	return strconv.FormatFloat(*f, 'f', 3, 64)
}

// --- client IP / trusted proxies ---

func (h *Handler) clientIP(r *http.Request, set config.Settings) string {
	remote := remoteIP(r.RemoteAddr)
	trusted := h.trustedPrefixes(set)
	if !isTrusted(remote, trusted) {
		return remote
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			ip := strings.TrimSpace(parts[i])
			if ip == "" {
				continue
			}
			if !isTrusted(ip, trusted) {
				return canonicalIP(ip)
			}
		}
		if len(parts) > 0 {
			return canonicalIP(strings.TrimSpace(parts[0]))
		}
	}
	if xr := strings.TrimSpace(r.Header.Get("X-Real-IP")); xr != "" {
		return canonicalIP(xr)
	}
	return remote
}

func remoteIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	return canonicalIP(host)
}

func canonicalIP(s string) string {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return s
}

func isTrusted(ip string, prefixes []netip.Prefix) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (h *Handler) trustedPrefixes(set config.Settings) []netip.Prefix {
	h.trustedMu.Lock()
	defer h.trustedMu.Unlock()
	if h.trustedRaw == set.TrustedProxies && h.trusted != nil {
		return h.trusted
	}
	var out []netip.Prefix
	if strings.TrimSpace(set.TrustedProxies) == "" {
		for _, s := range []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"} {
			if p, err := netip.ParsePrefix(s); err == nil {
				out = append(out, p)
			}
		}
	} else {
		for _, part := range strings.Split(set.TrustedProxies, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if strings.Contains(part, "/") {
				if p, err := netip.ParsePrefix(part); err == nil {
					out = append(out, p)
				}
			} else if a, err := netip.ParseAddr(part); err == nil {
				a = a.Unmap()
				out = append(out, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	h.trustedRaw = set.TrustedProxies
	h.trusted = out
	return out
}

// --- inspection budget ---

func (h *Handler) acquireInspect(r *http.Request, set config.Settings) bool {
	h.inspectSem.SetLimit(set.InspectMaxConcurrency)
	h.inspectBytes.SetLimit(set.InspectMaxBytes)
	timeout := time.Duration(set.ReviewQueueTimeoutMS) * time.Millisecond
	if !h.inspectSem.Acquire(r.Context(), timeout) {
		return false
	}
	maxInspect := set.InspectMaxBodyBytes
	if maxInspect <= 0 {
		maxInspect = maxInspectBody
	}
	reserve := maxInspect
	if r.ContentLength > 0 && r.ContentLength <= maxInspect {
		reserve = r.ContentLength
	}
	if r.ContentLength > maxInspect {
		reserve = 0
	}
	if !h.inspectBytes.Acquire(r.Context(), reserve, timeout) {
		h.inspectSem.Release()
		return false
	}
	return true
}

func (h *Handler) releaseInspect(r *http.Request, set config.Settings) {
	maxInspect := set.InspectMaxBodyBytes
	if maxInspect <= 0 {
		maxInspect = maxInspectBody
	}
	reserve := maxInspect
	if r.ContentLength > 0 && r.ContentLength <= maxInspect {
		reserve = r.ContentLength
	}
	if r.ContentLength > maxInspect {
		reserve = 0
	}
	h.inspectBytes.Release(reserve)
	h.inspectSem.Release()
}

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

type byteSem struct {
	mu     sync.Mutex
	limit  int64
	used   int64
	notify chan struct{}
}

func newByteSem(limit int64) *byteSem {
	return &byteSem{limit: limit, notify: make(chan struct{})}
}

func (b *byteSem) SetLimit(n int64) {
	b.mu.Lock()
	if b.limit != n {
		b.limit = n
		close(b.notify)
		b.notify = make(chan struct{})
	}
	b.mu.Unlock()
}

func (b *byteSem) Acquire(ctx context.Context, n int64, timeout time.Duration) bool {
	if n <= 0 {
		return true
	}
	b.mu.Lock()
	if b.limit <= 0 || b.used+n <= b.limit {
		b.used += n
		b.mu.Unlock()
		return true
	}
	if timeout <= 0 {
		b.mu.Unlock()
		return false
	}
	deadline := time.Now().Add(timeout)
	for {
		ch := b.notify
		b.mu.Unlock()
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
		b.mu.Lock()
		if b.limit <= 0 || b.used+n <= b.limit {
			b.used += n
			b.mu.Unlock()
			return true
		}
		if !time.Now().Before(deadline) {
			b.mu.Unlock()
			return false
		}
	}
}

func (b *byteSem) Release(n int64) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	if b.used >= n {
		b.used -= n
	} else {
		b.used = 0
	}
	close(b.notify)
	b.notify = make(chan struct{})
	b.mu.Unlock()
}
