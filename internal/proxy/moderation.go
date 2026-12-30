package proxy

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"safety-gateway/internal/config"
	"safety-gateway/internal/extract"
	"safety-gateway/internal/logx"
	"safety-gateway/internal/review"
	"safety-gateway/internal/textenc"
)

// ModerationPath is the standalone moderation API endpoint served by the
// optional moderation listener configured in the console settings.
const ModerationPath = "/v1/safety/review"

// ModerationHandler exposes the review pipeline without forwarding to an
// upstream. Callers decide when to ask for a verdict and what to do with it.
// API keys are read from the live store settings on every request so console
// changes apply without restarting the listener.
type ModerationHandler struct {
	h *Handler
}

// NewModerationHandler builds the standalone moderation handler. API keys are
// configured in the console settings; when the key list is empty the endpoint
// has no authentication (bind it to loopback or an internal network), and when
// non-empty callers must present one of the keys as Authorization: Bearer
// <key> or X-API-Key: <key>.
func NewModerationHandler(h *Handler) *ModerationHandler {
	return &ModerationHandler{h: h}
}

type moderationRequest struct {
	RequestID       string          `json:"request_id"`
	Text            string          `json:"text"`
	Path            string          `json:"path"`
	Body            json.RawMessage `json:"body"`
	Scopes          []string        `json:"scopes"`
	ImageReviewMode string          `json:"image_review_mode"`
}

func (m *ModerationHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	traceID := newTraceID()
	w.Header().Set(review.HeaderRequestID, traceID)
	w.Header().Set(review.HeaderContractVersion, review.ContractVersion)

	if r.URL.Path == "/healthz" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			m.writeError(w, http.StatusMethodNotAllowed, review.CodeMethodNotAllowed, traceID, "")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return
	}
	if r.URL.Path != ModerationPath {
		m.writeError(w, http.StatusNotFound, review.CodeNotFound, traceID, "")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		m.writeError(w, http.StatusMethodNotAllowed, review.CodeMethodNotAllowed, traceID, "")
		return
	}
	if !m.authorized(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		m.writeError(w, http.StatusUnauthorized, review.CodeInvalidAPIKey, traceID, "")
		return
	}

	set := m.h.store.Settings()
	ip := m.h.clientIP(r, set)
	logx.Debugf("moderation → %s ip=%s trace=%s", r.URL.Path, ip, traceID)

	if !set.Enabled {
		eval := evalResult{
			verdict: review.Verdict{Decision: review.DecisionAllow, RiskLevel: review.RiskNone, Source: "none"},
			kind:    "moderation", skip: true, reason: "gateway disabled",
		}
		m.respond(w, r, set, eval, traceID, "", ip, start)
		return
	}

	if !m.h.acquireInspect(r, set) {
		w.Header().Set(review.HeaderRetryAfter, "1")
		m.writeError(w, http.StatusServiceUnavailable, review.CodeReviewUnavailable, traceID, "")
		return
	}
	defer m.h.releaseInspect(r, set)

	body, err := readBody(r, set.InspectMaxBodyBytes)
	if err != nil {
		m.writeError(w, http.StatusBadRequest, review.CodeBadRequest, traceID, "")
		return
	}
	if body.oversize() {
		_ = r.Body.Close()
		m.writeError(w, http.StatusRequestEntityTooLarge, review.CodeRequestTooLarge, traceID, "")
		return
	}

	var in moderationRequest
	inspectBody := textenc.Decode(body.prefix, r.Header.Get("Content-Type"))
	if err := json.Unmarshal(inspectBody, &in); err != nil {
		m.writeError(w, http.StatusBadRequest, review.CodeBadRequest, traceID, "请求体不是有效的 JSON")
		return
	}
	clientID := strings.TrimSpace(in.RequestID)
	if clientID != "" && !validClientRequestID(clientID) {
		m.writeError(w, http.StatusBadRequest, review.CodeBadRequest, traceID, "request_id 格式无效")
		return
	}
	path := strings.TrimSpace(in.Path)
	if path == "" {
		path = "/v1/chat/completions"
	}
	if !validModerationPath(path) {
		m.writeError(w, http.StatusBadRequest, review.CodeBadRequest, traceID, "path 格式无效")
		return
	}
	scopes, err := m.moderationScopes(in.Scopes, set)
	if err != nil {
		m.writeError(w, http.StatusBadRequest, review.CodeBadRequest, traceID, err.Error())
		return
	}
	mode := strings.TrimSpace(in.ImageReviewMode)
	if mode == "" {
		mode = set.ImageReviewMode
	}
	switch mode {
	case "exclude", "mixed", "separate":
	default:
		m.writeError(w, http.StatusBadRequest, review.CodeBadRequest, traceID, "image_review_mode 必须是 exclude、mixed 或 separate")
		return
	}
	evalSet := set
	evalSet.ImageReviewMode = mode

	bodyRaw := bytes.TrimSpace(in.Body)
	hasBody := len(bodyRaw) > 0 && !bytes.Equal(bodyRaw, []byte("null"))
	hasText := strings.TrimSpace(in.Text) != ""
	if hasText && hasBody {
		m.writeError(w, http.StatusBadRequest, review.CodeBadRequest, traceID, "text 与 body 只能二选一")
		return
	}
	if !hasText && !hasBody {
		m.writeError(w, http.StatusBadRequest, review.CodeBadRequest, traceID, "text 或 body 必填")
		return
	}

	var eval evalResult
	if hasText {
		ext := textScopesResult(in.Text, evalSet.ExpandBase64, evalSet.ExtractMaxChars)
		eval = m.h.evaluateExtracted(r.Context(), path, scopes, ext, evalSet, traceID, nil)
	} else {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(bodyRaw, &obj); err != nil || obj == nil {
			m.writeError(w, http.StatusBadRequest, review.CodeBadRequest, traceID, "body 必须是 JSON 对象")
			return
		}
		ext := extract.ExtractScopesWithOptions(path, "application/json", bodyRaw, evalSet.ExpandBase64, scopes, extract.ScopeOptions{
			MaxFormFieldBytes:  evalSet.MultipartMaxFieldKB << 10,
			MaxExtractChars:    evalSet.ExtractMaxChars,
			ImageMaxCount:      evalSet.ImageMaxCount,
			ImageMaxBytes:      evalSet.ImageMaxBytes,
			ImageMaxTotalBytes: evalSet.ImageMaxTotalBytes,
		})
		eval = m.h.evaluateExtracted(r.Context(), path, scopes, ext, evalSet, traceID, bodyRaw)
	}

	extractKind := eval.kind
	eval.kind = "moderation"
	eval.extractKind = extractKind
	eval.targetPath = path
	m.respond(w, r, evalSet, eval, traceID, clientID, ip, start)
}

func (m *ModerationHandler) authorized(r *http.Request) bool {
	keys := m.h.store.ModerationAPIKeys()
	if len(keys) == 0 {
		return true
	}
	token := bearerToken(r.Header.Get("Authorization"))
	if token == "" {
		token = strings.TrimSpace(r.Header.Get("X-API-Key"))
	}
	if token == "" {
		return false
	}
	sum := sha256.Sum256([]byte(token))
	ok := 0
	for _, key := range keys {
		want := sha256.Sum256([]byte(key))
		ok |= subtle.ConstantTimeCompare(sum[:], want[:])
	}
	return ok == 1
}

func bearerToken(header string) string {
	header = strings.TrimSpace(header)
	if len(header) < 7 || !strings.EqualFold(header[:7], "bearer ") {
		return ""
	}
	return strings.TrimSpace(header[7:])
}

func validClientRequestID(id string) bool {
	if len(id) > 128 {
		return false
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == ':' || r == '-' {
			continue
		}
		return false
	}
	return id != ""
}

func validModerationPath(path string) bool {
	if len(path) > 512 || !strings.HasPrefix(path, "/") {
		return false
	}
	for _, r := range path {
		if r == unicode.ReplacementChar || unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func (m *ModerationHandler) moderationScopes(in []string, set config.Settings) ([]review.Scope, error) {
	if len(in) == 0 {
		return parseScopes(set.ReviewScopes), nil
	}
	out := make([]review.Scope, 0, len(in))
	seen := make(map[review.Scope]bool, len(in))
	for _, raw := range in {
		sc := review.Scope(strings.TrimSpace(raw))
		if !review.ValidScope(sc) {
			return nil, fmt.Errorf("无效的 scope %q", raw)
		}
		if !seen[sc] {
			out = append(out, sc)
			seen[sc] = true
		}
	}
	if len(out) == 0 {
		return parseScopes(set.ReviewScopes), nil
	}
	return out, nil
}

// textScopesResult turns a plain-text submission into the same ScopesResult
// shape produced by request extraction. All scopes carry the text so every
// local rule finds it regardless of its configured scopes, while AssembleText
// only sends the caller-selected scopes to the LLM review.
func textScopesResult(text string, expandBase64 bool, maxChars int) extract.ScopesResult {
	if maxChars <= 0 {
		maxChars = extract.MaxExtractChars
	}
	t := extract.Clamp(text, maxChars)
	raw := t
	if expandBase64 {
		raw = extract.ExpandBase64(raw)
	}
	llm := extract.StripInjected(t)
	if expandBase64 {
		llm = extract.ExpandBase64(llm)
	}
	res := extract.ScopesResult{
		Texts: map[review.Scope]string{},
		Raw:   map[review.Scope]string{},
		Kind:  "text",
	}
	anyRaw := strings.TrimSpace(raw) != ""
	anyText := strings.TrimSpace(llm) != ""
	for _, sc := range []review.Scope{
		review.ScopeLatestTurn,
		review.ScopeCurrentUser,
		review.ScopeSystem,
		review.ScopeUserHistory,
		review.ScopeToolResults,
	} {
		res.Texts[sc] = llm
		res.Raw[sc] = raw
	}
	res.Checkable = anyText
	res.Stripped = anyRaw && !anyText
	return res
}

func (m *ModerationHandler) writeError(w http.ResponseWriter, status int, code, traceID, message string) {
	spec := review.SpecFor(code)
	spec.Status = status
	if message != "" {
		spec.Message = message
	}
	review.SetSafetyHeaders(w.Header(), traceID, spec.Decision, spec.RiskLevel, review.GatewayHeaderFor(code), nil)
	review.WriteError(w, spec, traceID, nil)
}

func (m *ModerationHandler) respond(w http.ResponseWriter, r *http.Request, set config.Settings, eval evalResult, traceID, clientID, ip string, start time.Time) {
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
	m.h.audit.Add(entry)
	logx.Debugf("  moderation decision=%s source=%s risk=%s model=%q reason=%q",
		decisionWord, entry.Source, entry.RiskLevel, modelName, entry.Reason)

	decision := eval.verdict.Decision
	risk := eval.verdict.RiskLevel
	if eval.skip {
		decision = review.DecisionAllow
		risk = review.RiskNone
	}
	resp := review.ModerationResponse{
		RequestID:       traceID,
		ClientRequestID: clientID,
		Decision:        decision,
		RiskLevel:       risk,
		Categories:      []string{},
		LatencyMS:       inspectMS,
	}
	gateway := "allow"
	switch decision {
	case review.DecisionBlock:
		gateway = "blocked"
		resp.Blocked = true
		code := eval.verdict.ErrorCode
		if code == "" {
			if risk == review.RiskSuspicious {
				code = review.CodeContentSuspicious
			} else {
				code = review.CodeContentBlocked
			}
		}
		resp.Code = code
		resp.Message = set.BlockMessage
	case review.DecisionError:
		gateway = "error"
		code := eval.verdict.ErrorCode
		if code == "" {
			code = review.CodeReviewUnavailable
		}
		spec := review.SpecFor(code)
		resp.Code = code
		resp.Retryable = spec.Retryable
		resp.Message = spec.Message
		if code == review.CodeReviewUnavailable {
			if ra := m.h.reviewRetryAfter(set, eval.verdict); ra != "" {
				if n, err := strconv.Atoi(ra); err == nil {
					resp.RetryAfter = n
				}
				w.Header().Set(review.HeaderRetryAfter, ra)
			}
		}
	}
	if len(eval.verdict.Categories) > 0 {
		cats := eval.verdict.Categories
		if len(cats) > 16 {
			cats = cats[:16]
		}
		resp.Categories = cats
	}
	if eval.verdict.Score != nil {
		score := *eval.verdict.Score
		resp.Score = &score
	}
	review.SetSafetyHeaders(w.Header(), traceID, decision, risk, gateway, eval.verdict.Score)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}
