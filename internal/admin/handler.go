// Package admin serves the configuration API and the embedded web UI.
// Everything under /api/ requires a bearer token obtained from POST /api/login,
// except the login/setup/version endpoints.
package admin

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"safety-gateway/internal/config"
	"safety-gateway/internal/extract"
	"safety-gateway/internal/localrules"
	"safety-gateway/internal/logx"
	"safety-gateway/internal/review"
	"safety-gateway/internal/textenc"
)

// Info is the console's self-description, served by GET /api/version.
type Info struct {
	Version string
	Commit  string
	BuiltAt string
	Go      string

	ProxyAddr      string
	AdminAddr      string
	ModerationAddr string
}

// BanSnapshot is the read-only view of the live temporary-ban state.
type BanSnapshot interface {
	Snapshot(now time.Time) map[string]time.Time
}

// Handler is the admin HTTP handler (API + static UI).
type Handler struct {
	store            *config.Store
	sess             *sessions
	exportTokens     *exportTokens
	limiter          *loginLimiter
	ui               http.Handler
	mux              *http.ServeMux
	info             *Info
	bans             BanSnapshot
	geo              config.GeoResolver
	reviewer         *review.Service
	auditStats       func() (dropped int64, queueLen, queueCap int)
	moderationStatus func() (addr, errMsg string)
	csp              string
}

// SetAuditStats wires the async audit queue snapshot provider.
func (h *Handler) SetAuditStats(fn func() (dropped int64, queueLen, queueCap int)) {
	h.auditStats = fn
}

// SetModerationStatus wires the live moderation listener status provider.
// It is called by the server so /api/version reflects hot listener changes.
func (h *Handler) SetModerationStatus(fn func() (addr, errMsg string)) {
	h.moderationStatus = fn
}

// New builds the admin handler. reviewer may be nil in tests; channel health
// and test endpoints then report unavailable.
func New(store *config.Store, webFS fs.FS, info *Info, bans BanSnapshot, geo config.GeoResolver, reviewer *review.Service) *Handler {
	h := &Handler{
		store:        store,
		sess:         newSessions(sessionTTL),
		exportTokens: newExportTokens(),
		limiter:      newLoginLimiter(),
		ui:           spaFileServer(webFS),
		info:         info,
		bans:         bans,
		geo:          geo,
		reviewer:     reviewer,
		csp:          cspFor(webFS),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", h.login)
	mux.HandleFunc("/api/logout", h.auth(h.logout))
	mux.HandleFunc("/api/state", h.auth(h.getState))
	mux.HandleFunc("/api/settings", h.auth(h.settings))
	mux.HandleFunc("/api/review-channels", h.auth(h.reviewChannels))
	mux.HandleFunc("/api/review-channels/", h.auth(h.reviewChannelItem))
	mux.HandleFunc("/api/review-providers", h.auth(h.reviewProviders))
	mux.HandleFunc("/api/local-rules", h.auth(h.localRules))
	mux.HandleFunc("/api/local-rules/templates", h.auth(h.localRulesTemplates))
	mux.HandleFunc("/api/local-rules/preview", h.auth(h.localRulesPreview))
	mux.HandleFunc("/api/local-rules/import", h.auth(h.localRulesImport))
	mux.HandleFunc("/api/local-rules/export", h.auth(h.localRulesExport))
	mux.HandleFunc("/api/local-rules/batch-create", h.auth(h.localRulesBatchCreate))
	mux.HandleFunc("/api/local-rules/batch-update", h.auth(h.localRulesBatchUpdate))
	mux.HandleFunc("/api/local-rules/batch-delete", h.auth(h.localRulesBatchDelete))
	mux.HandleFunc("/api/local-rules/", h.auth(h.localRuleItem))
	mux.HandleFunc("/api/ip-rules", h.auth(h.ipRules))
	mux.HandleFunc("/api/ip-rules/", h.auth(h.ipRuleItem))
	mux.HandleFunc("/api/logs", h.auth(h.logs))
	mux.HandleFunc("/api/logs/models", h.auth(h.logModels))
	mux.HandleFunc("/api/logs/facets", h.auth(h.logFacets))
	mux.HandleFunc("/api/logs/export-token", h.auth(h.logsExportToken))
	mux.HandleFunc("/api/logs/export", h.authExport(h.logsExport))
	mux.HandleFunc("/api/stats", h.auth(h.stats))
	mux.HandleFunc("/api/stats/latency", h.auth(h.latency))
	mux.HandleFunc("/api/stats/ip", h.auth(h.ipStats))
	mux.HandleFunc("/api/setup-status", h.setupStatus)
	mux.HandleFunc("/api/setup", h.setup)
	mux.HandleFunc("/api/version", h.version)
	mux.Handle("/", h.ui)
	h.mux = mux
	return h
}

var inlineScriptRe = regexp.MustCompile(`(?is)<script([^>]*)>([\s\S]*?)</script>`)

// cspFor builds the admin CSP. Inline scripts in the SPA shell (the first-paint
// theme/locale bootstrap) are allowed by exact SHA-256 hash rather than
// "unsafe-inline".
func cspFor(webFS fs.FS) string {
	scriptSrc := "'self'"
	if webFS != nil {
		if body, err := fs.ReadFile(webFS, "index.html"); err == nil {
			for _, m := range inlineScriptRe.FindAllSubmatch(body, -1) {
				if strings.Contains(strings.ToLower(string(m[1])), "src=") {
					continue
				}
				sum := sha256.Sum256(m[2])
				scriptSrc += " 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
			}
		}
	}
	return "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src " + scriptSrc + "; connect-src 'self'"
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", h.csp)
	if strings.HasPrefix(r.URL.Path, "/api/") {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	}
	h.mux.ServeHTTP(w, r)
}

// --- middleware ---

func (h *Handler) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.sess.valid(bearer(r)) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func (h *Handler) authExport(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.sess.valid(bearer(r)) {
			next(w, r)
			return
		}
		if h.exportTokens.consume(r.URL.Query().Get("token"), time.Now()) {
			next(w, r)
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
	}
}

// --- version (public) ---

func (h *Handler) version(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
		return
	}
	info := Info{Version: "dev", Go: runtime.Version()}
	if h.info != nil {
		info = *h.info
	}
	moderationAddr, moderationErr := info.ModerationAddr, ""
	if h.moderationStatus != nil {
		moderationAddr, moderationErr = h.moderationStatus()
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"version":          info.Version,
		"commit":           info.Commit,
		"built_at":         info.BuiltAt,
		"go":               info.Go,
		"proxy_addr":       info.ProxyAddr,
		"admin_addr":       info.AdminAddr,
		"moderation_addr":  moderationAddr,
		"moderation_error": moderationErr,
	})
}

// --- setup / login ---

func (h *Handler) setupStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{
		"needs_setup":          h.store.AdminHash() == "",
		"setup_token_required": os.Getenv("SAFETY_SETUP_TOKEN") != "",
	})
}

func (h *Handler) setup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
		return
	}
	ip := remoteHost(r)
	now := time.Now()
	if ok, wait := h.limiter.allow(ip, now); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeJSON(w, http.StatusTooManyRequests, errBody("too many attempts"))
		return
	}
	var in struct {
		Password   string `json:"password"`
		SetupToken string `json:"setup_token"`
	}
	if !decodeJSON(w, r, &in) {
		h.limiter.fail(ip, now)
		return
	}
	if want := os.Getenv("SAFETY_SETUP_TOKEN"); want != "" {
		if in.SetupToken != want && r.Header.Get("X-Setup-Token") != want {
			h.limiter.fail(ip, now)
			writeJSON(w, http.StatusForbidden, errBody("invalid setup token"))
			return
		}
	}
	if len(in.Password) < 8 {
		h.limiter.fail(ip, now)
		writeJSON(w, http.StatusBadRequest, errBody("password must be at least 8 characters"))
		return
	}
	hash, err := hashPassword(in.Password)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody("hash failed"))
		return
	}
	ok, err := h.store.SetAdminHashIfEmpty(hash)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody("save failed"))
		return
	}
	if !ok {
		writeJSON(w, http.StatusConflict, errBody("already initialized"))
		return
	}
	h.limiter.success(ip)
	writeJSON(w, http.StatusOK, map[string]string{"token": h.sess.create()})
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
		return
	}
	ip := remoteHost(r)
	now := time.Now()
	if ok, wait := h.limiter.allow(ip, now); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeJSON(w, http.StatusTooManyRequests, errBody("too many attempts"))
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &in) {
		h.limiter.fail(ip, now)
		return
	}
	hash := h.store.AdminHash()
	if hash == "" {
		writeJSON(w, http.StatusConflict, errBody("not initialized"))
		return
	}
	if !checkPassword(hash, in.Password) {
		h.limiter.fail(ip, now)
		writeJSON(w, http.StatusUnauthorized, errBody("invalid password"))
		return
	}
	h.limiter.success(ip)
	writeJSON(w, http.StatusOK, map[string]string{"token": h.sess.create()})
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	h.sess.revoke(bearer(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- state ---

type channelView struct {
	config.ReviewChannel
	Health *review.ChannelHealth `json:"health,omitempty"`
}

func (h *Handler) channelViews() []channelView {
	chs := h.store.ReviewChannels()
	health := map[string]review.ChannelHealth{}
	if h.reviewer != nil {
		for _, hh := range h.reviewer.Health() {
			health[hh.ChannelID] = hh
		}
	}
	out := make([]channelView, 0, len(chs))
	for _, ch := range chs {
		v := channelView{ReviewChannel: ch.Masked()}
		if hh, ok := health[ch.ID]; ok {
			copy := hh
			v.Health = &copy
		}
		out = append(out, v)
	}
	return out
}

func (h *Handler) getState(w http.ResponseWriter, r *http.Request) {
	st, _ := h.store.StatsSince(time.Now().Add(-24 * time.Hour))
	health := []review.ChannelHealth{}
	if h.reviewer != nil {
		health = h.reviewer.Health()
	}
	var dropped int64
	var queueLen, queueCap int
	if h.auditStats != nil {
		dropped, queueLen, queueCap = h.auditStats()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"settings":          h.settingsView(h.store.Settings()),
		"channels":          h.channelViews(),
		"local_rules_count": len(h.store.LocalRules()),
		"stats24h":          st,
		"review_health":     health,
		"audit": map[string]interface{}{
			"dropped":   dropped,
			"queue_len": queueLen,
			"queue_cap": queueCap,
		},
	})
}

// --- settings ---

type settingsView struct {
	config.Settings
	ModerationAPIKeysMasked    []string `json:"moderation_api_keys_masked"`
	ModerationAPIKeyConfigured bool     `json:"moderation_api_key_configured"`
}

func (h *Handler) settingsView(set config.Settings) settingsView {
	keys := h.store.ModerationAPIKeys()
	masked := make([]string, 0, len(keys))
	for _, k := range keys {
		masked = append(masked, config.MaskSecret(k))
	}
	return settingsView{
		Settings:                   set,
		ModerationAPIKeysMasked:    masked,
		ModerationAPIKeyConfigured: len(keys) > 0,
	}
}

func (h *Handler) settings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, h.settingsView(h.store.Settings()))
	case http.MethodPut, http.MethodPost:
		var patch map[string]json.RawMessage
		if !decodeJSON(w, r, &patch) {
			return
		}
		next, err := h.store.PatchSettings(patch)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
			return
		}
		writeJSON(w, http.StatusOK, h.settingsView(next))
	default:
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
	}
}

// --- review channels ---

func (h *Handler) reviewProviders(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"items": review.ProviderNames()})
}

func (h *Handler) reviewChannels(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]interface{}{"items": h.channelViews()})
	case http.MethodPost:
		ch, ok := decodeChannelInput(w, r)
		if !ok {
			return
		}
		if err := review.ValidateChannelWithMaxKeys(ch, h.store.Settings().ReviewChannelMaxAPIKeys); err != nil {
			writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
			return
		}
		saved, err := h.store.UpsertReviewChannel(ch)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
			return
		}
		writeJSON(w, http.StatusOK, h.channelView(saved))
	default:
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
	}
}

func (h *Handler) channelView(ch config.ReviewChannel) channelView {
	v := channelView{ReviewChannel: ch.Masked()}
	if h.reviewer != nil {
		if hh, ok := h.reviewer.ChannelHealthFor(ch.ID); ok {
			v.Health = &hh
		}
	}
	return v
}

func (h *Handler) reviewChannelItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/review-channels/")
	parts := strings.Split(rest, "/")
	id := parts[0]
	if id == "" {
		writeJSON(w, http.StatusBadRequest, errBody("invalid id"))
		return
	}
	if len(parts) == 2 && parts[1] == "test" {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
			return
		}
		ch, ok := h.store.GetReviewChannel(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, errBody("channel not found"))
			return
		}
		if h.reviewer == nil {
			writeJSON(w, http.StatusServiceUnavailable, errBody("review service unavailable"))
			return
		}
		res, err := h.reviewer.TestChannel(r.Context(), ch)
		resp := map[string]interface{}{
			"ok":         err == nil,
			"status":     200,
			"risk_level": string(res.RiskLevel),
			"latency_ms": res.LatencyMS,
			"error_code": "",
			"message":    "ok",
		}
		if err != nil {
			resp["ok"] = false
			resp["status"] = review.ErrorHTTPStatus(err)
			resp["error_code"] = review.ErrorCode(err)
			if pe, ok := review.AsProviderError(err); ok {
				resp["message"] = pe.Error()
			} else {
				resp["message"] = "channel test failed"
			}
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	if len(parts) != 1 {
		writeJSON(w, http.StatusNotFound, errBody("not found"))
		return
	}
	switch r.Method {
	case http.MethodGet:
		ch, ok := h.store.GetReviewChannel(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, errBody("channel not found"))
			return
		}
		writeJSON(w, http.StatusOK, h.channelView(ch))
	case http.MethodPut:
		ch, ok := decodeChannelInput(w, r)
		if !ok {
			return
		}
		ch.ID = id
		if err := review.ValidateChannelWithMaxKeys(ch, h.store.Settings().ReviewChannelMaxAPIKeys); err != nil {
			writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
			return
		}
		saved, err := h.store.UpsertReviewChannel(ch)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
			return
		}
		writeJSON(w, http.StatusOK, h.channelView(saved))
	case http.MethodDelete:
		if err := h.store.DeleteReviewChannel(id); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, errBody("channel not found"))
				return
			}
			writeJSON(w, http.StatusInternalServerError, errBody(err.Error()))
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
	}
}

func decodeChannelInput(w http.ResponseWriter, r *http.Request) (config.ReviewChannel, bool) {
	var raw map[string]json.RawMessage
	if !decodeJSON(w, r, &raw) {
		return config.ReviewChannel{}, false
	}
	b, _ := json.Marshal(raw)
	var ch config.ReviewChannel
	if err := json.Unmarshal(b, &ch); err != nil {
		writeJSON(w, http.StatusBadRequest, errBody("bad request"))
		return config.ReviewChannel{}, false
	}
	if _, ok := raw["enabled"]; !ok {
		ch.Enabled = true
	}
	review.NormalizeChannel(&ch)
	return ch, true
}

// --- local rules ---

func (h *Handler) localRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]interface{}{"items": h.store.LocalRules()})
	case http.MethodPost:
		in, ok := decodeLocalRuleInput(w, r)
		if !ok {
			return
		}
		if err := h.validateLocalRule(in); err != nil {
			writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
			return
		}
		saved, err := h.store.UpsertLocalRule(in)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
			return
		}
		writeJSON(w, http.StatusOK, saved)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
	}
}

func (h *Handler) localRuleItem(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/local-rules/")
	if id == "" || strings.Contains(id, "/") {
		writeJSON(w, http.StatusNotFound, errBody("not found"))
		return
	}
	switch r.Method {
	case http.MethodPut:
		in, ok := decodeLocalRuleInput(w, r)
		if !ok {
			return
		}
		in.ID = id
		if err := h.validateLocalRule(in); err != nil {
			writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
			return
		}
		saved, err := h.store.UpsertLocalRule(in)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
			return
		}
		writeJSON(w, http.StatusOK, saved)
	case http.MethodDelete:
		if err := h.store.DeleteLocalRule(id); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, errBody("rule not found"))
				return
			}
			writeJSON(w, http.StatusInternalServerError, errBody(err.Error()))
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
	}
}

func (h *Handler) validateLocalRule(rule config.LocalRule) error {
	return localrules.ValidateRuleWithLimits(rule, h.store.Settings().LocalRuleLimits())
}

func decodeLocalRuleInput(w http.ResponseWriter, r *http.Request) (config.LocalRule, bool) {
	var raw json.RawMessage
	if !decodeJSON(w, r, &raw) {
		return config.LocalRule{}, false
	}
	rule, err := decodeLocalRuleRaw(raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errBody("bad request"))
		return config.LocalRule{}, false
	}
	return rule, true
}

func decodeLocalRuleRaw(raw json.RawMessage) (config.LocalRule, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return config.LocalRule{}, err
	}
	b, _ := json.Marshal(fields)
	var rule config.LocalRule
	if err := json.Unmarshal(b, &rule); err != nil {
		return config.LocalRule{}, err
	}
	if _, ok := fields["enabled"]; !ok {
		rule.Enabled = true
	}
	if _, ok := fields["ignore_quoted"]; !ok {
		rule.IgnoreQuoted = true
	}
	if _, ok := fields["ignore_negated"]; !ok {
		rule.IgnoreNegated = true
	}
	if _, ok := fields["ignore_discussion"]; !ok {
		rule.IgnoreDiscussion = true
	}
	return rule, nil
}

func (h *Handler) localRulesTemplates(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"items": localrules.Templates()})
}

func (h *Handler) localRulesPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
		return
	}
	var in struct {
		Text   string   `json:"text"`
		Body   string   `json:"body"`
		Path   string   `json:"path"`
		Scopes []string `json:"scopes"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.Text) == "" && strings.TrimSpace(in.Body) == "" {
		writeJSON(w, http.StatusBadRequest, errBody("text or body is required"))
		return
	}
	set := h.store.Settings()
	scopes := make([]review.Scope, 0, len(in.Scopes))
	for _, s := range in.Scopes {
		sc := review.Scope(s)
		if review.ValidScope(sc) {
			scopes = append(scopes, sc)
		}
	}
	if len(scopes) == 0 {
		scopes = []review.Scope{review.ScopeLatestTurn}
	}
	path := in.Path
	if path == "" {
		path = "/v1/chat/completions"
	}
	texts := map[review.Scope]string{}
	if strings.TrimSpace(in.Text) != "" {
		for _, sc := range scopes {
			texts[sc] = in.Text
		}
	} else {
		ext := extract.ExtractScopesWithOptions(path, "application/json", []byte(in.Body), set.ExpandBase64, scopes, extract.ScopeOptions{
			MaxFormFieldBytes:  set.MultipartMaxFieldKB << 10,
			MaxExtractChars:    set.ExtractMaxChars,
			ImageMaxCount:      set.ImageMaxCount,
			ImageMaxBytes:      set.ImageMaxBytes,
			ImageMaxTotalBytes: set.ImageMaxTotalBytes,
		})
		for _, sc := range scopes {
			if t := ext.Raw[sc]; t != "" {
				texts[sc] = t
			}
		}
	}
	rules, key := h.store.LocalRulesSnapshot()
	engine := localrules.NewEngineWithKey(key, rules)
	hits := engine.EvaluateWithOptions(texts, path, localrules.EvalOptions{
		MaxScanChars:    set.LocalRulesMaxScanChars,
		MaxHits:         set.LocalRulesMaxHits,
		MaxContextChars: set.LocalRulesMaxContextChars,
		MaxEvents:       set.LocalRulesMaxEvents,
	})
	verdict := review.Aggregate(hits, review.ModelResult{}, review.PolicyOptions{
		SuspiciousAction: set.SuspiciousAction,
		FailOpen:         set.FailOpen,
		ImageFailPolicy:  set.ImageFailPolicy,
		ExposeDetails:    set.ExposeReviewDetails,
	})
	blocked := verdict.Decision == review.DecisionBlock
	risk := verdict.RiskLevel
	truncated := len(hits) >= set.LocalRulesMaxHits
	if hits == nil {
		hits = []review.LocalRuleHit{}
	}
	note := ""
	if len(hits) == 0 {
		note = "no rule matched"
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"hits": hits, "blocked": blocked, "decision": string(verdict.Decision),
		"risk_level": string(risk), "truncated": truncated, "note": note,
	})
}

func (h *Handler) localRulesImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
		return
	}
	var raw json.RawMessage
	if !decodeJSON(w, r, &raw) {
		return
	}
	var rawRules []json.RawMessage
	if err := json.Unmarshal(raw, &rawRules); err != nil {
		var wrap struct {
			Rules []json.RawMessage `json:"rules"`
			Items []json.RawMessage `json:"items"`
		}
		if err2 := json.Unmarshal(raw, &wrap); err2 != nil || (wrap.Rules == nil && wrap.Items == nil) {
			writeJSON(w, http.StatusBadRequest, errBody("expected an array of rules or {rules: [...]}"))
			return
		}
		rawRules = wrap.Rules
		if rawRules == nil {
			rawRules = wrap.Items
		}
	}
	rules := make([]config.LocalRule, 0, len(rawRules))
	for _, rawRule := range rawRules {
		rule, err := decodeLocalRuleRaw(rawRule)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errBody("bad rule: "+err.Error()))
			return
		}
		if err := h.validateLocalRule(rule); err != nil {
			writeJSON(w, http.StatusBadRequest, errBody("rule "+rule.ID+": "+err.Error()))
			return
		}
		rules = append(rules, rule)
	}
	saved, err := h.store.ImportLocalRules(rules)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"items": saved})
}

func decodeRuleList(raw json.RawMessage) ([]json.RawMessage, error) {
	var rawRules []json.RawMessage
	if err := json.Unmarshal(raw, &rawRules); err == nil {
		return rawRules, nil
	}
	var wrap struct {
		Rules []json.RawMessage `json:"rules"`
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil || (wrap.Rules == nil && wrap.Items == nil) {
		return nil, errors.New("expected an array of rules or {rules: [...]}")
	}
	if wrap.Rules != nil {
		return wrap.Rules, nil
	}
	return wrap.Items, nil
}

func uniqueRuleIDs(ids []string, max int) ([]string, error) {
	out := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			return nil, errors.New("ids must not contain empty values")
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil, errors.New("ids is required")
	}
	if max <= 0 {
		max = config.DefaultLocalRulesBatchMax
	}
	if len(out) > max {
		return nil, fmt.Errorf("at most %d ids are allowed per batch", max)
	}
	return out, nil
}

func (h *Handler) localRulesBatchCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
		return
	}
	var raw json.RawMessage
	if !decodeJSON(w, r, &raw) {
		return
	}
	rawRules, err := decodeRuleList(raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
		return
	}
	if len(rawRules) == 0 {
		writeJSON(w, http.StatusBadRequest, errBody("rules is required"))
		return
	}
	batchMax := h.store.Settings().LocalRulesBatchMax
	if len(rawRules) > batchMax {
		writeJSON(w, http.StatusBadRequest, errBody(fmt.Sprintf("at most %d rules are allowed per batch", batchMax)))
		return
	}
	existing := map[string]bool{}
	for _, rule := range h.store.LocalRules() {
		existing[rule.ID] = true
	}
	seen := map[string]bool{}
	rules := make([]config.LocalRule, 0, len(rawRules))
	for _, rawRule := range rawRules {
		rule, err := decodeLocalRuleRaw(rawRule)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errBody("bad rule: "+err.Error()))
			return
		}
		if err := h.validateLocalRule(rule); err != nil {
			writeJSON(w, http.StatusBadRequest, errBody("rule "+rule.ID+": "+err.Error()))
			return
		}
		if seen[rule.ID] {
			writeJSON(w, http.StatusBadRequest, errBody("duplicate rule id in batch: "+rule.ID))
			return
		}
		if existing[rule.ID] {
			writeJSON(w, http.StatusConflict, errBody("rule "+rule.ID+" already exists"))
			return
		}
		seen[rule.ID] = true
		rules = append(rules, rule)
	}
	saved, err := h.store.BatchUpsertLocalRules(rules)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"items": saved})
}

var localRulePatchFields = map[string]bool{
	"name": true, "category": true, "severity": true, "enabled": true, "risk_level": true,
	"match_type": true, "scopes": true, "keyword_groups": true, "patterns": true,
	"exclusions": true, "routes": true, "ignore_quoted": true, "ignore_negated": true,
	"ignore_discussion": true, "window_chars": true, "min_chars": true, "min_matches": true,
	"sort_order": true,
}

func (h *Handler) localRulesBatchUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
		return
	}
	var in struct {
		IDs   []string                   `json:"ids"`
		Patch map[string]json.RawMessage `json:"patch"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	ids, err := uniqueRuleIDs(in.IDs, h.store.Settings().LocalRulesBatchMax)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
		return
	}
	if len(in.Patch) == 0 {
		writeJSON(w, http.StatusBadRequest, errBody("patch is required"))
		return
	}
	for key := range in.Patch {
		if key == "id" {
			writeJSON(w, http.StatusBadRequest, errBody("id cannot be changed in batch update"))
			return
		}
		if !localRulePatchFields[key] {
			writeJSON(w, http.StatusBadRequest, errBody("unknown patch field: "+key))
			return
		}
	}
	rules := make([]config.LocalRule, 0, len(ids))
	for _, id := range ids {
		existing, ok := h.store.GetLocalRule(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, errBody("rule not found: "+id))
			return
		}
		raw, err := json.Marshal(existing)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, errBody("encode rule failed"))
			return
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			writeJSON(w, http.StatusInternalServerError, errBody("decode rule failed"))
			return
		}
		for key, value := range in.Patch {
			fields[key] = value
		}
		merged, err := json.Marshal(fields)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errBody("invalid patch"))
			return
		}
		rule, err := decodeLocalRuleRaw(merged)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errBody("rule "+id+": "+err.Error()))
			return
		}
		rule.ID = id
		if err := h.validateLocalRule(rule); err != nil {
			writeJSON(w, http.StatusBadRequest, errBody("rule "+id+": "+err.Error()))
			return
		}
		rules = append(rules, rule)
	}
	saved, err := h.store.BatchUpsertLocalRules(rules)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"items": saved})
}

func (h *Handler) localRulesBatchDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
		return
	}
	var in struct {
		IDs []string `json:"ids"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	ids, err := uniqueRuleIDs(in.IDs, h.store.Settings().LocalRulesBatchMax)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
		return
	}
	deleted, missing, err := h.store.BatchDeleteLocalRules(ids)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(err.Error()))
		return
	}
	if missing == nil {
		missing = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"deleted": deleted, "missing": missing})
}

func (h *Handler) localRulesExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"items": h.store.LocalRules()})
}

// --- ip rules ---

func (h *Handler) ipRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rules, err := h.store.ListIPRules()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, errBody(err.Error()))
			return
		}
		if rules == nil {
			rules = []config.IPRule{}
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"items": rules})
	case http.MethodPost:
		var in struct {
			Pattern     string `json:"pattern"`
			Kind        string `json:"kind"`
			Reason      string `json:"reason"`
			Permanent   bool   `json:"permanent"`
			DurationSec int    `json:"duration_sec"`
		}
		if !decodeJSON(w, r, &in) {
			return
		}
		if len([]rune(in.Reason)) > 500 {
			writeJSON(w, http.StatusBadRequest, errBody("reason must be at most 500 characters"))
			return
		}
		var expiresAt *time.Time
		if in.Kind == config.IPRuleBlock && !in.Permanent {
			if in.DurationSec <= 0 {
				writeJSON(w, http.StatusBadRequest, errBody("duration_sec must be positive for a temporary ban"))
				return
			}
			t := time.Now().Add(time.Duration(in.DurationSec) * time.Second)
			expiresAt = &t
		}
		rule, err := h.store.AddIPRule(strings.TrimSpace(in.Pattern), strings.TrimSpace(in.Kind), strings.TrimSpace(in.Reason), expiresAt)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
			return
		}
		exp := "permanent"
		if rule.ExpiresAt != nil {
			exp = rule.ExpiresAt.Format(time.RFC3339)
		}
		logx.Infof("ip-rule created: kind=%s pattern=%s expires=%s reason=%q", rule.Kind, rule.Pattern, exp, rule.Reason)
		writeJSON(w, http.StatusOK, rule)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
	}
}

func (h *Handler) ipRuleItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
		return
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/api/ip-rules/"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errBody("invalid id"))
		return
	}
	if err := h.store.DeleteIPRule(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(err.Error()))
		return
	}
	logx.Infof("ip-rule deleted: id=%d", id)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- logs & stats ---

func logFilterFrom(r *http.Request) config.LogFilter {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	since, _ := strconv.ParseInt(q.Get("since"), 10, 64)
	return config.LogFilter{
		Limit:     limit,
		Offset:    offset,
		Decision:  q.Get("decision"),
		Source:    strings.TrimSpace(textenc.Clean(q.Get("source"))),
		ChannelID: strings.TrimSpace(textenc.Clean(q.Get("channel_id"))),
		RuleID:    strings.TrimSpace(textenc.Clean(q.Get("rule_id"))),
		RiskLevel: strings.TrimSpace(textenc.Clean(q.Get("risk_level"))),
		Category:  strings.TrimSpace(textenc.Clean(q.Get("category"))),
		Model:     strings.TrimSpace(textenc.Clean(q.Get("model"))),
		Path:      strings.TrimSpace(textenc.Clean(q.Get("path"))),
		IP:        strings.TrimSpace(textenc.Clean(q.Get("ip"))),
		Query:     strings.TrimSpace(textenc.Clean(q.Get("q"))),
		Since:     since,
	}
}

func (h *Handler) logs(w http.ResponseWriter, r *http.Request) {
	entries, total, err := h.store.QueryLogs(logFilterFrom(r))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"items": entries, "total": total})
}

func (h *Handler) logFacets(w http.ResponseWriter, r *http.Request) {
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	facets, err := h.store.LogFacets(since)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, facets)
}

func (h *Handler) logsExportToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errBody("method not allowed"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": h.exportTokens.create()})
}

const exportMaxRows = 200000

func (h *Handler) logsExport(w http.ResponseWriter, r *http.Request) {
	f := logFilterFrom(r)
	if f.Since == 0 {
		f.Since = time.Now().Add(-24 * time.Hour).UnixMilli()
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition",
		`attachment; filename="safety-audit-`+time.Now().Format("20060102-150405")+`.csv"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	bw := bufio.NewWriterSize(w, 32*1024)
	_, _ = bw.WriteString("\xef\xbb\xbf")
	cw := csv.NewWriter(bw)
	cw.UseCRLF = true

	header := []string{"时间", "请求ID", "方法", "路径", "类型", "判定", "来源", "渠道ID", "渠道名称",
		"规则ID", "规则名称", "风险等级", "分类", "分数", "模型", "检定耗时(ms)", "转发耗时(ms)",
		"总耗时(ms)", "来源IP", "原因", "内容摘要", "详情"}
	_ = cw.Write(header)

	n := 0
	truncated := false
	err := h.store.StreamLogs(f, func(e config.LogEntry) error {
		if n >= exportMaxRows {
			truncated = true
			return errStopExport
		}
		_ = cw.Write([]string{
			e.TS.Format("2006-01-02 15:04:05.000"),
			csvCell(e.TraceID), csvCell(e.Method), csvCell(e.Path), csvCell(e.Kind), csvCell(e.Decision),
			csvCell(e.Source), csvCell(e.ChannelID), csvCell(e.ChannelName), csvCell(e.RuleID),
			csvCell(e.RuleName), csvCell(e.RiskLevel), csvCell(e.Categories), scoreCell(e.Score),
			csvCell(e.Model), msCell(e.InspectMS), msCell(e.UpstreamMS), strconv.FormatInt(e.LatencyMS, 10),
			csvCell(e.IP), csvCell(e.Reason), csvCell(e.Snippet), csvCell(e.Detail),
		})
		n++
		return nil
	})
	if err != nil && err != errStopExport {
		logx.Debugf("audit export failed after %d rows: %v", n, err)
		_ = cw.Write([]string{"# export failed", err.Error()})
	} else if truncated {
		_ = cw.Write([]string{"# truncated",
			"导出达到上限 " + strconv.Itoa(exportMaxRows) + " 行，请缩小时间范围后重试"})
	}
	cw.Flush()
	_ = bw.Flush()
	logx.Debugf("audit export: %d rows, since=%s, decision=%q source=%q channel=%q rule=%q risk=%q ip=%q q=%q truncated=%v",
		n, time.UnixMilli(f.Since).Format(time.RFC3339), f.Decision, f.Source, f.ChannelID, f.RuleID, f.RiskLevel, f.IP, f.Query, truncated)
}

var errStopExport = errors.New("export row limit reached")

func scoreCell(s *float64) string {
	if s == nil {
		return ""
	}
	return strconv.FormatFloat(*s, 'f', -1, 64)
}

func msCell(v *int64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatInt(*v, 10)
}

// csvCell neutralizes spreadsheet formula injection for string cells.
func csvCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func (h *Handler) logModels(w http.ResponseWriter, r *http.Request) {
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	models, err := h.store.LogModels(since)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"items": models})
}

func (h *Handler) stats(w http.ResponseWriter, r *http.Request) {
	hours := hoursParam(r)
	now := time.Now()
	since := now.Add(-time.Duration(hours) * time.Hour)
	st, err := h.store.StatsSince(since)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(err.Error()))
		return
	}
	bucketSeconds := config.BucketSeconds(hours)
	series, err := h.store.StatsSeries(since, now, bucketSeconds)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(err.Error()))
		return
	}
	hist, err := h.store.ScoreHistogram(since)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(err.Error()))
		return
	}
	peakPPS, err := h.store.PeakPPS(since, now)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(err.Error()))
		return
	}
	previous, _ := h.store.StatsBetween(since.Add(-time.Duration(hours)*time.Hour), since)
	sources, _ := h.store.SourceUsage(since)
	channels, _ := h.store.ChannelUsage(since)
	rules, _ := h.store.RuleUsage(since)
	writeJSON(w, http.StatusOK, struct {
		config.Stats
		BucketSeconds int                   `json:"bucket_seconds"`
		Series        []config.StatBucket   `json:"series"`
		ScoreBuckets  []int64               `json:"score_buckets"`
		Unscored      int64                 `json:"unscored"`
		PeakPPS       int64                 `json:"peak_pps"`
		Previous      config.Stats          `json:"previous"`
		Sources       []config.SourceCount  `json:"sources"`
		Channels      []config.ChannelUsage `json:"channels"`
		Rules         []config.RuleUsage    `json:"rules"`
	}{
		Stats:         st,
		BucketSeconds: bucketSeconds,
		Series:        series,
		ScoreBuckets:  hist.Counts,
		Unscored:      hist.Unscored,
		PeakPPS:       peakPPS,
		Previous:      previous,
		Sources:       sources,
		Channels:      channels,
		Rules:         rules,
	})
}

func (h *Handler) latency(w http.ResponseWriter, r *http.Request) {
	st, err := h.store.LatencySince(time.Now().Add(-time.Duration(hoursParam(r)) * time.Hour))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (h *Handler) ipStats(w http.ResponseWriter, r *http.Request) {
	hours := hoursParam(r)
	now := time.Now()
	since := now.Add(-time.Duration(hours) * time.Hour)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, summary, geoBuckets, asnBuckets, err := h.store.IPStats(since, limit, h.geo)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(err.Error()))
		return
	}
	bans := h.bannedList(now)
	geoEnabled := h.geo != nil && h.geo.CountryEnabled()
	asnEnabled := h.geo != nil && h.geo.ASNEnabled()
	var gateway *gatewayLocation
	if h.geo != nil {
		if lat, lon, ok := h.geo.GatewayLocation(); ok {
			gateway = &gatewayLocation{Lat: lat, Lon: lon}
		}
	}
	writeJSON(w, http.StatusOK, struct {
		config.IPStatsSummary
		Hours      int                `json:"hours"`
		Items      []config.IPStat    `json:"items"`
		Bans       []banEntry         `json:"bans"`
		BanCount   int                `json:"ban_count"`
		GeoEnabled bool               `json:"geo_enabled"`
		ASNEnabled bool               `json:"asn_enabled"`
		Gateway    *gatewayLocation   `json:"gateway,omitempty"`
		Geo        []config.GeoBucket `json:"geo,omitempty"`
		ASN        []config.ASNBucket `json:"asn,omitempty"`
	}{
		IPStatsSummary: summary,
		Hours:          hours,
		Items:          items,
		Bans:           bans,
		BanCount:       len(bans),
		GeoEnabled:     geoEnabled,
		ASNEnabled:     asnEnabled,
		Gateway:        gateway,
		Geo:            geoBuckets,
		ASN:            asnBuckets,
	})
}

type gatewayLocation struct {
	Lat float64 `json:"lat"`
	Lon float64 `json:"lon"`
}

type banEntry struct {
	IP        string `json:"ip"`
	Until     int64  `json:"until"`
	RemainSec int64  `json:"remain_sec"`
}

func (h *Handler) bannedList(now time.Time) []banEntry {
	out := []banEntry{}
	if h.bans == nil {
		return out
	}
	for ip, until := range h.bans.Snapshot(now) {
		remain := until.Sub(now)
		if remain < 0 {
			remain = 0
		}
		out = append(out, banEntry{IP: ip, Until: until.UnixMilli(), RemainSec: int64(remain.Seconds())})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Until != out[j].Until {
			return out[i].Until > out[j].Until
		}
		return out[i].IP < out[j].IP
	})
	return out
}

// --- helpers ---

const maxWindowHours = 720

func hoursParam(r *http.Request) int {
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if hours <= 0 {
		return 24
	}
	if hours > maxWindowHours {
		return maxWindowHours
	}
	return hours
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeJSON(w, http.StatusRequestEntityTooLarge, errBody("request body too large"))
			return false
		}
		writeJSON(w, http.StatusBadRequest, errBody("bad request"))
		return false
	}
	decoded := textenc.Decode(body, r.Header.Get("Content-Type"))
	dec := json.NewDecoder(bytes.NewReader(decoded))
	if err := dec.Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, errBody("bad request"))
		return false
	}
	return true
}

func spaFileServer(webFS fs.FS) http.Handler {
	files := http.FileServer(http.FS(webFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			files.ServeHTTP(w, r)
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name == "api" || strings.HasPrefix(name, "api/") {
			http.NotFound(w, r)
			return
		}
		if name != "" {
			if info, err := fs.Stat(webFS, name); err == nil && !info.IsDir() {
				files.ServeHTTP(w, r)
				return
			}
		}
		serveIndex(w, r, webFS)
	})
}

func serveIndex(w http.ResponseWriter, r *http.Request, webFS fs.FS) {
	body, err := fs.ReadFile(webFS, "index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		return
	}
	_, _ = w.Write(body)
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func errBody(msg string) map[string]string { return map[string]string{"error": msg} }
