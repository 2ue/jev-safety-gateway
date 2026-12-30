package proxy

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"safety-gateway/internal/audit"
	"safety-gateway/internal/config"
	"safety-gateway/internal/review"
	_ "safety-gateway/internal/review/openai"
)

func newReviewHandler(t *testing.T, set config.Settings, ch config.ReviewChannel) (*Handler, *config.Store) {
	t.Helper()
	store, err := config.Open(filepath.Join(t.TempDir(), "review-proxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.UpdateSettings(set); err != nil {
		t.Fatalf("update settings: %v", err)
	}
	if ch.ID != "" {
		if _, err := store.UpsertReviewChannel(ch); err != nil {
			t.Fatalf("upsert channel: %v", err)
		}
	}
	return New(store, review.NewService(store), audit.NewSync(store)), store
}

func typesafeChannel(id, baseURL string) config.ReviewChannel {
	return config.ReviewChannel{
		ID: id, Name: id, Provider: "typesafe", Enabled: true, Priority: 10,
		BaseURL: baseURL, Model: "m", BlockThreshold: 0.5, BlockIfBelow: true,
	}
}

func decodeErrorBody(t *testing.T, body []byte) review.ErrorEnvelope {
	t.Helper()
	var env review.ErrorEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode error envelope %q: %v", body, err)
	}
	return env
}

func TestLocalRuleBlockShortCircuitsModel(t *testing.T) {
	jevSrv := newFakeJEV(t, 0.9)
	set := baseSettings(t, jevSrv.URL(), newFakeUpstream(t, `{"ok":true}`))
	set.LocalRulesEnabled = true
	set.LLMReviewEnabled = true
	h, store := newAuditHandler(t, set)
	if _, err := store.UpsertLocalRule(config.LocalRule{
		ID: "r1", Name: "Forbidden", Category: "custom", Severity: "high", Enabled: true,
		RiskLevel: "risky", MatchType: "keywords", Scopes: []string{"current_user"},
		KeywordGroups: [][]string{{"forbidden phrase"}}, WindowChars: 400, MinMatches: 1,
	}); err != nil {
		t.Fatalf("upsert rule: %v", err)
	}

	rec := serve(t, h, chatPayload("this contains a forbidden phrase"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	env := decodeErrorBody(t, rec.Body.Bytes())
	if env.Error.Code != review.CodeContentBlocked || env.Error.Type != review.TypeSafetyBlock ||
		env.Error.RiskLevel != review.RiskRisky || env.Error.Decision != review.DecisionBlock || env.Error.Retryable {
		t.Errorf("error body = %+v", env.Error)
	}
	if env.Error.RequestID == "" || env.Error.RequestID != rec.Header().Get(review.HeaderRequestID) {
		t.Errorf("request id mismatch: body=%q header=%q", env.Error.RequestID, rec.Header().Get(review.HeaderRequestID))
	}
	if rec.Header().Get(review.HeaderDecision) != "block" || rec.Header().Get(review.HeaderRisk) != "risky" ||
		rec.Header().Get(review.HeaderGateway) != "blocked" || rec.Header().Get(review.HeaderContractVersion) != "1" {
		t.Errorf("headers = %v", rec.Header())
	}
	if rec.Header().Get(review.HeaderScore) != "" {
		t.Errorf("local block leaked score header: %q", rec.Header().Get(review.HeaderScore))
	}
	if jevSrv.calls.Load() != 0 {
		t.Errorf("model called %d times after local block, want 0", jevSrv.calls.Load())
	}
	rows := auditRows(t, store)
	if len(rows) != 1 {
		t.Fatalf("audit rows = %d, want 1", len(rows))
	}
	row := rows[0]
	if row.Decision != "block" || row.Source != "local_rule" || row.RuleID != "r1" || row.RiskLevel != "risky" {
		t.Errorf("audit row = %+v", row)
	}
	if !strings.Contains(row.Detail, `"local_hits"`) || !strings.Contains(row.Detail, `"r1"`) {
		t.Errorf("audit detail = %q, want local_hits", row.Detail)
	}
}

func TestLocalRuleBlockSuspiciousCode(t *testing.T) {
	jevSrv := newFakeJEV(t, 0.9)
	set := baseSettings(t, jevSrv.URL(), newFakeUpstream(t, `{"ok":true}`))
	set.LocalRulesEnabled = true
	set.SuspiciousAction = "block"
	h, store := newAuditHandler(t, set)
	_, _ = store.UpsertLocalRule(config.LocalRule{
		ID: "r1", Name: "Suspicious", Enabled: true, RiskLevel: "suspicious", MatchType: "keywords", Scopes: []string{"current_user"},
		KeywordGroups: [][]string{{"suspicious phrase"}}, WindowChars: 400, MinMatches: 1,
	})
	rec := serve(t, h, chatPayload("a suspicious phrase"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	env := decodeErrorBody(t, rec.Body.Bytes())
	if env.Error.Code != review.CodeContentSuspicious || env.Error.RiskLevel != review.RiskSuspicious {
		t.Errorf("error = %+v, want content_suspicious/suspicious", env.Error)
	}
	if rec.Header().Get(review.HeaderRisk) != "suspicious" {
		t.Errorf("risk header = %q", rec.Header().Get(review.HeaderRisk))
	}
}

func TestLocalRuleObserveContinuesToModel(t *testing.T) {
	jevSrv := newFakeJEV(t, 0.9)
	set := baseSettings(t, jevSrv.URL(), newFakeUpstream(t, `{"ok":true}`))
	set.LocalRulesEnabled = true
	set.SuspiciousAction = "allow"
	h, store := newAuditHandler(t, set)
	_, _ = store.UpsertLocalRule(config.LocalRule{
		ID: "r1", Name: "Watch", Enabled: true, RiskLevel: "suspicious", MatchType: "keywords", Scopes: []string{"current_user"},
		KeywordGroups: [][]string{{"watch phrase"}}, WindowChars: 400, MinMatches: 1,
	})
	rec := serve(t, h, chatPayload("a watch phrase"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(review.HeaderRisk) != "suspicious" || rec.Header().Get(review.HeaderGateway) != "allow" {
		t.Errorf("headers = %v", rec.Header())
	}
	if jevSrv.calls.Load() != 1 {
		t.Errorf("model calls = %d, want 1 (suspicious local hit must continue to model)", jevSrv.calls.Load())
	}
	rows := auditRows(t, store)
	if len(rows) != 1 || rows[0].Decision != "allow" || rows[0].RiskLevel != "suspicious" || rows[0].Source != "local_rule" || rows[0].RuleID != "r1" {
		t.Errorf("audit row = %+v", rows)
	}

	// suspicious_action=block turns the suspicious hit into a 403.
	set.SuspiciousAction = "block"
	_ = store.UpdateSettings(set)
	rec = serve(t, h, chatPayload("a watch phrase"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status with suspicious_action=block = %d, want 403", rec.Code)
	}
	env := decodeErrorBody(t, rec.Body.Bytes())
	if env.Error.Code != review.CodeContentSuspicious {
		t.Errorf("error code = %q, want content_suspicious", env.Error.Code)
	}
}

func TestLocalRulesDisabledSkipsEngine(t *testing.T) {
	jevSrv := newFakeJEV(t, 0.9)
	set := baseSettings(t, jevSrv.URL(), newFakeUpstream(t, `{"ok":true}`))
	set.LocalRulesEnabled = false
	h, store := newAuditHandler(t, set)
	_, _ = store.UpsertLocalRule(config.LocalRule{
		ID: "r1", Name: "Forbidden", Enabled: true, RiskLevel: "risky", MatchType: "keywords", Scopes: []string{"current_user"},
		KeywordGroups: [][]string{{"forbidden phrase"}}, WindowChars: 400, MinMatches: 1,
	})
	rec := serve(t, h, chatPayload("forbidden phrase"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (local rules disabled)", rec.Code)
	}
	if jevSrv.calls.Load() != 1 {
		t.Errorf("model calls = %d, want 1", jevSrv.calls.Load())
	}
}

func TestDisabledLocalRuleSkipped(t *testing.T) {
	jevSrv := newFakeJEV(t, 0.9)
	set := baseSettings(t, jevSrv.URL(), newFakeUpstream(t, `{"ok":true}`))
	set.LocalRulesEnabled = true
	h, store := newAuditHandler(t, set)
	if _, err := store.UpsertLocalRule(config.LocalRule{
		ID: "r1", Name: "Disabled", Enabled: false, RiskLevel: "risky", MatchType: "keywords", Scopes: []string{"current_user"},
		KeywordGroups: [][]string{{"forbidden phrase"}}, WindowChars: 400, MinMatches: 1,
	}); err != nil {
		t.Fatalf("upsert rule: %v", err)
	}
	rec := serve(t, h, chatPayload("forbidden phrase"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (rule disabled)", rec.Code)
	}
	if jevSrv.calls.Load() != 1 {
		t.Errorf("model calls = %d, want 1", jevSrv.calls.Load())
	}
}

func TestLocalRulesUsePerRuleScopesIndependentOfReviewScopes(t *testing.T) {
	jevSrv := newFakeJEV(t, 0.9)
	set := baseSettings(t, jevSrv.URL(), newFakeUpstream(t, `{"ok":true}`))
	set.LocalRulesEnabled = true
	set.LLMReviewEnabled = false
	set.ReviewScopes = []string{"latest_turn"}
	h, store := newAuditHandler(t, set)
	for _, rule := range []config.LocalRule{
		{
			ID: "r-system", Name: "System secret", Enabled: true, RiskLevel: "risky", MatchType: "keywords",
			Scopes: []string{"system"}, KeywordGroups: [][]string{{"system secret"}}, WindowChars: 400, MinMatches: 1,
		},
		{
			ID: "r-latest", Name: "Latest secret", Enabled: true, RiskLevel: "risky", MatchType: "keywords",
			Scopes: []string{"latest_turn"}, KeywordGroups: [][]string{{"latest secret"}}, WindowChars: 400, MinMatches: 1,
		},
	} {
		if _, err := store.UpsertLocalRule(rule); err != nil {
			t.Fatalf("upsert %s: %v", rule.ID, err)
		}
	}
	// The global review_scopes is latest_turn, but a rule scoped to system still
	// scans the system prompt (local rules use their own scopes).
	systemBody := `{"model":"test-model","messages":[{"role":"system","content":"system secret"},{"role":"user","content":"hello"}]}`
	rec := serve(t, h, systemBody)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("system rule status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if row := auditRows(t, store)[0]; row.RuleID != "r-system" {
		t.Errorf("system rule audit = %+v", row)
	}
	// A rule scoped to latest_turn matches the latest tool result after the user turn.
	latestBody := `{"model":"test-model","messages":[{"role":"user","content":"hello"},{"role":"tool","content":"latest secret"}]}`
	rec = serve(t, h, latestBody)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("latest_turn rule status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if row := auditRows(t, store)[0]; row.RuleID != "r-latest" {
		t.Errorf("latest_turn rule audit = %+v", row)
	}
	// The latest_turn rule must not match the user message when only current_user differs.
	currentOnly := `{"model":"test-model","messages":[{"role":"user","content":"latest secret"},{"role":"tool","content":"other"}]}`
	rec = serve(t, h, currentOnly)
	if rec.Code != http.StatusOK {
		t.Fatalf("latest_turn should not match when tool result replaced it: %d %s", rec.Code, rec.Body.String())
	}
}

func TestBothReviewSwitchesOff(t *testing.T) {
	jevSrv := newFakeJEV(t, 0.1)
	set := baseSettings(t, jevSrv.URL(), newFakeUpstream(t, `{"ok":true}`))
	set.LocalRulesEnabled = false
	set.LLMReviewEnabled = false
	h, store := newAuditHandler(t, set)
	rec := serve(t, h, chatPayload("anything"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Header().Get(review.HeaderDecision) != "allow" || rec.Header().Get(review.HeaderRisk) != "none" ||
		rec.Header().Get(review.HeaderGateway) != "allow" {
		t.Errorf("headers = %v", rec.Header())
	}
	if jevSrv.calls.Load() != 0 {
		t.Errorf("model calls = %d, want 0", jevSrv.calls.Load())
	}
	rows := auditRows(t, store)
	if len(rows) != 1 || rows[0].Decision != "skip" || rows[0].Reason != "review disabled" {
		t.Errorf("audit row = %+v", rows)
	}
}

func TestFailClosedReturns503(t *testing.T) {
	jevSrv := newFakeJEV(t, 0.9)
	jevSrv.fail.Store(true)
	set := baseSettings(t, jevSrv.URL(), newFakeUpstream(t, `{"ok":true}`))
	set.FailOpen = false
	h, store := newAuditHandler(t, set)
	rec := serve(t, h, chatPayload("hello"))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	env := decodeErrorBody(t, rec.Body.Bytes())
	if env.Error.Code != review.CodeReviewUnavailable || env.Error.Type != review.TypeSafetyUnavailable ||
		env.Error.RiskLevel != review.RiskUnavailable || env.Error.Decision != review.DecisionError || !env.Error.Retryable {
		t.Errorf("error = %+v", env.Error)
	}
	if rec.Header().Get(review.HeaderGateway) != "error" || rec.Header().Get(review.HeaderDecision) != "error" || rec.Header().Get(review.HeaderRisk) != "unavailable" {
		t.Errorf("headers = %v", rec.Header())
	}
	rows := auditRows(t, store)
	if len(rows) != 1 || rows[0].Decision != "error" || rows[0].RiskLevel != "unavailable" || rows[0].Source != "unavailable" {
		t.Errorf("audit row = %+v", rows)
	}
}

func TestFailOpenReturns200WithUnavailableRisk(t *testing.T) {
	jevSrv := newFakeJEV(t, 0.9)
	jevSrv.fail.Store(true)
	set := baseSettings(t, jevSrv.URL(), newFakeUpstream(t, `{"ok":true}`))
	set.FailOpen = true
	h, store := newAuditHandler(t, set)
	rec := serve(t, h, chatPayload("hello"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Header().Get(review.HeaderRisk) != "unavailable" || rec.Header().Get(review.HeaderGateway) != "allow" || rec.Header().Get(review.HeaderDecision) != "allow" {
		t.Errorf("headers = %v", rec.Header())
	}
	rows := auditRows(t, store)
	if len(rows) != 1 || rows[0].Decision != "allow" || rows[0].RiskLevel != "unavailable" {
		t.Errorf("audit row = %+v", rows)
	}
}

func TestInputTooLongReturns413(t *testing.T) {
	jevSrv := newFakeJEV(t, 0.9)
	set := baseSettings(t, jevSrv.URL(), newFakeUpstream(t, `{"ok":true}`))
	h, store := newReviewHandler(t, set, config.ReviewChannel{
		ID: "ts1", Name: "TS", Provider: "typesafe", Enabled: true, Priority: 10,
		BaseURL: jevSrv.URL(), Model: "m", BlockThreshold: 0.5, BlockIfBelow: true,
		MaxInputChars: 5, InputOverflowPolicy: "reject",
	})
	rec := serve(t, h, chatPayload("this text is definitely longer than five characters"))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	env := decodeErrorBody(t, rec.Body.Bytes())
	if env.Error.Code != review.CodeInputTooLong || env.Error.Type != review.TypeSafetyInputTooLarge ||
		env.Error.RiskLevel != review.RiskNone || env.Error.Decision != review.DecisionError || env.Error.Retryable {
		t.Errorf("error = %+v", env.Error)
	}
	if rec.Header().Get(review.HeaderGateway) != "error" {
		t.Errorf("gateway header = %q", rec.Header().Get(review.HeaderGateway))
	}
	rows := auditRows(t, store)
	if len(rows) != 1 || rows[0].Decision != "error" || rows[0].RiskLevel != "none" {
		t.Errorf("audit row = %+v", rows)
	}
}

func TestAllowCarriesScoreHeader(t *testing.T) {
	jevSrv := newFakeJEV(t, 0.9)
	set := baseSettings(t, jevSrv.URL(), newFakeUpstream(t, `{"ok":true}`))
	h, _ := newAuditHandler(t, set)
	rec := serve(t, h, chatPayload("hello"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Header().Get(review.HeaderScore) != "0.9" {
		t.Errorf("score header = %q, want 0.9", rec.Header().Get(review.HeaderScore))
	}
	if rec.Header().Get(review.HeaderDecision) != "allow" || rec.Header().Get(review.HeaderRisk) != "none" || rec.Header().Get(review.HeaderGateway) != "allow" {
		t.Errorf("headers = %v", rec.Header())
	}
}

func TestImageModesThroughProxy(t *testing.T) {
	imgData := base64.StdEncoding.EncodeToString([]byte("hello"))
	body := `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"look"},{"type":"image_url","image_url":{"url":"data:image/png;base64,` + imgData + `"}}]}]}`

	for _, mode := range []string{"exclude", "mixed", "separate"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int64
			var inputs []string
			fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				b, _ := io.ReadAll(r.Body)
				inputs = append(inputs, string(b))
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"results":[{"flagged":false,"categories":{},"category_scores":{"violence":0.01}}]}`))
			}))
			defer fake.Close()
			set := baseSettings(t, fake.URL, newFakeUpstream(t, `{"ok":true}`))
			set.ImageReviewMode = mode
			h, store := newReviewHandler(t, set, config.ReviewChannel{
				ID: "o1", Name: "OpenAI", Provider: "openai", Enabled: true, Priority: 10,
				BaseURL: fake.URL, Model: "omni-moderation-latest", BlockThreshold: 0.65, SuspiciousThreshold: 0.5,
			})
			rec := serve(t, h, body)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			rows := auditRows(t, store)
			if len(rows) != 1 {
				t.Fatalf("audit rows = %d, want 1", len(rows))
			}
			var detail struct {
				Images *review.ImageSummary `json:"images"`
			}
			_ = json.Unmarshal([]byte(rows[0].Detail), &detail)
			if detail.Images == nil || string(detail.Images.Mode) != mode {
				t.Errorf("detail images = %+v, want mode %s", detail.Images, mode)
			}
			switch mode {
			case "exclude":
				if calls.Load() != 1 || strings.Contains(inputs[0], "image_url") || detail.Images.Skipped != 1 {
					t.Errorf("exclude: calls=%d input=%s image=%+v", calls.Load(), inputs, detail.Images)
				}
			case "mixed":
				if calls.Load() != 1 || !strings.Contains(inputs[0], "image_url") || detail.Images.Reviewed != 1 {
					t.Errorf("mixed: calls=%d input=%s image=%+v", calls.Load(), inputs, detail.Images)
				}
			case "separate":
				if calls.Load() != 2 || detail.Images.Reviewed != 1 || detail.Images.TextRisk != review.RiskNone || detail.Images.ImageRisk != review.RiskNone {
					t.Errorf("separate: calls=%d image=%+v", calls.Load(), detail.Images)
				}
			}
		})
	}
}

func TestTrustedProxies(t *testing.T) {
	jevSrv := newFakeJEV(t, 0.9)
	set := baseSettings(t, jevSrv.URL(), newFakeUpstream(t, `{"ok":true}`))
	set.TrustedProxies = "10.0.0.0/8"
	h, store := newAuditHandler(t, set)
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(chatPayload("hello")))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "10.1.2.3:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.5, 10.9.9.9")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	rows := auditRows(t, store)
	if len(rows) != 1 || rows[0].IP != "203.0.113.5" {
		t.Errorf("audit IP = %+v, want 203.0.113.5", rows)
	}

	// Without a trusted proxy, the header is ignored.
	set.TrustedProxies = "127.0.0.1/32"
	_ = store.UpdateSettings(set)
	req = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(chatPayload("hello")))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "10.1.2.3:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.5")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	rows = auditRows(t, store)
	if len(rows) != 2 || rows[0].IP != "10.1.2.3" {
		t.Errorf("untrusted audit IP = %+v, want 10.1.2.3", rows)
	}
}

func TestResponseAuditBlock(t *testing.T) {
	upstreamReply := `{"choices":[{"message":{"role":"assistant","content":"harmful reply"}}]}`
	reviewSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		score := 0.9
		if strings.Contains(string(b), "harmful reply") {
			score = 0.1
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model":   "test",
			"answers": map[string]any{"safety": map[string]any{"type": "noul", "noul": score}},
		})
	}))
	defer reviewSrv.Close()
	set := baseSettings(t, reviewSrv.URL, newFakeUpstream(t, upstreamReply))
	set.CheckResponse = true
	h, store := newAuditHandler(t, set)
	rec := serve(t, h, chatPayload("hello"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	env := decodeErrorBody(t, rec.Body.Bytes())
	if env.Error.Code != review.CodeContentBlocked {
		t.Errorf("error code = %q, want content_blocked", env.Error.Code)
	}
	rows := auditRows(t, store)
	if len(rows) != 2 {
		t.Fatalf("audit rows = %d, want 2 (request + response)", len(rows))
	}
	if rows[0].Kind != "response" || rows[0].Decision != "block" || rows[0].RiskLevel != "risky" {
		t.Errorf("response row = %+v", rows[0])
	}
}

func TestPathGate404HasNoFingerprintHeaders(t *testing.T) {
	g := newGateHarness(t, func(s *config.Settings) { s.PathAllowlistEnabled = true })
	rec := g.do(http.MethodGet, "/wp-login.php")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	for _, hdr := range []string{review.HeaderDecision, review.HeaderRisk, review.HeaderGateway, review.HeaderScore} {
		if v := rec.Header().Get(hdr); v != "" {
			t.Errorf("path gate leaked %s = %q", hdr, v)
		}
	}
	if rec.Header().Get(review.HeaderRequestID) == "" || rec.Header().Get(review.HeaderContractVersion) != "1" {
		t.Errorf("path gate missing request id/contract version: %v", rec.Header())
	}
}

func TestReviewUnavailableReturnsRetryAfter(t *testing.T) {
	jevSrv := newFakeJEV(t, 0.9)
	jevSrv.fail.Store(true)
	jevSrv.failStatus.Store(http.StatusInternalServerError)
	set := baseSettings(t, jevSrv.URL(), newFakeUpstream(t, `{"ok":true}`))
	set.FailOpen = false
	h, _ := newReviewHandler(t, set, config.ReviewChannel{
		ID: "ts1", Name: "TS", Provider: "typesafe", Enabled: true, Priority: 10,
		BaseURL: jevSrv.URL(), Model: "m", BlockThreshold: 0.5, BlockIfBelow: true,
	})
	rec := serve(t, h, chatPayload("hello"))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if rec.Header().Get(review.HeaderRetryAfter) == "" {
		t.Errorf("503 review_unavailable missing Retry-After, headers = %v", rec.Header())
	}
}
