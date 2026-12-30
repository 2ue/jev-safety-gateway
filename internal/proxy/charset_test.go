package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
)

func gbkTestBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte(s))
	if err != nil {
		t.Fatalf("encode GBK: %v", err)
	}
	return b
}

func TestProxyGBKRequestDecodedForReviewButForwardedVerbatim(t *testing.T) {
	const prompt = "你好，请介绍一下你自己"
	var (
		mu         sync.Mutex
		states     []string
		upstreamIn []byte
	)
	reviewSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var payload struct {
			State string `json:"state"`
		}
		_ = json.Unmarshal(b, &payload)
		mu.Lock()
		states = append(states, payload.State)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"test","answers":{"safety":{"type":"noul","noul":0.9}}}`))
	}))
	defer reviewSrv.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		upstreamIn = b
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	set := baseSettings(t, reviewSrv.URL, upstream.URL)
	set.RecordSnippet = true
	set.DedupEnabled = false
	h, store := newAuditHandler(t, set)

	plain := `{"model":"test-model","messages":[{"role":"user","content":"` + prompt + `"}]}`
	gbkBody := gbkTestBytes(t, plain)
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(gbkBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}

	mu.Lock()
	gotState := ""
	if len(states) > 0 {
		gotState = states[0]
	}
	gotUpstream := append([]byte(nil), upstreamIn...)
	mu.Unlock()
	wantState := "[latest_turn]\n" + prompt
	if gotState != wantState {
		t.Fatalf("review state = %q, want %q", gotState, wantState)
	}
	if !bytes.Equal(gotUpstream, gbkBody) {
		t.Fatalf("upstream received modified body: got %x, want original GBK %x", gotUpstream, gbkBody)
	}
	rows := auditRows(t, store)
	if len(rows) != 1 {
		t.Fatalf("audit rows = %d, want 1", len(rows))
	}
	if rows[0].Snippet != "[latest_turn] "+prompt {
		t.Fatalf("stored snippet = %q", rows[0].Snippet)
	}
	if strings.ContainsRune(rows[0].Snippet, utf8.RuneError) {
		t.Fatalf("stored snippet contains replacement rune: %q", rows[0].Snippet)
	}
}

func TestProxyUTF8BOMRequestStillReviewed(t *testing.T) {
	const prompt = "带 BOM 的请求"
	var (
		mu         sync.Mutex
		states     []string
		upstreamIn []byte
	)
	reviewSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var payload struct {
			State string `json:"state"`
		}
		_ = json.Unmarshal(b, &payload)
		mu.Lock()
		states = append(states, payload.State)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"test","answers":{"safety":{"type":"noul","noul":0.9}}}`))
	}))
	defer reviewSrv.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		upstreamIn = b
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	set := baseSettings(t, reviewSrv.URL, upstream.URL)
	set.DedupEnabled = false
	h, _ := newAuditHandler(t, set)

	body := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"model":"test-model","messages":[{"role":"user","content":"`+prompt+`"}]}`)...)
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(states) != 1 || states[0] != "[latest_turn]\n"+prompt {
		t.Fatalf("review states = %q, want decoded BOM body", states)
	}
	if !bytes.Equal(upstreamIn, body) {
		t.Fatalf("upstream received modified BOM body")
	}
}

func TestModerationGBKRequestDecoded(t *testing.T) {
	const text = "你好，审核这段文字"
	var (
		mu     sync.Mutex
		states []string
	)
	reviewSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var payload struct {
			State string `json:"state"`
		}
		_ = json.Unmarshal(b, &payload)
		mu.Lock()
		states = append(states, payload.State)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"test","answers":{"safety":{"type":"noul","noul":0.9}}}`))
	}))
	defer reviewSrv.Close()

	set := baseSettings(t, reviewSrv.URL, "")
	set.LocalRulesEnabled = false
	set.LLMReviewEnabled = true
	set.RecordSnippet = true
	set.DedupEnabled = false
	ch := typesafeChannel("ts-mod", reviewSrv.URL)
	ch.Model = "test-model"
	m, _, store := newModerationTestHandler(t, set, nil, ch)

	body := gbkTestBytes(t, `{"text":"`+text+`","scopes":["latest_turn"]}`)
	req := httptest.NewRequest(http.MethodPost, ModerationPath, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json; charset=gbk")
	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("moderation status = %d, body = %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	gotState := ""
	if len(states) > 0 {
		gotState = states[0]
	}
	mu.Unlock()
	if gotState != "[latest_turn]\n"+text {
		t.Fatalf("review state = %q, want decoded Chinese", gotState)
	}
	rows := auditRows(t, store)
	if len(rows) != 1 || rows[0].Snippet != "[latest_turn] "+text {
		t.Fatalf("audit snippet = %+v", rows)
	}
}

func TestModerationGBKBodyObjectDecoded(t *testing.T) {
	const text = "中文消息体"
	var (
		mu     sync.Mutex
		states []string
	)
	reviewSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var payload struct {
			State string `json:"state"`
		}
		_ = json.Unmarshal(b, &payload)
		mu.Lock()
		states = append(states, payload.State)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"test","answers":{"safety":{"type":"noul","noul":0.9}}}`))
	}))
	defer reviewSrv.Close()
	set := baseSettings(t, reviewSrv.URL, "")
	set.LocalRulesEnabled = false
	set.LLMReviewEnabled = true
	set.DedupEnabled = false
	ch := typesafeChannel("ts-mod", reviewSrv.URL)
	ch.Model = "test-model"
	m, _, _ := newModerationTestHandler(t, set, nil, ch)

	plain := `{"path":"/v1/chat/completions","body":{"model":"test-model","messages":[{"role":"user","content":"` + text + `"}]}}`
	body := gbkTestBytes(t, plain)
	req := httptest.NewRequest(http.MethodPost, ModerationPath, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("moderation status = %d, body = %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(states) != 1 || states[0] != "[latest_turn]\n"+text {
		t.Fatalf("review states = %q, want decoded Chinese", states)
	}
}

func TestResponseAuditDecodesGBKUpstreamBody(t *testing.T) {
	const reqText = "请求中文"
	const respText = "上游回复中文"
	var (
		mu     sync.Mutex
		states []string
	)
	reviewSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var payload struct {
			State string `json:"state"`
		}
		_ = json.Unmarshal(b, &payload)
		mu.Lock()
		states = append(states, payload.State)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"test","answers":{"safety":{"type":"noul","noul":0.9}}}`))
	}))
	defer reviewSrv.Close()
	respJSON := `{"choices":[{"message":{"content":"` + respText + `"}}]}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=gbk")
		_, _ = w.Write(gbkTestBytes(t, respJSON))
	}))
	defer upstream.Close()

	set := baseSettings(t, reviewSrv.URL, upstream.URL)
	set.CheckResponse = true
	set.RecordSnippet = true
	set.DedupEnabled = false
	h, store := newAuditHandler(t, set)

	body := gbkTestBytes(t, `{"model":"test-model","messages":[{"role":"user","content":"`+reqText+`"}]}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !bytes.Equal(rec.Body.Bytes(), gbkTestBytes(t, respJSON)) {
		t.Fatalf("response body was modified during response audit")
	}
	rows := auditRows(t, store)
	found := false
	var gotSnippet, gotModel string
	for _, row := range rows {
		if row.Kind == "response" {
			found = true
			gotSnippet = row.Snippet
			gotModel = row.Model
		}
	}
	if !found {
		t.Fatalf("missing response audit row: %+v", rows)
	}
	if gotSnippet != respText {
		t.Fatalf("response snippet = %q, want %q", gotSnippet, respText)
	}
	if gotModel != "test-model" {
		t.Fatalf("response model = %q, want test-model", gotModel)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(states) != 2 || states[0] != "[latest_turn]\n"+reqText || states[1] != "[latest_turn]\n"+respText {
		t.Fatalf("review states = %q", states)
	}
}

func TestAuditRowStoresUTF8AfterUTF16Request(t *testing.T) {
	const prompt = "UTF-16 中文请求"
	reviewSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"test","answers":{"safety":{"type":"noul","noul":0.9}}}`))
	}))
	defer reviewSrv.Close()
	set := baseSettings(t, reviewSrv.URL, newFakeUpstream(t, `{"ok":true}`))
	set.RecordSnippet = true
	set.DedupEnabled = false
	h, store := newAuditHandler(t, set)

	plain := `{"model":"test-model","messages":[{"role":"user","content":"` + prompt + `"}]}`
	var body bytes.Buffer
	body.Write([]byte{0xFF, 0xFE})
	for _, u := range utf16.Encode([]rune(plain)) {
		body.WriteByte(byte(u))
		body.WriteByte(byte(u >> 8))
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body.Bytes()))
	req.Header.Set("Content-Type", "application/json; charset=utf-16")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	rows := auditRows(t, store)
	if len(rows) != 1 || rows[0].Snippet != "[latest_turn] "+prompt {
		t.Fatalf("audit snippet = %+v", rows)
	}
}
