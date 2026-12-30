package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"

	"safety-gateway/internal/config"
)

func adminGBKBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte(s))
	if err != nil {
		t.Fatalf("encode GBK: %v", err)
	}
	return b
}

func TestAdminJSONAcceptsGBKBody(t *testing.T) {
	h, store := newFeatureHandler(t)
	token := loginToken(t, h)
	const name = "中文审核渠道"
	plain := `{"id":"gbk1","name":"` + name + `","provider":"typesafe","base_url":"https://api.typesafe.ai","model":"jev-latest","block_threshold":0.5,"block_if_below":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/review-channels", bytes.NewReader(adminGBKBytes(t, plain)))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json; charset=gbk")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if !utf8.Valid(w.Body.Bytes()) || !strings.Contains(w.Body.String(), name) {
		t.Fatalf("response is not valid UTF-8 with Chinese name: %q", w.Body.String())
	}
	stored, ok := store.GetReviewChannel("gbk1")
	if !ok || stored.Name != name {
		t.Fatalf("stored channel = %+v, want name %q", stored, name)
	}
}

func TestAdminLogsQueryGBKKeyword(t *testing.T) {
	h, store := newTestHandler(t)
	const snippet = "[latest_turn] 测试中文摘要"
	store.AddLog(config.LogEntry{
		TS: time.Now(), Method: "POST", Path: "/v1/chat/completions", Decision: "allow",
		Kind: "chat", Snippet: snippet,
	})
	token := loginToken(t, h)
	rawGBK := string(adminGBKBytes(t, "测试"))
	path := "/api/logs?q=" + url.QueryEscape(rawGBK)
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var out struct {
		Items []config.LogEntry `json:"items"`
		Total int64             `json:"total"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v (body = %s)", err, w.Body.String())
	}
	if out.Total != 1 || len(out.Items) != 1 || out.Items[0].Snippet != snippet {
		t.Fatalf("logs = %+v, want matching Chinese snippet", out)
	}
}
