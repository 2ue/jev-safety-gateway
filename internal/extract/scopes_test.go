package extract

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"mime/multipart"
	"net/textproto"
	"strings"
	"testing"

	"safety-gateway/internal/review"
)

func TestExtractScopesChat(t *testing.T) {
	body := []byte(`{
		"model":"m",
		"messages":[
			{"role":"system","content":"sys prompt"},
			{"role":"user","content":"first user"},
			{"role":"assistant","content":"reply"},
			{"role":"user","content":"second user <system-reminder>hidden</system-reminder>"},
			{"role":"tool","content":"tool output"}
		]
	}`)
	res := ExtractScopes("/v1/chat/completions", "application/json", body, true, []review.Scope{review.ScopeLatestTurn})
	if res.Kind != "chat" || res.Model != "m" {
		t.Errorf("kind/model = %q/%q", res.Kind, res.Model)
	}
	if res.Texts[review.ScopeSystem] != "sys prompt" {
		t.Errorf("system = %q", res.Texts[review.ScopeSystem])
	}
	if res.Texts[review.ScopeCurrentUser] != "second user" {
		t.Errorf("current_user = %q", res.Texts[review.ScopeCurrentUser])
	}
	if res.Raw[review.ScopeCurrentUser] != "second user <system-reminder>hidden</system-reminder>" {
		t.Errorf("raw current_user = %q", res.Raw[review.ScopeCurrentUser])
	}
	if res.Texts[review.ScopeUserHistory] != "first user" {
		t.Errorf("user_history = %q", res.Texts[review.ScopeUserHistory])
	}
	if res.Texts[review.ScopeToolResults] != "tool output" {
		t.Errorf("tool_results = %q", res.Texts[review.ScopeToolResults])
	}
	if res.Texts[review.ScopeLatestTurn] != "tool output" {
		t.Errorf("latest_turn = %q", res.Texts[review.ScopeLatestTurn])
	}
	if !res.Checkable || res.Stripped {
		t.Errorf("checkable/stripped = %v/%v", res.Checkable, res.Stripped)
	}
}

func TestExtractScopesAnthropic(t *testing.T) {
	body := []byte(`{
		"model":"claude",
		"system":[{"type":"text","text":"sys block"}],
		"messages":[
			{"role":"user","content":[{"type":"text","text":"earlier"}]},
			{"role":"assistant","content":[{"type":"text","text":"ok"}]},
			{"role":"user","content":[
				{"type":"text","text":"current"},
				{"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":"result text"}]}
			]}
		]
	}`)
	res := ExtractScopes("/v1/messages", "application/json", body, true, nil)
	if res.Kind != "anthropic" {
		t.Errorf("kind = %q", res.Kind)
	}
	if res.Texts[review.ScopeSystem] != "sys block" {
		t.Errorf("system = %q", res.Texts[review.ScopeSystem])
	}
	if res.Texts[review.ScopeCurrentUser] != "current" {
		t.Errorf("current_user = %q", res.Texts[review.ScopeCurrentUser])
	}
	if res.Texts[review.ScopeUserHistory] != "earlier" {
		t.Errorf("user_history = %q", res.Texts[review.ScopeUserHistory])
	}
	if res.Texts[review.ScopeToolResults] != "result text" {
		t.Errorf("tool_results = %q", res.Texts[review.ScopeToolResults])
	}
	if !strings.Contains(res.Texts[review.ScopeLatestTurn], "current") || !strings.Contains(res.Texts[review.ScopeLatestTurn], "result text") {
		t.Errorf("latest_turn = %q, want current + tool result", res.Texts[review.ScopeLatestTurn])
	}
}

func TestExtractScopesResponses(t *testing.T) {
	body := []byte(`{
		"model":"m",
		"instructions":"be nice",
		"input":[
			{"role":"user","content":[{"type":"input_text","text":"first"}]},
			{"role":"assistant","content":[{"type":"output_text","text":"ok"}]},
			{"role":"user","content":[{"type":"input_text","text":"second"}]},
			{"type":"function_call_output","call_id":"c1","output":"tool out"}
		]
	}`)
	res := ExtractScopes("/v1/responses", "application/json", body, true, nil)
	if res.Texts[review.ScopeSystem] != "be nice" {
		t.Errorf("system = %q", res.Texts[review.ScopeSystem])
	}
	if res.Texts[review.ScopeCurrentUser] != "second" {
		t.Errorf("current_user = %q", res.Texts[review.ScopeCurrentUser])
	}
	if res.Texts[review.ScopeUserHistory] != "first" {
		t.Errorf("user_history = %q", res.Texts[review.ScopeUserHistory])
	}
	if res.Texts[review.ScopeToolResults] != "tool out" {
		t.Errorf("tool_results = %q", res.Texts[review.ScopeToolResults])
	}
	if res.Texts[review.ScopeLatestTurn] != "tool out" {
		t.Errorf("latest_turn = %q", res.Texts[review.ScopeLatestTurn])
	}
}

func TestExtractScopesGemini(t *testing.T) {
	body := []byte(`{
		"systemInstruction":{"parts":[{"text":"gemini sys"}]},
		"contents":[
			{"role":"user","parts":[{"text":"first"}]},
			{"role":"model","parts":[{"text":"ok"}]},
			{"role":"user","parts":[{"text":"second"},{"functionResponse":{"name":"f","response":{"result":"tool out"}}}]}
		]
	}`)
	res := ExtractScopes("/v1beta/models/gemini-pro:generateContent", "application/json", body, true, nil)
	if res.Texts[review.ScopeSystem] != "gemini sys" {
		t.Errorf("system = %q", res.Texts[review.ScopeSystem])
	}
	if res.Texts[review.ScopeCurrentUser] != "second" {
		t.Errorf("current_user = %q", res.Texts[review.ScopeCurrentUser])
	}
	if res.Texts[review.ScopeUserHistory] != "first" {
		t.Errorf("user_history = %q", res.Texts[review.ScopeUserHistory])
	}
	if !strings.Contains(res.Texts[review.ScopeToolResults], "tool out") {
		t.Errorf("tool_results = %q", res.Texts[review.ScopeToolResults])
	}
	if res.Texts[review.ScopeLatestTurn] != "second" {
		t.Errorf("latest_turn = %q", res.Texts[review.ScopeLatestTurn])
	}
}

func TestExtractScopesSingleFieldAndGeneric(t *testing.T) {
	res := ExtractScopes("/v1/completions", "application/json", []byte(`{"model":"m","prompt":"hello"}`), true, nil)
	if res.Texts[review.ScopeCurrentUser] != "hello" || res.Texts[review.ScopeLatestTurn] != "hello" {
		t.Errorf("completions scopes = %+v", res.Texts)
	}
	res = ExtractScopes("/v1/unknown", "application/json", []byte(`{"system":"sys","foo":"bar","nested":{"x":"baz"}}`), true, nil)
	if res.Texts[review.ScopeSystem] != "sys" {
		t.Errorf("generic system = %q", res.Texts[review.ScopeSystem])
	}
	if !strings.Contains(res.Texts[review.ScopeCurrentUser], "bar") || !strings.Contains(res.Texts[review.ScopeCurrentUser], "baz") {
		t.Errorf("generic current_user = %q", res.Texts[review.ScopeCurrentUser])
	}
}

func TestExtractScopesMultipart(t *testing.T) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("instructions", "form sys")
	_ = mw.WriteField("prompt", "form prompt")
	_ = mw.WriteField("model", "whisper-1")
	_ = mw.Close()
	res := ExtractScopes("/v1/audio/transcriptions", mw.FormDataContentType(), buf.Bytes(), true, nil)
	if res.Kind != "form" {
		t.Errorf("kind = %q", res.Kind)
	}
	if res.Texts[review.ScopeSystem] != "form sys" {
		t.Errorf("system = %q", res.Texts[review.ScopeSystem])
	}
	if res.Texts[review.ScopeCurrentUser] != "form prompt" || res.Texts[review.ScopeLatestTurn] != "form prompt" {
		t.Errorf("current/latest = %q/%q", res.Texts[review.ScopeCurrentUser], res.Texts[review.ScopeLatestTurn])
	}
}

func TestExtractScopesBase64AndStripped(t *testing.T) {
	payload := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("decoded secret ", 4)))
	body, _ := json.Marshal(map[string]any{
		"messages": []map[string]string{{"role": "user", "content": "<session> " + payload + " </session>"}},
	})
	res := ExtractScopes("/v1/chat/completions", "application/json", body, true, nil)
	if !strings.Contains(res.Texts[review.ScopeCurrentUser], "decoded secret") {
		t.Errorf("expanded text = %q", res.Texts[review.ScopeCurrentUser])
	}
	res = ExtractScopes("/v1/chat/completions", "application/json", body, false, nil)
	if !strings.Contains(res.Texts[review.ScopeCurrentUser], payload) || strings.Contains(res.Texts[review.ScopeCurrentUser], "decoded secret") {
		t.Errorf("unexpanded text = %q", res.Texts[review.ScopeCurrentUser])
	}

	onlyReminder, _ := json.Marshal(map[string]any{
		"messages": []map[string]string{{"role": "user", "content": "<system-reminder>client context</system-reminder>"}},
	})
	res = ExtractScopes("/v1/chat/completions", "application/json", onlyReminder, true, nil)
	if !res.Stripped || res.Checkable {
		t.Errorf("stripped/checkable = %v/%v, want true/false", res.Stripped, res.Checkable)
	}
	if !strings.Contains(res.Raw[review.ScopeCurrentUser], "client context") {
		t.Errorf("raw lost reminder content: %q", res.Raw[review.ScopeCurrentUser])
	}
}

func TestAssembleText(t *testing.T) {
	texts := map[review.Scope]string{
		review.ScopeCurrentUser: "用户输入",
		review.ScopeSystem:      "系统提示",
	}
	got := AssembleText(texts, []review.Scope{review.ScopeCurrentUser, review.ScopeSystem}, 16000)
	want := "[current_user]\n用户输入\n\n[system]\n系统提示"
	if got != want {
		t.Errorf("AssembleText = %q, want %q", got, want)
	}
	// Each scope and the total are clamped by runes.
	got = AssembleText(map[review.Scope]string{review.ScopeCurrentUser: strings.Repeat("安", 20)}, []review.Scope{review.ScopeCurrentUser}, 10)
	if n := len([]rune(got)); n != 10 {
		t.Errorf("clamped runes = %d, want 10 (%q)", n, got)
	}
}

func TestExtractScopesImagesOnlyIsCheckable(t *testing.T) {
	body := []byte(`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]}]}`)
	res := ExtractScopes("/v1/chat/completions", "application/json", body, true, []review.Scope{review.ScopeLatestTurn})
	if !res.Checkable {
		t.Error("image-only request should be checkable")
	}
	if len(res.Images) != 1 || res.Images[0].URL != "https://example.com/a.png" {
		t.Errorf("images = %+v", res.Images)
	}
}

func TestExtractScopesNoTextEndpoint(t *testing.T) {
	res := ExtractScopes("/v1/models", "application/json", []byte(`{"model":"m"}`), true, nil)
	if res.Checkable {
		t.Error("/v1/models should not be checkable")
	}
}

func TestExtractScopesMultipartFileIgnored(t *testing.T) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", `form-data; name="file"; filename="a.bin"`)
	h.Set("Content-Type", "application/octet-stream")
	part, _ := mw.CreatePart(h)
	_, _ = part.Write([]byte("binary"))
	_ = mw.WriteField("prompt", "describe this")
	_ = mw.Close()
	res := ExtractScopes("/v1/audio/transcriptions", mw.FormDataContentType(), buf.Bytes(), true, nil)
	if res.Texts[review.ScopeCurrentUser] != "describe this" {
		t.Errorf("current_user = %q", res.Texts[review.ScopeCurrentUser])
	}
}

func TestExtractScopesMultipartFieldLimitConfigurable(t *testing.T) {
	long := strings.Repeat("a", 300*1024)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("prompt", long)
	_ = mw.Close()
	ct := mw.FormDataContentType()

	res := ExtractScopes("/v1/audio/transcriptions", ct, buf.Bytes(), true, nil)
	if got := len(res.Texts[review.ScopeCurrentUser]); got != len(long) {
		t.Fatalf("default multipart field length = %d, want %d", got, len(long))
	}
	res = ExtractScopesWithLimit("/v1/audio/transcriptions", ct, buf.Bytes(), true, nil, 1024)
	if got := len(res.Texts[review.ScopeCurrentUser]); got != 1024 {
		t.Fatalf("limited multipart field length = %d, want 1024", got)
	}
}

func TestExtractScopesClampsLongScopes(t *testing.T) {
	long := strings.Repeat("a", MaxExtractChars+500) + "TAIL"
	body, err := json.Marshal(map[string]any{
		"model":    "m",
		"messages": []map[string]any{{"role": "user", "content": long}},
	})
	if err != nil {
		t.Fatal(err)
	}
	res := ExtractScopes("/v1/chat/completions", "application/json", body, true, []review.Scope{review.ScopeLatestTurn})
	for _, scope := range []review.Scope{review.ScopeCurrentUser, review.ScopeLatestTurn} {
		if got := len(res.Texts[scope]); got != MaxExtractChars {
			t.Errorf("%s text length = %d, want %d", scope, got, MaxExtractChars)
		}
		if got := len(res.Raw[scope]); got != MaxExtractChars {
			t.Errorf("%s raw length = %d, want %d", scope, got, MaxExtractChars)
		}
		if strings.Contains(res.Texts[scope], "TAIL") {
			t.Errorf("%s text kept content beyond MaxExtractChars", scope)
		}
	}
}
