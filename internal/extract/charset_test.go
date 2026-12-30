package extract

import (
	"bytes"
	"mime/multipart"
	"net/textproto"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"

	"safety-gateway/internal/review"
)

func gbkBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte(s))
	if err != nil {
		t.Fatalf("encode GBK: %v", err)
	}
	return b
}

func utf16LEBytes(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(units)*2)
	for _, u := range units {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

func TestExtractScopesGBKChatBody(t *testing.T) {
	want := "你好，请介绍一下你自己"
	body := gbkBytes(t, `{"model":"m","messages":[{"role":"user","content":"`+want+`"}]}`)
	res := ExtractScopes("/v1/chat/completions", "application/json", body, true, []review.Scope{review.ScopeLatestTurn})
	if res.Model != "m" {
		t.Fatalf("model = %q, want m", res.Model)
	}
	if got := res.Texts[review.ScopeLatestTurn]; got != want {
		t.Fatalf("latest_turn = %q, want %q", got, want)
	}
	if strings.ContainsRune(res.Texts[review.ScopeLatestTurn], utf8.RuneError) {
		t.Fatalf("latest_turn contains replacement rune: %q", res.Texts[review.ScopeLatestTurn])
	}
	if !res.Checkable || res.Stripped {
		t.Fatalf("checkable/stripped = %v/%v", res.Checkable, res.Stripped)
	}
}

func TestExtractScopesUTF8BOM(t *testing.T) {
	body := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"model":"m","messages":[{"role":"user","content":"带 BOM 的请求"}]}`)...)
	res := ExtractScopes("/v1/chat/completions", "application/json", body, true, []review.Scope{review.ScopeLatestTurn})
	if got := res.Texts[review.ScopeLatestTurn]; got != "带 BOM 的请求" {
		t.Fatalf("latest_turn = %q", got)
	}
	if res.Model != "m" {
		t.Fatalf("model = %q, want m", res.Model)
	}
}

func TestExtractScopesUTF16LEBody(t *testing.T) {
	want := `{"model":"m","messages":[{"role":"user","content":"你好，UTF-16"}]}`
	body := append([]byte{0xFF, 0xFE}, utf16LEBytes(want)...)
	res := ExtractScopes("/v1/chat/completions", "application/json; charset=utf-16", body, true, []review.Scope{review.ScopeLatestTurn})
	if got := res.Texts[review.ScopeLatestTurn]; got != "你好，UTF-16" {
		t.Fatalf("latest_turn = %q", got)
	}
}

func TestExtractScopesMultipartGBKField(t *testing.T) {
	want := "中文表单提示"
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", `form-data; name="prompt"`)
	h.Set("Content-Type", "text/plain; charset=gbk")
	part, err := mw.CreatePart(h)
	if err != nil {
		t.Fatalf("create part: %v", err)
	}
	if _, err := part.Write(gbkBytes(t, want)); err != nil {
		t.Fatalf("write part: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	res := ExtractScopes("/v1/audio/transcriptions", mw.FormDataContentType(), buf.Bytes(), false, nil)
	if got := res.Texts[review.ScopeLatestTurn]; got != want {
		t.Fatalf("multipart latest_turn = %q, want %q", got, want)
	}
}

func TestExtractFormGBKWithoutPartCharset(t *testing.T) {
	want := "无字符集声明的表单"
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormField("prompt")
	if err != nil {
		t.Fatalf("create field: %v", err)
	}
	if _, err := part.Write(gbkBytes(t, want)); err != nil {
		t.Fatalf("write field: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	res := Extract("/v1/audio/transcriptions", mw.FormDataContentType(), buf.Bytes(), false)
	if res.Text != want {
		t.Fatalf("form text = %q, want %q", res.Text, want)
	}
}

func TestExtractOutputGBKJSON(t *testing.T) {
	body := gbkBytes(t, `{"choices":[{"message":{"content":"模型回复中文"}}]}`)
	res := Output("application/json", body)
	if res.Text != "模型回复中文" {
		t.Fatalf("output text = %q", res.Text)
	}
}

func TestExtractOutputGBKSSE(t *testing.T) {
	body := gbkBytes(t, "data: {\"choices\":[{\"delta\":{\"content\":\"流式中文\"}}]}\n\ndata: [DONE]\n\n")
	res := Output("text/event-stream", body)
	if res.Text != "流式中文" {
		t.Fatalf("output SSE text = %q", res.Text)
	}
}
