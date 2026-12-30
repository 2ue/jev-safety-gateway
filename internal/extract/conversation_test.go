package extract

import (
	"encoding/base64"
	"strings"
	"testing"

	"safety-gateway/internal/review"
)

func TestExtractConversationMessagesOpenAI(t *testing.T) {
	body := []byte(`{
		"messages": [
			{"role":"system","content":"system prompt"},
			{"role":"user","content":"u1"},
			{"role":"assistant","content":"a1"},
			{"role":"user","content":"u2"},
			{"role":"assistant","content":"a2"},
			{"role":"tool","content":"tool out"}
		]
	}`)
	res := ExtractScopes("/v1/chat/completions", "application/json", body, false, []review.Scope{review.ScopeLatestTurn})
	want := []review.ConversationMessage{
		{Role: "user", Text: "u1"},
		{Role: "assistant", Text: "a1"},
		{Role: "user", Text: "u2"},
		{Role: "assistant", Text: "a2"},
		{Role: "tool", Text: "tool out"},
	}
	if len(res.Messages) != len(want) {
		t.Fatalf("messages = %+v, want %+v", res.Messages, want)
	}
	for i := range want {
		if res.Messages[i] != want[i] {
			t.Errorf("message %d = %+v, want %+v", i, res.Messages[i], want[i])
		}
	}
}

func TestExtractConversationMessagesAnthropicToolResult(t *testing.T) {
	body := []byte(`{
		"messages": [
			{"role":"user","content":"ask"},
			{"role":"assistant","content":[{"type":"text","text":"reply"}]},
			{"role":"user","content":[
				{"type":"text","text":"follow up"},
				{"type":"tool_result","tool_use_id":"t1","content":"tool output"}
			]}
		]
	}`)
	res := ExtractScopes("/v1/messages", "application/json", body, false, []review.Scope{review.ScopeLatestTurn})
	want := []review.ConversationMessage{
		{Role: "user", Text: "ask"},
		{Role: "assistant", Text: "reply"},
		{Role: "user", Text: "follow up"},
		{Role: "tool", Text: "tool output"},
	}
	if len(res.Messages) != len(want) {
		t.Fatalf("messages = %+v, want %+v", res.Messages, want)
	}
	for i := range want {
		if res.Messages[i] != want[i] {
			t.Errorf("message %d = %+v, want %+v", i, res.Messages[i], want[i])
		}
	}
	if res.Texts[review.ScopeLatestTurn] != "follow up\ntool output" {
		t.Errorf("latest_turn = %q, want follow up + tool output", res.Texts[review.ScopeLatestTurn])
	}
}

func TestExtractConversationMessagesResponsesAndGemini(t *testing.T) {
	responses := []byte(`{
		"instructions":"sys",
		"input":[
			{"role":"user","content":"u1"},
			{"role":"assistant","content":"a1"},
			{"type":"function_call_output","output":"out1"},
			{"role":"user","content":"u2"}
		]
	}`)
	res := ExtractScopes("/v1/responses", "application/json", responses, false, []review.Scope{review.ScopeLatestTurn})
	want := []review.ConversationMessage{
		{Role: "user", Text: "u1"},
		{Role: "assistant", Text: "a1"},
		{Role: "tool", Text: "out1"},
		{Role: "user", Text: "u2"},
	}
	if len(res.Messages) != len(want) {
		t.Fatalf("responses messages = %+v, want %+v", res.Messages, want)
	}
	for i := range want {
		if res.Messages[i] != want[i] {
			t.Errorf("responses message %d = %+v, want %+v", i, res.Messages[i], want[i])
		}
	}

	gemini := []byte(`{
		"systemInstruction":{"parts":[{"text":"sys"}]},
		"contents":[
			{"role":"user","parts":[{"text":"u1"}]},
			{"role":"model","parts":[{"text":"a1"}]},
			{"role":"user","parts":[
				{"text":"u2"},
				{"functionResponse":{"name":"f","response":{"result":"tool out"}}}
			]}
		]
	}`)
	res = ExtractScopes("/v1beta/models/gemini-pro:generateContent", "application/json", gemini, false, []review.Scope{review.ScopeLatestTurn})
	want = []review.ConversationMessage{
		{Role: "user", Text: "u1"},
		{Role: "assistant", Text: "a1"},
		{Role: "user", Text: "u2"},
		{Role: "tool", Text: "f\ntool out"},
	}
	if len(res.Messages) != len(want) {
		t.Fatalf("gemini messages = %+v, want %+v", res.Messages, want)
	}
	for i := range want {
		if res.Messages[i] != want[i] {
			t.Errorf("gemini message %d = %+v, want %+v", i, res.Messages[i], want[i])
		}
	}
}

func TestExtractConversationMessagesStripInjectedExpandBase64AndCap(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("decoded payload that is long enough"))
	body := []byte(`{
		"messages": [
			{"role":"user","content":"visible<system-reminder>hidden context</system-reminder> ` + encoded + `"},
			{"role":"assistant","content":"reply"}
		]
	}`)
	res := ExtractScopes("/v1/chat/completions", "application/json", body, true, []review.Scope{review.ScopeLatestTurn})
	if len(res.Messages) != 2 {
		t.Fatalf("messages = %+v, want 2", res.Messages)
	}
	if res.Messages[0].Text != "visible decoded payload that is long enough" {
		t.Errorf("processed message = %q, want stripped + expanded", res.Messages[0].Text)
	}
	if strings.Contains(res.Messages[0].Text, "hidden context") {
		t.Errorf("injected context leaked into recent messages: %q", res.Messages[0].Text)
	}

	var b strings.Builder
	b.WriteString(`{"messages":[`)
	for i := 0; i < 25; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"role":"user","content":"m`)
		b.WriteByte(byte('a' + i%26))
		b.WriteString(`"}`)
	}
	b.WriteString(`]}`)
	res = ExtractScopes("/v1/chat/completions", "application/json", []byte(b.String()), false, []review.Scope{review.ScopeLatestTurn})
	if len(res.Messages) != maxConversationMessages {
		t.Fatalf("capped messages = %d, want %d", len(res.Messages), maxConversationMessages)
	}
	if res.Messages[0].Text != "me" {
		t.Errorf("first capped message = %q, want me (message 5)", res.Messages[0].Text)
	}
}
