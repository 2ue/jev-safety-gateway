package extract

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"safety-gateway/internal/review"
)

func imgB64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestExtractImagesChatShapes(t *testing.T) {
	body := []byte(`{
		"messages":[
			{"role":"system","content":[{"type":"image_url","image_url":"https://example.com/sys.png"}]},
			{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.com/old.png"}}]},
			{"role":"user","content":[
				{"type":"text","text":"look"},
				{"type":"image_url","image_url":{"url":"https://example.com/new.png"}},
				{"type":"image_url","image_url":"data:image/png;base64,` + imgB64("hello") + `"}
			]}
		]
	}`)
	all := ExtractImages("/v1/chat/completions", "application/json", body, []review.Scope{review.ScopeLatestTurn, review.ScopeCurrentUser, review.ScopeUserHistory, review.ScopeSystem})
	if len(all) != 4 {
		t.Fatalf("all images = %d, want 4: %+v", len(all), all)
	}
	if all[0].Scope != review.ScopeSystem || all[1].Scope != review.ScopeUserHistory || all[2].Scope != review.ScopeCurrentUser || all[3].Scope != review.ScopeCurrentUser {
		t.Errorf("scopes = %v/%v/%v/%v", all[0].Scope, all[1].Scope, all[2].Scope, all[3].Scope)
	}
	if all[3].Kind != review.ImageDataURI || all[3].MIME != "image/png" || all[3].SizeBytes != 5 || all[3].Data == "" {
		t.Errorf("data uri ref = %+v", all[3])
	}
	if all[2].Kind != review.ImageURL || all[2].URL != "https://example.com/new.png" {
		t.Errorf("url ref = %+v", all[2])
	}

	// Scope filtering: latest_turn keeps only the last user message's images.
	latest := ExtractImages("/v1/chat/completions", "application/json", body, []review.Scope{review.ScopeLatestTurn})
	if len(latest) != 2 {
		t.Fatalf("latest_turn images = %d, want 2", len(latest))
	}
	for _, img := range latest {
		if img.Scope != review.ScopeCurrentUser {
			t.Errorf("latest_turn image scope = %q", img.Scope)
		}
	}
	history := ExtractImages("/v1/chat/completions", "application/json", body, []review.Scope{review.ScopeUserHistory})
	if len(history) != 1 || history[0].URL != "https://example.com/old.png" {
		t.Errorf("user_history images = %+v", history)
	}
	system := ExtractImages("/v1/chat/completions", "application/json", body, []review.Scope{review.ScopeSystem})
	if len(system) != 1 || system[0].URL != "https://example.com/sys.png" {
		t.Errorf("system images = %+v", system)
	}
}

func TestExtractImagesAnthropicAndResponsesAndGemini(t *testing.T) {
	anthropic := []byte(`{"messages":[{"role":"user","content":[
		{"type":"image","source":{"type":"base64","media_type":"image/jpeg","data":"` + imgB64("jpeg") + `"}},
		{"type":"image","source":{"type":"url","url":"https://example.com/a.webp"}}
	]}]}`)
	imgs := ExtractImages("/v1/messages", "application/json", anthropic, []review.Scope{review.ScopeCurrentUser})
	if len(imgs) != 2 || imgs[0].MIME != "image/jpeg" || imgs[0].SizeBytes != 4 || imgs[1].URL != "https://example.com/a.webp" {
		t.Errorf("anthropic images = %+v", imgs)
	}

	responses := []byte(`{"input":[{"role":"user","content":[{"type":"input_image","image_url":"https://example.com/r.png"}]}]}`)
	imgs = ExtractImages("/v1/responses", "application/json", responses, []review.Scope{review.ScopeCurrentUser})
	if len(imgs) != 1 || imgs[0].URL != "https://example.com/r.png" {
		t.Errorf("responses images = %+v", imgs)
	}

	gemini := []byte(`{"contents":[{"role":"user","parts":[
		{"inlineData":{"mimeType":"image/png","data":"` + imgB64("png") + `"}},
		{"fileData":{"mimeType":"image/gif","fileUri":"https://example.com/g.gif"}}
	]}]}`)
	imgs = ExtractImages("/v1beta/models/gemini-pro:generateContent", "application/json", gemini, []review.Scope{review.ScopeCurrentUser})
	if len(imgs) != 2 || imgs[0].Kind != review.ImageDataURI || imgs[0].SizeBytes != 3 || imgs[1].URL != "https://example.com/g.gif" {
		t.Errorf("gemini images = %+v", imgs)
	}
}

func TestExtractImagesGenericFallback(t *testing.T) {
	body := []byte(`{"foo":"see data:image/png;base64,` + imgB64("abc") + ` end","bar":{"image_url":"https://example.com/x.jpg"}}`)
	imgs := ExtractImages("/v1/unknown", "application/json", body, []review.Scope{review.ScopeCurrentUser})
	if len(imgs) != 2 {
		t.Fatalf("generic images = %d, want 2: %+v", len(imgs), imgs)
	}
}

func TestExtractImagesLimits(t *testing.T) {
	// Unsupported MIME.
	body := []byte(`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":"data:image/svg+xml;base64,` + imgB64("<svg/>") + `"}]}]}`)
	imgs := ExtractImages("/v1/chat/completions", "application/json", body, []review.Scope{review.ScopeCurrentUser})
	if len(imgs) != 1 || imgs[0].Skipped != "unsupported_mime" {
		t.Errorf("svg image = %+v, want unsupported_mime", imgs)
	}

	// Invalid data URI.
	body = []byte(`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":"data:image/png;base64,!!!"}]}]}`)
	imgs = ExtractImages("/v1/chat/completions", "application/json", body, []review.Scope{review.ScopeCurrentUser})
	if len(imgs) != 1 || imgs[0].Skipped != "invalid_data" {
		t.Errorf("invalid data image = %+v, want invalid_data", imgs)
	}

	// Invalid URLs.
	for _, u := range []string{"ftp://example.com/a.png", "https://user:pass@example.com/a.png", "https://example.com/" + strings.Repeat("a", 2100) + ".png", "not a url"} {
		body = []byte(`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":` + fmt.Sprintf("%q", u) + `}]}]}`)
		imgs = ExtractImages("/v1/chat/completions", "application/json", body, []review.Scope{review.ScopeCurrentUser})
		if len(imgs) != 1 || imgs[0].Skipped != "invalid_url" {
			t.Errorf("url %q: images = %+v, want invalid_url", u, imgs)
		}
	}

	// Too many images: 9 valid URLs, the 9th is skipped.
	var parts []string
	for i := 0; i < 9; i++ {
		parts = append(parts, fmt.Sprintf(`{"type":"image_url","image_url":"https://example.com/%d.png"}`, i))
	}
	body = []byte(`{"messages":[{"role":"user","content":[` + strings.Join(parts, ",") + `]}]}`)
	imgs = ExtractImages("/v1/chat/completions", "application/json", body, []review.Scope{review.ScopeCurrentUser})
	if len(imgs) != 9 {
		t.Fatalf("too-many images = %d, want 9", len(imgs))
	}
	if imgs[8].Skipped != "too_many" {
		t.Errorf("9th image skipped = %q, want too_many", imgs[8].Skipped)
	}

	// Single image over 5 MiB.
	big := base64.StdEncoding.EncodeToString(make([]byte, MaxImageBytes+1))
	body = []byte(`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":"data:image/png;base64,` + big + `"}]}]}`)
	imgs = ExtractImages("/v1/chat/completions", "application/json", body, []review.Scope{review.ScopeCurrentUser})
	if len(imgs) != 1 || imgs[0].Skipped != "too_large" || imgs[0].Data != "" {
		t.Errorf("big image = %+v, want too_large with data cleared", imgs)
	}
}

func TestExtractImagesTotalDataLimit(t *testing.T) {
	chunk := base64.StdEncoding.EncodeToString(make([]byte, 4500*1024))
	var parts []string
	for i := 0; i < 5; i++ {
		parts = append(parts, `{"type":"image_url","image_url":"data:image/png;base64,`+chunk+`"}`)
	}
	body := []byte(`{"messages":[{"role":"user","content":[` + strings.Join(parts, ",") + `]}]}`)
	imgs := ExtractImages("/v1/chat/completions", "application/json", body, []review.Scope{review.ScopeCurrentUser})
	if len(imgs) != 5 {
		t.Fatalf("images = %d, want 5", len(imgs))
	}
	if imgs[4].Skipped != "too_large" {
		t.Errorf("5th image skipped = %q, want too_large (total > 20 MiB)", imgs[4].Skipped)
	}
}

func TestExtractImagesNoImages(t *testing.T) {
	if imgs := ExtractImages("/v1/chat/completions", "application/json", []byte(`{"messages":[{"role":"user","content":"hi"}]}`), nil); len(imgs) != 0 {
		t.Errorf("images = %+v, want none", imgs)
	}
	if imgs := ExtractImages("/v1/chat/completions", "application/json", []byte(`not json`), nil); len(imgs) != 0 {
		t.Errorf("invalid json images = %+v, want none", imgs)
	}
}

func TestRedactImageURL(t *testing.T) {
	got := RedactImageURL("https://user:pass@example.com/a.png?token=secret#frag")
	if strings.Contains(got, "secret") || strings.Contains(got, "pass") || strings.Contains(got, "frag") {
		t.Errorf("RedactImageURL leaked: %q", got)
	}
	if !strings.HasPrefix(got, "https://example.com/a.png") {
		t.Errorf("RedactImageURL = %q", got)
	}
}

func TestExtractImagesJSONRoundTripNoDataLeak(t *testing.T) {
	body := []byte(`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":"data:image/png;base64,` + imgB64("secret-bytes") + `"}]}]}`)
	imgs := ExtractImages("/v1/chat/completions", "application/json", body, []review.Scope{review.ScopeCurrentUser})
	if len(imgs) != 1 {
		t.Fatalf("images = %d", len(imgs))
	}
	b, _ := json.Marshal(imgs[0])
	if strings.Contains(string(b), "secret") || strings.Contains(string(b), imgB64("secret-bytes")) {
		t.Errorf("marshaled ImageRef leaked data: %s", b)
	}
}
