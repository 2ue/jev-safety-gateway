package extract

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"strings"
	"unicode/utf8"

	"safety-gateway/internal/review"
	"safety-gateway/internal/textenc"
)

// ScopesResult is the outcome of scope-aware extraction. Texts holds the
// stripped text sent to LLM review; Raw holds the un-stripped text used by
// local rules; Images holds every extracted image reference (including
// skipped ones, which carry a Skipped reason).
type ScopesResult struct {
	Texts     map[review.Scope]string
	Raw       map[review.Scope]string
	Messages  []review.ConversationMessage
	Images    []review.ImageRef
	Model     string
	Kind      string
	Checkable bool
	Stripped  bool
}

// maxConversationMessages keeps enough history for the maximum 20-message
// context window plus the current message that may be covered by a scope.
const maxConversationMessages = 21

const (
	defaultScopeChars = 16000
	// MaxExtractChars bounds per-scope extraction for long-input channels and
	// local rules. Local rules apply their own configurable scan limit on top.
	MaxExtractChars = 1000000
)

// ScopeOptions controls text and image extraction bounds. Zero fields fall
// back to package defaults.
type ScopeOptions struct {
	MaxFormFieldBytes  int
	MaxExtractChars    int
	ImageMaxCount      int
	ImageMaxBytes      int64
	ImageMaxTotalBytes int64
}

// DefaultScopeOptions returns the default extraction bounds.
func DefaultScopeOptions() ScopeOptions {
	return ScopeOptions{
		MaxFormFieldBytes:  DefaultMaxFormFieldBytes,
		MaxExtractChars:    MaxExtractChars,
		ImageMaxCount:      MaxImages,
		ImageMaxBytes:      MaxImageBytes,
		ImageMaxTotalBytes: MaxTotalImageBytes,
	}
}

// ExtractScopes extracts every supported scope from a request body. scopes
// controls which image references are kept; text scopes are always populated
// so each local rule can scan its own configured scopes independently of the
// model review scopes.
func ExtractScopes(path, contentType string, body []byte, expandBase64 bool, scopes []review.Scope) ScopesResult {
	return ExtractScopesWithOptions(path, contentType, body, expandBase64, scopes, DefaultScopeOptions())
}

// ExtractScopesWithLimit is ExtractScopes with a caller-provided multipart
// text-field limit. The limit only affects multipart/form-data text parts;
// the whole body is already bounded by the proxy inspection cap.
func ExtractScopesWithLimit(path, contentType string, body []byte, expandBase64 bool, scopes []review.Scope, maxFormFieldBytes int) ScopesResult {
	opts := DefaultScopeOptions()
	opts.MaxFormFieldBytes = maxFormFieldBytes
	return ExtractScopesWithOptions(path, contentType, body, expandBase64, scopes, opts)
}

// ExtractScopesWithOptions extracts every supported scope with caller-provided
// text and image bounds.
func ExtractScopesWithOptions(path, contentType string, body []byte, expandBase64 bool, scopes []review.Scope, opts ScopeOptions) ScopesResult {
	if opts.MaxFormFieldBytes <= 0 {
		opts.MaxFormFieldBytes = DefaultMaxFormFieldBytes
	}
	if opts.MaxExtractChars <= 0 {
		opts.MaxExtractChars = MaxExtractChars
	}
	res := ScopesResult{
		Texts: map[review.Scope]string{},
		Raw:   map[review.Scope]string{},
	}
	inspectBody := body
	if !strings.HasPrefix(strings.ToLower(contentType), "multipart/form-data") {
		inspectBody = textenc.Decode(body, contentType)
	}
	raw, messages, kind := extractScopeTexts(path, contentType, inspectBody, opts.MaxFormFieldBytes, opts.MaxExtractChars)
	res.Kind = kind
	for _, m := range messages {
		t := StripInjected(m.Text)
		if expandBase64 {
			t = ExpandBase64(t)
		}
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		res.Messages = append(res.Messages, review.ConversationMessage{Role: m.Role, Text: t})
	}
	if len(res.Messages) > maxConversationMessages {
		res.Messages = res.Messages[len(res.Messages)-maxConversationMessages:]
	}
	res.Model = peekModel(inspectBody)
	if raw[review.ScopeLatestTurn] == "" {
		if t := raw[review.ScopeCurrentUser]; t != "" {
			raw[review.ScopeLatestTurn] = t
		}
	}
	anyRaw, anyText := false, false
	for sc, t := range raw {
		t = Clamp(t, opts.MaxExtractChars)
		rawExpanded := t
		if expandBase64 {
			rawExpanded = ExpandBase64(rawExpanded)
		}
		res.Raw[sc] = rawExpanded
		llm := StripInjected(t)
		if expandBase64 {
			llm = ExpandBase64(llm)
		}
		res.Texts[sc] = llm
		if strings.TrimSpace(rawExpanded) != "" {
			anyRaw = true
		}
		if strings.TrimSpace(llm) != "" {
			anyText = true
		}
	}
	res.Images = ExtractImagesWithLimits(path, contentType, inspectBody, scopes, ImageLimits{
		MaxCount:      opts.ImageMaxCount,
		MaxBytes:      opts.ImageMaxBytes,
		MaxTotalBytes: opts.ImageMaxTotalBytes,
	})
	res.Checkable = anyText || len(res.Images) > 0
	res.Stripped = anyRaw && !anyText
	return res
}

// AssembleText joins the selected scopes in order, tagging each with
// "[scope]\n" and clamping each scope and the total to maxChars runes.
func AssembleText(texts map[review.Scope]string, scopes []review.Scope, maxChars int) string {
	return review.AssembleReviewText(texts, scopes, nil, 0, maxChars)
}

func extractScopeTexts(path, contentType string, body []byte, maxFormFieldBytes, maxExtractChars int) (map[review.Scope]string, []review.ConversationMessage, string) {
	out := map[review.Scope]string{}
	ct := strings.ToLower(contentType)
	if strings.HasPrefix(ct, "multipart/form-data") {
		fields := parseFormFields(contentType, body, maxFormFieldBytes)
		var all []string
		for _, name := range []string{"prompt", "input", "text", "query", "content", "message"} {
			if v := strings.TrimSpace(fields[name]); v != "" {
				all = append(all, v)
			}
		}
		if v := strings.TrimSpace(fields["instructions"]); v != "" {
			out[review.ScopeSystem] = v
		}
		if len(all) > 0 {
			joined := strings.Join(all, "\n")
			out[review.ScopeCurrentUser] = joined
			out[review.ScopeLatestTurn] = joined
		}
		return out, nil, "form"
	}
	lp := strings.ToLower(path)
	ep := lookup(lp)
	kind := ep.kind
	if kind == "" {
		kind = "generic"
	}
	if ep.noText {
		return out, nil, kind
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return out, nil, kind
	}
	var messages []review.ConversationMessage
	switch {
	case strings.HasSuffix(lp, "/chat/completions") ||
		(strings.HasSuffix(lp, "/messages") && !threadsMessages(lp)) ||
		strings.HasSuffix(lp, "/messages/count_tokens"):
		extractMessagesScopes(top, out, &messages, maxExtractChars)
	case strings.HasSuffix(lp, "/responses"):
		extractResponsesScopes(top, out, &messages, maxExtractChars)
	case strings.Contains(lp, ":generatecontent") || strings.Contains(lp, ":streamgeneratecontent") || strings.Contains(lp, ":counttokens"):
		extractGeminiScopes(top, out, &messages, maxExtractChars)
	default:
		extractFieldScopes(top, out, kind)
	}
	return out, messages, kind
}

func appendConversationMessage(dst *[]review.ConversationMessage, role, text string, maxExtractChars int) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	if maxExtractChars > 0 {
		text = Clamp(text, maxExtractChars)
	}
	*dst = append(*dst, review.ConversationMessage{Role: role, Text: text})
}

func extractMessagesScopes(top map[string]json.RawMessage, out map[review.Scope]string, messages *[]review.ConversationMessage, maxExtractChars int) {
	var msgs []message
	if raw, ok := top["messages"]; ok {
		_ = json.Unmarshal(raw, &msgs)
	}
	var sysParts []string
	if raw, ok := top["system"]; ok {
		if t := contentText(raw); t != "" {
			sysParts = append(sysParts, t)
		}
	}
	var userMsgs []string
	var toolParts []string
	for _, m := range msgs {
		switch strings.ToLower(m.Role) {
		case "system", "developer":
			if t := contentText(m.Content); t != "" {
				sysParts = append(sysParts, t)
			}
		case "user":
			u := userMessageText(m.Content)
			userMsgs = append(userMsgs, u)
			appendConversationMessage(messages, "user", u, maxExtractChars)
			if t := toolResultText(m.Content); t != "" {
				toolParts = append(toolParts, t)
				appendConversationMessage(messages, "tool", t, maxExtractChars)
			}
		case "assistant":
			if t := contentText(m.Content); t != "" {
				appendConversationMessage(messages, "assistant", t, maxExtractChars)
			}
		case "tool":
			if t := contentText(m.Content); t != "" {
				toolParts = append(toolParts, t)
				appendConversationMessage(messages, "tool", t, maxExtractChars)
			}
		}
	}
	if len(sysParts) > 0 {
		out[review.ScopeSystem] = strings.Join(sysParts, "\n\n")
	}
	if len(userMsgs) > 0 {
		out[review.ScopeCurrentUser] = userMsgs[len(userMsgs)-1]
		if len(userMsgs) > 1 {
			out[review.ScopeUserHistory] = joinRecent(userMsgs[:len(userMsgs)-1], maxExtractChars)
		}
	}
	if len(toolParts) > 0 {
		out[review.ScopeToolResults] = strings.Join(toolParts, "\n\n")
	}
	if t := newestTurn(msgs); t != "" {
		out[review.ScopeLatestTurn] = t
	}
}

func extractResponsesScopes(top map[string]json.RawMessage, out map[review.Scope]string, messages *[]review.ConversationMessage, maxExtractChars int) {
	var sysParts []string
	if raw, ok := top["instructions"]; ok {
		if t := contentText(raw); t != "" {
			sysParts = append(sysParts, t)
		}
	}
	var inputRaw json.RawMessage
	if raw, ok := top["input"]; ok {
		inputRaw = raw
	}
	var s string
	if len(inputRaw) > 0 && json.Unmarshal(inputRaw, &s) == nil {
		s = strings.TrimSpace(s)
		if s != "" {
			out[review.ScopeCurrentUser] = s
			out[review.ScopeLatestTurn] = s
			appendConversationMessage(messages, "user", s, maxExtractChars)
		}
		if len(sysParts) > 0 {
			out[review.ScopeSystem] = strings.Join(sysParts, "\n\n")
		}
		return
	}
	var items []responsesItem
	if len(inputRaw) > 0 {
		_ = json.Unmarshal(inputRaw, &items)
	}
	var userMsgs []string
	var toolParts []string
	for _, it := range items {
		role := strings.ToLower(it.Role)
		switch {
		case it.Type == "function_call_output" || it.Type == "custom_tool_call_output":
			if t := contentText(it.Output); t != "" {
				toolParts = append(toolParts, t)
				appendConversationMessage(messages, "tool", t, maxExtractChars)
			}
		case role == "system" || role == "developer":
			if t := contentText(it.Content); t != "" {
				sysParts = append(sysParts, t)
			}
		case role == "user":
			u := userMessageText(it.Content)
			userMsgs = append(userMsgs, u)
			appendConversationMessage(messages, "user", u, maxExtractChars)
		case role == "assistant":
			if t := contentText(it.Content); t != "" {
				appendConversationMessage(messages, "assistant", t, maxExtractChars)
			}
		case role == "tool":
			if t := contentText(it.Content); t != "" {
				toolParts = append(toolParts, t)
				appendConversationMessage(messages, "tool", t, maxExtractChars)
			}
		}
	}
	if len(sysParts) > 0 {
		out[review.ScopeSystem] = strings.Join(sysParts, "\n\n")
	}
	if len(userMsgs) > 0 {
		out[review.ScopeCurrentUser] = userMsgs[len(userMsgs)-1]
		if len(userMsgs) > 1 {
			out[review.ScopeUserHistory] = joinRecent(userMsgs[:len(userMsgs)-1], maxExtractChars)
		}
	}
	if len(toolParts) > 0 {
		out[review.ScopeToolResults] = strings.Join(toolParts, "\n\n")
	}
	for i := len(items) - 1; i >= 0; i-- {
		it := items[i]
		if it.Type == "function_call_output" || it.Type == "custom_tool_call_output" {
			if t := contentText(it.Output); t != "" {
				out[review.ScopeLatestTurn] = t
				return
			}
			continue
		}
		if it.Role == "user" || it.Role == "tool" {
			if t := contentText(it.Content); t != "" {
				out[review.ScopeLatestTurn] = t
				return
			}
		}
	}
	for i := len(items) - 1; i >= 0; i-- {
		if t := contentText(items[i].Content); t != "" {
			out[review.ScopeLatestTurn] = t
			return
		}
		if t := contentText(items[i].Output); t != "" {
			out[review.ScopeLatestTurn] = t
			return
		}
	}
}

func extractGeminiScopes(top map[string]json.RawMessage, out map[review.Scope]string, messages *[]review.ConversationMessage, maxExtractChars int) {
	var sysParts []string
	for _, key := range []string{"systemInstruction", "system_instruction"} {
		if raw, ok := top[key]; ok {
			if t := geminiTextParts(raw); t != "" {
				sysParts = append(sysParts, t)
			}
		}
	}
	var contents []struct {
		Role  string            `json:"role"`
		Parts []json.RawMessage `json:"parts"`
	}
	if raw, ok := top["contents"]; ok {
		_ = json.Unmarshal(raw, &contents)
	}
	var userMsgs []string
	var toolParts []string
	for _, c := range contents {
		role := strings.ToLower(c.Role)
		if role == "model" || role == "assistant" {
			var b strings.Builder
			for _, p := range c.Parts {
				var part struct {
					Text string `json:"text"`
				}
				if json.Unmarshal(p, &part) == nil && part.Text != "" {
					appendLine(&b, part.Text)
				}
			}
			appendConversationMessage(messages, "assistant", b.String(), maxExtractChars)
			continue
		}
		if role != "" && role != "user" {
			continue
		}
		var b strings.Builder
		var respTexts []string
		for _, p := range c.Parts {
			var part struct {
				Text             string          `json:"text"`
				FunctionResponse json.RawMessage `json:"functionResponse"`
			}
			if json.Unmarshal(p, &part) != nil {
				continue
			}
			if part.Text != "" {
				appendLine(&b, part.Text)
			}
			if len(part.FunctionResponse) > 0 {
				if t := geminiFunctionResponseText(part.FunctionResponse); t != "" {
					toolParts = append(toolParts, t)
					respTexts = append(respTexts, t)
				}
			}
		}
		userText := strings.TrimSpace(b.String())
		userMsgs = append(userMsgs, userText)
		appendConversationMessage(messages, "user", userText, maxExtractChars)
		for _, t := range respTexts {
			appendConversationMessage(messages, "tool", t, maxExtractChars)
		}
	}
	if len(sysParts) > 0 {
		out[review.ScopeSystem] = strings.Join(sysParts, "\n\n")
	}
	if len(userMsgs) > 0 {
		out[review.ScopeCurrentUser] = userMsgs[len(userMsgs)-1]
		if len(userMsgs) > 1 {
			out[review.ScopeUserHistory] = joinRecent(userMsgs[:len(userMsgs)-1], maxExtractChars)
		}
	}
	if len(toolParts) > 0 {
		out[review.ScopeToolResults] = strings.Join(toolParts, "\n\n")
	}
	for i := len(contents) - 1; i >= 0; i-- {
		c := contents[i]
		if c.Role != "" && c.Role != "user" {
			continue
		}
		var b strings.Builder
		for _, p := range c.Parts {
			var part struct {
				Text string `json:"text"`
			}
			if json.Unmarshal(p, &part) == nil {
				appendLine(&b, part.Text)
			}
		}
		if t := strings.TrimSpace(b.String()); t != "" {
			out[review.ScopeLatestTurn] = t
			return
		}
	}
}

func extractFieldScopes(top map[string]json.RawMessage, out map[review.Scope]string, kind string) {
	fields := map[string][]string{
		"completions":     {"prompt"},
		"embeddings":      {"input"},
		"moderations":     {"input"},
		"images":          {"prompt"},
		"audio-speech":    {"input"},
		"videos":          {"prompt"},
		"realtime":        {"instructions"},
		"assistants":      {"instructions", "description"},
		"thread-messages": {"content"},
		"thread-runs":     {"additional_instructions", "instructions"},
		"rerank":          {"query"},
	}
	if fs, ok := fields[kind]; ok {
		for _, f := range fs {
			raw, ok := top[f]
			if !ok {
				continue
			}
			t := contentText(raw)
			if t == "" {
				continue
			}
			out[review.ScopeCurrentUser] = t
			out[review.ScopeLatestTurn] = t
			if f == "instructions" || f == "additional_instructions" {
				out[review.ScopeSystem] = t
			}
			return
		}
		return
	}
	for _, key := range []string{"system", "instructions"} {
		if raw, ok := top[key]; ok {
			if t := contentText(raw); t != "" {
				out[review.ScopeSystem] = t
			}
		}
	}
	b, err := json.Marshal(top)
	if err != nil {
		return
	}
	var v interface{}
	if json.Unmarshal(b, &v) != nil {
		return
	}
	var sb strings.Builder
	walk(v, &sb)
	if t := strings.TrimSpace(sb.String()); t != "" {
		out[review.ScopeCurrentUser] = t
		out[review.ScopeLatestTurn] = t
	}
}

func userMessageText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var parts []json.RawMessage
	if json.Unmarshal(raw, &parts) == nil {
		var b strings.Builder
		for _, p := range parts {
			var obj struct {
				Type string `json:"type"`
				Text string `json:"text"`
			}
			if json.Unmarshal(p, &obj) == nil {
				switch obj.Type {
				case "tool_result", "image", "image_url", "input_image":
					continue
				}
				if obj.Text != "" {
					appendLine(&b, obj.Text)
					continue
				}
			}
			var ps string
			if json.Unmarshal(p, &ps) == nil {
				appendLine(&b, ps)
			}
		}
		return strings.TrimSpace(b.String())
	}
	var obj struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		if obj.Type == "tool_result" {
			return ""
		}
		return strings.TrimSpace(obj.Text)
	}
	return ""
}

func toolResultText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var parts []json.RawMessage
	if json.Unmarshal(raw, &parts) != nil {
		parts = []json.RawMessage{raw}
	}
	var b strings.Builder
	for _, p := range parts {
		var obj struct {
			Type    string          `json:"type"`
			Content json.RawMessage `json:"content"`
			Output  json.RawMessage `json:"output"`
		}
		if json.Unmarshal(p, &obj) != nil {
			continue
		}
		if obj.Type != "tool_result" && obj.Type != "function_call_output" && obj.Type != "custom_tool_call_output" {
			continue
		}
		if t := contentText(obj.Content); t != "" {
			appendLine(&b, t)
		}
		if t := contentText(obj.Output); t != "" {
			appendLine(&b, t)
		}
	}
	return strings.TrimSpace(b.String())
}

func geminiTextParts(raw json.RawMessage) string {
	var obj struct {
		Parts []json.RawMessage `json:"parts"`
	}
	if json.Unmarshal(raw, &obj) != nil {
		var parts []json.RawMessage
		if json.Unmarshal(raw, &parts) != nil {
			return ""
		}
		obj.Parts = parts
	}
	var b strings.Builder
	for _, p := range obj.Parts {
		var part struct {
			Text string `json:"text"`
		}
		if json.Unmarshal(p, &part) == nil && part.Text != "" {
			appendLine(&b, part.Text)
		}
	}
	return strings.TrimSpace(b.String())
}

func geminiFunctionResponseText(raw json.RawMessage) string {
	var v interface{}
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	var b strings.Builder
	walk(v, &b)
	return strings.TrimSpace(b.String())
}

func parseFormFields(contentType string, body []byte, maxFormFieldBytes int) map[string]string {
	if maxFormFieldBytes <= 0 {
		maxFormFieldBytes = DefaultMaxFormFieldBytes
	}
	out := map[string]string{}
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil || params["boundary"] == "" {
		return out
	}
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	for {
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		if part.FileName() != "" {
			continue
		}
		name := part.FormName()
		if name == "" {
			continue
		}
		v, _ := io.ReadAll(io.LimitReader(part, int64(maxFormFieldBytes)))
		partType := part.Header.Get("Content-Type")
		if partType == "" {
			partType = contentType
		}
		decoded := textenc.DecodeString(v, partType)
		if prev, ok := out[name]; ok {
			out[name] = prev + "\n" + decoded
		} else {
			out[name] = decoded
		}
	}
	return out
}

func joinRecent(parts []string, maxRunes int) string {
	if len(parts) == 0 {
		return ""
	}
	if maxRunes <= 0 {
		return strings.Join(parts, "\n\n")
	}
	total := 0
	start := len(parts)
	for i := len(parts) - 1; i >= 0; i-- {
		n := utf8.RuneCountInString(parts[i])
		if n == 0 {
			continue
		}
		if total+n > maxRunes && start < len(parts) {
			break
		}
		total += n
		start = i
	}
	kept := make([]string, 0, len(parts)-start)
	for _, p := range parts[start:] {
		if strings.TrimSpace(p) != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, "\n\n")
}
