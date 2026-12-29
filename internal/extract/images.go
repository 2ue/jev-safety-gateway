package extract

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	"safety-gateway/internal/review"
)

const (
	MaxImages          = 8
	MaxImageBytes      = 5 << 20
	MaxTotalImageBytes = 20 << 20
	MaxImageURLLen     = 2048
)

// ImageLimits controls image extraction bounds. Zero fields fall back to the
// package defaults.
type ImageLimits struct {
	MaxCount      int
	MaxBytes      int64
	MaxTotalBytes int64
}

// DefaultImageLimits returns the default image extraction bounds.
func DefaultImageLimits() ImageLimits {
	return ImageLimits{MaxCount: MaxImages, MaxBytes: MaxImageBytes, MaxTotalBytes: MaxTotalImageBytes}
}

func (l ImageLimits) normalized() ImageLimits {
	if l.MaxCount <= 0 {
		l.MaxCount = MaxImages
	}
	if l.MaxBytes <= 0 {
		l.MaxBytes = MaxImageBytes
	}
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = MaxTotalImageBytes
	}
	return l
}

var allowedImageMIME = map[string]bool{
	"image/png":  true,
	"image/jpeg": true,
	"image/webp": true,
	"image/gif":  true,
}

type imageCandidate struct {
	ref        review.ImageRef
	latestTurn bool
}

// ExtractImages pulls image references out of a request body. It never
// downloads remote images; URLs are validated and handed to providers that
// support them. Images outside the selected scopes are dropped.
func ExtractImages(path, contentType string, body []byte, scopes []review.Scope) []review.ImageRef {
	return ExtractImagesWithLimits(path, contentType, body, scopes, DefaultImageLimits())
}

// ExtractImagesWithLimits pulls image references out of a request body using
// caller-provided bounds.
func ExtractImagesWithLimits(path, contentType string, body []byte, scopes []review.Scope, limits ImageLimits) []review.ImageRef {
	if len(scopes) == 0 {
		scopes = []review.Scope{review.ScopeLatestTurn}
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return nil
	}
	lp := strings.ToLower(path)
	var cands []imageCandidate
	switch {
	case strings.HasSuffix(lp, "/chat/completions") ||
		(strings.HasSuffix(lp, "/messages") && !threadsMessages(lp)) ||
		strings.HasSuffix(lp, "/messages/count_tokens"):
		cands = collectMessageImages(top)
	case strings.HasSuffix(lp, "/responses"):
		cands = collectResponsesImages(top)
	case strings.Contains(lp, ":generatecontent") || strings.Contains(lp, ":streamgeneratecontent") || strings.Contains(lp, ":counttokens"):
		cands = collectGeminiImages(top)
	default:
		cands = collectGenericImages(top)
	}
	if len(cands) == 0 {
		cands = collectGenericImages(top)
	}
	out := make([]review.ImageRef, 0, len(cands))
	for _, c := range cands {
		if !imageScopeSelected(c, scopes) {
			continue
		}
		out = append(out, c.ref)
	}
	return finalizeImages(out, limits)
}

func imageScopeSelected(c imageCandidate, scopes []review.Scope) bool {
	for _, sc := range scopes {
		if sc == c.ref.Scope {
			return true
		}
		if sc == review.ScopeLatestTurn && c.latestTurn {
			return true
		}
	}
	return false
}

func collectMessageImages(top map[string]json.RawMessage) []imageCandidate {
	var msgs []message
	if raw, ok := top["messages"]; ok {
		_ = json.Unmarshal(raw, &msgs)
	}
	lastUser := -1
	for i, m := range msgs {
		if strings.ToLower(m.Role) == "user" {
			lastUser = i
		}
	}
	var out []imageCandidate
	for i, m := range msgs {
		role := strings.ToLower(m.Role)
		var scope review.Scope
		switch role {
		case "system", "developer":
			scope = review.ScopeSystem
		case "user":
			if i == lastUser {
				scope = review.ScopeCurrentUser
			} else {
				scope = review.ScopeUserHistory
			}
		case "tool":
			scope = review.ScopeToolResults
		default:
			continue
		}
		latest := lastUser >= 0 && i >= lastUser && (role == "user" || role == "tool")
		for _, ref := range imagesFromContent(m.Content, scope, i) {
			out = append(out, imageCandidate{ref: ref, latestTurn: latest})
		}
	}
	return out
}

func collectResponsesImages(top map[string]json.RawMessage) []imageCandidate {
	var inputRaw json.RawMessage
	if raw, ok := top["input"]; ok {
		inputRaw = raw
	}
	var items []responsesItem
	if len(inputRaw) > 0 {
		_ = json.Unmarshal(inputRaw, &items)
	}
	lastUser := -1
	for i, it := range items {
		if strings.ToLower(it.Role) == "user" {
			lastUser = i
		}
	}
	var out []imageCandidate
	for i, it := range items {
		role := strings.ToLower(it.Role)
		var scope review.Scope
		switch {
		case it.Type == "function_call_output" || it.Type == "custom_tool_call_output":
			scope = review.ScopeToolResults
		case role == "system" || role == "developer":
			scope = review.ScopeSystem
		case role == "user":
			if i == lastUser {
				scope = review.ScopeCurrentUser
			} else {
				scope = review.ScopeUserHistory
			}
		case role == "tool":
			scope = review.ScopeToolResults
		default:
			continue
		}
		latest := lastUser >= 0 && i >= lastUser &&
			(role == "user" || role == "tool" || it.Type == "function_call_output" || it.Type == "custom_tool_call_output")
		for _, ref := range imagesFromContent(it.Content, scope, i) {
			out = append(out, imageCandidate{ref: ref, latestTurn: latest})
		}
	}
	return out
}

func collectGeminiImages(top map[string]json.RawMessage) []imageCandidate {
	var contents []struct {
		Role  string            `json:"role"`
		Parts []json.RawMessage `json:"parts"`
	}
	if raw, ok := top["contents"]; ok {
		_ = json.Unmarshal(raw, &contents)
	}
	lastUser := -1
	for i, c := range contents {
		if c.Role == "" || strings.ToLower(c.Role) == "user" {
			lastUser = i
		}
	}
	var out []imageCandidate
	for i, c := range contents {
		role := strings.ToLower(c.Role)
		if role != "" && role != "user" {
			continue
		}
		scope := review.ScopeUserHistory
		if i == lastUser {
			scope = review.ScopeCurrentUser
		}
		for _, p := range c.Parts {
			var part struct {
				InlineData *struct {
					MimeType string `json:"mimeType"`
					Data     string `json:"data"`
				} `json:"inlineData"`
				FileData *struct {
					MimeType string `json:"mimeType"`
					FileURI  string `json:"fileUri"`
				} `json:"fileData"`
				FunctionResponse json.RawMessage `json:"functionResponse"`
			}
			if json.Unmarshal(p, &part) != nil {
				continue
			}
			if part.InlineData != nil && part.InlineData.Data != "" {
				mime := strings.ToLower(part.InlineData.MimeType)
				if mime == "" {
					mime = "image/png"
				}
				ref := review.ImageRef{Scope: scope, MessageIndex: i, Kind: review.ImageDataURI, MIME: mime, Data: part.InlineData.Data}
				out = append(out, imageCandidate{ref: ref, latestTurn: i == lastUser})
			}
			if part.FileData != nil && part.FileData.FileURI != "" {
				ref := review.ImageRef{Scope: scope, MessageIndex: i, Kind: review.ImageURL, URL: part.FileData.FileURI, MIME: strings.ToLower(part.FileData.MimeType)}
				out = append(out, imageCandidate{ref: ref, latestTurn: i == lastUser})
			}
			if len(part.FunctionResponse) > 0 {
				for _, ref := range imagesFromRaw(part.FunctionResponse, review.ScopeToolResults, i) {
					out = append(out, imageCandidate{ref: ref})
				}
			}
		}
	}
	return out
}

func collectGenericImages(top map[string]json.RawMessage) []imageCandidate {
	b, err := json.Marshal(top)
	if err != nil {
		return nil
	}
	var v interface{}
	if json.Unmarshal(b, &v) != nil {
		return nil
	}
	var out []imageCandidate
	walkImages(v, "", &out)
	return out
}

func walkImages(v interface{}, key string, out *[]imageCandidate) {
	switch t := v.(type) {
	case string:
		if strings.Contains(strings.ToLower(t), "data:image/") {
			for _, du := range findDataURIs(t) {
				if ref, ok := makeImageRef(du, review.ScopeCurrentUser, 0); ok {
					*out = append(*out, imageCandidate{ref: ref, latestTurn: true})
				}
			}
			return
		}
		if key == "image_url" || key == "fileUri" || key == "file_uri" || (key == "url" && looksLikeImageURL(t)) {
			if ref, ok := makeImageRef(t, review.ScopeCurrentUser, 0); ok {
				*out = append(*out, imageCandidate{ref: ref, latestTurn: true})
			}
		}
	case []interface{}:
		for _, e := range t {
			walkImages(e, key, out)
		}
	case map[string]interface{}:
		handled := map[string]bool{}
		if src, ok := t["source"]; ok {
			handled["source"] = true
			if refs := imagesFromSourceValue(src, review.ScopeCurrentUser, 0); len(refs) > 0 {
				for _, ref := range refs {
					*out = append(*out, imageCandidate{ref: ref, latestTurn: true})
				}
			}
		}
		if iu, ok := t["image_url"]; ok {
			handled["image_url"] = true
			if u := extractURLValueAny(iu); u != "" {
				if ref, ok := makeImageRef(u, review.ScopeCurrentUser, 0); ok {
					*out = append(*out, imageCandidate{ref: ref, latestTurn: true})
				}
			}
		}
		if u, ok := t["url"]; ok {
			handled["url"] = true
			if s, ok := u.(string); ok && looksLikeImageURL(s) {
				if ref, ok := makeImageRef(s, review.ScopeCurrentUser, 0); ok {
					*out = append(*out, imageCandidate{ref: ref, latestTurn: true})
				}
			}
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			if handled[k] {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			walkImages(t[k], k, out)
		}
	}
}

func imagesFromRaw(raw json.RawMessage, scope review.Scope, msgIndex int) []review.ImageRef {
	var v interface{}
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	var cands []imageCandidate
	walkImages(v, "", &cands)
	out := make([]review.ImageRef, 0, len(cands))
	for _, c := range cands {
		c.ref.Scope = scope
		c.ref.MessageIndex = msgIndex
		out = append(out, c.ref)
	}
	return out
}

func imagesFromContent(raw json.RawMessage, scope review.Scope, msgIndex int) []review.ImageRef {
	if len(raw) == 0 {
		return nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return imagesFromString(s, scope, msgIndex)
	}
	var parts []json.RawMessage
	if json.Unmarshal(raw, &parts) == nil {
		var out []review.ImageRef
		for _, p := range parts {
			out = append(out, imagesFromPart(p, scope, msgIndex)...)
		}
		return out
	}
	return imagesFromPart(raw, scope, msgIndex)
}

func imagesFromPart(raw json.RawMessage, scope review.Scope, msgIndex int) []review.ImageRef {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return imagesFromString(s, scope, msgIndex)
		}
		return nil
	}
	var out []review.ImageRef
	if iu, ok := obj["image_url"]; ok {
		if u := extractURLValue(iu); u != "" {
			if ref, ok := makeImageRef(u, scope, msgIndex); ok {
				out = append(out, ref)
			}
		}
	}
	if src, ok := obj["source"]; ok {
		out = append(out, imagesFromSourceValue(src, scope, msgIndex)...)
	}
	if id, ok := obj["inlineData"]; ok {
		var d struct {
			MimeType string `json:"mimeType"`
			Data     string `json:"data"`
		}
		if json.Unmarshal(id, &d) == nil && d.Data != "" {
			mime := strings.ToLower(d.MimeType)
			if mime == "" {
				mime = "image/png"
			}
			out = append(out, review.ImageRef{Scope: scope, MessageIndex: msgIndex, Kind: review.ImageDataURI, MIME: mime, Data: d.Data})
		}
	}
	if fd, ok := obj["fileData"]; ok {
		var d struct {
			MimeType string `json:"mimeType"`
			FileURI  string `json:"fileUri"`
		}
		if json.Unmarshal(fd, &d) == nil && d.FileURI != "" {
			if ref, ok := makeImageRef(d.FileURI, scope, msgIndex); ok {
				ref.MIME = strings.ToLower(d.MimeType)
				out = append(out, ref)
			}
		}
	}
	if u, ok := obj["url"]; ok {
		var us string
		if json.Unmarshal(u, &us) == nil && us != "" {
			if ref, ok := makeImageRef(us, scope, msgIndex); ok {
				out = append(out, ref)
			}
		}
	}
	return out
}

func imagesFromSourceValue(raw interface{}, scope review.Scope, msgIndex int) []review.ImageRef {
	var so struct {
		Type      string `json:"type"`
		MediaType string `json:"media_type"`
		Data      string `json:"data"`
		URL       string `json:"url"`
	}
	switch t := raw.(type) {
	case json.RawMessage:
		if json.Unmarshal(t, &so) != nil {
			return nil
		}
	case []byte:
		if json.Unmarshal(t, &so) != nil {
			return nil
		}
	case map[string]interface{}:
		so.Type, _ = t["type"].(string)
		so.MediaType, _ = t["media_type"].(string)
		so.Data, _ = t["data"].(string)
		so.URL, _ = t["url"].(string)
	default:
		return nil
	}
	switch strings.ToLower(so.Type) {
	case "base64":
		if so.Data == "" {
			return nil
		}
		mime := strings.ToLower(so.MediaType)
		if mime == "" {
			mime = "image/png"
		}
		return []review.ImageRef{{Scope: scope, MessageIndex: msgIndex, Kind: review.ImageDataURI, MIME: mime, Data: so.Data}}
	case "url":
		if ref, ok := makeImageRef(so.URL, scope, msgIndex); ok {
			return []review.ImageRef{ref}
		}
	}
	return nil
}

func imagesFromString(s string, scope review.Scope, msgIndex int) []review.ImageRef {
	var out []review.ImageRef
	for _, du := range findDataURIs(s) {
		if ref, ok := makeImageRef(du, scope, msgIndex); ok {
			out = append(out, ref)
		}
	}
	return out
}

func extractURLValue(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var obj struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return strings.TrimSpace(obj.URL)
	}
	return ""
}

func extractURLValueAny(v interface{}) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case map[string]interface{}:
		if s, ok := t["url"].(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func makeImageRef(s string, scope review.Scope, msgIndex int) (review.ImageRef, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return review.ImageRef{}, false
	}
	ref := review.ImageRef{Scope: scope, MessageIndex: msgIndex}
	if strings.HasPrefix(strings.ToLower(s), "data:") {
		ref.Kind = review.ImageDataURI
		mime, payload, ok := splitDataURI(s)
		if !ok {
			ref.Skipped = "invalid_data"
			return ref, true
		}
		ref.MIME = mime
		ref.Data = payload
		return ref, true
	}
	ref.Kind = review.ImageURL
	ref.URL = s
	return ref, true
}

func splitDataURI(s string) (mime string, payload string, ok bool) {
	if len(s) < len("data:") || !strings.EqualFold(s[:len("data:")], "data:") {
		return "", "", false
	}
	rest := s[len("data:"):]
	comma := strings.IndexByte(rest, ',')
	if comma < 0 {
		return "", "", false
	}
	meta := rest[:comma]
	payload = rest[comma+1:]
	parts := strings.Split(meta, ";")
	mime = strings.ToLower(strings.TrimSpace(parts[0]))
	if mime == "" {
		mime = "text/plain"
	}
	isBase64 := false
	for _, p := range parts[1:] {
		if strings.EqualFold(strings.TrimSpace(p), "base64") {
			isBase64 = true
		}
	}
	if !isBase64 || payload == "" {
		return mime, "", false
	}
	return mime, payload, true
}

func finalizeImages(refs []review.ImageRef, limits ImageLimits) []review.ImageRef {
	limits = limits.normalized()
	out := make([]review.ImageRef, 0, len(refs))
	validCount := 0
	totalData := int64(0)
	for _, ref := range refs {
		if ref.Skipped != "" {
			out = append(out, ref)
			continue
		}
		if ref.Kind == review.ImageDataURI {
			mime := strings.ToLower(ref.MIME)
			if !allowedImageMIME[mime] {
				ref.Skipped = "unsupported_mime"
				ref.Data = ""
				out = append(out, ref)
				continue
			}
			if ref.Data == "" {
				ref.Skipped = "invalid_data"
				out = append(out, ref)
				continue
			}
			decoded, err := decodeBase64Flexible(ref.Data)
			if err != nil {
				ref.Skipped = "invalid_data"
				ref.Data = ""
				out = append(out, ref)
				continue
			}
			size := int64(len(decoded))
			ref.SizeBytes = size
			if size > limits.MaxBytes || totalData+size > limits.MaxTotalBytes {
				ref.Skipped = "too_large"
				ref.Data = ""
				out = append(out, ref)
				continue
			}
			if validCount >= limits.MaxCount {
				ref.Skipped = "too_many"
				ref.Data = ""
				out = append(out, ref)
				continue
			}
			totalData += size
			validCount++
			out = append(out, ref)
			continue
		}
		if !validateImageURL(ref.URL) {
			ref.Skipped = "invalid_url"
			out = append(out, ref)
			continue
		}
		if validCount >= limits.MaxCount {
			ref.Skipped = "too_many"
			out = append(out, ref)
			continue
		}
		validCount++
		out = append(out, ref)
	}
	return out
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func validateImageURL(s string) bool {
	if s == "" || len(s) > MaxImageURLLen {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.Host == "" || u.User != nil {
		return false
	}
	return true
}

func looksLikeImageURL(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(lower, "data:image/") {
		return true
	}
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return false
	}
	if i := strings.IndexAny(lower, "?#"); i >= 0 {
		lower = lower[:i]
	}
	for _, ext := range []string{".png", ".jpg", ".jpeg", ".webp", ".gif"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func findDataURIs(s string) []string {
	lower := strings.ToLower(s)
	var out []string
	for from := 0; from < len(s); {
		i := strings.Index(lower[from:], "data:image/")
		if i < 0 {
			break
		}
		start := from + i
		comma := strings.IndexByte(s[start:], ',')
		if comma < 0 {
			break
		}
		end := start + comma + 1
		for end < len(s) {
			c := s[end]
			if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
				c == '+' || c == '/' || c == '=' || c == '-' || c == '_' {
				end++
				continue
			}
			break
		}
		out = append(out, s[start:end])
		from = end
		if from >= len(s) {
			break
		}
	}
	return out
}

// RedactImageURL strips query and fragment from a URL and clamps it for audit
// output. Data URIs are never passed through this function.
func RedactImageURL(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return Clamp(s, 512)
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.User = nil
	return Clamp(u.String(), 512)
}
