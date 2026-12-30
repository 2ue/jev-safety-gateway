package review

import (
	"sort"
	"strings"
	"unicode/utf8"
)

// ConversationMessage is one chronological message extracted for the optional
// recent-context window. Roles are normalized to user, assistant or tool.
type ConversationMessage struct {
	Role string `json:"role"`
	Text string `json:"text"`
}

const (
	defaultReviewChars = 16000
	recentContextHead  = "[recent_context]\n"
)

type scopeBlock struct {
	scope Scope
	text  string
}

// AssembleReviewText joins selected scopes, removes exact duplicate blocks,
// and optionally prepends a bounded recent conversation window.
func AssembleReviewText(texts map[Scope]string, scopes []Scope, messages []ConversationMessage, contextMessages int, maxChars int) string {
	out, _ := AssembleReviewTextDetailed(texts, scopes, messages, contextMessages, maxChars)
	return out
}

// AssembleReviewTextDetailed is AssembleReviewText with an overflow flag used
// to drive input_overflow_policy and audit input_clamped.
func AssembleReviewTextDetailed(texts map[Scope]string, scopes []Scope, messages []ConversationMessage, contextMessages int, maxChars int) (string, bool) {
	if maxChars <= 0 {
		maxChars = defaultReviewChars
	}
	if contextMessages < 0 {
		contextMessages = 0
	}

	entries := make([]scopeBlock, 0, len(scopes))
	indexByText := make(map[string]int, len(scopes))
	for _, sc := range scopes {
		t := strings.TrimSpace(texts[sc])
		if t == "" {
			continue
		}
		if idx, ok := indexByText[t]; ok {
			if scopePriority(sc) < scopePriority(entries[idx].scope) {
				entries[idx].scope = sc
			}
			continue
		}
		indexByText[t] = len(entries)
		entries = append(entries, scopeBlock{scope: sc, text: t})
	}

	order := make([]int, len(entries))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool {
		return scopePriority(entries[order[i]].scope) < scopePriority(entries[order[j]].scope)
	})

	blocks := make(map[int]string, len(entries))
	remaining := maxChars
	overflow := false
	included := 0
	for _, idx := range order {
		e := entries[idx]
		header := "[" + string(e.scope) + "]\n"
		overhead := utf8.RuneCountInString(header)
		if included > 0 {
			overhead += 2
		}
		if remaining <= overhead {
			overflow = true
			continue
		}
		avail := remaining - overhead
		content := e.text
		if utf8.RuneCountInString(content) > avail {
			overflow = true
			if e.scope == ScopeUserHistory || e.scope == ScopeToolResults {
				content = clampKeepEnd(content, avail)
			} else {
				content = clampRunes(content, avail)
			}
		}
		if strings.TrimSpace(content) == "" {
			overflow = true
			continue
		}
		blocks[idx] = header + content
		included++
		remaining -= overhead + utf8.RuneCountInString(content)
	}

	if included == 0 && len(entries) > 0 {
		e := entries[0]
		return clampRunes("["+string(e.scope)+"]\n"+e.text, maxChars), true
	}

	contextBlock := ""
	if contextMessages > 0 && len(messages) > 0 {
		candidates := make([]ConversationMessage, 0, len(messages))
		for _, m := range messages {
			role := normalizeContextRole(m.Role)
			text := strings.TrimSpace(m.Text)
			if role == "" || text == "" {
				continue
			}
			covered := false
			for _, e := range entries {
				if strings.Contains(e.text, text) {
					covered = true
					break
				}
			}
			if covered {
				continue
			}
			candidates = append(candidates, ConversationMessage{Role: role, Text: text})
		}
		if len(candidates) > contextMessages {
			candidates = candidates[len(candidates)-contextMessages:]
		}
		if len(candidates) > 0 {
			overhead := utf8.RuneCountInString(recentContextHead)
			if included > 0 {
				overhead += 2
			}
			if remaining <= overhead {
				overflow = true
			} else {
				avail := remaining - overhead
				used := 0
				picked := make([]string, 0, len(candidates))
				for i := len(candidates) - 1; i >= 0; i-- {
					c := candidates[i]
					label := "[" + c.Role + "]\n"
					msgOverhead := utf8.RuneCountInString(label)
					if len(picked) > 0 {
						msgOverhead += 2
					}
					if used+msgOverhead >= avail {
						overflow = true
						break
					}
					maxText := avail - used - msgOverhead
					text := c.Text
					if utf8.RuneCountInString(text) > maxText {
						text = clampRunes(text, maxText)
						overflow = true
					}
					if text == "" {
						overflow = true
						break
					}
					picked = append(picked, label+text)
					used += msgOverhead + utf8.RuneCountInString(text)
				}
				if len(picked) > 0 {
					for i, j := 0, len(picked)-1; i < j; i, j = i+1, j-1 {
						picked[i], picked[j] = picked[j], picked[i]
					}
					contextBlock = recentContextHead + strings.Join(picked, "\n\n")
					included++
					remaining -= overhead + used
				}
			}
		}
	}

	parts := make([]string, 0, len(entries)+1)
	contextPlaced := false
	for idx := range entries {
		if !contextPlaced && contextBlock != "" {
			if _, ok := blocks[idx]; !ok || entries[idx].scope != ScopeSystem {
				parts = append(parts, contextBlock)
				contextPlaced = true
			}
		}
		if b, ok := blocks[idx]; ok {
			parts = append(parts, b)
		}
		if !contextPlaced && contextBlock != "" && idx == 0 {
			parts = append(parts, contextBlock)
			contextPlaced = true
		}
	}
	if contextBlock != "" && !contextPlaced {
		parts = append(parts, contextBlock)
	}
	out := strings.Join(parts, "\n\n")
	if utf8.RuneCountInString(out) > maxChars {
		out = clampRunes(out, maxChars)
		overflow = true
	}
	return out, overflow
}

func scopePriority(s Scope) int {
	switch s {
	case ScopeLatestTurn:
		return 0
	case ScopeCurrentUser:
		return 1
	case ScopeToolResults:
		return 2
	case ScopeUserHistory:
		return 3
	case ScopeSystem:
		return 4
	default:
		return 5
	}
}

func normalizeContextRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "user":
		return "user"
	case "assistant", "model":
		return "assistant"
	case "tool", "function":
		return "tool"
	default:
		return ""
	}
}

func clampKeepEnd(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[len(r)-max:])
}
