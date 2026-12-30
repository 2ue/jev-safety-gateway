package review_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"safety-gateway/internal/review"
)

func TestAssembleReviewTextDedupesOverlappingScopes(t *testing.T) {
	texts := map[review.Scope]string{
		review.ScopeCurrentUser: "same message",
		review.ScopeLatestTurn:  "same message",
		review.ScopeSystem:      "sys",
	}
	got := review.AssembleReviewText(texts, []review.Scope{review.ScopeCurrentUser, review.ScopeLatestTurn, review.ScopeSystem}, nil, 0, 16000)
	want := "[latest_turn]\nsame message\n\n[system]\nsys"
	if got != want {
		t.Fatalf("deduped assembly = %q, want %q", got, want)
	}
	if strings.Count(got, "same message") != 1 {
		t.Errorf("duplicate scope text remained: %q", got)
	}
}

func TestAssembleReviewTextRecentContextChronologicalAndDeduped(t *testing.T) {
	messages := []review.ConversationMessage{
		{Role: "user", Text: "u1"},
		{Role: "assistant", Text: "a1"},
		{Role: "tool", Text: "t1"},
		{Role: "user", Text: "u2"},
	}
	texts := map[review.Scope]string{review.ScopeLatestTurn: "u2"}
	got := review.AssembleReviewText(texts, []review.Scope{review.ScopeLatestTurn}, messages, 4, 16000)
	want := "[recent_context]\n[user]\nu1\n\n[assistant]\na1\n\n[tool]\nt1\n\n[latest_turn]\nu2"
	if got != want {
		t.Fatalf("context assembly = %q, want %q", got, want)
	}
	if strings.Count(got, "u2") != 1 {
		t.Errorf("latest message duplicated in context: %q", got)
	}

	got = review.AssembleReviewText(texts, []review.Scope{review.ScopeLatestTurn}, messages, 2, 16000)
	want = "[recent_context]\n[assistant]\na1\n\n[tool]\nt1\n\n[latest_turn]\nu2"
	if got != want {
		t.Fatalf("2-message window = %q, want %q", got, want)
	}

	got = review.AssembleReviewText(texts, []review.Scope{review.ScopeLatestTurn}, messages, 1, 16000)
	want = "[recent_context]\n[tool]\nt1\n\n[latest_turn]\nu2"
	if got != want {
		t.Fatalf("1-message window = %q, want %q", got, want)
	}

	got = review.AssembleReviewText(texts, []review.Scope{review.ScopeLatestTurn}, messages, 0, 16000)
	if got != "[latest_turn]\nu2" {
		t.Fatalf("disabled context = %q", got)
	}
}

func TestAssembleReviewTextContextSkipsCoveredScopeText(t *testing.T) {
	messages := []review.ConversationMessage{
		{Role: "user", Text: "earlier user"},
		{Role: "assistant", Text: "earlier assistant"},
		{Role: "user", Text: "latest"},
	}
	texts := map[review.Scope]string{
		review.ScopeUserHistory: "earlier user",
		review.ScopeLatestTurn:  "latest",
	}
	got := review.AssembleReviewText(texts, []review.Scope{review.ScopeUserHistory, review.ScopeLatestTurn}, messages, 3, 16000)
	if strings.Contains(got, "[recent_context]\n[user]\nearlier user") {
		t.Fatalf("context repeated user_history: %q", got)
	}
	if !strings.Contains(got, "[recent_context]\n[assistant]\nearlier assistant") {
		t.Fatalf("context missing uncovered assistant message: %q", got)
	}
	if strings.Count(got, "earlier user") != 1 {
		t.Fatalf("user history duplicated: %q", got)
	}
}

func TestAssembleReviewTextContextBudgetNewestFirst(t *testing.T) {
	messages := []review.ConversationMessage{
		{Role: "user", Text: "first-context"},
		{Role: "assistant", Text: "second-context"},
		{Role: "tool", Text: "third-context"},
		{Role: "user", Text: "latest"},
	}
	texts := map[review.Scope]string{review.ScopeLatestTurn: "latest"}
	got := review.AssembleReviewText(texts, []review.Scope{review.ScopeLatestTurn}, messages, 4, 90)
	if n := utf8.RuneCountInString(got); n > 90 {
		t.Fatalf("assembled %d runes, want <= 90: %q", n, got)
	}
	if !strings.Contains(got, "[latest_turn]\nlatest") {
		t.Errorf("latest turn lost under budget: %q", got)
	}
	if !strings.Contains(got, "third-context") {
		t.Errorf("newest context message lost under budget: %q", got)
	}
	if strings.Contains(got, "first-context") {
		t.Errorf("oldest context message should be dropped first: %q", got)
	}
}

func TestAssembleReviewTextUserHistoryAndToolResultsKeepNewest(t *testing.T) {
	history := "old-history\n\nnew-history"
	texts := map[review.Scope]string{review.ScopeUserHistory: history}
	max := utf8.RuneCountInString("[user_history]\n") + utf8.RuneCountInString("new-history")
	got := review.AssembleReviewText(texts, []review.Scope{review.ScopeUserHistory}, nil, 0, max)
	if got != "[user_history]\nnew-history" {
		t.Fatalf("user_history truncation = %q", got)
	}
	if n := utf8.RuneCountInString(got); n > max {
		t.Fatalf("user_history length = %d, max = %d", n, max)
	}

	tools := "old-tool\n\nnew-tool"
	texts = map[review.Scope]string{review.ScopeToolResults: tools}
	max = utf8.RuneCountInString("[tool_results]\n") + utf8.RuneCountInString("new-tool")
	got = review.AssembleReviewText(texts, []review.Scope{review.ScopeToolResults}, nil, 0, max)
	if got != "[tool_results]\nnew-tool" {
		t.Fatalf("tool_results truncation = %q", got)
	}
}

func TestAssembleReviewTextContextPlacementWithSystem(t *testing.T) {
	texts := map[review.Scope]string{
		review.ScopeLatestTurn: "latest",
		review.ScopeSystem:     "system",
	}
	messages := []review.ConversationMessage{
		{Role: "assistant", Text: "prior"},
		{Role: "user", Text: "latest"},
	}
	got := review.AssembleReviewText(texts, []review.Scope{review.ScopeLatestTurn, review.ScopeSystem}, messages, 2, 16000)
	if !strings.HasPrefix(got, "[recent_context]\n[assistant]\nprior\n\n[latest_turn]\nlatest\n\n[system]\nsystem") {
		t.Fatalf("selected order with context = %q", got)
	}
	got = review.AssembleReviewText(texts, []review.Scope{review.ScopeSystem, review.ScopeLatestTurn}, messages, 2, 16000)
	if !strings.HasPrefix(got, "[system]\nsystem\n\n[recent_context]\n[assistant]\nprior\n\n[latest_turn]\nlatest") {
		t.Fatalf("system-first order with context = %q", got)
	}
}

func TestAssembleReviewTextDetailedOverflowFlag(t *testing.T) {
	texts := map[review.Scope]string{review.ScopeLatestTurn: "hello"}
	exact := utf8.RuneCountInString("[latest_turn]\nhello")
	got, overflow := review.AssembleReviewTextDetailed(texts, []review.Scope{review.ScopeLatestTurn}, nil, 0, exact)
	if overflow || utf8.RuneCountInString(got) != exact {
		t.Fatalf("exact fit: overflow=%v len=%d got=%q", overflow, utf8.RuneCountInString(got), got)
	}
	got, overflow = review.AssembleReviewTextDetailed(texts, []review.Scope{review.ScopeLatestTurn}, nil, 0, exact-1)
	if !overflow || utf8.RuneCountInString(got) != exact-1 {
		t.Fatalf("overflow fit: overflow=%v len=%d got=%q", overflow, utf8.RuneCountInString(got), got)
	}

	messages := []review.ConversationMessage{
		{Role: "assistant", Text: "context"},
		{Role: "user", Text: "hello"},
	}
	got, overflow = review.AssembleReviewTextDetailed(texts, []review.Scope{review.ScopeLatestTurn}, messages, 2, exact)
	if !overflow || strings.Contains(got, "context") {
		t.Fatalf("context should not fit when selected scope fills the cap: overflow=%v got=%q", overflow, got)
	}
}
