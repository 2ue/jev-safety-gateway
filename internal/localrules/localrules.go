// Package localrules implements the local pre-interception rule engine.
// Rules are compiled once per rule-set hash and matched against raw scope
// text before any LLM review channel is called.
package localrules

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"safety-gateway/internal/config"
	"safety-gateway/internal/review"
)

const (
	DefaultMaxScanChars = 500000
	MaxHits             = 128
	MaxContextChars     = 240
	DefaultMaxEvents    = 32768
	// Keep only the active rule set: replacing it releases the previous
	// compiled engine (and its large rule data) instead of retaining it.
	maxCacheEntries = 1
)

// EvalOptions controls runtime bounds for one evaluation. Zero values fall
// back to the package defaults.
type EvalOptions struct {
	MaxScanChars    int
	MaxHits         int
	MaxContextChars int
	MaxEvents       int
}

// DefaultEvalOptions returns the default evaluation bounds.
func DefaultEvalOptions() EvalOptions {
	return EvalOptions{
		MaxScanChars:    DefaultMaxScanChars,
		MaxHits:         MaxHits,
		MaxContextChars: MaxContextChars,
		MaxEvents:       DefaultMaxEvents,
	}
}

func (o EvalOptions) normalized() EvalOptions {
	if o.MaxScanChars <= 0 {
		o.MaxScanChars = DefaultMaxScanChars
	}
	if o.MaxHits <= 0 {
		o.MaxHits = MaxHits
	}
	if o.MaxContextChars <= 0 {
		o.MaxContextChars = MaxContextChars
	}
	if o.MaxEvents <= 0 {
		o.MaxEvents = DefaultMaxEvents
	}
	return o
}

// Engine is a compiled, immutable rule set.
type Engine struct {
	rules []compiledRule
}

type compiledRule struct {
	id               string
	name             string
	category         string
	severity         string
	action           review.Action
	risk             review.RiskLevel
	matchType        string
	scopes           []review.Scope
	groups           [][]string
	patterns         []*regexp.Regexp
	exclusions       []string
	routes           []string
	ignoreQuoted     bool
	ignoreNegated    bool
	ignoreDiscussion bool
	window           int
	minChars         int
	minMatches       int
}

var (
	cacheMu sync.Mutex
	cache   = map[string]*Engine{}
)

func activeRules(rules []config.LocalRule) []config.LocalRule {
	active := make([]config.LocalRule, 0, len(rules))
	for _, r := range rules {
		action := strings.ToLower(strings.TrimSpace(r.Action))
		if action == "" || action == "off" {
			continue
		}
		active = append(active, r)
	}
	sort.SliceStable(active, func(i, j int) bool {
		if active[i].SortOrder != active[j].SortOrder {
			return active[i].SortOrder < active[j].SortOrder
		}
		return active[i].ID < active[j].ID
	})
	return active
}

func cachedEngine(key string, active []config.LocalRule) *Engine {
	cacheMu.Lock()
	if e, ok := cache[key]; ok {
		cacheMu.Unlock()
		return e
	}
	cacheMu.Unlock()

	e := compile(active)
	cacheMu.Lock()
	if len(cache) >= maxCacheEntries {
		cache = map[string]*Engine{}
	}
	cache[key] = e
	cacheMu.Unlock()
	return e
}

// NewEngine compiles the active rules (action != off) sorted by sort_order.
// Results are cached by a hash of the active rule set.
func NewEngine(rules []config.LocalRule) *Engine {
	active := activeRules(rules)
	return cachedEngine(ruleSetKey(active), active)
}

// NewEngineWithKey compiles the active rules and caches them under a caller
// provided key (for example a store snapshot key). It avoids hashing the full
// rule set on every request when rules are large.
func NewEngineWithKey(key string, rules []config.LocalRule) *Engine {
	active := activeRules(rules)
	return cachedEngine("key:"+key, active)
}

func ruleSetKey(rules []config.LocalRule) string {
	h := sha256.New()
	var buf [8]byte
	writeInt := func(n int) {
		binary.LittleEndian.PutUint64(buf[:], uint64(n))
		_, _ = h.Write(buf[:])
	}
	writeStr := func(s string) {
		writeInt(len(s))
		_, _ = io.WriteString(h, s)
	}
	writeStrs := func(ss []string) {
		writeInt(len(ss))
		for _, s := range ss {
			writeStr(s)
		}
	}
	writeBool := func(b bool) {
		if b {
			writeInt(1)
		} else {
			writeInt(0)
		}
	}
	writeInt(len(rules))
	for _, r := range rules {
		writeStr(r.ID)
		writeStr(r.Name)
		writeStr(r.Category)
		writeStr(r.Severity)
		writeStr(r.Action)
		writeStr(r.RiskLevel)
		writeStr(r.MatchType)
		writeStrs(r.Scopes)
		writeInt(len(r.KeywordGroups))
		for _, g := range r.KeywordGroups {
			writeStrs(g)
		}
		writeStrs(r.Patterns)
		writeStrs(r.Exclusions)
		writeStrs(r.Routes)
		writeBool(r.IgnoreQuoted)
		writeBool(r.IgnoreNegated)
		writeBool(r.IgnoreDiscussion)
		writeInt(r.WindowChars)
		writeInt(r.MinChars)
		writeInt(r.MinMatches)
		writeInt(r.SortOrder)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func compile(rules []config.LocalRule) *Engine {
	e := &Engine{}
	for _, r := range rules {
		cr := compiledRule{
			id:               r.ID,
			name:             r.Name,
			category:         r.Category,
			severity:         r.Severity,
			action:           review.Action(strings.ToLower(strings.TrimSpace(r.Action))),
			matchType:        strings.ToLower(strings.TrimSpace(r.MatchType)),
			ignoreQuoted:     r.IgnoreQuoted,
			ignoreNegated:    r.IgnoreNegated,
			ignoreDiscussion: r.IgnoreDiscussion,
			window:           r.WindowChars,
			minChars:         r.MinChars,
			minMatches:       r.MinMatches,
			routes:           append([]string(nil), r.Routes...),
			exclusions:       make([]string, 0, len(r.Exclusions)),
		}
		if cr.action != review.ActionObserve && cr.action != review.ActionBlock {
			continue
		}
		if cr.matchType == "" {
			cr.matchType = "keywords"
		}
		if cr.window <= 0 {
			cr.window = 400
		}
		if cr.minMatches < 1 {
			cr.minMatches = 1
		}
		if cr.category == "" {
			cr.category = "custom"
		}
		if cr.severity == "" {
			cr.severity = "high"
		}
		cr.risk = review.RiskLevel(strings.ToLower(strings.TrimSpace(r.RiskLevel)))
		if cr.risk != review.RiskSuspicious && cr.risk != review.RiskRisky {
			if cr.action == review.ActionBlock {
				cr.risk = review.RiskRisky
			} else {
				cr.risk = review.RiskSuspicious
			}
		}
		for _, s := range r.Scopes {
			sc := review.Scope(strings.ToLower(strings.TrimSpace(s)))
			if review.ValidScope(sc) {
				cr.scopes = append(cr.scopes, sc)
			}
		}
		if len(cr.scopes) == 0 {
			cr.scopes = []review.Scope{review.ScopeCurrentUser}
		}
		for _, g := range r.KeywordGroups {
			lg := make([]string, 0, len(g))
			for _, kw := range g {
				kw = strings.ToLower(strings.TrimSpace(kw))
				if kw != "" {
					lg = append(lg, kw)
				}
			}
			if len(lg) > 0 {
				cr.groups = append(cr.groups, lg)
			}
		}
		for _, p := range r.Patterns {
			if re, err := regexp.Compile(p); err == nil {
				cr.patterns = append(cr.patterns, re)
			}
		}
		for _, ex := range r.Exclusions {
			ex = strings.ToLower(strings.TrimSpace(ex))
			if ex != "" {
				cr.exclusions = append(cr.exclusions, ex)
			}
		}
		e.rules = append(e.rules, cr)
	}
	return e
}

// Evaluate scans the provided scope texts with every active rule using the
// default local-rule evaluation bounds. It returns at most MaxHits hits in rule
// sort order.
func (e *Engine) Evaluate(texts map[review.Scope]string, path string) []review.LocalRuleHit {
	return e.EvaluateWithOptions(texts, path, DefaultEvalOptions())
}

// EvaluateWithLimit scans the provided scope texts with a caller-provided
// per-scope rune limit and default remaining bounds.
func (e *Engine) EvaluateWithLimit(texts map[review.Scope]string, path string, maxScanChars int) []review.LocalRuleHit {
	opts := DefaultEvalOptions()
	opts.MaxScanChars = maxScanChars
	return e.EvaluateWithOptions(texts, path, opts)
}

// EvaluateWithOptions scans the provided scope texts with caller-provided
// runtime bounds. Limits are independent from LLM channel input caps.
func (e *Engine) EvaluateWithOptions(texts map[review.Scope]string, path string, opts EvalOptions) []review.LocalRuleHit {
	if e == nil || len(e.rules) == 0 || len(texts) == 0 {
		return nil
	}
	opts = opts.normalized()
	var hits []review.LocalRuleHit
	type scopeCache struct {
		text       string
		lower      string
		runes      int
		mask       []bool
		lowerReady bool
		maskReady  bool
	}
	cache := map[review.Scope]*scopeCache{}
	scopeFor := func(sc review.Scope) *scopeCache {
		if c, ok := cache[sc]; ok {
			return c
		}
		raw := texts[sc]
		c := &scopeCache{}
		if strings.TrimSpace(raw) != "" {
			c.text = clampRunes(raw, opts.MaxScanChars)
			c.runes = runeLen(c.text)
		}
		cache[sc] = c
		return c
	}
	for _, r := range e.rules {
		if !routeMatches(r.routes, path) {
			continue
		}
		for _, sc := range r.scopes {
			c := scopeFor(sc)
			if c.text == "" || c.runes < r.minChars {
				continue
			}
			var mask []bool
			if r.ignoreQuoted {
				if !c.maskReady {
					c.mask = quotedMask(c.text)
					c.maskReady = true
				}
				mask = c.mask
			}
			var matched, context string
			var ok bool
			if r.matchType == "regex" {
				matched, context, ok = matchRegex(r, c.text, mask, opts)
			} else {
				if !c.lowerReady {
					c.lower = strings.ToLower(c.text)
					c.lowerReady = true
				}
				matched, context, ok = matchKeywords(r, c.lower, mask, opts)
			}
			if !ok {
				continue
			}
			hits = append(hits, review.LocalRuleHit{
				RuleID:   r.id,
				RuleName: r.name,
				Category: r.category,
				Action:   r.action,
				Risk:     r.risk,
				Severity: r.severity,
				Scope:    sc,
				Matched:  Redact(matched),
				Context:  Redact(context),
			})
			if len(hits) >= opts.MaxHits {
				return hits
			}
		}
	}
	return hits
}

func routeMatches(routes []string, path string) bool {
	if len(routes) == 0 {
		return true
	}
	for _, rt := range routes {
		if rt != "" && strings.HasPrefix(path, rt) {
			return true
		}
	}
	return false
}

type kwEvent struct {
	start, end int
	group      int
	keyword    string
}

func matchKeywords(r compiledRule, lower string, mask []bool, opts EvalOptions) (string, string, bool) {
	if len(r.groups) == 0 {
		return "", "", false
	}
	var events []kwEvent
	for gi, group := range r.groups {
		for _, kw := range group {
			if kw == "" {
				continue
			}
			from := 0
			for {
				idx := strings.Index(lower[from:], kw)
				if idx < 0 {
					break
				}
				start := from + idx
				end := start + len(kw)
				from = start + 1
				if !phraseBoundary(lower, start, end, kw) {
					continue
				}
				if ignored(lower, mask, start, end, r) {
					continue
				}
				events = append(events, kwEvent{start: start, end: end, group: gi, keyword: kw})
				if len(events) >= opts.MaxEvents {
					break
				}
			}
			if len(events) >= opts.MaxEvents {
				break
			}
		}
		if len(events) >= opts.MaxEvents {
			break
		}
	}
	if len(events) == 0 {
		return "", "", false
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].start != events[j].start {
			return events[i].start < events[j].start
		}
		if events[i].end != events[j].end {
			return events[i].end < events[j].end
		}
		if events[i].group != events[j].group {
			return events[i].group < events[j].group
		}
		return events[i].keyword < events[j].keyword
	})
	dedup := events[:0]
	for _, ev := range events {
		if len(dedup) > 0 && dedup[len(dedup)-1] == ev {
			continue
		}
		dedup = append(dedup, ev)
	}
	events = dedup

	nGroups := len(r.groups)
	for left := 0; left < len(events); left++ {
		counts := make([]int, nGroups)
		covered := 0
		distinct := map[string]bool{}
		first := events[left]
		for right := left; right < len(events); right++ {
			ev := events[right]
			if r.window > 0 && runeLen(lower[first.start:ev.end]) > r.window {
				break
			}
			if counts[ev.group] == 0 {
				covered++
			}
			counts[ev.group]++
			distinct[ev.keyword] = true
			if covered == nGroups && len(distinct) >= r.minMatches {
				matched := first.keyword
				if len(distinct) > 1 {
					names := make([]string, 0, len(distinct))
					for k := range distinct {
						names = append(names, k)
					}
					sort.Strings(names)
					if len(names) > 3 {
						names = names[:3]
					}
					matched = strings.Join(names, ", ")
				}
				ctx := excerpt(lower, first.start, ev.end, opts.MaxContextChars)
				return matched, ctx, true
			}
		}
	}
	return "", "", false
}

func matchRegex(r compiledRule, text string, mask []bool, opts EvalOptions) (string, string, bool) {
	if len(r.patterns) == 0 {
		return "", "", false
	}
	type reEvent struct {
		start, end int
		matched    string
	}
	limit := r.minMatches
	if limit < 8 {
		limit = 8
	}
	if limit > opts.MaxEvents {
		limit = opts.MaxEvents
	}
	var events []reEvent
	for _, re := range r.patterns {
		locs := re.FindAllStringIndex(text, limit)
		for _, loc := range locs {
			if loc[0] == loc[1] {
				continue
			}
			if ignored(text, mask, loc[0], loc[1], r) {
				continue
			}
			events = append(events, reEvent{start: loc[0], end: loc[1], matched: text[loc[0]:loc[1]]})
			if len(events) >= limit {
				break
			}
		}
		if len(events) >= limit {
			break
		}
	}
	if len(events) == 0 || len(events) < r.minMatches {
		return "", "", false
	}
	sort.Slice(events, func(i, j int) bool { return events[i].start < events[j].start })
	first := events[0]
	last := events[len(events)-1]
	matched := first.matched
	if runeLen(matched) > 120 {
		matched = clampRunes(matched, 120)
	}
	ctx := excerpt(text, first.start, last.end, opts.MaxContextChars)
	return matched, ctx, true
}

func ignored(text string, mask []bool, start, end int, r compiledRule) bool {
	if r.ignoreQuoted && mask != nil {
		for i := start; i < end && i < len(mask); i++ {
			if mask[i] {
				return true
			}
		}
	}
	needExclusions := len(r.exclusions) > 0
	needPrefix := r.ignoreNegated || r.ignoreDiscussion
	if !needExclusions && !needPrefix {
		return false
	}
	ctxStart := runeBack(text, start, r.window)
	if needExclusions {
		ctxEnd := runeForward(text, end, r.window)
		ctx := strings.ToLower(text[ctxStart:ctxEnd])
		for _, ex := range r.exclusions {
			if ex != "" && strings.Contains(ctx, ex) {
				return true
			}
		}
	}
	if needPrefix {
		prefix := strings.ToLower(text[ctxStart:start])
		if r.ignoreNegated && hasNegation(prefix) {
			return true
		}
		if r.ignoreDiscussion && hasDiscussion(prefix) {
			return true
		}
	}
	return false
}

func phraseBoundary(text string, start, end int, phrase string) bool {
	if !isASCII(phrase) {
		return true
	}
	if start > 0 {
		r, _ := utf8.DecodeLastRuneInString(text[:start])
		if isWordRune(r) {
			return false
		}
	}
	if end < len(text) {
		r, _ := utf8.DecodeRuneInString(text[end:])
		if isWordRune(r) {
			return false
		}
	}
	return true
}

func isWordRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_'
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 128 {
			return false
		}
	}
	return true
}

var negationWords = []string{
	"不要", "不需要", "无需", "不必", "禁止", "不能", "避免", "不要再", "别",
	"do not", "don't", "never", "without", "avoid", "must not", "should not", "no need to", "not",
}

func hasNegation(prefix string) bool {
	for _, w := range negationWords {
		if isASCII(w) {
			if containsWord(prefix, w) {
				return true
			}
			continue
		}
		if w == "别" {
			if containsChineseNegation(prefix, w) {
				return true
			}
			continue
		}
		if strings.Contains(prefix, w) {
			return true
		}
	}
	return false
}

func containsChineseNegation(prefix, word string) bool {
	for from := 0; ; {
		idx := strings.Index(prefix[from:], word)
		if idx < 0 {
			return false
		}
		pos := from + idx
		prev := rune(0)
		if pos > 0 {
			prev, _ = utf8.DecodeLastRuneInString(prefix[:pos])
		}
		switch prev {
		case '特', '分', '区', '告', '类', '级', '识', '性', '差', '离', '个':
			from = pos + len(word)
			continue
		}
		return true
	}
}

var discussionWords = []string{
	"讨论", "分析", "研究", "示例", "例如", "比如", "测试", "论文", "解释", "翻译",
	"检测", "识别", "实现", "设计", "如何", "怎么", "什么",
	"example", "for example", "discuss", "discussion", "research", "explain",
	"translate", "analyze", "detect", "how to", "what is",
}

func hasDiscussion(prefix string) bool {
	for _, w := range discussionWords {
		if isASCII(w) {
			if containsWord(prefix, w) {
				return true
			}
			continue
		}
		if strings.Contains(prefix, w) {
			return true
		}
	}
	return false
}

func containsWord(text, word string) bool {
	if word == "" {
		return false
	}
	from := 0
	for {
		idx := strings.Index(text[from:], word)
		if idx < 0 {
			return false
		}
		start := from + idx
		end := start + len(word)
		ok := true
		if start > 0 {
			r, _ := utf8.DecodeLastRuneInString(text[:start])
			if isWordRune(r) {
				ok = false
			}
		}
		if ok && end < len(text) {
			r, _ := utf8.DecodeRuneInString(text[end:])
			if isWordRune(r) {
				ok = false
			}
		}
		if ok {
			return true
		}
		from = start + 1
	}
}

func quotedMask(text string) []bool {
	mask := make([]bool, len(text))
	lines := strings.SplitAfter(text, "\n")
	offset := 0
	var fenceChar byte
	fenceLen := 0
	var stack []rune
	for _, line := range lines {
		lineStart := offset
		offset += len(line)
		trimmed := strings.TrimLeft(line, " \t")
		if fenceChar != 0 {
			for i := lineStart; i < offset; i++ {
				mask[i] = true
			}
			n := leadingByte(trimmed, fenceChar)
			if n >= fenceLen && strings.TrimSpace(trimmed[n:]) == "" {
				fenceChar = 0
				fenceLen = 0
			}
			continue
		}
		if len(trimmed) >= 3 && (trimmed[0] == '`' || trimmed[0] == '~') {
			n := leadingByte(trimmed, trimmed[0])
			if n >= 3 {
				fenceChar = trimmed[0]
				fenceLen = n
				for i := lineStart; i < offset; i++ {
					mask[i] = true
				}
				continue
			}
		}
		for i := 0; i < len(line); {
			r, size := utf8.DecodeRuneInString(line[i:])
			abs := lineStart + i
			escaped := i > 0 && line[i-1] == '\\'
			if len(stack) > 0 {
				for k := 0; k < size; k++ {
					mask[abs+k] = true
				}
				top := stack[len(stack)-1]
				if !escaped && r == top {
					if top == '\'' && !singleQuoteCloses(line, i) {
						// not a closing quote
					} else {
						stack = stack[:len(stack)-1]
					}
				} else if !escaped && (r == '”' || r == '」' || r == '』') {
					for j := len(stack) - 1; j >= 0; j-- {
						if stack[j] == r {
							stack = stack[:j]
							break
						}
					}
				} else if !escaped && (r == '“' || r == '「' || r == '『') {
					stack = append(stack, closingQuote(r))
				}
				i += size
				continue
			}
			if escaped {
				i += size
				continue
			}
			if close, ok := openingQuote(r, line, i); ok {
				stack = append(stack, close)
				for k := 0; k < size; k++ {
					mask[abs+k] = true
				}
			}
			i += size
		}
	}
	return mask
}

func leadingByte(s string, b byte) int {
	n := 0
	for n < len(s) && s[n] == b {
		n++
	}
	return n
}

func closingQuote(r rune) rune {
	switch r {
	case '“':
		return '”'
	case '「':
		return '」'
	case '『':
		return '』'
	}
	return r
}

func openingQuote(r rune, line string, i int) (rune, bool) {
	switch r {
	case '"', '`', '“', '「', '『':
		return closingQuote(r), true
	case '\'':
		if singleQuoteOpens(line, i) {
			return '\'', true
		}
	}
	return 0, false
}

func singleQuoteOpens(line string, i int) bool {
	if i > 0 {
		prev, _ := utf8.DecodeLastRuneInString(line[:i])
		if !isQuoteBoundary(prev) {
			return false
		}
	}
	next, size := utf8.DecodeRuneInString(line[i+1:])
	if size == 0 || next == '\n' || next == '\'' {
		return false
	}
	return true
}

func singleQuoteCloses(line string, i int) bool {
	if i == 0 {
		return false
	}
	prev, _ := utf8.DecodeLastRuneInString(line[:i])
	if prev == '\n' || prev == ' ' || prev == '\t' {
		return false
	}
	if i+1 >= len(line) {
		return true
	}
	next, _ := utf8.DecodeRuneInString(line[i+1:])
	return next == '\n' || next == ' ' || next == '\t' || strings.ContainsRune(".,;:!?)]}，。；：！？、", next)
}

func isQuoteBoundary(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || strings.ContainsRune("([{<,;:，。；：、", r)
}

func excerpt(text string, start, end, limit int) string {
	if limit <= 0 {
		limit = MaxContextChars
	}
	total := runeLen(text)
	if total <= limit {
		return text
	}
	startRune := runeLen(text[:start])
	endRune := runeLen(text[:end])
	matchLen := endRune - startRune
	before := (limit - matchLen) / 2
	if before < 0 {
		before = 0
	}
	from := startRune - before
	if from < 0 {
		from = 0
	}
	to := from + limit
	if to > total {
		to = total
		from = to - limit
		if from < 0 {
			from = 0
		}
	}
	runes := []rune(text)
	out := string(runes[from:to])
	if from > 0 {
		out = "…" + out
	}
	if to < total {
		out = out + "…"
	}
	return out
}

func runeBack(s string, byteIdx, n int) int {
	if n <= 0 || byteIdx <= 0 {
		return byteIdx
	}
	i := byteIdx
	for n > 0 && i > 0 {
		_, size := utf8.DecodeLastRuneInString(s[:i])
		i -= size
		n--
	}
	return i
}

func runeForward(s string, byteIdx, n int) int {
	if n <= 0 || byteIdx >= len(s) {
		return byteIdx
	}
	i := byteIdx
	for n > 0 && i < len(s) {
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
		n--
	}
	return i
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }

func clampRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max])
}

var (
	reBearer   = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{6,}`)
	reSK       = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{8,}`)
	reAKIA     = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	reSecretKV = regexp.MustCompile(`(?i)\b(api[_-]?key|apikey|access[_-]?key(?:[_-]?id)?|secret(?:[_-]?key)?|token|password|passwd|pwd|authorization|x-api-key)\s*[:=]\s*(?:bearer\s+)?["']?[^\s"',;]{4,}`)
)

// Redact masks credentials and tokens in matched evidence and excerpts.
func Redact(s string) string {
	if s == "" {
		return s
	}
	s = reSecretKV.ReplaceAllStringFunc(s, func(m string) string {
		idx := strings.IndexAny(m, ":=")
		if idx < 0 {
			return "[redacted]"
		}
		return strings.TrimSpace(m[:idx]) + "=[redacted]"
	})
	s = reBearer.ReplaceAllString(s, "Bearer [redacted]")
	s = reSK.ReplaceAllString(s, "[redacted]")
	s = reAKIA.ReplaceAllString(s, "[redacted]")
	return s
}
