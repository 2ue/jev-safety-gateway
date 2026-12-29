package review

import "strings"

type source struct {
	kind         string // local | model
	risk         RiskLevel
	action       Action
	unavailable  bool
	inputTooLong bool
	forceError   bool
	hit          LocalRuleHit
	model        ModelResult
}

// Aggregate combines local rule hits and the LLM review result into the final
// verdict. Order: block > unavailable/input-too-long > observe > allow.
//
// The unavailable branch runs before observe so fail-closed still rejects a
// request when a local observe hit exists but the LLM review failed. With
// fail-open the request is allowed and keeps the higher of the local observe
// risk and "unavailable".
func Aggregate(localHits []LocalRuleHit, model ModelResult, opts PolicyOptions) Verdict {
	v := Verdict{
		LocalHits: localHits,
		Attempts:  model.Attempts,
		LatencyMS: model.LatencyMS,
		Cached:    model.Cached,
		Image:     model.Image,
	}
	if v.Image.Mode == "" {
		v.Image.Mode = ImageExclude
	}

	localRisk, localAction, localHit, localReason := summarizeLocalHits(localHits)
	modelReason := modelReasonText(model)

	var sources []source
	if localAction != "" {
		sources = append(sources, source{kind: "local", risk: localRisk, action: localAction, hit: localHit})
	}
	if model.Evaluated {
		ms := source{kind: "model", model: model}
		if model.Unavailable {
			ms.unavailable = true
			ms.risk = MaxRisk(RiskUnavailable, model.RiskLevel)
		} else {
			ms.risk = model.RiskLevel
			ms.action = model.Action
			if ms.risk == "" {
				ms.risk = RiskNone
			}
			if ms.action == "" {
				ms.action = ActionAllow
			}
			normalizeSource(&ms)
		}
		if model.InputTooLong {
			ms.inputTooLong = true
		}
		if model.ForceError {
			ms.forceError = true
		}
		sources = append(sources, ms)
	}

	// 1. Any explicit block wins.
	var blockSrc *source
	for i := range sources {
		s := &sources[i]
		if s.action != ActionBlock || s.unavailable {
			continue
		}
		if blockSrc == nil || RiskRank(s.risk) > RiskRank(blockSrc.risk) ||
			(RiskRank(s.risk) == RiskRank(blockSrc.risk) && s.kind == "model") {
			blockSrc = s
		}
	}
	if blockSrc != nil {
		v.Decision = DecisionBlock
		v.RiskLevel = blockSrc.risk
		if v.RiskLevel != RiskSuspicious {
			v.RiskLevel = RiskRisky
		}
		if v.RiskLevel == RiskSuspicious {
			v.ErrorCode = CodeContentSuspicious
		} else {
			v.ErrorCode = CodeContentBlocked
		}
		applySource(&v, *blockSrc)
		if blockSrc.kind == "local" {
			v.Reason = localReason
		} else {
			v.Reason = joinReasons(modelReason, localReason)
		}
		return v
	}

	// 2. Unavailable / input-too-long from the LLM stage.
	var modelSrc *source
	for i := range sources {
		if sources[i].kind == "model" {
			modelSrc = &sources[i]
			break
		}
	}
	if modelSrc != nil && (modelSrc.unavailable || modelSrc.inputTooLong || modelSrc.forceError) {
		if modelSrc.inputTooLong && !modelSrc.forceError {
			v.Decision = DecisionError
			v.RiskLevel = RiskNone
			v.ErrorCode = CodeInputTooLong
			applySource(&v, *modelSrc)
			v.Reason = joinReasons(modelReason, localReason)
			return v
		}
		if modelSrc.forceError || !opts.FailOpen {
			v.Decision = DecisionError
			v.RiskLevel = RiskUnavailable
			v.ErrorCode = CodeReviewUnavailable
			applySource(&v, *modelSrc)
			v.Reason = joinReasons(modelReason, localReason)
			return v
		}
		// Fail-open: keep the highest available risk, but never hide the
		// unavailable marker when there is no content risk.
		v.Decision = DecisionAllow
		v.RiskLevel = MaxRisk(modelSrc.risk, localRisk)
		if RiskRank(v.RiskLevel) < RiskRank(RiskUnavailable) {
			v.RiskLevel = RiskUnavailable
		}
		switch {
		case localAction != "" && RiskRank(localRisk) > RiskRank(modelSrc.risk):
			applySource(&v, source{kind: "local", risk: localRisk, action: localAction, hit: localHit})
		case RiskRank(modelSrc.risk) >= RiskRank(RiskSuspicious):
			applySource(&v, *modelSrc)
		default:
			v.Source = "unavailable"
			v.RiskLevel = RiskUnavailable
			v.ChannelID = model.ChannelID
			v.ChannelName = model.ChannelName
			v.Model = model.Model
		}
		v.Reason = joinReasons("review unavailable, fail-open", localReason, modelReason)
		return v
	}

	// 3. Observe: record the highest risk; suspicious_action decides blocking.
	var observeSrc *source
	for i := range sources {
		s := &sources[i]
		if s.action != ActionObserve {
			continue
		}
		if observeSrc == nil || RiskRank(s.risk) > RiskRank(observeSrc.risk) ||
			(RiskRank(s.risk) == RiskRank(observeSrc.risk) && s.kind == "model") {
			observeSrc = s
		}
	}
	if observeSrc != nil {
		v.RiskLevel = observeSrc.risk
		if v.RiskLevel != RiskSuspicious && v.RiskLevel != RiskRisky {
			v.RiskLevel = RiskSuspicious
		}
		if v.RiskLevel == RiskSuspicious && opts.SuspiciousAction == ActionBlock {
			v.Decision = DecisionBlock
			v.ErrorCode = CodeContentSuspicious
		} else {
			v.Decision = DecisionAllow
		}
		applySource(&v, *observeSrc)
		if observeSrc.kind == "local" {
			v.Reason = joinReasons(localReason, modelReason)
		} else {
			v.Reason = joinReasons(modelReason, localReason)
		}
		return v
	}

	// 4. Clean allow.
	v.Decision = DecisionAllow
	v.RiskLevel = RiskNone
	if modelSrc != nil && modelSrc.model.Source != "" {
		applySource(&v, *modelSrc)
		v.RiskLevel = RiskNone
		v.Reason = modelReason
	} else {
		v.Source = "none"
		v.Reason = "no risk detected"
	}
	return v
}

func normalizeSource(s *source) {
	if s.action == ActionBlock && s.risk == RiskNone {
		s.risk = RiskRisky
	}
	if s.action == ActionObserve && s.risk == RiskNone {
		s.risk = RiskSuspicious
	}
	if s.risk == RiskRisky && s.action == ActionAllow {
		s.action = ActionBlock
	}
	if s.risk == RiskSuspicious && s.action == ActionAllow {
		s.action = ActionObserve
	}
}

func applySource(v *Verdict, src source) {
	if src.kind == "local" {
		v.Source = "local_rule"
		v.RuleID = src.hit.RuleID
		v.RuleName = src.hit.RuleName
		v.Category = src.hit.Category
		if src.hit.Category != "" {
			v.Categories = []string{src.hit.Category}
		} else {
			v.Categories = nil
		}
		v.Scores = nil
		v.Score = nil
		v.Model = ""
		v.ChannelID = ""
		v.ChannelName = ""
		v.ReviewSuggested = false
		return
	}
	m := src.model
	v.Source = m.Source
	if v.Source == "" {
		v.Source = "unavailable"
	}
	v.ChannelID = m.ChannelID
	v.ChannelName = m.ChannelName
	v.Model = m.Model
	v.Category = m.Category
	v.Categories = m.Categories
	v.Scores = m.Scores
	v.Score = m.Score
	v.ReviewSuggested = m.ReviewSuggested
}

func summarizeLocalHits(hits []LocalRuleHit) (risk RiskLevel, action Action, chosen LocalRuleHit, reason string) {
	var blockHit, observeHit *LocalRuleHit
	for i := range hits {
		h := &hits[i]
		switch h.Action {
		case ActionBlock:
			if blockHit == nil || RiskRank(h.Risk) > RiskRank(blockHit.Risk) {
				blockHit = h
			}
		case ActionObserve:
			if observeHit == nil || RiskRank(h.Risk) > RiskRank(observeHit.Risk) {
				observeHit = h
			}
		}
	}
	if blockHit != nil {
		r := blockHit.Risk
		if r != RiskSuspicious {
			r = RiskRisky
		}
		return r, ActionBlock, *blockHit, "local rule blocked: " + blockHit.RuleName
	}
	if observeHit != nil {
		r := observeHit.Risk
		if r != RiskRisky {
			r = RiskSuspicious
		}
		return r, ActionObserve, *observeHit, "local rule observed: " + observeHit.RuleName
	}
	return "", "", LocalRuleHit{}, ""
}

func modelReasonText(m ModelResult) string {
	if !m.Evaluated {
		return ""
	}
	if m.Reason != "" {
		return m.Reason
	}
	switch {
	case m.InputTooLong:
		return "review input too long"
	case m.Unavailable:
		return "all review channels unavailable"
	case m.Action == ActionBlock:
		return "blocked by " + m.Source
	case m.Action == ActionObserve:
		return "observed by " + m.Source
	case m.Source != "":
		return "allowed by " + m.Source
	default:
		return ""
	}
}

func joinReasons(parts ...string) string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "; ")
}
