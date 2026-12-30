package review

import (
	"strings"
)

type source struct {
	kind         string // local | model
	risk         RiskLevel
	unavailable  bool
	inputTooLong bool
	forceError   bool
	hit          LocalRuleHit
	model        ModelResult
}

// Aggregate combines local rule hits and the LLM review observation into the
// final gateway verdict. Detection sources only report risk; this policy layer
// is the single place that turns risk into allow, block or error.
//
// Order: risky > unavailable/input-too-long > suspicious > clean allow.
//
// The unavailable branch runs before suspicious so fail-closed still rejects a
// request when a local suspicious hit exists but the LLM review failed. With
// fail-open the request is allowed and keeps the higher of the local risk and
// "unavailable".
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

	localRisk, localHit, localReason := summarizeLocalHits(localHits)
	modelReason := modelReasonText(model)

	var sources []source
	if localRisk != "" {
		sources = append(sources, source{kind: "local", risk: localRisk, hit: localHit})
	}
	if model.Evaluated {
		ms := source{kind: "model", model: model}
		if model.Unavailable || model.RiskLevel == RiskUnavailable {
			ms.unavailable = true
			ms.risk = MaxRisk(RiskUnavailable, model.RiskLevel)
		} else {
			ms.risk = model.RiskLevel
			if ms.risk == "" || !ValidRiskLevel(ms.risk) {
				ms.risk = RiskNone
			}
		}
		if model.InputTooLong {
			ms.inputTooLong = true
		}
		if model.ForceError {
			ms.forceError = true
		}
		sources = append(sources, ms)
	}

	// 1. Any risky observation blocks.
	var blockSrc *source
	for i := range sources {
		s := &sources[i]
		if s.risk != RiskRisky || s.unavailable {
			continue
		}
		if blockSrc == nil || RiskRank(s.risk) > RiskRank(blockSrc.risk) ||
			(RiskRank(s.risk) == RiskRank(blockSrc.risk) && s.kind == "model") {
			blockSrc = s
		}
	}
	if blockSrc != nil {
		v.Decision = DecisionBlock
		v.RiskLevel = RiskRisky
		v.ErrorCode = CodeContentBlocked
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
		case localRisk != "" && RiskRank(localRisk) > RiskRank(modelSrc.risk):
			applySource(&v, source{kind: "local", risk: localRisk, hit: localHit})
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

	// 3. Suspicious: record the highest risk; the global policy option decides
	// whether suspicious content is blocked or allowed.
	var suspiciousSrc *source
	for i := range sources {
		s := &sources[i]
		if s.unavailable || s.risk != RiskSuspicious {
			continue
		}
		if suspiciousSrc == nil || RiskRank(s.risk) > RiskRank(suspiciousSrc.risk) ||
			(RiskRank(s.risk) == RiskRank(suspiciousSrc.risk) && s.kind == "model") {
			suspiciousSrc = s
		}
	}
	if suspiciousSrc != nil {
		v.RiskLevel = RiskSuspicious
		if strings.EqualFold(strings.TrimSpace(opts.SuspiciousAction), "block") {
			v.Decision = DecisionBlock
			v.ErrorCode = CodeContentSuspicious
		} else {
			v.Decision = DecisionAllow
		}
		applySource(&v, *suspiciousSrc)
		if suspiciousSrc.kind == "local" {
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

func summarizeLocalHits(hits []LocalRuleHit) (risk RiskLevel, chosen LocalRuleHit, reason string) {
	var best *LocalRuleHit
	var bestRisk RiskLevel
	for i := range hits {
		h := &hits[i]
		r := h.Risk
		if r != RiskRisky {
			r = RiskSuspicious
		}
		if best == nil || RiskRank(r) > RiskRank(bestRisk) {
			best = h
			bestRisk = r
		}
	}
	if best == nil {
		return "", LocalRuleHit{}, ""
	}
	name := best.RuleName
	if name == "" {
		name = best.RuleID
	}
	return bestRisk, *best, "local rule " + string(bestRisk) + ": " + name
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
	case m.Unavailable || m.RiskLevel == RiskUnavailable:
		return "all review channels unavailable"
	case m.RiskLevel == RiskRisky:
		return "risky by " + m.Source
	case m.RiskLevel == RiskSuspicious:
		return "suspicious by " + m.Source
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
