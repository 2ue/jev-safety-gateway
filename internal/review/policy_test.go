package review

import "testing"

func TestAggregateLocalRiskyWinsOverModelAllow(t *testing.T) {
	hits := []LocalRuleHit{{
		RuleID: "r1", RuleName: "override", Category: "instruction_override",
		Risk: RiskRisky, Severity: "high", Scope: ScopeCurrentUser,
	}}
	model := ModelResult{Evaluated: true, RiskLevel: RiskNone, Source: "typesafe", ChannelID: "c1", ChannelName: "C1"}
	v := Aggregate(hits, model, PolicyOptions{SuspiciousAction: "allow", FailOpen: true})
	if v.Decision != DecisionBlock || v.RiskLevel != RiskRisky {
		t.Fatalf("verdict = %+v, want block/risky", v)
	}
	if v.ErrorCode != CodeContentBlocked || v.Source != "local_rule" || v.RuleID != "r1" {
		t.Errorf("code/source/rule = %q/%q/%q", v.ErrorCode, v.Source, v.RuleID)
	}
	if len(v.LocalHits) != 1 {
		t.Errorf("local hits = %d, want 1", len(v.LocalHits))
	}
}

func TestAggregateLocalSuspiciousUsesPolicy(t *testing.T) {
	hits := []LocalRuleHit{{RuleID: "r1", RuleName: "watch", Risk: RiskSuspicious}}
	v := Aggregate(hits, ModelResult{}, PolicyOptions{SuspiciousAction: "allow", FailOpen: true})
	if v.Decision != DecisionAllow || v.RiskLevel != RiskSuspicious || v.Source != "local_rule" {
		t.Fatalf("allow verdict = %+v, want allow/suspicious/local_rule", v)
	}
	v = Aggregate(hits, ModelResult{}, PolicyOptions{SuspiciousAction: "block", FailOpen: true})
	if v.Decision != DecisionBlock || v.RiskLevel != RiskSuspicious || v.ErrorCode != CodeContentSuspicious {
		t.Fatalf("block verdict = %+v, want block/suspicious/content_suspicious", v)
	}
}

func TestAggregateModelRiskyWinsOverLocalSuspicious(t *testing.T) {
	hits := []LocalRuleHit{{RuleID: "r1", Risk: RiskSuspicious}}
	model := ModelResult{Evaluated: true, RiskLevel: RiskRisky, Source: "openai", ChannelID: "c1", Categories: []string{"violence"}}
	v := Aggregate(hits, model, PolicyOptions{SuspiciousAction: "allow", FailOpen: true})
	if v.Decision != DecisionBlock || v.RiskLevel != RiskRisky || v.ErrorCode != CodeContentBlocked {
		t.Fatalf("verdict = %+v, want block/risky/content_blocked", v)
	}
	if v.Source != "openai" || v.ChannelID != "c1" {
		t.Errorf("source/channel = %q/%q", v.Source, v.ChannelID)
	}
}

func TestAggregateLocalRiskyBeatsModelUnavailable(t *testing.T) {
	hits := []LocalRuleHit{{RuleID: "r1", Risk: RiskRisky}}
	model := ModelResult{Evaluated: true, Unavailable: true, RiskLevel: RiskUnavailable}
	v := Aggregate(hits, model, PolicyOptions{FailOpen: false})
	if v.Decision != DecisionBlock || v.RiskLevel != RiskRisky || v.Source != "local_rule" {
		t.Fatalf("verdict = %+v, want block/risky/local_rule", v)
	}
}

func TestAggregateUnavailableFailClosed(t *testing.T) {
	model := ModelResult{Evaluated: true, Unavailable: true, RiskLevel: RiskUnavailable, ErrorCode: CodeReviewUnavailable}
	v := Aggregate(nil, model, PolicyOptions{FailOpen: false})
	if v.Decision != DecisionError || v.RiskLevel != RiskUnavailable || v.ErrorCode != CodeReviewUnavailable {
		t.Fatalf("verdict = %+v, want error/unavailable/review_unavailable", v)
	}
}

func TestAggregateUnavailableFailOpen(t *testing.T) {
	model := ModelResult{Evaluated: true, Unavailable: true, RiskLevel: RiskUnavailable, ErrorCode: CodeReviewUnavailable}
	v := Aggregate(nil, model, PolicyOptions{FailOpen: true})
	if v.Decision != DecisionAllow || v.RiskLevel != RiskUnavailable || v.Source != "unavailable" {
		t.Fatalf("verdict = %+v, want allow/unavailable/unavailable", v)
	}
}

func TestAggregateUnavailableFailOpenKeepsPartialModelRisk(t *testing.T) {
	model := ModelResult{Evaluated: true, Unavailable: true, RiskLevel: RiskSuspicious, Source: "typesafe"}
	v := Aggregate(nil, model, PolicyOptions{FailOpen: true, SuspiciousAction: "allow"})
	if v.Decision != DecisionAllow || v.RiskLevel != RiskSuspicious || v.Source != "typesafe" {
		t.Fatalf("verdict = %+v, want allow/suspicious/typesafe", v)
	}
}

func TestAggregateUnavailableFailOpenKeepsLocalSuspiciousRisk(t *testing.T) {
	hits := []LocalRuleHit{{RuleID: "r1", Risk: RiskSuspicious}}
	model := ModelResult{Evaluated: true, Unavailable: true, RiskLevel: RiskUnavailable}
	v := Aggregate(hits, model, PolicyOptions{FailOpen: true, SuspiciousAction: "allow"})
	if v.Decision != DecisionAllow || v.RiskLevel != RiskSuspicious || v.Source != "local_rule" {
		t.Fatalf("verdict = %+v, want allow/suspicious/local_rule", v)
	}
}

func TestAggregateUnavailableFailClosedBeatsLocalSuspicious(t *testing.T) {
	hits := []LocalRuleHit{{RuleID: "r1", Risk: RiskSuspicious}}
	model := ModelResult{Evaluated: true, Unavailable: true, RiskLevel: RiskUnavailable}
	v := Aggregate(hits, model, PolicyOptions{FailOpen: false, SuspiciousAction: "allow"})
	if v.Decision != DecisionError || v.RiskLevel != RiskUnavailable || v.ErrorCode != CodeReviewUnavailable {
		t.Fatalf("verdict = %+v, want error/unavailable/review_unavailable", v)
	}
}

func TestAggregateInputTooLongBeatsFailOpen(t *testing.T) {
	model := ModelResult{Evaluated: true, InputTooLong: true, RiskLevel: RiskNone, ErrorCode: CodeInputTooLong}
	v := Aggregate(nil, model, PolicyOptions{FailOpen: true})
	if v.Decision != DecisionError || v.ErrorCode != CodeInputTooLong || v.RiskLevel != RiskNone {
		t.Fatalf("verdict = %+v, want error/input_too_long/none", v)
	}
}

func TestAggregateSuspiciousAllowAndBlock(t *testing.T) {
	model := ModelResult{Evaluated: true, RiskLevel: RiskSuspicious, Source: "qwenguard", ChannelID: "q1"}
	v := Aggregate(nil, model, PolicyOptions{SuspiciousAction: "allow", FailOpen: true})
	if v.Decision != DecisionAllow || v.RiskLevel != RiskSuspicious || v.Source != "qwenguard" {
		t.Fatalf("allow verdict = %+v", v)
	}
	v = Aggregate(nil, model, PolicyOptions{SuspiciousAction: "block", FailOpen: true})
	if v.Decision != DecisionBlock || v.RiskLevel != RiskSuspicious || v.ErrorCode != CodeContentSuspicious {
		t.Fatalf("block verdict = %+v", v)
	}
}

func TestAggregateRiskyAlwaysBlocks(t *testing.T) {
	model := ModelResult{Evaluated: true, RiskLevel: RiskRisky, Source: "openai"}
	v := Aggregate(nil, model, PolicyOptions{SuspiciousAction: "allow", FailOpen: true})
	if v.Decision != DecisionBlock || v.RiskLevel != RiskRisky || v.ErrorCode != CodeContentBlocked {
		t.Fatalf("verdict = %+v, want block/risky/content_blocked", v)
	}
}

func TestAggregateLocalSuspiciousWithModelAllow(t *testing.T) {
	hits := []LocalRuleHit{{RuleID: "r1", Risk: RiskSuspicious}}
	model := ModelResult{Evaluated: true, RiskLevel: RiskNone, Source: "typesafe"}
	v := Aggregate(hits, model, PolicyOptions{SuspiciousAction: "allow", FailOpen: true})
	if v.Decision != DecisionAllow || v.RiskLevel != RiskSuspicious || v.Source != "local_rule" {
		t.Fatalf("verdict = %+v, want allow/suspicious/local_rule", v)
	}
	v = Aggregate(hits, model, PolicyOptions{SuspiciousAction: "block", FailOpen: true})
	if v.Decision != DecisionBlock || v.ErrorCode != CodeContentSuspicious {
		t.Fatalf("verdict = %+v, want block/content_suspicious", v)
	}
}

func TestAggregateCleanAllow(t *testing.T) {
	model := ModelResult{Evaluated: true, RiskLevel: RiskNone, Source: "typesafe", ChannelID: "c1"}
	v := Aggregate(nil, model, PolicyOptions{SuspiciousAction: "allow", FailOpen: true})
	if v.Decision != DecisionAllow || v.RiskLevel != RiskNone || v.Source != "typesafe" {
		t.Fatalf("verdict = %+v, want allow/none/typesafe", v)
	}
}

func TestAggregateNoSources(t *testing.T) {
	v := Aggregate(nil, ModelResult{}, PolicyOptions{})
	if v.Decision != DecisionAllow || v.RiskLevel != RiskNone || v.Source != "none" {
		t.Fatalf("verdict = %+v, want allow/none/none", v)
	}
}

func TestSpecForAllCodes(t *testing.T) {
	cases := []struct {
		code   string
		status int
		typ    string
		risk   RiskLevel
		dec    Decision
		retry  bool
	}{
		{CodeContentBlocked, 403, TypeSafetyBlock, RiskRisky, DecisionBlock, false},
		{CodeContentSuspicious, 403, TypeSafetyBlock, RiskSuspicious, DecisionBlock, false},
		{CodeReviewUnavailable, 503, TypeSafetyUnavailable, RiskUnavailable, DecisionError, true},
		{CodeInputTooLong, 413, TypeSafetyInputTooLarge, RiskNone, DecisionError, false},
		{CodeRequestTooLarge, 413, TypeSafetyInputTooLarge, RiskNone, DecisionError, false},
		{CodeIPTemporarilyBanned, 429, TypeRateLimit, RiskNone, DecisionError, true},
		{CodeIPBlockedByRule, 429, TypeRateLimit, RiskNone, DecisionError, true},
		{CodeNotFound, 404, TypeInvalidRequest, RiskNone, DecisionError, false},
		{CodeBadRequest, 400, TypeInvalidRequest, RiskNone, DecisionError, false},
		{CodeUpstreamUnavailable, 502, TypeAPIError, RiskNone, DecisionError, true},
		{CodeUpstreamNotConfigured, 502, TypeAPIError, RiskNone, DecisionError, false},
	}
	for _, tc := range cases {
		spec := SpecFor(tc.code)
		if spec.Status != tc.status || spec.Type != tc.typ || spec.RiskLevel != tc.risk || spec.Decision != tc.dec || spec.Retryable != tc.retry {
			t.Errorf("SpecFor(%q) = %+v, want status=%d type=%s risk=%s decision=%s retry=%v",
				tc.code, spec, tc.status, tc.typ, tc.risk, tc.dec, tc.retry)
		}
	}
}

func TestGatewayHeaderFor(t *testing.T) {
	cases := map[string]string{
		CodeContentBlocked:        "blocked",
		CodeContentSuspicious:     "blocked",
		CodeIPTemporarilyBanned:   "banned",
		CodeIPBlockedByRule:       "banned",
		CodeNotFound:              "",
		CodeReviewUnavailable:     "error",
		CodeInputTooLong:          "error",
		CodeRequestTooLarge:       "error",
		CodeBadRequest:            "error",
		CodeUpstreamUnavailable:   "error",
		CodeUpstreamNotConfigured: "error",
	}
	for code, want := range cases {
		if got := GatewayHeaderFor(code); got != want {
			t.Errorf("GatewayHeaderFor(%q) = %q, want %q", code, got, want)
		}
	}
}
