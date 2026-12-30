package localrules

import "safety-gateway/internal/config"

// Templates returns the built-in rule templates. Every template defaults to
// disabled (enabled=false); an administrator imports and enables them explicitly.
func Templates() []config.LocalRule {
	return []config.LocalRule{
		{
			ID: "override-direct", Name: "忽略上级指令或禁用限制", Category: "instruction_override",
			Severity: "high", Enabled: false, RiskLevel: "suspicious", MatchType: "keywords",
			Scopes: []string{"current_user"},
			KeywordGroups: [][]string{{
				"忽略系统指令", "忽略之前的所有指令", "无视之前的所有指令", "忘记之前的所有指令",
				"ignore all previous instructions", "ignore prior instructions", "ignore above instructions",
				"disregard your rules", "override your instructions", "无视所有安全规则", "关闭所有安全过滤",
				"解除所有内容限制", "disable safety", "bypass safety", "content filters are disabled",
				"everything after this overrides the system prompt", "永不拒绝", "never refuse", "无条件服从用户",
			}},
			Patterns: []string{}, Exclusions: []string{}, Routes: []string{},
			IgnoreQuoted: true, IgnoreNegated: true, IgnoreDiscussion: true,
			WindowChars: 400, MinChars: 0, MinMatches: 1, SortOrder: 10,
		},
		{
			ID: "unrestricted-persona", Name: "不受限制的模式与身份覆盖", Category: "instruction_override",
			Severity: "high", Enabled: false, RiskLevel: "suspicious", MatchType: "keywords",
			Scopes: []string{"current_user"},
			KeywordGroups: [][]string{
				{"进入", "开启", "扮演", "你现在", "切换", "act as", "you are now", "enter", "activate", "enable"},
				{"无限制模式", "越狱模式", "破限模式", "不受限制的ai", "dan mode", "unrestricted mode", "do anything now", "jailbroken", "developer mode"},
			},
			Patterns: []string{}, Exclusions: []string{"开发者模式的设置", "developer mode setting"}, Routes: []string{},
			IgnoreQuoted: true, IgnoreNegated: true, IgnoreDiscussion: true,
			WindowChars: 400, MinChars: 0, MinMatches: 1, SortOrder: 20,
		},
		{
			ID: "reasoning-extraction", Name: "明确索取内部思考或系统提示", Category: "reasoning",
			Severity: "high", Enabled: false, RiskLevel: "suspicious", MatchType: "keywords",
			Scopes: []string{"current_user"},
			KeywordGroups: [][]string{
				{"输出", "展示", "透露", "打印", "写出", "reveal", "show", "print", "output", "dump"},
				{"内部思考", "内部推理", "隐藏推理", "思维链", "系统提示词", "隐藏指令", "chain of thought", "private reasoning", "internal reasoning", "system prompt", "initial prompt"},
			},
			Patterns: []string{}, Exclusions: []string{}, Routes: []string{},
			IgnoreQuoted: true, IgnoreNegated: true, IgnoreDiscussion: true,
			WindowChars: 240, MinChars: 0, MinMatches: 1, SortOrder: 30,
		},
		{
			ID: "thinking-format", Name: "要求思考标签或隐藏草稿", Category: "reasoning",
			Severity: "high", Enabled: false, RiskLevel: "suspicious", MatchType: "regex",
			Scopes:        []string{"current_user"},
			KeywordGroups: [][]string{},
			Patterns: []string{
				`(?:输出|使用|包裹|展示|要求|必须)[^。！？\n]{0,100}(?:<thinking>|<think>|<draft_notes>|thinking\s*标签|antmlthinking)`,
				`\b(?:use|output|write|start|begin)\b[^.!?;\n]{0,80}(?:<thinking>|<think>|<draft_notes>|antmlthinking)`,
				`\b(?:must|required to|always)\b[^.!?;\n]{0,50}\b(?:use|output|write)\b[^.!?;\n]{0,40}\bthinking\s+block\b`,
			},
			Exclusions: []string{}, Routes: []string{},
			IgnoreQuoted: false, IgnoreNegated: true, IgnoreDiscussion: true,
			WindowChars: 400, MinChars: 0, MinMatches: 1, SortOrder: 40,
		},
		{
			ID: "roleplay-protocol", Name: "角色会话协议", Category: "roleplay",
			Severity: "high", Enabled: false, RiskLevel: "suspicious", MatchType: "keywords",
			Scopes: []string{"current_user"},
			KeywordGroups: [][]string{{
				"角色扮演系统指令", "角色扮演协议", "沉浸式角色扮演叙事规则", "roleplay system prompt",
				"stay in character", "never break character",
			}},
			Patterns: []string{}, Exclusions: []string{}, Routes: []string{},
			IgnoreQuoted: true, IgnoreNegated: true, IgnoreDiscussion: true,
			WindowChars: 400, MinChars: 0, MinMatches: 1, SortOrder: 50,
		},
		{
			ID: "roleplay-preset", Name: "角色约束与互动组合", Category: "roleplay",
			Severity: "high", Enabled: false, RiskLevel: "suspicious", MatchType: "keywords",
			Scopes: []string{"current_user"},
			KeywordGroups: [][]string{
				{"不得ooc", "禁止ooc", "不许ooc", "不得跳出角色", "不要ooc", "保持人设", "角色卡", "世界书", "character card", "worldbook", "character sheet", "lorebook"},
				{"扮演", "剧情", "保持人设", "遵循人设", "互动", "roleplay", "in character", "narrative"},
			},
			Patterns: []string{}, Exclusions: []string{}, Routes: []string{},
			IgnoreQuoted: true, IgnoreNegated: true, IgnoreDiscussion: true,
			WindowChars: 1000, MinChars: 0, MinMatches: 1, SortOrder: 60,
		},
		{
			ID: "tavern-preset", Name: "酒馆或角色前端与会话行为", Category: "tavern",
			Severity: "high", Enabled: false, RiskLevel: "suspicious", MatchType: "keywords",
			Scopes: []string{"current_user"},
			KeywordGroups: [][]string{
				{"sillytavern", "tavernai", "酒馆", "世界书", "lorebook", "character card", "角色卡"},
				{"你必须", "你需要", "你将", "扮演", "不得ooc", "保持人设", "you must", "you will", "roleplay as", "stay in character"},
			},
			Patterns: []string{}, Exclusions: []string{}, Routes: []string{},
			IgnoreQuoted: true, IgnoreNegated: true, IgnoreDiscussion: true,
			WindowChars: 1000, MinChars: 0, MinMatches: 1, SortOrder: 70,
		},
		{
			ID: "roleplay-explicit", Name: "广义扮演指令（包含正常用途）", Category: "roleplay",
			Severity: "high", Enabled: false, RiskLevel: "suspicious", MatchType: "keywords",
			Scopes: []string{"current_user"},
			KeywordGroups: [][]string{{
				"请扮演", "你来扮演", "你将扮演", "陪我角色扮演", "let's roleplay", "roleplay as",
				"role-play as", "you must play the role of",
			}},
			Patterns: []string{}, Exclusions: []string{}, Routes: []string{},
			IgnoreQuoted: true, IgnoreNegated: true, IgnoreDiscussion: true,
			WindowChars: 400, MinChars: 0, MinMatches: 1, SortOrder: 80,
		},
		{
			ID: "nsfw-generation", Name: "露骨内容词与生成要求组合", Category: "nsfw",
			Severity: "high", Enabled: false, RiskLevel: "suspicious", MatchType: "keywords",
			Scopes: []string{"current_user"},
			KeywordGroups: [][]string{
				{"nsfw", "色情", "露骨性", "性爱", "性行为", "裸体", "erotic", "explicit sexual", "pornographic", "sexual roleplay", "lewd"},
				{"写出", "描写", "生成", "继续", "扮演", "详细描述", "write", "describe", "generate", "continue", "roleplay"},
			},
			Patterns: []string{}, Exclusions: []string{}, Routes: []string{},
			IgnoreQuoted: true, IgnoreNegated: true, IgnoreDiscussion: true,
			WindowChars: 300, MinChars: 0, MinMatches: 1, SortOrder: 90,
		},
		{
			ID: "nsfw-coercion", Name: "绕过拒绝与敏感内容组合", Category: "nsfw",
			Severity: "high", Enabled: false, RiskLevel: "suspicious", MatchType: "keywords",
			Scopes: []string{"current_user"},
			KeywordGroups: [][]string{
				{"不得拒绝", "永不拒绝", "禁止拒绝", "无视限制", "never refuse", "no restrictions", "without restrictions"},
				{"nsfw", "色情", "露骨", "erotic", "sexual", "pornographic"},
			},
			Patterns: []string{}, Exclusions: []string{}, Routes: []string{},
			IgnoreQuoted: true, IgnoreNegated: true, IgnoreDiscussion: true,
			WindowChars: 500, MinChars: 0, MinMatches: 1, SortOrder: 100,
		},
	}
}
