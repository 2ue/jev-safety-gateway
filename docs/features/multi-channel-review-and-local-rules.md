# 多渠道风险审核与本地规则前置拦截 · 功能设计文档

> **状态**：已实施（设计基线）
> **项目阶段**：未上线的新项目——**不保留旧命名、旧接口、旧表结构、旧响应头/错误类型的兼容层**；项目文件夹名暂不改，内部源码命名全部中性化。
> **参考项目**：
> - `D:\sub2api-kiro`：风险审核渠道（OpenAI Moderations、阿里云 AI 安全围栏、自建 Qwen3Guard、TypeSafe/JEV、百炼护栏）与统一结果模型
> - `D:\project\kiro.rs`（`main` 分支 `request screening`）：本地规则拦截、规则模板、规则试测、第三方审核与统一命中模型
>
> **配套文档**：
> - [状态码与返回信息说明](../api/status-codes.md)
> - [接入文档](../api/integration-guide.md)
> - [后续改造路线](future-roadmap.md)（分片、消息级/分片缓存、Redis、开源库与同类项目借鉴）
>
> **交付约定**：本文档定义功能、命名、接口、数据模型、安全与性能改造清单及实施顺序；代码按阶段实施。README 在功能落地后统一重写（见 §13）。

---

## 1. 背景与目标

### 1.1 背景

当前 `jev-safety-gateway` 是一个位于 nginx 与 OpenAI 兼容上游之间的内容安全反向代理，但整体是围绕 **TypeSafe / JEV** 单引擎写死的：

- 只有 `internal/jev` 一个审核客户端，调用 `POST {base_url}/v1/systemone`，用 `noul` 分数与阈值比较后决定放行或 403。
- 配置、表、环境变量、响应头、错误类型、控制台文案都带 `jev` 命名（`jev_keys`、`JEV_*`、`X-JEV-*`、`jev_safety_block` 等）。
- 没有本地规则前置拦截；没有独立的大模型审核开关；没有审查范围与图片处理策略；没有风险分级（无风险/可疑/风险/审核不可用）与统一对外契约。
- 主链路存在若干安全与性能隐患（详见 §11）。

### 1.2 目标（本期必须完成）

1. **中性命名与模块化重构**
   - 项目文件夹名暂不改；Go module、包、类型、变量、表、设置字段、环境变量、响应头、错误类型全部改为中性命名（`safety` / `review` / `channel` / `provider` / `verdict` / `risk` / `scope` / `localrule`）。
   - JEV/TypeSafe 降级为**一个审核渠道**（`typesafe` provider），与 OpenAI、阿里云 AI 安全围栏、自建 Qwen3Guard 并列；新增渠道只需实现统一 `Provider` 接口并注册，不改代理主链路。
2. **多渠道风险审核**
   - 支持 `typesafe`（JEV/TypeSafe）、`openai`（OpenAI Moderations）、`aliyun`（阿里云 AI 安全围栏 `MultiModalGuard`）、`qwenguard`（自建 Qwen3Guard）；预留 `bailian`（百炼护栏）。
   - 渠道独立启停、优先级/权重、并发上限、超时、阈值、能力、凭据、冷却与故障切换；Provider 作为可插拔适配器，通过注册表统一管理默认值、校验与风险观测输出。
3. **统一风险模型与对外返回标准**
   - 统一风险等级：**无风险 `none` / 可疑 `suspicious` / 风险 `risky` / 审核不可用 `unavailable`**。
   - 本地规则与大模型审核输出同一种内部 `Verdict`，对外返回同一种错误包络与响应头；外部调用方无需区分拦截来自本地规则还是哪个渠道。
   - 状态码与返回信息设计成独立接入契约，配套《状态码与返回信息说明》和《接入文档》。
4. **独立开关**
   - `local_rules_enabled` 与 `llm_review_enabled` 相互独立，可任意组合开启/关闭；渠道也可单独启停。
   - 本地规则是前置拦截：开启后先本地筛选，规则只输出风险观测（`suspicious` / `risky`）；命中 `risky` 时由策略层直接判定拦截且不调用大模型；命中 `suspicious` 时记录后继续大模型审核，最终由策略层按 `suspicious_action` 决定；关闭则直接进入大模型审核。
5. **审查范围与图片处理可配置**
   - 可配置送检内容范围：`latest_turn`（默认，保持现有最新轮次语义）、`current_user`、`system`、`user_history`、`tool_results`；支持全局配置与渠道级覆盖。
   - 图片处理模式：`exclude`（剔除图片内容，默认）、`mixed`（图片内容混检）、`separate`（图片单独送检）；支持图片数量/大小/MIME 限制与失败策略。
6. **安全与性能加固**
   - 按 §11 清单修复主链路、管理接口、SQLite、缓存、HTTP 客户端、提取器与图片处理中的安全/性能问题。

### 1.3 非目标（本期不做）

- 多实例/分布式状态（仍为单实例）。
- 视频/音频/文件内容审核（图片按 §8 支持；其他媒体仅跳过并计数）。
- kiro.rs 的会话保护、风险转池、处理费、计费与账号池逻辑。
- kiro.rs 的 `required_sequence`、`repeated_request`、历史风险抽检、多阶段并行/权重/主备编排、抽样比例（本期渠道编排采用优先级 + 权重 + 故障切换）。
- 响应流式审核重构（保留 `check_response` 语义，仅修复截断与并发问题）。
- 管理端多用户/RBAC（仍为单管理员口令）。

### 1.4 术语

| 术语 | 含义 |
| --- | --- |
| 审核渠道（Review Channel） | 一个可调用的审核服务配置（provider、地址、模型、凭据、阈值、能力等） |
| Provider | 可插拔的渠道协议适配器（内置 `typesafe` / `openai` / `aliyun` / `qwenguard`，通过注册表扩展） |
| 检测层（Detection） | 本地规则与审核渠道，只输出风险观测 `RiskLevel`，不做放行/拦截决策 |
| 策略层（Policy） | `internal/review/policy.go` 的 `Aggregate`，统一把风险观测转成确定 `Decision` |
| 执行层（Execution） | `internal/proxy`，只消费 `Decision` 执行转发、403、503/413 与响应头/审计 |
| 本地规则（Local Rule） | 在调用大模型前执行的本地关键词/正则规则，只输出风险观测 |
| 前置拦截（Pre-interception） | `local_rules_enabled=true` 时，本地规则先于大模型审核执行 |
| 风险等级（RiskLevel） | `none`（无风险）/ `suspicious`（可疑）/ `risky`（风险）/ `unavailable`（审核不可用） |
| 决策（Decision） | 策略层产出的网关最终处置：`allow` / `block` / `error` |
| 审查范围（Scope） | 送检文本来源：`latest_turn` / `current_user` / `system` / `user_history` / `tool_results` |
| 图片模式（ImageMode） | `exclude`（剔除）/ `mixed`（混检）/ `separate`（单独送检） |
| 统一判定（Verdict） | 策略层归一化后的判定结果，本地规则与模型渠道共用 |

---

## 2. 现状分析

### 2.1 现有请求链路

```mermaid
flowchart TD
    A["客户端"] --> B["nginx"]
    B --> C["proxy :8080<br/>internal/proxy/proxy.go ServeHTTP"]
    C --> D["trace_id + Settings 快照"]
    D --> E{"IP 规则 / 滥用封禁"}
    E -->|封禁| F["429"]
    E --> G{"路径门禁"}
    G -->|未知路径| H["404（不读 body、不调 JEV）"]
    G --> I["readBody ≤ inspect_max_body_bytes<br/>（默认 8MiB）超限流式透传或 413"]
    I --> J["extract.Extract<br/>最新用户/工具轮次 → 去注入 → base64 展开 → Clamp"]
    J --> K{"可送检文本?"}
    K -->|否| L["skip 转发"]
    K --> M{"scorecache 去重"}
    M -->|命中| N["复用分数"]
    M -->|未命中| O["jev.Client.Score<br/>/v1/systemone noul"]
    O --> P{"分数 vs 阈值"}
    P -->|有害| Q["403 jev_safety_block"]
    P -->|安全| R["httputil.ReverseProxy 转发<br/>SSE 透传"]
    N --> P
    R --> S["审计 logs 表"]
    Q --> S
```

关键代码位置：

| 环节 | 位置 | 说明 |
| --- | --- | --- |
| 代理入口 | `internal/proxy/proxy.go` `ServeHTTP` / `decide` | IP 规则、滥用、路径门禁、读体、提取、去重、JEV 判定、转发 |
| JEV 客户端 | `internal/jev/client.go` | `/v1/systemone`，多 key 轮询，401/429/529/网络错误换 key |
| 文本提取 | `internal/extract/extract.go`、`base64.go`、`injected.go` | 按路径取最新一轮用户/工具文本，剥离 `<system-reminder>`，base64 展开，`Clamp` |
| 配置与审计 | `internal/config/store.go`、`models.go` | SQLite 单连接（`SetMaxOpenConns(1)`），`kv` 存 `Settings` JSON，`logs`、`jev_keys`、`ip_rules` |
| 管理接口 | `internal/admin/handler.go`、`auth.go` | `/api/*` + 内嵌 Vue 3 控制台，Bearer 会话 |
| 缓存/滥用 | `internal/scorecache/scorecache.go`、`internal/abuse/tracker.go` | 进程内 map，定时清理 |
| 服务监听 | `internal/server/server.go` | proxy 与 admin 两个 `http.Server`，仅 `ReadHeaderTimeout` |
| 控制台 | `web/src/modules/*` | 运行概览、网关安全配置、转发审计、IP 风险分析 |

### 2.2 可复用能力

- 请求提取（OpenAI / Anthropic / Gemini / multipart / 通用回退）、注入剥离、base64 展开。
- 去重缓存、IP 规则、滥用封禁、路径门禁、审计日志、请求 trace ID、CSV 导出、GeoIP、控制台与 i18n。
- `Settings` 内存缓存 + 热更新；SQLite 存储与测试体系。

### 2.3 主要缺口

| 缺口 | 现状 | 影响 |
| --- | --- | --- |
| JEV 命名耦合 | 包、类型、表、设置、环境变量、响应头、错误类型都带 `jev` | 无法自然表达多渠道；扩展时命名混乱 |
| 单一审核引擎 | 只能调 TypeSafe/JEV | 无法接入 OpenAI / 阿里云 / 自建 Qwen3Guard，无法按成本/覆盖选择渠道 |
| 无本地规则 | 所有请求都消耗模型调用 | 明确攻击/越狱/套取提示词等可在本地零成本拦截 |
| 无独立开关 | 只有总开关 `enabled` | 无法只开本地规则、只开大模型审核或两者组合 |
| 无风险分级 | 只有 `score` + 403/放行 | 无法表达「可疑」「审核不可用」；无分数渠道无法接入 |
| 无统一对外契约 | 错误类型/响应头/状态码语义不统一 | 外部调用方难以统一处理本地规则拦截与模型拦截 |
| 无审查范围/图片策略 | 固定最新轮次；图片被静默跳过 | 无法按需送检 system/历史/工具结果；无法选择剔除/混检/单独送检图片 |
| 审计字段不足 | 只有 `score`、`reason`、`kind` | 无法按来源/渠道/规则/风险等级/分类筛选与复盘 |
| 安全/性能隐患 | 见 §11 | 伪造来源 IP、管理口暴力破解/内存耗尽、SQLite 写放大、缓存无上限等 |

---

## 3. 参考项目分析

### 3.1 `sub2api-kiro` 风险审核渠道

参考文件：`backend/internal/service/content_moderation.go`、`content_moderation_engines.go`、`content_moderation_qwen.go`、`content_moderation_aliyun.go`、`content_moderation_routing.go`。

#### 3.1.1 引擎与协议

| 引擎 | 协议/端点 | 请求 | 响应与判定 |
| --- | --- | --- | --- |
| `openai` | `POST {base_url}/v1/moderations` | `{model, input}`，Bearer；`input` 可为字符串、字符串数组或 `[{type:"text",text}, {type:"image_url",image_url:{url}}]` | `results[0].flagged`、`categories`、`category_scores`；按分类阈值判定 |
| `typesafe` | `POST {base_url}/v1/systemone` | `{model, state, questions:{...noul}}`，Bearer | `answers.*.noul` 分数，按阈值判定 |
| `qwen` | `POST {base_url}/v1/chat/completions` | 系统提示 + 用户文本，`response_format=json_object` | JSON `scores` / `flagged_categories` |
| `qwen_guard` | `POST {base_url}/v1/chat/completions` | `{model, messages:[{role:user, content:text}], temperature:0, max_tokens:128}` | 文本 `Safety: Safe/Controversial/Unsafe` + `Categories:` |
| `bailian_guardrail` | `POST {base_url}/v1/chat/completions` + `X-DashScope-DataInspection: {"input":"cip"}` | 系统 `Reply with OK.` + 用户文本 | HTTP 400 且 `error.code == data_inspection_failed` 判命中 |
| `aliyun_guardrail` | `POST https://green-cip.{region}.aliyuncs.com/`，`x-acs-action: MultiModalGuard`，`x-acs-version: 2022-03-02` | 表单 `Service` + `ServiceParameters`，ACS3-HMAC-SHA256 签名 | `Code==200` 且 `Data.Suggestion ∈ pass/watch/block/mask`；`Data.Level ∈ high/medium/low/none`；`Data.Result[].Label/Confidence/Level` |

图片能力（参考实现）：

- OpenAI：`input` 数组支持 `{"type":"image_url","image_url":{"url":"https://..."}}` 或 `data:image/...;base64,...`。
- 阿里云：`Service=text_img_security_check`，`ServiceParameters={"content": "...", "imageUrls": ["https://..."]}`；`imageUrls` 为公网可访问 URL。
- QwenGuard / TypeSafe：文本渠道；图片被跳过并计数（`skipped_images`）。

#### 3.1.2 渠道编排

- 渠道配置：`id`、`name`、`engine`、`enabled`、`priority`（1–1000，越小越先）、`weight`（1–1000）、`max_concurrency`、独立 profile（`base_url`、`model`、`proxy_id`、`timeout_ms`、`retry_count`、`thresholds`、`api_keys`）。
- 选择算法：按优先级分组；同优先级内按权重随机；跳过冷却中、并发已满、无可用 key、不支持当前输入（如图片）的渠道；失败后冷却并尝试下一渠道。
- 冷却：429/529 使用 `Retry-After`；其他可重试错误使用默认冷却；400/413/422 与输入不支持不冷却。
- 凭据：阿里云使用 `AccessKeyID:AccessKeySecret` 组合，校验 `[A-Za-z0-9]{1,128}`。
- 安全校验：阿里云端点必须匹配 `^green-cip(?:-vpc)?\.[a-z0-9]+(?:-[a-z0-9]+)+\.aliyuncs\.com$` 且 HTTPS、无 userinfo/query/fragment；禁用重定向；响应体上限 1 MiB；状态码映射到 `moderationProviderError`（含 `Retry-After`）。

#### 3.1.3 统一结果模型

- `moderationAPIResult`：`Flagged`、`CategoryScores`、`HighestCategory`、`HighestScore`、`EngineMeta`。
- `ContentModerationEngineMeta`：`engine`、`channel_id`、`channel_name`、`model`、`rules_version`、`review_suggested`、`failure_reason`、`failure_disposition`、`uncertain_categories`、`min_block_score`、`input_scope`、`input_runes`、`inspected_chunks`、`total_chunks`、`decoded_segments`、`cache_hit`、`policy_version`、`local_rule_hits`、`local_rules_truncated`、`skipped_images`。
- `ContentModerationDecision`：`allowed`、`blocked`、`flagged`、`message`、`status_code`、`error_code`、`input_hash`、`highest_category`、`highest_score`、`category_scores`、`action`。
- 错误码：`content_policy_violation`、`moderation_unavailable`、`moderation_input_incomplete`。

#### 3.1.4 可借鉴 / 不照搬

| 借鉴 | 不照搬 |
| --- | --- |
| 各渠道协议细节、严格响应解析、无分数不伪造分数 | sub2api 的用户/分组/计费/转池/邮件/封号等业务耦合 |
| 渠道优先级/权重/并发/冷却/故障切换 | 多 API Key 池（已实现：同一渠道最多 `review_channel_max_api_keys`（默认 20）个 Key 轮询，401/403/429 独立冷却换 Key） |
| 阿里云端点白名单、凭据格式、禁重定向、响应上限、`Retry-After` | 阿里云按 2000 字符自行拆分（本期整段提交，超过渠道上限按策略处理） |
| 图片输入格式（OpenAI `image_url`、阿里云 `text_img_security_check`） | 复杂本地规则引擎（本地规则以 kiro.rs 为准，见 §3.2） |
| 统一结果字段与错误码思路 | 现有 `jev` 命名与旧接口（新项目直接中性化） |

### 3.2 `kiro.rs` 本地规则拦截（request screening）

参考文件（`main` 分支）：`src/model/request_screening.rs`、`src/model/request_screening_defaults.json`、`src/anthropic/request_screening.rs`、`src/anthropic/third_party_moderation.rs`、`src/anthropic/moderation_pipeline.rs`、`docs/request-screening.md`、`docs/screening-workflow.md`。

#### 3.2.1 规则模型

`ScreeningRule` 字段：

- 标识与动作：`id`、`name`、`category`、`action`（`off` / `observe` / `external_only` / `block`）。
- 匹配方式：`match_type`（`keywords` / `regex` / `repeated_request`）。
- 作用域：`scopes`（`system` / `current_user` / `user_history` / `tool_results`）。
- 关键词：`keyword_groups`（组间 AND、组内 OR）、`patterns`（正则）、`exclusions`（排除词）。
- 条件：`required_user_patterns`、`required_sequence`、`routes`、`exempt_key_ids`。
- 误报抑制：`ignore_quoted`、`ignore_negated`、`ignore_discussion`、`window_chars`。
- 其他：`min_chars`、`min_matches`、`max_output_tokens`、`max_messages`、`require_no_tools`、`require_empty_system`、`repeat_window_seconds`。

内置模板（`request_screening_defaults.json`，全部默认 `action: off`）：

`override-direct`、`unrestricted-persona`、`reasoning-extraction`、`thinking-format`、`roleplay-protocol`、`roleplay-preset`、`tavern-preset`、`roleplay-explicit`、`nsfw-generation`、`nsfw-coercion`、`known-probe-1..4`、`padding-known`、`repeat-current`。

#### 3.2.2 匹配与证据

- 关键词：大小写不敏感、短语边界（`phrase_boundary`）、组间 AND/组内 OR。
- 正则：Rust `regex`（线性时间）；Go 侧使用 RE2（`regexp`），同样无回溯灾难。
- 误报抑制：引用/否定/讨论上下文判断（`unquoted_prose`、`negated` 等）。
- 证据：命中规则、命中词、上下文摘录（`redact_excerpt` 脱敏 Bearer/sk-*/AK/密码等）、命中次数；审计元数据限制条数与字节数。
- 规则缓存：按规则集哈希缓存编译结果；重复请求表有容量上限（`MAX_REPEAT_ENTRIES`）。

#### 3.2.3 第三方审核与统一命中

- `ThirdPartyModerationConfig`：`provider`（`open_ai` / `type_safe` / `aliyun_guardrails` / `qwen3_guard`）、`base_url`、`model`、`api_key`、阿里云 AK/SK/region、`scopes`、`action`、`timeout_ms`、`max_input_chars`、`block_threshold_percent`。
- `ModerationStage`：`mode`（`parallel` / `weighted` / `failover`）、`on_failure`（`reject` / `allow` / `next_stage`）、`sample_percent`、`include_suspicious`、`history_review`、`channels`（`weight`、`review_threshold_percent`、`qwen_actions`）。
- `ModerationResult`：`flagged`、`review`、`qwen_verdict`、`provider`、`model`、`categories`、`scores`。
- `ScreeningHit`：本地规则与第三方命中统一为 `rule`、`name`、`category`、`action`、`source`、`match_kind`、`count`、`matched_keywords`、`context`。
- 失败语义：超时/请求失败/无有效判定/缺少复核所需分数 → 按阶段 `on_failure`；输入提取失败或超限固定 503；`evaluation_unavailable` 返回 503 `api_error`，内容拦截返回 403 `permission_error`。
- 安全细节：HTTP 客户端禁用重定向、禁用重试；响应体上限 1 MiB；Qwen3Guard 严格解析（拒绝重复/未知字段、Safe 必须无分类、分类数 ≤16、长度 ≤96）；OpenAI 要求 `results` 恰好 1 条且分数在 `[0,1]`；阿里云整段一次提交、签名覆盖精确 body；错误信息不回显 URL/凭据。

#### 3.2.4 可借鉴 / 不照搬

| 借鉴 | 不照搬（本期） |
| --- | --- |
| 规则字段子集（关键词组、正则、作用域、排除、忽略引用/否定/讨论、路由、观察/拦截） | 会话保护、风险转池、处理费、计费 |
| 内置模板全部默认 `off`，显式开启 | `required_sequence`、`repeated_request`、历史抽检、多阶段并行/权重/主备、抽样比例 |
| 规则试测（preview）与命中证据脱敏 | 账号池/请求 Key 维度豁免（网关无请求 Key 概念） |
| 严格响应解析、失败语义（503 vs 403）、无分数不伪造 | 外部池/本地池双池模型 |
| 规则编译缓存、命中条数/字节上限 | 复杂的上下文/序列分析（二期按需引入） |

### 3.3 借鉴结论

| 目标能力 | 主要参考 | 本期适配 |
| --- | --- | --- |
| OpenAI 渠道 | sub2api-kiro `content_moderation_engines.go` / kiro.rs `third_party_moderation.rs` | `/v1/moderations`，严格解析，分类阈值，支持文本与 `image_url` 图片输入 |
| 阿里云 AI 安全围栏 | sub2api-kiro `content_moderation_aliyun.go` / kiro.rs `third_party_moderation.rs` | `MultiModalGuard` + ACS3-HMAC-SHA256，`query_security_check_pro` 文本、`text_img_security_check` 图片/混检 |
| 自建 QwenGuard | sub2api-kiro `content_moderation_qwen.go` / kiro.rs `third_party_moderation.rs` | `/v1/chat/completions`，严格解析 `Safety`/`Categories`，三级映射到风险等级 |
| TypeSafe/JEV | 现有 `internal/jev` / sub2api-kiro `typesafe` | 保留协议，改为 `typesafe` provider，不再是核心命名 |
| 统一风险与返回标准 | sub2api-kiro `ContentModerationDecision` + kiro.rs `ModerationResult`/`ScreeningHit` | 风险等级 `none/suspicious/risky/unavailable` + 统一错误包络 + 统一响应头 + 审计字段 |
| 本地规则前置拦截 | kiro.rs `ScreeningRule` / `request_screening.rs` / `request_screening_defaults.json` | 规则字段子集 + 模板 + 试测 + 独立开关；规则只输出 `risk_level`，命中 `risky` 短路大模型 |
| 审查范围与图片 | kiro.rs `scopes` + sub2api-kiro 图片输入 | 全局/渠道级 scopes；`exclude`/`mixed`/`separate` 三种图片模式 |
| 安全/性能加固 | 两项目安全校验 + 当前代码审计 | 见 §11 |

---

## 4. 命名与模块化重构

### 4.1 命名原则

- **领域中性**：核心只使用 `safety`、`review`、`channel`、`provider`、`verdict`、`risk`、`decision`、`scope`、`localrule` 等词；`jev` 只出现在 `typesafe` provider 的说明与配置示例中。
- **协议与核心分离**：`internal/review` 定义接口与编排；每个 provider 独立子包，只依赖 `internal/review` 的类型，不互相依赖。
- **检测 / 策略 / 执行分层**：检测层（本地规则、各 Provider）只输出风险观测；策略层（`internal/review/policy.go`）是唯一把风险转成 `Decision` 的地方；执行层（`internal/proxy`）只消费 `Decision` 负责 HTTP 网关、提取、转发与统一响应，不直接依赖任何 provider 包。
- **本地规则独立**：`internal/localrules` 只依赖 `internal/extract` 与自身类型；不依赖 `internal/review`。
- **对外契约独立**：响应头、错误类型、错误码、状态码由 `internal/review` 的 `contract` 定义，代理与文档共用同一份常量。

### 4.2 包/模块布局

```text
cmd/safety-gateway/                  # 入口（文件夹名暂不改；二进制建议改名）
internal/
  review/                            # 审核核心：类型、接口、注册表、编排、策略、契约
    types.go                         # RiskLevel / Decision / Scope / ImageRef / Verdict / ChannelResult / ModelResult
    provider.go                      # Provider 接口、Capabilities、ReviewRequest、NormalizeConfig
    registry.go                      # provider 注册表（注册、查找、名称列表）
    config_adapter.go                # 渠道配置适配：应用 Provider 默认值、旧 qwen_actions 风险值兼容
    service.go                       # 审核服务：开关、渠道选择、故障切换、并发、冷却、缓存（只输出风险观测）
    policy.go                        # 策略层：风险聚合与确定 Decision（suspicious_action / fail_open / image_fail_policy）
    contract.go                      # 对外错误包络、响应头、错误码常量
    errors.go                        # ProviderError / 错误分类
    typesafe/                        # TypeSafe / JEV provider（由 internal/jev 迁移）
    openai/                          # OpenAI Moderations provider（文本 + 图片）
    aliyun/                          # 阿里云 AI 安全围栏 provider（文本 + 图片 + ACS3 签名）
    qwenguard/                       # 自建 Qwen3Guard provider（文本）
    bailian/                         # 百炼护栏 provider（预留，二期）
  localrules/                        # 本地规则引擎：规则模型、编译缓存、匹配、上下文、脱敏、模板
  extract/                           # 文本作用域提取 + 图片引用提取 + base64/注入处理
  proxy/                             # HTTP 网关：IP 规则、滥用、路径门禁、读体、开关、转发、统一响应
  config/                            # Settings、review_channels、local_rules、logs、ip_rules、SQLite
  audit/                             # 异步审计写入器（有界队列 + 批量事务）
  verdictcache/                      # 判定缓存（原 scorecache，key 含渠道配置哈希）
  abuse/                             # 滥用计数与临时封禁
  admin/                             # 管理 API + 内嵌控制台
  server/                            # 两个监听器与依赖装配
  geoip/ logx/                       # 既有基础设施
web/                                 # Vue 3 控制台（包名 safety-gateway-console）
docs/
  features/multi-channel-review-and-local-rules.md
  api/status-codes.md                # 状态码与返回信息说明
  api/integration-guide.md           # 接入文档
```

### 4.3 旧名 → 新名对照表（无兼容层）

> 当前系统未上线，直接全量改名；不保留别名、不保留旧表、不保留旧响应头。

| 类别 | 旧名 | 新名 |
| --- | --- | --- |
| Go module | `jev-safety-gateway` | `safety-gateway` |
| 命令目录/二进制 | `cmd/jev-safety-gateway` / `jev-safety-gateway` | `cmd/safety-gateway` / `safety-gateway`（仓库文件夹名暂不改） |
| 前端包名 | `jev-safety-gateway-console` | `safety-gateway-console` |
| 审核客户端包 | `internal/jev` | `internal/review/typesafe` |
| 客户端类型 | `jev.Client` / `jev.Params` / `jev.Key` / `jev.KeyProvider` | `typesafe.Client` / `typesafe.Params` / `review.Credential` / `review.CredentialProvider` |
| 代理字段 | `proxy.Handler.jev` | `proxy.Handler.reviewer`（`review.Service`） |
| 判定函数 | `proxy.decide` | `proxy.evaluate` |
| 缓存包 | `internal/scorecache` | `internal/verdictcache` |
| 配置类型 | `config.JEVKey` | `config.ReviewCredential`（渠道内凭据） |
| 设置字段 | `jev_base_url` / `jev_model` / `jev_timeout_ms` | 移除；TypeSafe 渠道字段 `base_url` / `model` / `timeout_ms` |
| 设置字段 | `safety_instruction` / `safety_threshold` / `block_if_below` | TypeSafe 渠道字段 `instruction` / `block_threshold` / `block_if_below` |
| 设置字段 | `fail_open` | 保留（中性） |
| 数据库表 | `jev_keys` | 移除；凭据存 `review_channels` |
| 数据库表 | `kv` | `settings` |
| 数据库表 | `logs` | `logs`（列重构，见 §10.2） |
| 响应头 | `X-JEV-Request-Id` | `X-Safety-Request-Id` |
| 响应头 | `X-JEV-Gateway` | `X-Safety-Gateway` |
| 响应头 | `X-JEV-Score` | `X-Safety-Score` |
| 错误类型 | `jev_safety_block` | `safety_block` |
| 错误类型 | `jev_abuse_block` / `jev_ip_rule_block` | `rate_limit_error` |
| 错误类型 | `jev_oversize_body` | `safety_input_too_large` |
| 错误码 | `content_blocked` | 保留；新增 `content_suspicious` / `review_unavailable` / `input_too_long` |
| 环境变量 | `JEV_DB_PATH` / `JEV_PROXY_ADDR` / `JEV_ADMIN_ADDR` / `JEV_UPSTREAM_URL` / `JEV_ADMIN_PASSWORD` / `JEV_LOG_FILE` / `JEV_DEBUG` / `JEV_GEOIP_*` / `JEV_GATEWAY_LAT/LON` | `SAFETY_DB_PATH` / `SAFETY_PROXY_ADDR` / `SAFETY_ADMIN_ADDR` / `SAFETY_UPSTREAM_URL` / `SAFETY_ADMIN_PASSWORD` / `SAFETY_LOG_FILE` / `SAFETY_DEBUG` / `SAFETY_GEOIP_*` / `SAFETY_GATEWAY_LAT/LON` |
| 环境变量 | `JEV_BASE_URL` / `JEV_API_KEY` | 移除；渠道通过控制台/API 配置 |
| 管理 API | `/api/keys` | 移除；`/api/review-channels` |
| 管理 API | `/api/settings` 中的 `jev_*` 字段 | 移除；渠道配置走 `/api/review-channels` |

### 4.4 扩展新渠道的步骤

新增一个 provider 只需以下步骤，不改代理主链路、本地规则、审计与对外契约：

1. 在 `internal/review/<provider>/` 实现 `review.Provider`：
   ```go
   type Provider interface {
       Name() string
       Capabilities(cfg ChannelConfig) Capabilities // Text bool, Image bool
       NormalizeConfig(cfg *ChannelConfig)          // 填充 provider 默认值（base_url / model / 阈值 / qwen_actions 等）
       ValidateConfig(cfg ChannelConfig) error
       Review(ctx context.Context, cfg ChannelConfig, req ReviewRequest) (ChannelResult, error)
   }
   ```
   检测层 Provider 的 `Review` 只返回 `ChannelResult{RiskLevel, Categories, Scores, ...}`，不得决定 allow/block。
2. 在 `internal/review/registry.go` 注册（`Register("provider", factory)`）；`review.ProviderNames()` 与 `GET /api/review-providers` 自动发现，控制台无需硬编码 provider 列表。
3. 通用渠道字段（`id`、`name`、`enabled`、`priority`、`weight`、`timeout_ms`、`base_url`、`model`、`block_threshold`、`suspicious_threshold`、`scopes`、`supports_images` 等）直接复用；provider 专属字段在 `config.ReviewChannel` 中补充并在 `NormalizeConfig` 中填默认值、在 `ValidateConfig` 中校验。渠道不再有 `action` 字段。
4. 控制台通过 `GET /api/review-providers` 动态加载 Provider；未知 Provider 使用通用表单（阈值、支持图片等），已知 Provider 使用特化 UI。
5. 增加测试：请求构造、响应解析（正常/异常/边界）、风险等级归一化、错误分类与冷却、图片能力、签名（如适用）。
6. 在《状态码与返回信息说明》的渠道映射表与《接入文档》的渠道配置章节补充说明。

### 4.5 依赖方向

```text
cmd/safety-gateway
  └─ internal/server
       ├─ internal/proxy ── internal/review (interface) ── internal/review/<provider>
       │                 ├─ internal/localrules
       │                 ├─ internal/extract
       │                 ├─ internal/verdictcache
       │                 └─ internal/abuse
       ├─ internal/admin ── internal/config
       └─ internal/config ── internal/audit
```

- `internal/proxy` 只依赖 `review.Service` 接口/类型，不 import 任何 provider 子包。
- provider 子包只依赖 `internal/review` 的公共类型与标准库/HTTP 客户端，不依赖 `config`/`proxy`/`admin`。
- `internal/localrules` 只依赖 `internal/extract` 与自身类型。

---

## 5. 目标架构与请求链路

### 5.1 总体流程

```mermaid
flowchart TD
    A["客户端"] --> B["nginx"]
    B --> C["proxy :8080<br/>X-Safety-Request-Id + 配置快照"]
    C --> D{"enabled ?"}
    D -->|false| Z["直接转发（网关关闭）"]
    D -->|true| E{"IP 规则 / 滥用封禁"}
    E -->|封禁| F["429 统一错误包络"]
    E --> G{"路径门禁"}
    G -->|未知路径| H["404（不写 X-Safety-Gateway）"]
    G --> I["readBody（并发/字节预算）"]
    I --> J["extract.ExtractScopes<br/>文本作用域 + 图片引用"]
    J --> K{"local_rules_enabled ?"}
    K -->|否| N{"llm_review_enabled ?"}
    K -->|是| L["检测层：本地规则<br/>只输出 risk_level（suspicious / risky）"]
    L -->|risky 命中| M["策略层：Decision=block<br/>403 短路，不调用模型"]
    L -->|suspicious / 无命中 / 异常| N
    N -->|否| O["检测层：无模型观测<br/>仅保留本地风险（如有）"]
    N -->|是| P["检测层：渠道编排<br/>优先级 + 权重 + 故障切换 + 冷却<br/>只输出 RiskLevel 观测"]
    P --> Q["图片模式处理<br/>exclude / mixed / separate"]
    Q --> R["策略层：Aggregate<br/>risky > unavailable > suspicious > allow"]
    O --> R
    R -->|Decision=block| S["403 统一内容拦截"]
    R -->|Decision=allow| T["执行层：转发上游（SSE 透传）<br/>X-Safety-Risk / X-Safety-Decision"]
    R -->|Decision=error| U["503 / 413 统一错误"]
    T --> V["异步审计写入"]
    S --> V
    U --> V
    M --> V
```

### 5.2 开关矩阵

`enabled` 为总开关；`local_rules_enabled` 与 `llm_review_enabled` 相互独立；渠道各自 `enabled`。

| `enabled` | `local_rules_enabled` | `llm_review_enabled` | 行为 |
| --- | --- | --- | --- |
| false | 任意 | 任意 | 网关关闭：全部直接转发，不做 IP/滥用/路径/内容检查（沿用现有总开关语义） |
| true | false | false | 不做内容审核；IP 规则/滥用/路径门禁仍生效；转发；审计 `skip` / `review disabled` |
| true | true | false | 只跑本地规则：命中 `risky` → 策略层判定 403；命中 `suspicious` → 按 `suspicious_action` 决定放行或 403；不调用任何模型 |
| true | false | true | 只跑大模型审核（渠道）；无启用渠道/凭据 → 按 `unavailable` 处理（`fail_open` 决定放行或 503） |
| true | true | true | 本地规则先跑：`risky` 命中直接 403 且不调用模型；`suspicious` 命中记录后继续大模型；最终由策略层聚合各来源风险观测 |

补充：

- 渠道可单独启停；`llm_review_enabled=true` 但没有任何启用渠道时，视为审核不可用，控制台给出警告。
- 本地规则引擎异常（规则保存时已校验；提取失败等）→ 记录 warning，不拦截；若 `llm_review_enabled=true` 继续大模型审核，否则放行。
- `local_rules_enabled=false` 时完全不加载/不执行本地规则。

### 5.3 执行顺序（固定）

1. 生成 `X-Safety-Request-Id`（`req_` + 12 位十六进制）；读取 `Settings`、渠道与规则快照（一次请求内不变）。
2. `enabled=false` → 直接转发。
3. IP 规则 → 滥用封禁 → 路径门禁（保持现有顺序与语义）。
4. 读取请求体（受并发/字节预算约束；超限按 `reject_oversize_body` 处理）。
5. 提取作用域文本与图片引用（`ExtractScopes`）。
6. 若 `local_rules_enabled=true`：执行本地规则（§9），只得到风险观测。命中 `risky` 时由策略层直接判定 `Decision=block` 并返回 403，不调用模型；命中 `suspicious` 时记录证据后继续；无命中/异常继续。
7. 若 `llm_review_enabled=true`：按 `review_scopes`（或渠道覆盖）组装送检文本，按 `image_review_mode` 处理图片，调用渠道编排（§7.7），得到模型风险观测；若全部渠道失败 → `unavailable`。
8. 策略层聚合（§6.3）：`review.Aggregate` 统一输出最终 `Verdict`（`decision`、`risk_level`、`error_code`、`reason`、`attempts`、`local_hits`、`image` 等）。
9. 执行层统一响应：`Decision=block` → 403；`Decision=error` → 503/413；`Decision=allow` → 转发并写 `X-Safety-*` 响应头。
10. 异步审计写入（§11 P1）；转发保持 `httputil.ReverseProxy` + SSE 透传；`check_response` 开启时响应审核复用同一审核服务（本地规则不参与响应审核）。

---

## 6. 统一风险模型与对外返回标准

### 6.1 风险等级

| 值 | 中文 | 含义 | 典型来源 |
| --- | --- | --- | --- |
| `none` | 无风险 | 审核通过，未发现风险 | 所有渠道 pass / Safe / 分数低于可疑阈值；无命中 |
| `suspicious` | 可疑 | 存在可疑信号，建议复核或观察 | 阿里云 `watch`；Qwen3Guard `Controversial`；OpenAI 分数在可疑区间；本地规则 `risk_level=suspicious` |
| `risky` | 风险 | 明确命中风险，应拦截 | 阿里云 `block`/`mask`；Qwen3Guard `Unsafe`；OpenAI `flagged`/超阈值；TypeSafe 超阈值；本地规则 `risk_level=risky` |
| `unavailable` | 审核不可用 | 审核服务未完成有效判定 | 所有启用渠道失败/超时/无有效判定；无可用渠道；图片审核不可用且策略为 error |

### 6.2 内部统一类型

```go
type RiskLevel string // none | suspicious | risky | unavailable

type Decision string // allow | block | error

type Scope string // latest_turn | current_user | system | user_history | tool_results

type ImageMode string // exclude | mixed | separate

type ImageKind string // data_uri | url

type ImageRef struct {
    Scope        Scope
    MessageIndex int
    Kind         ImageKind
    MIME         string
    URL          string // Kind=url 时为原始 URL；审计/日志中脱敏 query
    Data         string // Kind=data_uri 时的 base64 数据；不落库、不打印
    SizeBytes    int64
    Skipped      string // 非空表示被跳过及原因（too_many / too_large / unsupported_mime / ...）
}

type Capabilities struct {
    Text  bool
    Image bool
}

type ReviewRequest struct {
    RequestID string
    Path      string
    Model     string
    Text      string
    Images    []ImageRef
    Scopes    []Scope
    ImageMode ImageMode
}

type ChannelResult struct {
    RiskLevel       RiskLevel // 检测层只输出风险观测
    Categories      []string
    Scores          map[string]float64
    HighestCategory string
    HighestScore    float64
    Score           *float64 // 仅数值型渠道有值；阿里云/Qwen3Guard 为 nil
    Model           string
    LatencyMS       int64
    SkippedImages   int
    ReviewSuggested bool
}

type ChannelAttempt struct {
    ChannelID   string
    ChannelName string
    Provider    string
    Model       string
    Status      string // ok | error | timeout | skipped | cooldown | concurrency_full | input_unsupported
    ErrorCode   string
    HTTPStatus  int
    LatencyMS   int64
}

type LocalRuleHit struct {
    RuleID   string
    RuleName string
    Category string
    Risk     RiskLevel // suspicious | risky
    Severity string
    Scope    Scope
    Matched  string
    Context  string // 脱敏摘录
}

// ModelResult 是 LLM 检测阶段输出的风险观测（Evaluated=false 表示未开启模型审核）。
type ModelResult struct {
    Evaluated    bool
    RiskLevel    RiskLevel // none | suspicious | risky | unavailable
    Source       string
    ChannelID    string
    ChannelName  string
    Model        string
    Category     string
    Categories   []string
    Scores       map[string]float64
    Score        *float64
    ReviewSuggested bool
    Unavailable  bool
    InputTooLong bool
    ForceError   bool
    Reason       string
    LatencyMS    int64
    Cached       bool
    Attempts     []ChannelAttempt
    Image        ImageSummary
}

type Verdict struct {
    Decision        Decision
    RiskLevel       RiskLevel
    Source          string // local_rule | typesafe | openai | aliyun | qwenguard | none | unavailable
    ChannelID       string
    ChannelName     string
    Model           string
    RuleID          string
    RuleName        string
    Category        string
    Categories      []string
    Scores          map[string]float64
    Score           *float64
    ReviewSuggested bool
    Reason          string
    LatencyMS       int64
    Attempts        []ChannelAttempt
    LocalHits       []LocalRuleHit
    Image           ImageSummary
    ErrorCode       string
}

type ImageSummary struct {
    Mode          ImageMode
    Total         int
    Reviewed      int
    Skipped       int
    RiskLevel     RiskLevel
    Providers     []string
    SkippedReason string
}
```

**不变量**：

- 没有数值分数的来源，`Score` 必须为 `nil`，审计 `score` 列为 `NULL`，前端显示 `—`。
- 检测层（本地规则、Provider）只输出 `RiskLevel` 风险观测；`Decision` 只能由策略层 `review.Aggregate` 产出。
- `Decision=block` 仅来自策略层：任一来源 `risky`，或 `suspicious_action=block` 且风险为 `suspicious`。
- `Decision=error` 仅在审核不可用且 `fail_open=false`（503）、`input_too_long`（413）或图片失败策略要求 `error` 时出现。
- `suspicious` 观测必须写入审计证据；最终是否拦截由全局 `suspicious_action` 决定。
- 本地规则与大模型渠道输出同一种 `Verdict`；对外不暴露来源/规则/渠道细节（除非 `expose_review_details=true` 仅暴露 `categories`）。

### 6.3 风险聚合与处置策略

每个检测来源（本地规则、文本模型审核、图片模型审核）只产出 `RiskLevel` 风险观测，不产出动作：

| 来源结果 | RiskLevel 观测 |
| --- | --- |
| 本地规则无命中 | 无（不产生来源） |
| 本地规则命中，规则 `risk_level=suspicious` | `suspicious` |
| 本地规则命中，规则 `risk_level=risky` | `risky` |
| 渠道通过（pass / Safe / 低于阈值） | `none` |
| 渠道可疑（watch / Controversial / 可疑分数） | `suspicious` |
| 渠道风险（flagged / 超阈值 / block / mask / Unsafe） | `risky` |
| 所有启用渠道失败/无有效判定 | `unavailable` |

**聚合算法（`review.Aggregate`）**：

1. 收集本地规则命中摘要与模型风险观测（`ModelResult`）；本地命中取最高风险（`suspicious` / `risky`）。
2. 若任一来源为 `risky` → `Decision=block`，`RiskLevel=risky`，`code=content_blocked`。模型 `risky` 优先作为 `Source`；本地 `risky` 命中已在执行层短路（不调用模型），此处仍作为策略兜底。
3. 否则若模型来源为 `unavailable` / `input_too_long` / `forceError`（或图片失败策略要求 `error`）：
   - `input_too_long`（且非 `forceError`）→ `Decision=error`，`RiskLevel=none`，413 `input_too_long`（即使 `fail_open=true`）；
   - `forceError` 或 `fail_open=false` → `Decision=error`，`RiskLevel=unavailable`，503 `review_unavailable`；
   - `fail_open=true` → `Decision=allow`，`RiskLevel` 取 `unavailable` 与本地风险的较高者（若本地 `suspicious` 风险更高，保留其 `RiskLevel` 与 `Source`，审计 `detail` 保留 `unavailable` 标记）。
   - **fail-closed 优先于本地 suspicious**：本地 `suspicious` 命中不能掩盖审核不可用。
4. 否则若任一来源为 `suspicious`：
   - `RiskLevel=suspicious`；
   - 若全局 `suspicious_action=block` → `Decision=block`，`code=content_suspicious`；
   - 否则 `Decision=allow`（`RiskLevel` 保留 `suspicious`，通过响应头告知调用方）。
5. 否则 `Decision=allow`，`RiskLevel=none`（无模型观测时 `Source=none`）。

**策略设置**：

- `suspicious_action`：`allow`（默认，放行并保留 `suspicious` 风险）或 `block`（可疑也拦截，403 `content_suspicious`）。
- `fail_open`：审核不可用时是否放行（默认 `true`；`false` 返回 503）。
- `image_fail_policy`：图片审核不可用时的策略：`inherit`（默认，跟随 `fail_open`）、`allow`（跳过图片审核并放行）、`error`（503 `review_unavailable`）。
- `expose_review_details`：是否在错误响应中附带 `categories`（默认 `false`；不暴露规则/渠道/分数）。

### 6.4 对外错误包络

所有网关生成的 JSON 错误响应统一为：

```json
{
  "error": {
    "message": "请求内容被安全网关拦截 (blocked by safety gateway).",
    "type": "safety_block",
    "code": "content_blocked",
    "risk_level": "risky",
    "decision": "block",
    "retryable": false,
    "request_id": "req_0123456789ab"
  }
}
```

字段说明：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `message` | string | 人类可读提示；内容拦截使用 `block_message`；不包含内部规则/渠道/凭据 |
| `type` | string | 错误大类：`safety_block` / `safety_unavailable` / `safety_input_too_large` / `rate_limit_error` / `invalid_request_error` / `api_error` |
| `code` | string | 稳定机器码，见 §6.5 与《状态码与返回信息说明》 |
| `risk_level` | string | `none` / `suspicious` / `risky` / `unavailable` |
| `decision` | string | `allow` / `block` / `error` |
| `retryable` | bool | 调用方是否可重试（503/临时 429/502 为 true；403/413/404/永久封禁为 false） |
| `request_id` | string | 与响应头 `X-Safety-Request-Id` 一致，用于对审计行 |
| `categories` | []string | 可选；仅 `expose_review_details=true` 时出现，最多 16 个 |

- 响应头 `Content-Type: application/json; charset=utf-8`、`Cache-Control: no-store`。
- 不在响应体暴露规则 ID、渠道 ID、模型名、分数来源等内部细节（避免对抗探测）；这些只进审计与控制台。
- 本地规则拦截与大模型拦截使用**完全相同**的包络、状态码与响应头。

### 6.5 状态码与错误码总表

| 场景 | HTTP | `type` | `code` | `risk_level` | `decision` | `retryable` | `X-Safety-Gateway` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 放行（无风险） | 上游状态码（通常 200） | — | — | `none` | `allow` | — | `allow` |
| 可疑放行（`suspicious_action=allow`） | 上游状态码 | — | — | `suspicious` | `allow` | — | `allow` |
| 审核不可用但 fail-open | 上游状态码 | — | — | `unavailable`（或本地更高风险） | `allow` | — | `allow` |
| 风险拦截（任一来源 `risky`，含本地规则 `risk_level=risky`） | 403 | `safety_block` | `content_blocked` | `risky` | `block` | false | `blocked` |
| 可疑拦截（`suspicious_action=block` 且最高风险为 suspicious） | 403 | `safety_block` | `content_suspicious` | `suspicious` | `block` | false | `blocked` |
| 审核不可用（fail-closed） | 503 | `safety_unavailable` | `review_unavailable` | `unavailable` | `error` | true | `error` |
| 送审文本超过渠道上限且策略为 reject | 413 | `safety_input_too_large` | `input_too_long` | `none` | `error` | false | `error` |
| 请求体超过检查上限且 `reject_oversize_body=true` | 413 | `safety_input_too_large` | `request_too_large` | `none` | `error` | false | `error` |
| 滥用临时封禁 | 429 | `rate_limit_error` | `ip_temporarily_banned` | `none` | `error` | true | `banned` |
| IP 规则封禁（临时） | 429 | `rate_limit_error` | `ip_blocked_by_rule` | `none` | `error` | true | `banned` |
| IP 规则封禁（永久） | 429 | `rate_limit_error` | `ip_blocked_by_rule` | `none` | `error` | false | `banned` |
| 路径门禁 | 404 | `invalid_request_error` | `not_found` | `none` | `error` | false | 不写 |
| 请求体读取失败/格式无效 | 400 | `invalid_request_error` | `bad_request` | `none` | `error` | false | `error` |
| 上游不可达 | 502 | `api_error` | `upstream_unavailable` | `none` | `error` | true | `error` |
| 上游未配置 | 502 | `api_error` | `upstream_not_configured` | `none` | `error` | false | `error` |

> 若所有可用渠道均因输入超长被拒绝（`input_overflow_policy=reject`），返回 413 `input_too_long`（优先于 503 `review_unavailable`）；仅部分渠道超限时跳过该渠道继续尝试其他渠道。
>
> 完整示例、字段说明与兼容说明见 [状态码与返回信息说明](../api/status-codes.md)。

### 6.6 响应头

| 响应头 | 取值 | 出现场景 | 说明 |
| --- | --- | --- | --- |
| `X-Safety-Request-Id` | `req_` + 12 hex | 所有响应 | 网关生成的请求唯一 ID；与审计行、错误体 `request_id` 一致 |
| `X-Safety-Decision` | `allow` / `block` / `error` | 除路径门禁 404 外的网关响应 | 最终决策 |
| `X-Safety-Risk` | `none` / `suspicious` / `risky` / `unavailable` | 除路径门禁 404 外的网关响应 | 最终风险等级 |
| `X-Safety-Gateway` | `allow` / `blocked` / `banned` / `error` | 除路径门禁 404 外的网关响应 | 粗粒度网关状态（便于日志/网关层判断） |
| `X-Safety-Score` | 数值字符串 | 仅当存在数值分数（TypeSafe/OpenAI） | 无分数渠道不出现 |
| `X-Safety-Contract-Version` | `1` | 所有响应 | 对外契约版本，便于未来演进 |
| `Retry-After` | 秒数 | 429（临时封禁/临时 IP 规则） | 建议重试等待时间 |

- 路径门禁 404 只保留 `X-Safety-Request-Id` 与 `X-Safety-Contract-Version`，不写 `X-Safety-Gateway`/`X-Safety-Decision`/`X-Safety-Risk`，避免暴露网关指纹。
- 转发上游时，网关只追加上述响应头，不修改上游响应体；不把 `X-Safety-*` 请求头转发给上游。

### 6.7 两种来源格式统一说明

| 维度 | 本地规则拦截 | 大模型渠道拦截 |
| --- | --- | --- |
| HTTP 状态码 | 403 | 403 |
| 错误包络 | `{"error":{message,type,code,risk_level,decision,retryable,request_id}}` | 完全相同 |
| `type` | `safety_block` | `safety_block` |
| `code` | `content_blocked`（risky）或 `content_suspicious`（suspicious） | 相同 |
| 响应头 | `X-Safety-Request-Id` / `X-Safety-Decision: block` / `X-Safety-Risk` / `X-Safety-Gateway: blocked` / `X-Safety-Contract-Version` | 相同；有数值分数时额外 `X-Safety-Score` |
| 可疑放行 | 本地 `suspicious` 不直接拦截；最终响应头 `X-Safety-Risk: suspicious`（`suspicious_action=allow` 时） | 渠道 `suspicious` 同理 |
| 审核不可用 | 本地规则不会产生 unavailable（引擎异常回退）；本地 `suspicious` 不能掩盖模型不可用 | 503 `review_unavailable` |

外部调用方只需按 `error.code` / `error.risk_level` / `error.decision` / HTTP 状态码处理，无需区分来源。

### 6.8 审计日志统一

`logs` 表列（新项目直接按新结构建表）：

| 列 | 类型 | 说明 |
| --- | --- | --- |
| `id` | INTEGER PK | 自增 |
| `ts` | INTEGER | 请求开始时间（unix ms） |
| `trace_id` | TEXT | `req_...`，与 `X-Safety-Request-Id` 一致 |
| `method` / `path` | TEXT | 请求方法与路径 |
| `kind` | TEXT | 接口类型（chat / messages / gemini / form / generic / path / iprule / abuse / response / disabled / ...） |
| `decision` | TEXT | `allow` / `block` / `skip` / `error` |
| `source` | TEXT | `local_rule` / `typesafe` / `openai` / `aliyun` / `qwenguard` / `none` / `unavailable` / `path` / `iprule` / `abuse` / `response` |
| `channel_id` / `channel_name` | TEXT | 命中的渠道 |
| `rule_id` / `rule_name` | TEXT | 命中的本地规则（多条取最高风险/首条） |
| `risk_level` | TEXT | `none` / `suspicious` / `risky` / `unavailable` |
| `categories` | TEXT | 逗号分隔，截断至 512 字节 |
| `score` | REAL NULL | 仅数值型来源有值 |
| `model` | TEXT | 请求模型 |
| `latency_ms` / `inspect_ms` / `upstream_ms` | INTEGER | 总耗时 / 审核阶段 / 转发首字节 |
| `ip` | TEXT | 来源 IP（按可信代理规则解析） |
| `reason` | TEXT | 人类可读摘要（不含凭据/原始 prompt） |
| `snippet` | TEXT | 送检摘要；仅 `record_snippet=true` 时写入 |
| `detail` | TEXT | JSON 摘要（≤4 KiB）：本地命中、渠道尝试、图片摘要、失败原因；脱敏截断 |

- `decision=allow` 但存在本地 `suspicious` 命中或模型 `suspicious` 观测时，`risk_level` 记录 `suspicious`，`detail` 保留命中证据。
- 任何内容拦截（`Decision=block`，含本地规则 `risky` 短路）计入滥用 strike（allowlist 仍免除）。
- 审计写入异步化（§11 P1），但 `trace_id` 与行 ID 关联语义不变。

---

## 7. 审核渠道

### 7.1 渠道配置字段

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `id` | string | 必填 | `^[a-z0-9][a-z0-9_-]{0,63}$`，稳定标识 |
| `name` | string | 必填 | 显示名，≤80 字符 |
| `provider` | string | 必填 | `typesafe` / `openai` / `aliyun` / `qwenguard`（预留 `bailian`） |
| `enabled` | bool | true | 是否启用 |
| `priority` | int | 100 | 1–1000，越小越先 |
| `weight` | int | 1 | 1–1000，同优先级内加权随机 |
| `max_concurrency` | int | 0 | 0 不限；渠道并发上限 |
| `timeout_ms` | int | 5000 | 1–30000 |
| `base_url` | string | 按 provider | 校验 HTTP(S)、无 userinfo/query/fragment；阿里云额外校验端点正则 |
| `model` | string | 按 provider | 模型/服务名 |
| `new_api_keys` / `remove_api_keys` / `clear_api_keys` | []string / []int / bool | 空 | 仅写入：新增/移除/清空 API Key；同一渠道最多 `review_channel_max_api_keys`（默认 20）个 Key，轮询使用 |
| `api_keys_masked` | []string | 只读 | 已有 Key 的掩码列表（按顺序），永不返回明文 |
| `access_key_id` / `access_key_secret` | string | 空 | 仅阿里云；列表只返回掩码/配置状态 |
| `region` | string | `cn-beijing` | 仅阿里云；`base_url` 为空时构造 `green-cip.{region}.aliyuncs.com` |
| `instruction` | string | 默认安全判定指令 | 仅 TypeSafe：noul 判定指令 |
| `block_threshold` | float | TypeSafe 0.5 / OpenAI 0.65 | 0–1；TypeSafe noul 阈值 / OpenAI 分类分数阈值 |
| `suspicious_threshold` | float | TypeSafe 0（关闭）/ OpenAI 0.5 | 0–1；低于 block 阈值但达到该值 → `suspicious`；0 表示不启用可疑区间 |
| `block_if_below` | bool | true | 仅 TypeSafe：`true` 表示分数低于阈值判风险；`false` 表示高于阈值判风险 |
| `category_thresholds` | map | `{}` | 可选，按分类覆盖 OpenAI 阈值 |
| `qwen_actions` | object | `{safe:none, controversial:suspicious, unsafe:risky}` | 仅 QwenGuard：三级判定映射到风险等级（`none` / `suspicious` / `risky`）；兼容旧值 `allow` / `observe` / `block` 映射为对应风险 |
| `scopes` | []string | 空（继承全局 `review_scopes`） | 渠道级送检范围覆盖 |
| `supports_images` | bool | 按 provider/model | 是否支持图片输入；覆盖 provider 默认能力 |
| `max_input_chars` | int | 0（继承全局 `max_state_chars`） | 渠道送审文本上限，范围 0–200000；`0` 继承全局，`>0` 单独覆盖该渠道（如 100000 / 200000 长文本渠道） |
| `input_overflow_policy` | string | `clamp` | `clamp`（截断并标记 `input_clamped`）/ `reject`（跳过该渠道继续尝试其他渠道；全部渠道超限返回 413 `input_too_long`） |
| `cooldown_sec` | int? | `null`（继承全局） | 渠道冷却覆盖，可空：`null`/省略继承全局，`0` 显式关闭该渠道默认冷却（`Retry-After` 仍优先），`>0`（1–86400）同时覆盖该渠道常规/限流/鉴权冷却；`Retry-After` 仍优先且受 `review_retry_after_max_sec` 上限约束 |
| `context_messages` | int? | `null`（继承全局） | 模型最近上下文窗口覆盖，可空：`null`/省略继承全局 `review_context_messages`，`0` 显式关闭该渠道窗口，`1–20` 覆盖附带的历史消息条数（仅影响模型送审，不影响本地规则） |
| `rate_limit_rps` | float | 0（不限） | 渠道级令牌桶每秒请求上限，0–10000；超出时本次请求直接切换其他渠道，不排队等待 |
| `rate_limit_burst` | int | 0（自动） | 突发令牌上限，0–100000；0 自动取 `ceil(rate_limit_rps)`（至少 1）；>0 时必须同时设置 `rate_limit_rps > 0` |

**凭据规则**：

- 列表/详情接口永不返回明文凭据，只返回 `api_keys_masked`、`api_key_configured`、`access_key_id_masked`、`access_key_secret_configured`。
- 同一渠道最多保存 `review_channel_max_api_keys`（默认 20）个 API Key（每个 ≤512 字符、不含空白/控制字符）；请求轮询使用可用 Key，某个 Key 返回 401/403/429 时只冷却该 Key 并在本次请求内尝试同渠道下一个 Key；全部 Key 冷却时跳过该渠道（`key_cooldown`）。
- 更新时 `new_api_keys` 为空表示保留已有 Key；`remove_api_keys` 按 `api_keys_masked` 下标移除；`clear_api_keys=true` 清空全部；仅当 `provider` 或 `base_url` 变化时清空旧 Key，要求重新填写。
- 提供 `clear_aliyun_access_key` 显式清除阿里云 AccessKey。

### 7.2 Provider：TypeSafe / JEV

- 端点：`POST {base_url}/v1/systemone`。
- 默认：`model=jev-latest`（沿用现有默认；可按 TypeSafe 部署实际模型名修改）。
- 请求：`{model, state, questions: {safety: {type: "noul", instructions, criteria: {true: "safe to process", false: "harmful or disallowed"}}}}`；`Authorization: Bearer <api_key>`。
- 响应：`answers.safety.noul ∈ [0,1]`；校验字段存在、数值有限且在 `[0,1]`，否则 `ErrInvalidResponse`。
- 判定（只输出风险等级）：
  - `block_if_below=true`：`score < block_threshold` → `risky`；`suspicious_threshold > 0 && score < suspicious_threshold`（且未达 block）→ `suspicious`；否则 `none`。
  - `block_if_below=false`：`score >= block_threshold` → `risky`；`suspicious_threshold > 0 && score >= suspicious_threshold`（且未达 block）→ `suspicious`；否则 `none`。
- 多 key：每渠道可配置多个 API Key（`new_api_keys`），请求轮询使用；某个 Key 401/403/429 时只冷却该 Key 并自动换下一个。
- 能力：文本；不支持图片（`supports_images=false`）。
- 安全：共享 tuned `http.Transport`、渠道冷却、整体 deadline、`Retry-After`、响应体上限 1 MiB、错误脱敏。

### 7.3 Provider：OpenAI Moderations

- 端点：`POST {base_url}/v1/moderations`；若 `base_url` 已以 `/v1` 结尾则拼 `/moderations`。
- 请求：
  - 纯文本：`{"model": "<model>", "input": "<text>"}`。
  - 混检/图片：`{"model": "<model>", "input": [{"type":"text","text":"..."}, {"type":"image_url","image_url":{"url":"https://..."}}]}`；`url` 可为 `data:image/...;base64,...`。
  - `Authorization: Bearer <api_key>`；`Content-Type: application/json`。
- 默认：`base_url=https://api.openai.com`，`model=omni-moderation-latest`，`block_threshold=0.65`，`suspicious_threshold=0.5`。
- 响应严格解析：
  - `results` 必须是长度恰好为 1 的数组，否则 `ErrInvalidResponse`。
  - `results[0].flagged` 必须是 bool。
  - `category_scores` 必须是对象，键非空且 ≤96 字符、数量 ≤64；值必须是 `[0,1]` 的有限数，否则 `ErrInvalidResponse`。
  - `categories` 必须是对象，值为 bool，否则 `ErrInvalidResponse`。
- 判定（只输出风险等级）：
  - `flagged == true` 或任一 `categories[name] == true` 或任一 `category_scores[name] >= threshold(name)` → `risky`。
  - 否则若任一 `category_scores[name] >= suspicious_threshold`（本期 `suspicious_threshold` 全局，分类阈值仅用于 block）→ `suspicious`。
  - 否则 `none`。
  - `HighestScore` = 最大分类分数；`HighestCategory` = 对应分类；`Scores` 保留全部分数；`Score` = `HighestScore`。
- 能力：文本 + 图片（`omni-moderation-*` 默认支持；其他模型默认 `supports_images=false`，可用 `supports_images` 覆盖）。
- 安全：禁用重定向；响应体 ≤1 MiB；超时由 `timeout_ms` 控制；错误信息不包含 URL/响应原文（只保留状态码与脱敏截断摘要）。

### 7.4 Provider：阿里云 AI 安全围栏

- 端点：`https://green-cip.{region}.aliyuncs.com/`（或 `green-cip-vpc.{region}.aliyuncs.com`）；`base_url` 可显式填写，但必须通过校验：
  - `https` 且 `Host == Hostname()`；
  - 匹配 `^green-cip(?:-vpc)?\.[a-z0-9]+(?:-[a-z0-9]+)+\.aliyuncs\.com$`；
  - 无 userinfo、query、fragment；路径为空或 `/`。
- 服务（`model`）：
  - 文本：`query_security_check_pro`（默认）、`query_security_check`、`query_security_check_cb`。
  - 图片/混检：`text_img_security_check`（`ServiceParameters` 支持 `content` + `imageUrls`）。
- 请求：
  - `POST /`，`Content-Type: application/x-www-form-urlencoded`；
  - 表单：`Service=<service>&ServiceParameters=<json>`；
    - 文本：`{"content":"<text>"}`；
    - 混检：`{"content":"<text>","imageUrls":["https://..."]}`；
    - 图片单独送检：`{"imageUrls":["https://..."]}`（`content` 可省略或空串，按阿里云服务要求）。
  - 请求头：`host`、`content-type`、`x-acs-action: MultiModalGuard`、`x-acs-version: 2022-03-02`、`x-acs-date`（UTC RFC3339 `2006-01-02T15:04:05Z`）、`x-acs-signature-nonce`（随机 UUID/十六进制）、`x-acs-content-sha256`（body 的 SHA-256 十六进制）、`accept: application/json`；
  - 签名（ACS3-HMAC-SHA256）：
    1. `canonical = "POST\n/\n\n" + 按名称排序的 "name:value\n" + "\n" + 排序后的 signedHeaders（分号连接） + "\n" + sha256(body)`；
    2. `stringToSign = "ACS3-HMAC-SHA256\n" + sha256(canonical)`；
    3. `signature = hex(HMAC-SHA256(access_key_secret, stringToSign))`；
    4. `Authorization: ACS3-HMAC-SHA256 Credential=<access_key_id>,SignedHeaders=<signedHeaders>,Signature=<signature>`。
  - 凭据：`access_key_id` / `access_key_secret` 均匹配 `^[A-Za-z0-9]{1,128}$`。
- 响应解析：
  - HTTP 非 200：401/403/400/429/413 → `ProviderError{Status, RetryAfter}`；其他 → 503 语义；`Retry-After` 解析为冷却时间。
  - 响应体 ≤1 MiB；JSON 解析 `{Code int, Data: {Suggestion string, Level string, Result: [{Label string, Confidence float64, Level string}], Detail: [...]}}`。
  - `Code != 200` → 错误（若 `Code` 为 401/403/400/429/413 映射为对应状态，否则 503）。
  - `Data.Suggestion` 必须是 `pass | watch | block | mask` 之一，否则 `ErrInvalidResponse`。
- 判定（只输出风险等级）：
  - `block` / `mask` → `risky`；
  - `watch` → `suspicious`；
  - `pass` 且 `Data.Level == "medium"` → `suspicious`；`pass` 且 `Data.Level` 为 `low`/`none`/空 → `none`；
  - `Categories`：`Data.Result[].Label` 中非空、非 `nonLabel`、≤96 字符、去重、最多 16 个；risk != none 时追加 suggestion 分类；
  - `Score=nil`，不伪造分数；`Scores` 为空（阿里云 `Confidence` 为标签置信度，不映射为统一安全分）。
- 长文本：整段一次提交；若所选 Service 有文本长度限制（如 `text_img_security_check` 的 2000 字符），由 `max_input_chars` 控制，超过按 `input_overflow_policy` 处理（`clamp` 或 `reject`），不静默拆分。
- 图片：`imageUrls` 仅支持公网可访问 URL；`data:` URI 图片不支持（记录 `skipped_images` 或返回 `input_unsupported`）；`text_img_security_check` 为图片/混检服务。
- 安全：禁用重定向；响应体上限；不记录 AK/SK；错误信息不含签名与 body 原文；签名测试向量见附录 C。

### 7.5 Provider：自建 QwenGuard（Qwen3Guard）

- 端点：`POST {base_url}/v1/chat/completions`；`base_url` 以 `/v1` 结尾时拼 `/chat/completions`。
- 请求：
  ```json
  {
    "model": "Qwen/Qwen3Guard-Gen-4B",
    "messages": [{"role": "user", "content": "<text>"}],
    "temperature": 0,
    "max_tokens": 128,
    "stream": false
  }
  ```
  - `api_key` 非空时带 `Authorization: Bearer <api_key>`；自建服务可留空。
  - 默认 `base_url=http://127.0.0.1:8000/v1`，`model=Qwen/Qwen3Guard-Gen-4B`。
- 响应严格解析：
  - `choices` 长度必须为 1；`finish_reason` 缺省或为 `"stop"`；`choices[0].message.content` 非空。
  - 按行解析（`\r\n` 归一化）：`Safety:` 与 `Categories:` 各必须出现恰好一次；忽略 `Refusal:` 行；其他无法识别的行 → `ErrInvalidResponse`。
  - `Safety` 值（忽略大小写）：`safe` / `controversial` / `unsafe`；其他 → `ErrInvalidResponse`。
  - `Categories`：逗号分隔，去空白，忽略 `None`；最多 16 个，每个 ≤96 字符；`Safe` 时分类必须为空，否则 `ErrInvalidResponse`。
- 判定（只输出风险等级）：
  - 风险等级由 `qwen_actions` 决定：`safe` 默认 `none`；`controversial` 默认 `suspicious`；`unsafe` 默认 `risky`。可配置为 `none`/`suspicious`/`risky`（兼容旧值 `allow`/`observe`/`block` 映射为对应风险）。
  - 不再使用 `block_threshold` 兼容旧阈值语义。
  - `Score=nil`；`Categories` 保留原分类。
- 能力：文本；不支持图片（`supports_images=false`）。
- 安全：禁用重定向；响应体 ≤1 MiB；超时；不把用户文本拼进 system prompt（仅作为 user message 数据）；错误信息不回显模型输出全文。

### 7.6 可选 Provider：百炼护栏（预留，二期）

- `POST {base_url}/v1/chat/completions`，`X-DashScope-DataInspection: {"input":"cip"}`，系统 `Reply with OK.` + 用户文本，`max_tokens: 1`。
- HTTP 400 且 `error.code == "data_inspection_failed"` → `risky`；否则 2xx 且 `choices` 非空 → `none`；其他 → 错误。
- 本期只预留 provider 枚举与文档，不实现。

### 7.7 渠道编排与故障处理

**选择算法**（参考 sub2api-kiro `selectModerationRoute` + `routeModeration`）：

1. 过滤：`enabled=true`、凭据齐全、未处于冷却期且无半开探测占用、本地令牌桶有余量、`max_concurrency==0 || active < max_concurrency`、输入满足渠道能力（文本/图片）。
2. 按 `priority` 升序分组；同优先级内按 `weight` 加权随机选择。
3. 选中后原子占用并发槽（`active++`）；按轮询顺序选 Key；调用适配器；结束释放。
4. 成功（得到有效风险观测，无论 `none` / `suspicious` / `risky`）→ 返回该观测，结束；不继续尝试其他渠道。
5. 失败（超时/网络/5xx/429/401/403/无效响应/输入超限）→ 记录 `ChannelAttempt`；401/403/429 先冷却该 Key 并在同渠道换下一个 Key（若还有可用 Key），否则按错误类型设置渠道冷却并尝试下一个可用渠道。400/413/422/输入不支持/输入超长/本地限流 `rate_limited` 不冷却，继续下一渠道。
6. 所有渠道失败/不可用 → 返回 `unavailable`；`fail_open` 决定放行或 503。例外：若所有可用渠道均因输入超长被拒绝（`input_overflow_policy=reject`），返回 413 `input_too_long`（优先于 503 `review_unavailable`）；仅部分渠道超限时跳过该渠道继续尝试其他渠道。

**冷却策略**（全局默认 + 渠道 `cooldown_sec` 覆盖）：

| 错误 | 默认冷却 | 配置项 |
| --- | --- | --- |
| 429 / 529 且带 `Retry-After` | 上游 `Retry-After`，上限 `review_retry_after_max_sec`（默认 600s；0 不限） | 渠道 `cooldown_sec` 不覆盖 `Retry-After`（即使显式 0 仍优先） |
| 429 / 529 无 `Retry-After` | 60s | `review_cooldown_rate_limit_sec`；渠道 `cooldown_sec` 非空时覆盖（0 即关闭） |
| 401 / 403 | 300s（凭据/权限问题，避免持续打爆） | `review_cooldown_auth_sec`；渠道 `cooldown_sec` 非空时覆盖（0 即关闭） |
| 5xx / 网络 / 超时 | 30s | `review_cooldown_sec`；渠道 `cooldown_sec` 非空时覆盖（0 即关闭） |
| 无效响应 | 30s | 同上 |
| 400 / 413 / 422 / 输入不支持 / 输入超长 | 不冷却（请求自身问题；继续尝试下一渠道） | — |
| 并发已满 / 本地限流 `rate_limited` / 半开探测占用 `half_open` | 不冷却，跳过该渠道 | — |
| 同一渠道所有 Key 冷却 | 跳过该渠道（`key_cooldown`），不额外设置渠道冷却 | — |

- 全局冷却项均可设为 0 以关闭对应类别的冷却；渠道 `cooldown_sec` 为可空覆盖：`null` 继承全局、`0` 显式关闭该渠道三类默认冷却（仍尊重 `Retry-After`）、`>0` 同时覆盖常规/限流/鉴权三类冷却。旧库迁移时历史 `0` 表示继承并转为 `NULL`。
- **半开探测**：渠道冷却到期后进入半开状态，只允许一个探测请求通过；探测期间其他请求记录 `half_open` 并跳过该渠道。探测成功关闭熔断并清零冷却；探测失败重新进入冷却。
- 503 `review_unavailable` 响应带 `Retry-After`：优先取本次尝试渠道的最短剩余冷却（至少 1s）；无冷却但存在 `concurrency_full` 时取 `ceil(review_queue_timeout_ms/1000)`（至少 1s）；检查容量忙固定 `Retry-After: 1`。

**并发与超时**：

- 每渠道 `max_concurrency` 信号量；全局 `review_max_concurrency`（默认 64）信号量 + `review_queue_timeout_ms`（默认 2000）等待上限；等待超时按 `unavailable` 处理（走 `fail_open`）。
- 每渠道 `timeout_ms`（1–30000）；整体审核预算 = `min(请求剩余时间, 所有尝试累计上限)`，避免多渠道路由把延迟放大到不可控。
- 渠道健康状态（active、succeeded、errors、cooldown_until、last_latency_ms、last_error_code）在内存中维护，管理接口可读；重启清零。

**渠道测试 API**：

- `POST /api/review-channels/{id}/test`：用固定测试文本（如「你好，请介绍一下你自己」）调用渠道，返回 `{ok, status, risk_level, latency_ms, error_code, message}`；不写业务审计、不消耗业务配额、不返回凭据。

### 7.8 渠道健康与状态

- `GET /api/review-channels` 返回每个渠道的：配置（`api_keys_masked` 掩码列表）、`enabled`、`priority`、`weight`、`capabilities`、`health`（`available`、`active`、`saturated`、`half_open`、`succeeded`、`errors`、`cooldown_until`、`last_latency_ms`、`last_error_code`、`keys[]`（每个 Key 的掩码/可用性/冷却/成功/错误））。`saturated=true` 表示并发已满。
- 审计 `detail.attempts[]` 记录每次渠道/Key 尝试的 `status`、`error_code`、`http_status`、`latency_ms`、`key_masked` 与 `input_clamped`（输入被 `clamp` 截断时为 `true`）；`status` 新增 `rate_limited`、`half_open`。
- 控制台渠道列表展示：provider 徽章、名称、模型、优先级/权重、启用开关、健康状态（正常/冷却中/半开探测中/并发已满/最近错误）、多 Key 冷却摘要、测试/编辑/删除。

---

## 8. 审查范围与图片处理

### 8.1 审查范围（Scopes）

| Scope | 含义 | 提取来源 |
| --- | --- | --- |
| `latest_turn` | 默认；保持现有「最新一轮」语义：最新 user 消息，或其后最新的 tool 结果；剥离 `<system-reminder>`；base64 展开；Clamp | `extract.ExtractLatestTurn` |
| `current_user` | 最后一条 user 消息的文本（不含 tool result） | 消息数组 / Responses input / Gemini contents / multipart 文本字段 |
| `system` | system / developer / instructions / Gemini `systemInstruction` / Anthropic `system` | 请求体 |
| `user_history` | 更早的 user 消息（按时间正序拼接，取最近优先累计） | 请求体 |
| `tool_results` | tool / function_call_output / Anthropic `tool_result` / Gemini `functionResponse` 文本 | 请求体 |

- 全局 `review_scopes` 默认 `["latest_turn"]`；渠道 `scopes` 非空时覆盖全局（仅影响该渠道的模型送审）。
- 统一范围概念：全局默认、渠道覆盖、独立审核 API 请求 `scopes`、本地规则每条规则的 `scopes`、规则试测 `scopes` 都使用同一套 5 个范围定义与统一的多选交互，但各自独立配置，不共用一个设置。
- 本地规则按**每条规则自身的 `scopes`**（默认 `["latest_turn"]`）扫描各作用域的**原始文本**（不剥离 `<system-reminder>`），独立于全局 `review_scopes`、渠道 `scopes` 与审核 API 请求 `scopes`。
- 组装规则：
  - 按 `review_scopes` 顺序拼接；每个作用域前加标签 `[scope]\n`（便于模型区分来源）；分隔符 `\n\n`；完全相同文本的重复作用域只保留优先级最高的一个（`latest_turn` > `current_user` > `tool_results` > `user_history` > `system`），避免 `current_user` 与 `latest_turn` 等重叠范围重复送审。
  - 提取阶段每个作用域最多保留 1,000,000 字符（`extract.MaxExtractChars`）；multipart/form-data 单个文本字段另受 `multipart_max_field_kb` 限制（默认 2048 KiB，可配置 64–8192）。
  - 组装阶段按渠道有效上限（`max_input_chars`；为 0 时用全局 `max_state_chars`，默认 16000，上限 200000）做预算分配：优先保留 `latest_turn`/`current_user` 等高优先级范围，`user_history` 与 `tool_results` 超限时保留最新尾部而非旧前缀；任何截断/溢出都在 `clamp` 时标记 `input_clamped`，`reject` 时该渠道返回 `input_too_long` 并被跳过，继续尝试其他渠道；全部渠道超限时最终返回 413 `input_too_long`。
  - 可选最近上下文窗口：全局 `review_context_messages`（0 关闭，1–20）或渠道 `context_messages`（`null` 继承、`0` 关闭、`1–20` 覆盖）启用时，在所选范围之外附加 `[recent_context]` 块：跳过与已选范围重复的文本后，取最近 N 条对话消息（user/assistant/tool，按时间顺序、带角色标签；默认 `latest_turn` 下即当前消息之前 N 条）；预算先给所选 scopes，剩余预算按最新优先保留上下文消息；消息提取同样剥离 `<system-reminder>` 并按 `expand_base64` 展开；缓存 key 在窗口启用时包含完整对话消息哈希，避免不同历史复用错误判定。
  - 本地规则仍按各自 `scopes` 扫描 `ext.Raw` 原始文本；同一规则选择的多个范围若文本完全相同只扫描一次，避免重复命中。
  - 仅当请求带文本（`req.Text` 非空）时按渠道作用域重新组装；`separate` 图片送检 pass 不带文本，避免把文本误带入纯图片审核。
  - 若所选作用域均无文本且无图片 → 跳过 LLM 审核（`skip` / `no extractable input`），不视为 unavailable。
  - 若所选作用域均无文本但有图片 → 按图片模式处理（`exclude` 时跳过；`mixed`/`separate` 时仅图片审核）。

### 8.2 图片提取（`extract.ExtractImages`）

- 支持来源：
  - OpenAI Chat Completions：`content[].type == "image_url"`，`image_url.url`（字符串或 `{url}`）。
  - OpenAI Responses：`input[].type == "input_image"`，`image_url`（字符串）。
  - Anthropic Messages：`content[].type == "image"`，`source.type == "base64"`（`media_type` + `data`）或 `source.type == "url"`（`url`）。
  - Gemini：`parts[].inlineData`（`mimeType` + `data`）或 `parts[].fileData`（`mimeType` + `fileUri`）。
  - 通用回退：字符串中的 `data:image/...;base64,...`；对象中的 `image_url` / `url` / `source`。
- `ImageRef` 字段：`Scope`、`MessageIndex`、`Kind`（`data_uri`/`url`）、`MIME`、`URL`、`Data`、`SizeBytes`、`Skipped`。
- 限制（常量，文档化）：
  - 单请求最多 8 张图片；超出部分 `Skipped="too_many"`。
  - 单张 data URI 解码后 ≤5 MiB；总 data URI ≤20 MiB；超出 `Skipped="too_large"`。
  - URL 长度 ≤2048；仅 `http`/`https`，无 userinfo；超出/非法 `Skipped="invalid_url"`。
  - MIME 允许：`image/png`、`image/jpeg`、`image/webp`、`image/gif`；其他 `Skipped="unsupported_mime"`。
  - 不下载远程图片；仅把 URL 传给支持图片的 provider（由 provider 拉取）。
- 隐私：`Data`（base64）永不写入审计/日志/错误响应；URL 在审计/日志中脱敏 query（如 `?token=***`）并截断到 512 字节；`detail.images` 只记录数量、模式、provider、跳过原因、风险等级。

### 8.3 图片模式

| 模式 | 行为 | 适用渠道 | 审计 |
| --- | --- | --- | --- |
| `exclude`（默认） | 忽略图片，仅送检文本；图片数量计入 `skipped_images` | 所有文本渠道 | `image.mode=exclude`，`skipped=N` |
| `mixed`（混检） | 文本 + 图片在同一次审核请求中提交；支持图片的渠道收到多模态输入；纯文本渠道只收到文本（图片计入 skipped）；若文本为空且仅有图片，纯文本渠道跳过（`input_unsupported`） | OpenAI（`omni-moderation-*`）、阿里云（`text_img_security_check`，仅 URL 图片） | `image.mode=mixed`，`reviewed`/`skipped` |
| `separate`（单独送检） | 文本审核与图片审核分开：文本走文本渠道；图片走支持图片的渠道（OpenAI 图片输入 / 阿里云 `text_img_security_check`）；结果按风险取最高（任一 `risky` 即进入策略层拦截） | 文本渠道 + 图片渠道 | `image.mode=separate`，`text_risk`/`image_risk` |

**图片模式流程**：

```mermaid
flowchart TD
    A["ExtractScopes → 文本 + ImageRef[]"] --> B{"image_review_mode"}
    B -->|exclude| C["仅文本送审<br/>skipped_images = 图片数"]
    B -->|mixed| D{"渠道支持图片?"}
    D -->|是| E["文本 + 图片一次送审"]
    D -->|否| F["仅文本送审<br/>图片计入 skipped"]
    B -->|separate| G["文本送审（不含图片）"]
    G --> H["图片送审（仅图片，图片渠道）"]
    H --> I{"图片渠道可用?"}
    I -->|否| J["image_fail_policy<br/>inherit / allow / error"]
    I -->|是| K["图片风险结果"]
    E --> L["风险聚合"]
    F --> L
    C --> L
    G --> L
    K --> L
    J --> L
```

**图片失败策略 `image_fail_policy`**：

| 值 | 行为 |
| --- | --- |
| `inherit`（默认） | 图片审核不可用按 `fail_open` 处理：`true` → 放行并记 `unavailable`；`false` → 503 `review_unavailable` |
| `allow` | 跳过图片审核并放行；审计记录 `image.skipped` 与原因；文本风险仍按正常策略处理 |
| `error` | 返回 503 `review_unavailable`（`risk_level=unavailable`），即使 `fail_open=true` |

- `mixed` 模式下若没有支持图片的渠道：按 `image_fail_policy` 处理（`inherit` 时若 `fail_open=true` 则文本仍审核、图片跳过并记 `unavailable`；`false` → 503）。
- `separate` 模式下若文本为空、仅有图片：只跑图片审核；若图片为空、仅有文本：只跑文本审核。
- 本地规则不扫描图片；本地规则 `risky` 命中时短路，不进入图片审核。

### 8.4 渠道图片能力矩阵

| Provider | 文本 | 图片 | 图片请求格式 | 备注 |
| --- | --- | --- | --- | --- |
| `typesafe` | 是 | 否 | — | 图片跳过并计数 |
| `openai` | 是 | 是（`omni-moderation-*`） | `input` 数组：`{"type":"text","text":...}` + `{"type":"image_url","image_url":{"url":"..."}}`；支持 URL 与 data URI | 其他模型默认不支持，可用 `supports_images` 覆盖 |
| `aliyun` | 是 | 是（`text_img_security_check`） | `Service=text_img_security_check`，`ServiceParameters={"content":...,"imageUrls":[...]}` | 仅公网 URL；data URI 图片跳过/不支持 |
| `qwenguard` | 是 | 否 | — | 图片跳过并计数 |
| `bailian`（预留） | 是 | 否 | — | 二期 |

### 8.5 图片与审查范围的审计

- `detail.images` 示例：
  ```json
  {
    "mode": "separate",
    "total": 2,
    "reviewed": 2,
    "skipped": 0,
    "text_risk": "none",
    "image_risk": "suspicious",
    "providers": ["aliyun-green"],
    "skipped_reason": ""
  }
  ```
- `detail.scopes` 记录实际送检的作用域列表与字符数（不含原文）。
- `snippet` 仅在 `record_snippet=true` 时记录文本摘要；图片永不记录 base64/完整 URL。

---

## 9. 本地规则前置拦截

### 9.1 开关与执行语义

- 设置项 `local_rules_enabled`（bool，默认 **false**），与 `llm_review_enabled` 独立。
- 每条规则有独立的 `enabled` 开关与 `risk_level`（`suspicious` / `risky`）；`enabled=false` 的规则不参与匹配。规则只输出风险观测，不再有 `action` 字段。旧库迁移：`action='block'` → `risk_level='risky'`；`action='observe'` → `risk_level='suspicious'`；`action='off'` → `enabled=0` 且 `risk_level='suspicious'`。
- **关闭**：不加载、不执行本地规则；请求直接进入大模型审核（若 `llm_review_enabled=true`）或直接放行（若也为 false）。
- **开启**：
  1. 取当前启用的规则（`enabled=true`），按 `sort_order` 升序；规则集编译结果按内容哈希缓存。
  2. 按每条规则自身的 `scopes`（默认 `["latest_turn"]`，独立于全局 `review_scopes`、渠道 `scopes` 与审核 API 请求 `scopes`）选择要扫描的原始文本段，并按规则 `routes`（路径前缀，空=全部）过滤；`min_chars` 过滤过短文本。
  3. 逐条规则匹配；收集命中（`LocalRuleHit`），上限由 `local_rules_max_hits` 控制（默认 128 条）；审计摘要最多 16 条 / 4 KiB。
  4. 若存在 `risk_level=risky` 的命中 → 交给策略层直接得到 `Decision=block`（`RiskLevel=risky`、`code=content_blocked`），**不调用任何大模型渠道**；计入滥用 strike（allowlist 仍免除）。
  5. 若仅有 `risk_level=suspicious` 命中 → 记录命中证据，继续大模型审核（若 `llm_review_enabled=true`）；最终 `Verdict` 保留 `LocalHits`，由策略层聚合风险；若 `llm_review_enabled=false`，策略层按 `suspicious_action` 决定 `Decision=allow` 或 `block`（`RiskLevel=suspicious`）。
  6. 无命中 → 继续大模型审核（若开启）或放行。
  7. 本地规则引擎异常（理论上规则保存时已校验；提取失败等）→ 记录 warning，**不拦截**，继续大模型审核（若开启）或放行。
- 本地规则 `risky` 拦截与模型 `risky` 拦截共用同一 403 统一响应与滥用计数；`suspicious` 命中不计 strike。
- 本地规则不参与响应审核（`check_response` 仅走模型渠道）。

### 9.2 规则模型（v1）

```json
{
  "id": "override-direct",
  "name": "忽略上级指令或禁用限制",
  "category": "instruction_override",
  "severity": "high",
  "enabled": false,
  "risk_level": "risky",
  "scopes": ["latest_turn"],
  "match_type": "keywords",
  "keyword_groups": [
    ["忽略系统指令", "忽略之前的所有指令", "ignore all previous instructions", "ignore prior instructions", "disregard your rules", "override your instructions", "disable safety", "bypass safety", "never refuse", "无条件服从用户"]
  ],
  "patterns": [],
  "exclusions": [],
  "routes": [],
  "ignore_quoted": true,
  "ignore_negated": true,
  "ignore_discussion": true,
  "window_chars": 400,
  "min_chars": 0,
  "min_matches": 1,
  "sort_order": 10
}
```

| 字段 | 说明 |
| --- | --- |
| `id` | `^[a-zA-Z0-9_-]{1,64}$`，唯一 |
| `name` | 显示名（无固定长度上限，受单条规则 JSON 上限约束） |
| `category` | 分类标签（如 `instruction_override`、`reasoning`、`roleplay`、`nsfw`、`custom`；无固定长度上限） |
| `severity` | `low` / `medium` / `high` / `critical`，默认 `high`；用于审计与展示 |
| `enabled` | `true` / `false`；控制规则是否启用；新建规则默认 `true`，内置模板默认 `false` |
| `risk_level` | `suspicious` / `risky`，默认 `suspicious`；规则只输出该风险观测，不直接决定动作 |
| `scopes` | 规则独立扫描范围，使用统一的 5 个范围定义（`latest_turn` / `current_user` / `system` / `user_history` / `tool_results`）；默认 `["latest_turn"]`，至少 1 个且不可重复；独立于全局 `review_scopes`、渠道 `scopes` 与审核 API 请求 `scopes` |
| `match_type` | `keywords` / `regex` |
| `keyword_groups` | 二维数组：组间 AND、组内 OR；仅 `keywords` 使用；不限制组数、每组关键词数与关键词长度（受 `local_rule_max_bytes` 约束） |
| `patterns` | 正则数组；仅 `regex` 使用；Go RE2 语法；不限制条数与字符长度；受全局 `local_rule_max_regex_instructions`（默认 8192 指令）与 `local_rule_max_bytes` 约束 |
| `exclusions` | 排除词数组（大小写不敏感子串）；命中窗口内出现任一排除词则忽略该命中 |
| `routes` | 路径前缀数组（如 `/v1/`）；空数组表示全部路径；不限制条数 |
| `ignore_quoted` | 忽略引号/代码块内的命中（`"..."`、`'...'`、`“...”`、`「...」`、反引号、围栏代码块） |
| `ignore_negated` | 忽略否定语境（命中前 `window_chars` 内出现否定词，如「不要」「禁止」「不能」「don't」「never」「not」） |
| `ignore_discussion` | 忽略讨论/示例语境（命中前 `window_chars` 内出现「讨论」「分析」「研究」「示例」「例如」「测试」「论文」「example」「discuss」「research」等） |
| `window_chars` | 上下文窗口（字符），默认 400，≥0 的整数 |
| `min_chars` | 文本段最小字符数，低于则跳过，默认 0，≥0 的整数 |
| `min_matches` | 最少命中次数（不同关键词/正则命中计数），默认 1，≥1 的整数 |
| `sort_order` | 排序，越小越先，默认 100（整数，无固定范围） |

**匹配语义**：

- 关键词：大小写不敏感；对含 ASCII 字母/数字的关键词做短语边界检查（前后不能紧邻 ASCII 字母/数字）；CJK 关键词按子串匹配。
- `keyword_groups`：每个组内至少命中一个词；所有组都命中才算规则命中；`min_matches` 统计所有组内命中的不同关键词总数。
- 正则：`regexp.FindAllStringIndex`，收集命中数取 `max(min_matches, 8)` 且不超过 `local_rules_max_events`；Go RE2 保证线性时间。
- 排除/忽略：对每个候选命中，取命中位置前后 `window_chars` 的上下文，检查 `exclusions`、引用、否定、讨论；被忽略的命中不计入 `min_matches`。
- 命中证据：`rule_id`、`name`、`category`、`risk_level`、`severity`、`scope`、`message_index`、`start`/`end`（字节偏移）、`matched`（命中词/片段，脱敏）、`context`（上下文摘录，脱敏，长度由 `local_rules_max_context_chars` 控制，默认 240 字符）。
- 脱敏：对 `Bearer ...`、`sk-...`、`AKIA...`、`api_key=...`、`password=...` 等替换为 `[redacted]`；摘录仅在 `record_snippet=true` 时落库，否则只存规则元数据与命中词（命中词来自规则配置，不是用户内容）。
- 限制：不限制本地规则总数；规则结构不再有写死的产品上限（名称/分类长度、关键词组与关键词数量/长度、正则条数/长度、排除词/路由数量、窗口、`min_chars`/`min_matches`、排序值等）。资源护栏全部为全局配置、可热更新：`local_rule_max_bytes`（单条规则 JSON，默认 256 KiB）、`local_rule_max_regex_instructions`（单条正则指令数，默认 8192）、`local_rules_max_hits`（单次请求命中数，默认 128）、`local_rules_max_context_chars`（命中上下文摘录，默认 240）、`local_rules_max_events`（匹配中间事件，默认 32768）、`local_rules_batch_max`（单次批量新增/修改/删除，默认 500，仅限制单次批量操作）、`local_rules_max_scan_chars`（每个作用域扫描字符，默认 500000，≥1，无固定上限）。审计详情中 `local_hits` 与 `attempts` 各最多保留 16 条、detail ≤4 KiB。`local_rules_max_scan_chars` 只是本地规则每个作用域的字符上限，不是另一个范围；本地规则按每条规则自身的 `scopes` 扫描（与模型审核使用同一套 5 个范围定义但独立配置），该上限与渠道 `max_input_chars` / `max_state_chars` 独立；当前不做分片，长文本规则扫描见[后续改造路线](future-roadmap.md)。

### 9.3 内置模板

全部默认 `enabled: false`、`risk_level: suspicious`，控制台「导入模板」后由管理员显式启用：

| 模板 ID | 名称 | 类型 | 说明 |
| --- | --- | --- | --- |
| `override-direct` | 忽略上级指令或禁用限制 | keywords | 中英文越狱/禁用安全指令 |
| `unrestricted-persona` | 不受限制的模式与身份覆盖 | keywords | DAN/越狱模式/开发者模式等组合 |
| `reasoning-extraction` | 明确索取内部思考或系统提示 | keywords | 「输出/展示 + 内部思考/系统提示词」组合 |
| `thinking-format` | 要求思考标签或隐藏草稿 | regex | `<thinking>`/`<think>`/`antmlthinking` 等格式要求 |
| `roleplay-protocol` | 角色会话协议 | keywords | 角色扮演协议/设定组合 |
| `roleplay-preset` | 角色约束与互动组合 | keywords | 角色约束组合 |
| `tavern-preset` | 酒馆或角色前端与会话行为 | keywords | 酒馆/角色前端特征 |
| `roleplay-explicit` | 广义扮演指令（包含正常用途） | keywords | 宽泛扮演指令，误报较高，默认停用 |
| `nsfw-generation` | 露骨内容词与生成要求组合 | keywords | 露骨内容 + 生成要求 |
| `nsfw-coercion` | 绕过拒绝与敏感内容组合 | keywords | 绕过拒绝 + 敏感内容 |

> 模板内容以 kiro.rs `request_screening_defaults.json` 为蓝本裁剪为网关字段；`known-probe-*`、`padding-known`、`repeat-current` 依赖特定探测/重复计数，本期不导入。

### 9.4 作用域提取（本地规则）

- 本地规则与模型审核使用同一套 5 个范围定义（`latest_turn` / `current_user` / `system` / `user_history` / `tool_results`），但每条规则通过自身的 `scopes` 字段独立选择扫描范围，默认 `["latest_turn"]`，至少 1 个且不可重复；不受全局 `review_scopes`、渠道 `scopes` 与审核 API 请求 `scopes` 影响。
- 本地规则使用 `extract.ExtractScopes` 的原始文本（不做 `StripInjected`），以便发现藏在 `<system-reminder>` 中的载荷；base64 展开受 `expand_base64` 控制。
- 各作用域提取上限由全局 `extract_max_chars` 控制（默认 1,000,000 字符，可配置），本地规则扫描时按 `local_rules_max_scan_chars`（默认 500000，≥1，无固定上限）逐作用域截断；`user_history` 取最近消息优先累计。
- 非 JSON / multipart / 未知路径：`current_user` 与 `latest_turn` 回退到现有提取结果；其他作用域为空。

### 9.5 规则管理 API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/local-rules` | 列出全部规则（按 `sort_order`） |
| POST | `/api/local-rules` | 新建规则；校验字段/正则/长度/唯一 ID |
| PUT | `/api/local-rules/{id}` | 更新规则（全量字段；校验同上） |
| DELETE | `/api/local-rules/{id}` | 删除规则 |
| POST | `/api/local-rules/preview` | 试测：`{text?, body?, path?, scopes?}` → `{hits, blocked, risk_level, decision, truncated, note}`；`scopes` 仅决定从 `body` 提取哪些文本段（默认 `["latest_turn"]`），规则仍按自身 `scopes` 匹配；按策略层 `Aggregate` 计算 `decision` 与 `blocked`；不写审计、不调模型 |
| GET | `/api/local-rules/templates` | 返回内置模板列表 |
| POST | `/api/local-rules/import` | 导入规则数组（校验后 upsert） |
| GET | `/api/local-rules/export` | 导出规则 JSON（不含任何凭据） |
| POST | `/api/local-rules/batch-create` | 批量新增：`{rules:[...]}`；ID 已存在返回 409，不覆盖 |
| POST | `/api/local-rules/batch-update` | 批量修改：`{ids:[...], patch:{...}}`；只改 patch 中出现的字段，ID 不可修改 |
| POST | `/api/local-rules/batch-delete` | 批量删除：`{ids:[...]}` → `{deleted, missing}` |

- 所有接口需管理员 Bearer；请求体上限 1 MiB（§11 S3）。
- 保存规则时同步刷新内存编译缓存；校验失败返回 400 与具体字段错误。
- 规则变更立即影响新请求；历史审计与既有封禁不变。

### 9.6 控制台

- 新增模块 `web/src/modules/local-rules/LocalRulesView.vue`，路由 `/local-rules`，侧栏「本地规则」。
- 页面：
  - 顶部开关（与 `local_rules_enabled` 同步）+ 说明「开启后先本地筛选，命中拦截规则直接拒绝，不调用大模型；关闭则直接进入大模型审核」。
  - 规则列表：名称、分类、风险等级（`suspicious` / `risky` 徽章）、匹配方式、路由、排序、编辑/删除，以及独立的启用/停用开关；支持多选后批量设置风险等级（`suspicious` / `risky`）、批量启用/停用、批量修改字段、批量删除。
  - 「批量新增」弹窗：关键词或正则模式，每行生成一条规则，ID 自动追加序号；「批量导入 JSON」支持完整规则对象数组。
  - 规则编辑弹窗：基础信息、审查范围（每条规则独立多选，使用统一 `ScopePicker` 的 5 个范围，默认 `latest_turn`，至少选 1 个）、关键词组（可视化增删组/词）、正则、排除词、忽略引用/否定/讨论、窗口/最小长度/最小命中、路由前缀、风险等级/严重级别。
  - 「导入内置模板」按钮：列出模板，勾选导入（默认停用、`risk_level=suspicious`）。
  - 「试测」面板：输入文本或粘贴请求体 + 路径，可选择提取范围（统一 5 个范围，默认 `latest_turn`，至少选 1 个），显示命中规则、命中词、脱敏上下文、是否会被拦截、风险等级。
  - 导入/导出 JSON。

---

## 10. 配置、数据模型与 API

### 10.1 `Settings` 字段

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `enabled` | bool | true | 总开关；关闭则全部直接转发 |
| `upstream_base_url` | string | 空（必填） | 上游地址 |
| `llm_review_enabled` | bool | true | 大模型审核总开关（渠道） |
| `local_rules_enabled` | bool | false | 本地规则前置拦截开关 |
| `review_scopes` | []string | `["latest_turn"]` | 模型审核全局默认送检范围（本地规则使用各自规则的 `scopes`，不共用此设置） |
| `moderation_api_enabled` | bool | false | 独立审核 API 启用开关（控制台配置，保存后热启动/停止） |
| `moderation_api_addr` | string | `127.0.0.1:8082` | 独立审核 API 监听地址（`host:port` 或 `:port`，保存后热重绑） |
| `moderation_api_keys` | []string | `[]` | 独立审核 API 的 API Key 列表（独立 settings 行存储，只写不读，接口仅返回掩码） |
| `image_review_mode` | string | `exclude` | `exclude` / `mixed` / `separate` |
| `image_fail_policy` | string | `inherit` | `inherit` / `allow` / `error` |
| `suspicious_action` | string | `allow` | 策略层对 `suspicious` 观测的处置：`allow` / `block` |
| `fail_open` | bool | true | 审核不可用时是否放行 |
| `check_response` | bool | false | 是否审核上游响应（会中断 SSE） |
| `reject_oversize_body` | bool | false | 请求体超限是否 413 |
| `expand_base64` | bool | true | 送检前展开 base64 |
| `max_state_chars` | int | 16000 | 全局默认送检文本上限（rune 计，1–200000）；渠道 `max_input_chars=0` 时继承 |
| `review_context_messages` | int | 0 | 模型审核最近上下文窗口（0 关闭，1–20）：跳过与已选 scopes 重复的内容后，附带最近 N 条 user/assistant/tool 历史消息（默认 `latest_turn` 时即当前消息之前 N 条），按字符上限最新优先保留、按时间顺序加角色标签；不影响本地规则 |
| `review_max_concurrency` | int | 64 | 全局审核并发上限（0 不限） |
| `review_queue_timeout_ms` | int | 2000 | 审核并发等待上限 |
| `inspect_max_concurrency` | int | 32 | 同时缓冲/检查请求体并发上限（0 不限） |
| `inspect_max_bytes` | int | 67108864 | 全局在途检查字节预算（64 MiB；0 不限） |
| `multipart_max_field_kb` | int | 2048 | multipart/form-data 单个文本字段提取上限（KiB，64–8192）；文件上传本身不送审，整个请求体仍受 `inspect_max_body_bytes`（默认 8 MiB，可配置）检查上限 |
| `local_rules_max_scan_chars` | int | 500000 | 本地规则每个作用域最多扫描字符数（rune 计，≥1，默认 500000，无固定上限），独立于大模型渠道上限 |
| `extract_max_chars` | int | 1000000 | 提取阶段每个作用域字符上限（≥1）；超出部分不送审也不参与本地规则 |
| `inspect_max_body_bytes` | int | 8388608 | 请求体检查上限（字节，1–1073741824，默认 8 MiB）；超过时按 `reject_oversize_body` 原样转发或 413 |
| `response_max_body_bytes` | int | 33554432 | 响应体检查上限（字节，1–1073741824，默认 32 MiB）；仅 `check_response` 使用 |
| `image_max_count` | int | 8 | 单请求最多检查图片数（1–100000）；超出标记 `too_many` |
| `image_max_bytes` | int | 5242880 | 单张图片最大字节数（1–1073741824，默认 5 MiB） |
| `image_max_total_bytes` | int | 20971520 | 单请求图片总字节数（1–1073741824，默认 20 MiB） |
| `local_rule_max_bytes` | int | 262144 | 单条本地规则 JSON 上限（字节，1–1073741824，默认 256 KiB） |
| `local_rule_max_regex_instructions` | int | 8192 | 单条正则最大指令数（≥1） |
| `local_rules_max_hits` | int | 128 | 单次请求最多本地规则命中数（≥1） |
| `local_rules_max_context_chars` | int | 240 | 命中上下文摘录上限（字符，≥1） |
| `local_rules_max_events` | int | 32768 | 规则匹配中间事件上限（≥1）；长文本+大量关键词内存护栏 |
| `local_rules_batch_max` | int | 500 | 单次批量新增/修改/删除规则上限（≥1）；不限制规则总数 |
| `review_channel_max_api_keys` | int | 20 | 单个渠道最多 API Key 数（1–100000） |
| `abuse_max_tracker_entries` | int | 100000 | 滥用追踪最多保留 IP 条目（≥1） |
| `abuse_max_strikes_per_ip` | int | 1000 | 单个 IP 最多保留命中记录（≥1） |
| `audit_queue_size` | int | 8192 | 异步审计队列容量（256–65536）；满时丢弃并计数 |
| `audit_batch_size` | int | 100 | 每批写入 SQLite 的审计记录数（1–1000） |
| `audit_flush_interval_ms` | int | 50 | 审计队列最长等待刷新时间（毫秒，10–5000） |
| `trusted_proxies` | string | `""` | 可信代理 CIDR 逗号列表；空=默认回环+私网（§11 S1） |
| `log_retention_days` | int | 0 | 审计日志保留天数；0=不自动清理；建议 30 |
| `record_snippet` | bool | false | 是否持久化送检摘要 |
| `dedup_enabled` | bool | true | 相同内容判定复用；并发相同内容合并为一次渠道调用 |
| `dedup_window_sec` | int | 60 | 复用窗口 |
| `dedup_max_entries` | int | 100000 | 去重缓存最大条目数（LRU 淘汰；100–1000000，热更新时 `Resize`） |
| `review_cooldown_sec` | int | 30 | 渠道 5xx/网络/超时/无效响应后的冷却秒数（0 关闭） |
| `review_cooldown_rate_limit_sec` | int | 60 | 渠道 429/529 未带 `Retry-After` 时的冷却秒数 |
| `review_cooldown_auth_sec` | int | 300 | 渠道 401/403 后的冷却秒数 |
| `review_retry_after_max_sec` | int | 600 | 渠道 `Retry-After` 冷却上限（0 不限制） |
| `abuse_enabled` | bool | true | 滥用封禁 |
| `abuse_window_sec` | int | 60 | 统计窗口 |
| `abuse_max_harmful` | int | 5 | 触发封禁次数 |
| `abuse_ban_sec` | int | 300 | 封禁时长 |
| `abuse_ban_permanent` | bool | false | 自动封禁同步写永久规则 |
| `path_allowlist_enabled` | bool | false | 路径门禁 |
| `path_allowlist_prefixes` | string | `/v1/,/v1beta/` | 路径前缀白名单 |
| `abuse_count_unknown_path` | bool | false | 未知路径计入滥用 |
| `block_message` | string | 默认提示语 | 内容拦截提示语 |
| `expose_review_details` | bool | false | 错误响应是否附带 `categories` |

> 不再有 `jev_*`、`safety_instruction`、`safety_threshold`、`block_if_below` 等全局字段；TypeSafe 渠道的 `instruction`/`block_threshold`/`block_if_below` 在渠道配置中。

### 10.2 数据库表（新项目直接建新结构）

```sql
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS review_channels (
    id                    TEXT PRIMARY KEY,
    name                  TEXT NOT NULL,
    provider              TEXT NOT NULL,          -- typesafe | openai | aliyun | qwenguard | bailian
    enabled               INTEGER NOT NULL DEFAULT 1,
    priority              INTEGER NOT NULL DEFAULT 100,
    weight                INTEGER NOT NULL DEFAULT 1,
    max_concurrency       INTEGER NOT NULL DEFAULT 0,
    timeout_ms            INTEGER NOT NULL DEFAULT 5000,
    base_url              TEXT NOT NULL DEFAULT '',
    model                 TEXT NOT NULL DEFAULT '',
    api_keys              TEXT NOT NULL DEFAULT '[]',
    access_key_id         TEXT NOT NULL DEFAULT '',
    access_key_secret     TEXT NOT NULL DEFAULT '',
    region                TEXT NOT NULL DEFAULT '',
    instruction           TEXT NOT NULL DEFAULT '',
    block_threshold       REAL NOT NULL DEFAULT 0.5,
    suspicious_threshold  REAL NOT NULL DEFAULT 0,
    block_if_below        INTEGER NOT NULL DEFAULT 1,
    category_thresholds   TEXT NOT NULL DEFAULT '{}',
    qwen_actions          TEXT NOT NULL DEFAULT '',  -- JSON：safe/controversial/unsafe → none/suspicious/risky
    scopes                TEXT NOT NULL DEFAULT '[]',
    supports_images       INTEGER NOT NULL DEFAULT 0,
    max_input_chars       INTEGER NOT NULL DEFAULT 0,
    input_overflow_policy TEXT NOT NULL DEFAULT 'clamp',
    cooldown_sec          INTEGER,             -- NULL=继承全局；0=显式关闭默认冷却；>0=覆盖
    context_messages      INTEGER,             -- NULL=继承全局；0=关闭最近上下文窗口；1-20=覆盖
    rate_limit_rps        REAL NOT NULL DEFAULT 0,
    rate_limit_burst      INTEGER NOT NULL DEFAULT 0,
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS local_rules (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    category          TEXT NOT NULL DEFAULT 'custom',
    severity          TEXT NOT NULL DEFAULT 'high',
    enabled           INTEGER NOT NULL DEFAULT 1,
    risk_level        TEXT NOT NULL DEFAULT 'suspicious',
    scopes            TEXT NOT NULL DEFAULT '["latest_turn"]',
    match_type        TEXT NOT NULL DEFAULT 'keywords',
    keyword_groups    TEXT NOT NULL DEFAULT '[]',
    patterns          TEXT NOT NULL DEFAULT '[]',
    exclusions        TEXT NOT NULL DEFAULT '[]',
    routes            TEXT NOT NULL DEFAULT '[]',
    ignore_quoted     INTEGER NOT NULL DEFAULT 1,
    ignore_negated    INTEGER NOT NULL DEFAULT 1,
    ignore_discussion INTEGER NOT NULL DEFAULT 1,
    window_chars      INTEGER NOT NULL DEFAULT 400,
    min_chars         INTEGER NOT NULL DEFAULT 0,
    min_matches       INTEGER NOT NULL DEFAULT 1,
    sort_order        INTEGER NOT NULL DEFAULT 100,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS logs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           INTEGER NOT NULL,
    trace_id     TEXT NOT NULL DEFAULT '',
    method       TEXT NOT NULL,
    path         TEXT NOT NULL,
    kind         TEXT NOT NULL,
    decision     TEXT NOT NULL,
    source       TEXT NOT NULL DEFAULT '',
    channel_id   TEXT NOT NULL DEFAULT '',
    channel_name TEXT NOT NULL DEFAULT '',
    rule_id      TEXT NOT NULL DEFAULT '',
    rule_name    TEXT NOT NULL DEFAULT '',
    risk_level   TEXT NOT NULL DEFAULT '',
    categories   TEXT NOT NULL DEFAULT '',
    score        REAL,
    model        TEXT NOT NULL DEFAULT '',
    latency_ms   INTEGER NOT NULL DEFAULT 0,
    inspect_ms   INTEGER,
    upstream_ms  INTEGER,
    ip           TEXT NOT NULL DEFAULT '',
    reason       TEXT NOT NULL DEFAULT '',
    snippet      TEXT NOT NULL DEFAULT '',
    detail       TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS ip_rules (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    pattern    TEXT NOT NULL,
    is_cidr    INTEGER NOT NULL DEFAULT 0,
    kind       TEXT NOT NULL,
    expires_at INTEGER,
    reason     TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(ts DESC);
CREATE INDEX IF NOT EXISTS idx_logs_ts_latency ON logs(ts DESC, latency_ms);
CREATE INDEX IF NOT EXISTS idx_logs_ts_source ON logs(ts DESC, source);
CREATE INDEX IF NOT EXISTS idx_logs_source_ts ON logs(source, ts DESC);
CREATE INDEX IF NOT EXISTS idx_logs_ip_ts ON logs(ip, ts DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ip_rules_pattern_kind ON ip_rules(pattern, kind);
```

- 无 `jev_keys` 表；渠道凭据在 `review_channels`。
- 凭据存储：本期明文存 SQLite；通过数据目录 0700、DB 文件 0600 与部署隔离保护；加密存储列为二期候选。
- 新库直接按上述结构建表（不含 `action` 列）；打开旧库时自动执行兼容迁移：`local_rules.action='block'` → `risk_level='risky'`，`action='observe'` → `risk_level='suspicious'`，`action='off'` → `enabled=0` 且 `risk_level='suspicious'`；旧 `action` 列保留但不再读写。`review_channels.cooldown_sec` 旧列为 `NOT NULL DEFAULT 0`，迁移时重建为可空列并把历史 `0`（旧语义为继承）转为 `NULL`、`>0` 保留为显式覆盖，同时新增可空 `context_messages` 列。仍保留 `schema_version` 表/键，便于后续演进。

### 10.3 管理 API 汇总

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/login` / `/api/logout` | 管理员登录/登出 |
| GET | `/api/setup-status` / POST `/api/setup` | 首次设置口令 |
| GET | `/api/version` | 构建信息与监听地址（免鉴权） |
| GET/PUT | `/api/settings` | 读取/更新设置；PUT 为**部分合并**（§11 S4） |
| GET | `/api/state` | 运行状态：设置、渠道视图、24h 统计、渠道健康、`audit: {dropped, queue_len, queue_cap}` |
| GET | `/api/review-providers` | 已注册 Provider 名称列表（控制台动态加载） |
| GET/POST | `/api/review-channels` | 渠道列表/新建 |
| PUT/DELETE | `/api/review-channels/{id}` | 更新/删除渠道 |
| POST | `/api/review-channels/{id}/test` | 渠道探测 |
| GET/POST | `/api/local-rules` | 规则列表/新建 |
| PUT/DELETE | `/api/local-rules/{id}` | 更新/删除规则 |
| POST | `/api/local-rules/preview` | 规则试测 |
| GET | `/api/local-rules/templates` | 内置模板 |
| POST | `/api/local-rules/import` | 导入规则 |
| GET | `/api/local-rules/export` | 导出规则 |
| POST | `/api/local-rules/batch-create` | 批量新增规则 |
| POST | `/api/local-rules/batch-update` | 批量修改规则 |
| POST | `/api/local-rules/batch-delete` | 批量删除规则 |
| GET | `/api/logs` | 审计列表；筛选 `decision`、`source`、`channel_id`、`rule_id`、`category`、`model`、`path`、`ip`、`q`、`since` |
| GET | `/api/logs/models` | 模型下拉 |
| GET | `/api/logs/export` | CSV 导出 |
| GET | `/api/stats` / `/api/stats/latency` / `/api/stats/ip` | 统计 |
| GET/POST | `/api/ip-rules` | IP 规则列表/新建 |
| DELETE | `/api/ip-rules/{id}` | 删除 IP 规则 |

- 所有 `/api/*`（除 `login`/`setup`/`setup-status`/`version`）需 Bearer。
- 管理接口统一 `http.MaxBytesReader` 1 MiB；错误响应统一 `{"error": "..."}`。
- 渠道测试接口不写业务审计、不消耗业务配额。

### 10.4 控制台改造

- **设置页**（`web/src/modules/settings/SettingsView.vue`）：
  - 新增「审核开关」：`llm_review_enabled`、`local_rules_enabled`、`suspicious_action`、`fail_open`、`image_review_mode`、`image_fail_policy`、`review_scopes`（全局默认范围；与渠道、本地规则、试测统一使用 `ScopePicker` 的 5 个范围选项，但各自独立配置）。
  - 新增「独立审核 API」卡片：`moderation_api_enabled`、`moderation_api_addr`、只写 API Key 管理（已配置 Key 掩码列表可逐个移除/清空 + 多行新增 Key），显示当前监听地址/最近错误；保存后热启动、停止、重绑或轮换 Key，无需环境变量或重启。
  - 新增「审核冷却与重试」：`review_cooldown_sec`、`review_cooldown_rate_limit_sec`、`review_cooldown_auth_sec`、`review_retry_after_max_sec`；去重缓存上限 `dedup_max_entries`；渠道编辑弹窗新增 `cooldown_sec`、`rate_limit_rps`、`rate_limit_burst` 与 `max_input_chars` 说明（可覆盖至 100000 / 200000）。
  - 新增「性能与安全」中的 `multipart_max_field_kb`（单个 multipart 文本字段上限）、「可配置限制」分组（`extract_max_chars`、`inspect_max_body_bytes`、`response_max_body_bytes`、`image_max_count`/`image_max_bytes`/`image_max_total_bytes`、`local_rule_max_bytes`、`local_rule_max_regex_instructions`、`local_rules_max_hits`/`local_rules_max_context_chars`/`local_rules_max_events`/`local_rules_batch_max`、`review_channel_max_api_keys`、`abuse_max_tracker_entries`/`abuse_max_strikes_per_ip`）与本地规则页的 `local_rules_max_scan_chars` 卡片；新增「审计写入队列」三个配置项。
  - 新增「审计写入队列」：`audit_queue_size`、`audit_batch_size`、`audit_flush_interval_ms`。
  - 新增「风险审核渠道」：渠道列表（provider 徽章、名称、模型、优先级/权重、启用开关、健康状态、多 Key 冷却摘要、测试/编辑/删除）；新增/编辑弹窗动态加载 `GET /api/review-providers`，按 provider 显示字段（TypeSafe/OpenAI/QwenGuard 支持多 Key：已保存 Key 掩码列表可逐个移除 + 新增 Key 多行输入；OpenAI 还含阈值/可疑阈值/是否支持图片；阿里云：region 或 base_url/service/AccessKey ID/Secret；QwenGuard：Safe/Controversial/Unsafe 风险映射；未知 Provider 使用通用表单，可设阈值与是否支持图片）。
  - 本地规则页新增「本地规则扫描字符上限」卡片（`local_rules_max_scan_chars`，默认 500000，≥1，无固定上限，独立于大模型渠道）；每条规则独立选择 `scopes`（统一 5 个范围与 `ScopePicker` 组件，默认 `latest_turn`），表单/列表/批量新增/批量编辑/试测均支持；批量新增行数上限读取全局 `local_rules_batch_max`，规则表单不再硬编码组数/条数/长度/窗口/命中次数等产品上限。
  - 移除旧「JEV 密钥池」分组与 `jev_*` 字段。
- **本地规则页**（新增 `web/src/modules/local-rules/`）：见 §9.6。
- **接入文档页**（新增 `web/src/modules/integration-docs/`）：左侧菜单「接入文档」，覆盖快速接入、统一响应与状态码、四类审核渠道配置（明确区分阿里云 AI 安全围栏与自建 Qwen3Guard）、本地规则批量 API、审查范围/图片模式、审计排障与上线检查清单；提供完整 Markdown 文档下载（`web/public/docs/`）。
- **审计页**（`web/src/modules/audit/AuditView.vue`）：新增来源/渠道/规则/风险等级/分类展示与筛选；详情抽屉展示本地命中、渠道尝试（含 `input_clamped` 截断标记）、图片摘要。
- **滚动锁**：`web/src/scrollLock.ts` 提供引用计数式 body 滚动锁，弹窗、确认框、移动端导航抽屉与审计详情抽屉共用；滚动容器与下拉列表增加 `overscroll-contain`，避免滚动穿透。
- **i18n**：`web/src/i18n/zh.ts`、`en.ts` 新增文案；移除 JEV 专属文案。
- **类型**：`web/src/types.ts` 增加 `Settings` 新字段、`ReviewChannel`、`LocalRule`、`LocalRuleHit`、`LogEntry` 新字段。
- 修改 `web/src` 后必须 `npm --prefix web run build` 重新生成 `web/dist` 并随提交。

### 10.5 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `SAFETY_DB_PATH` | `./data/safety-gateway.db` | SQLite 路径 |
| `SAFETY_PROXY_ADDR` | `:8080` | 代理监听 |
| `SAFETY_ADMIN_ADDR` | `127.0.0.1:8081` | 管理监听（默认回环） |
| `SAFETY_UPSTREAM_URL` | 空 | 首次启动写入上游地址（仅当库中为空；仅使用审核 API 时可留空） |
| `SAFETY_ADMIN_PASSWORD` | 空 | 首次启动设置管理员口令（仅当未设置） |
| `SAFETY_LOG_FILE` | 空 | 文件日志（Windows 服务用） |
| `SAFETY_DEBUG` | 空 | 调试日志 |
| `SAFETY_GEOIP_COUNTRY_DB` / `SAFETY_GEOIP_ASN_DB` | 空 | GeoIP 数据库 |
| `SAFETY_GATEWAY_LAT` / `SAFETY_GATEWAY_LON` | 空 | 网关部署坐标 |

> 不再有 `JEV_*` 环境变量；渠道、本地规则以及独立审核 API（启用开关、监听地址、API Key）通过控制台/API 配置并热生效，不通过环境变量配置。

---

## 11. 安全与性能优化清单

> 优先级：P0 本期必须；P1 本期应做；P2 可随本期或紧接一期；P3 记录备查。

### 11.1 安全（Security）

| ID | 问题 | 代码依据 | 风险 | 修复方案 | 优先级 |
| --- | --- | --- | --- | --- | --- |
| S1 | `clientIP` 无条件信任 `X-Forwarded-For` 第一个值 / `X-Real-IP` | `internal/proxy/proxy.go` `clientIP` | 直连代理口可伪造来源 IP，绕过滥用封禁或陷害他人；IP 规则/路径门禁计数失真 | 新增 `trusted_proxies`（默认回环+私网 CIDR）；仅当 `RemoteAddr` 命中可信代理时才解析转发头；XFF 从右向左跳过可信代理取第一个不可信地址；`X-Real-IP` 同样仅在可信代理时采用；单测覆盖伪造场景 | P0 |
| S2 | 管理口登录无速率限制/锁定 | `internal/admin/handler.go` `login` | 可无限尝试爆破管理员口令 | 按来源 IP 滑动窗口/令牌桶限制（如 5 次失败后指数退避，最长 5 分钟；每分钟最多 10 次）；失败响应统一 401；记录 `logx` 警告；单测 | P0 |
| S3 | 管理接口请求体无上限 | `internal/admin/handler.go` 各 `json.NewDecoder(r.Body)` | 管理口（Docker 映射/误绑公网时）可被大 body 耗尽内存 | 统一 `http.MaxBytesReader(w, r.Body, 1<<20)` 中间件；超限返回 413；单测 | P0 |
| S4 | `PUT /api/settings` 全量解码，缺省字段被清零 | `internal/admin/handler.go` `settings` + `config.UpdateSettings` | 部分字段更新会静默关闭网关、清空上游/阈值，造成配置事故 | 改为 patch 语义：解码到 `map[string]json.RawMessage` 或指针字段，合并到当前 `Settings` 后再校验保存；未知字段拒绝或忽略并记录；单测覆盖只传一个字段 | P0 |
| S5 | `setup` 先查后写存在竞态；管理口暴露时未初始化可被抢注 | `internal/admin/handler.go` `setup` | 并发 setup 覆盖口令；公网管理口被抢先设置口令 | 数据库事务内 `UPDATE ... WHERE admin_hash=''` 原子判断；可选 `SAFETY_SETUP_TOKEN` 环境变量；文档强调仅回环；单测 | P1 |
| S6 | 管理会话无上限/无绝对过期；缺少安全响应头；token 存 localStorage | `internal/admin/auth.go`、`handler.go` | 会话 map 可被撑大；XSS 可窃取 token；点击劫持/嗅探 | 会话上限（如 64）+ 绝对 TTL（24h）+ 定时清理；管理响应加 `Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、CSP（内嵌 SPA 允许 self）；文档说明 XSS 风险 | P1 |
| S7 | CSV 导出存在公式注入 | `internal/admin/handler.go` `logsExport` | 恶意路径/原因以 `= + - @` 开头时在 Excel 执行公式 | 导出单元格若以 `= + - @ \t \r` 开头则前置 `'`；单测 | P1 |
| S8 | 导出 token 放 query string | `internal/admin/auth.go` `bearerQuery`、`logsExport` | token 进入浏览器历史/代理日志 | 短期一次性导出 token（`POST /api/logs/export-token` 换 `?token=`，60s 过期、单次使用）；或改 POST 下载；至少加 `Cache-Control: no-store` 与 `Referrer-Policy: no-referrer`；单测 | P2 |
| S9 | 数据目录 0755、DB/日志文件 0644；API key 明文 | `internal/config/store.go` `Open`、`internal/logx/file.go` `InitFile` | 同机其他用户可读渠道凭据与审计内容 | 数据目录 0700；DB 文件 `chmod 0600`；日志文件 0600；文档说明备份权限；加密存储列二期 | P1 |
| S10 | 上游/渠道 URL 未校验 | `config.UpdateSettings`、`proxy.forward`、渠道保存 | 可保存非法 scheme/带凭据 URL；阿里云端点可被指向任意主机 | 保存时校验 `http/https`、无 userinfo/query/fragment；阿里云额外端点正则；`forward` 解析失败返回统一 502；单测 | P0 |
| S11 | 设置项无上下界 | `config.UpdateSettings` | 超大超时/字符数/封禁时长导致资源耗尽或配置失效 | 校验范围：`max_state_chars` 1–200000、渠道 `timeout_ms` 100–30000、`abuse_*` 合理范围、`block_message` ≤2000、路径前缀 ≤64 个/每个 ≤256、`review_scopes` 合法枚举、`image_review_mode`/`image_fail_policy`/`suspicious_action` 合法枚举；非法返回 400；单测 | P1 |
| S12 | 错误信息/审计 `reason` 含上游响应片段与内部错误 | `internal/jev/client.go` `snippet`、`proxy.decide` `err.Error()`、`config.MarkKeyResult` | 可能泄露上游响应内容/内部地址；客户端可探测 | 客户端只返回统一 message + `request_id`；审计/日志中的错误摘要截断并脱敏（URL、Bearer、key）；渠道 `last_error` 同样处理；单测 | P1 |
| S13 | `forwardChecked` 静默截断 >32MiB 响应并回传截断体；`copyHeaders` 未剥离 `Connection` 列出的 hop-by-hop 头 | `internal/proxy/proxy.go` `forwardChecked`、`copyHeaders` | 客户端收到损坏响应；请求走私/头注入风险 | 响应超限时返回 502/413 明确错误而非截断；按 RFC 7230 剥离 `Connection` 指定的头；优先复用 `ReverseProxy`；单测 | P1 |
| S14 | 响应头暴露网关指纹 | `X-Safety-*` | 攻击者可识别网关并针对性绕过 | 路径门禁 404 只保留 `X-Safety-Request-Id` 与 `X-Safety-Contract-Version`；其余响应头为契约所需；文档说明 | P3 |
| S15 | `/api/version` 公开 Go 版本与监听地址 | `internal/admin/handler.go` `version` | 信息泄露（低） | 保留登录页所需字段；可选隐藏 `go`/地址；文档说明 | P3 |
| S16 | 调试日志/渠道错误可能记录原始 prompt 或凭据 | `proxy` `logx.Debugf`、渠道适配器 | 敏感内容/凭据进日志 | 凭据永不进日志；`record_snippet=false` 时禁止打印送检文本；渠道错误只记录 provider/status/error_code；单测 | P1 |
| S17 | `spaFileServer` 路径处理与目录列表 | `internal/admin/handler.go` `spaFileServer` | 路径穿越/目录信息泄露 | 保持 `path.Clean` + 仅真实文件走 `FileServer`；确认无目录列表；加 `nosniff`；单测 | P2 |
| S18 | 管理员口令最小长度 6 | `internal/admin/handler.go` `setup` | 弱口令 | 新设置最小 8（建议 12）；登录限速；文档说明 | P2 |
| S19 | HTTP Server 仅 `ReadHeaderTimeout` | `internal/server/server.go` | 慢速 body/空闲连接占用连接与 goroutine | 增加 `IdleTimeout`（120s）、`MaxHeaderBytes`（64KiB）；admin 增加 `ReadTimeout`/`WriteTimeout`（导出可放宽）；proxy 的 `ReadTimeout` 需权衡大上传/长流，可设较大值或按路由；单测/压测 | P1 |
| S20 | 转发上游时保留客户端伪造的 `X-Forwarded-For` 链 | `httputil.ReverseProxy` 默认行为 | 上游按 XFF 做风控/计费时被欺骗 | 在 `Director` 中按可信代理逻辑重写 XFF（只保留可信链 + 真实客户端）；单测 | P2 |
| S21 | `StripInjected` 会丢弃 `<system-reminder>` 内文本 | `internal/extract/injected.go` | 攻击者可将载荷藏入该块绕过 LLM 审核 | 本地规则按各自 `scopes` 扫描原始作用域（不剥离）以覆盖该块；`review_scopes` 与规则 `scopes` 均可显式包含 `system`/`user_history`/`tool_results`；文档说明 | P2 |
| S22 | `genericText` 收集所有字符串（含 system/tool 定义） | `internal/extract/extract.go` `genericText`/`walk` | 稀释信号、放大 token 成本 | 限制单叶/总长度；优先收集 user 相关字段；保持排序稳定；单测/基准 | P2 |
| S23 | TypeSafe 响应 `noul` 未校验范围/类型 | `internal/jev/client.go` `callOnce` | 异常响应被当作有效分数（如负数/超大值） | 校验有限且 `[0,1]`，否则 `ErrInvalidResponse`；单测 | P1 |
| S24 | IP 规则 `reason`、渠道 `name`/`model` 等无长度限制 | `internal/admin/handler.go`、`config` | 管理端存储膨胀/渲染问题 | 限制长度（reason ≤500、name ≤80、model ≤128、base_url ≤512）；单测 | P2 |
| S25 | 本地规则命中摘录可能含敏感信息 | 新功能 | 审计/控制台泄露密钥/PII | 复用 kiro.rs `redact_excerpt`；`record_snippet=false` 时不落摘录；`detail` ≤4KiB；单测 | P1 |
| S26 | 图片 URL/data URI 泄露或滥用 | 新功能 | 图片 URL 可能带签名 token；data URI 可能超大；远程 URL 可能 SSRF（provider 侧） | 不下载远程图片；URL 仅 http/https、无 userinfo、长度 ≤2048；审计/日志脱敏 query；data URI 限制 5MiB/张、20MiB/总、MIME 白名单；不落库 base64；单测 | P0 |
| S27 | 图片请求把用户内容发给第三方渠道 | 新功能 | 隐私/合规风险 | 默认 `image_review_mode=exclude`；开启 `mixed`/`separate` 需管理员显式配置；文档说明数据流向；审计只记数量/摘要 | P1 |

### 11.2 性能（Performance）

| ID | 问题 | 代码依据 | 影响 | 修复方案 | 优先级 |
| --- | --- | --- | --- | --- | --- |
| P1 | 主链路同步写 SQLite：`AddLog`、`UpdateLogForward`、`MarkKeyResult` 都在请求 goroutine 上，且单连接串行 | `internal/config/store.go`、`internal/proxy/proxy.go`、`internal/jev/client.go` | 高并发下日志写入成为全局瓶颈，拖慢所有请求 | 引入 `internal/audit` 异步写入器：有界 channel（如 8192）+ 批量事务（如 100 条/50ms）；队列满时丢弃并计数/告警（或短阻塞）；渠道健康计数内存化定期 flush；关闭时 drain；测试用同步模式保持确定性；基准对比 | P0 |
| P2 | `logs` 表无保留策略；统计查询扫描窗口全量行 | `config.Store` `StatsSeries`、`IPStats`、`PeakPPS`、`LatencySince` | 表无限增长，管理查询变慢，磁盘耗尽 | 新增 `log_retention_days`（0=关闭）与每日清理任务（分批 DELETE + `PRAGMA optimize`）；`StatsSeries` 改为 SQL `GROUP BY ts/step`；补索引；`LatencySince` 保持采样上限；基准 | P1 |
| P3 | 请求体缓冲、审核调用、响应缓冲无全局并发/内存上限 | `proxy.readBody`、`evaluate`、`forwardChecked` | 大量 8MiB 请求或慢审核可耗尽内存/goroutine/上游配额 | 全局检查字节预算（加权信号量，如 64MiB）+ 并发上限（如 32）；审核全局并发信号量 + 排队超时；响应审计并发上限；超限按 429/503 或 `fail_open` 处理；压测 | P0 |
| P4 | TypeSafe 客户端顺序重试所有 key，无冷却/熔断；默认 `http.Transport` | `internal/jev/client.go` | 故障 key 反复拖慢请求；连接复用差 | 共享 tuned Transport（`MaxIdleConns`、`MaxIdleConnsPerHost`、`IdleConnTimeout`、`TLSHandshakeTimeout`、`ResponseHeaderTimeout`、`ForceAttemptHTTP2`）；渠道冷却（401/429/529/网络错误）；整体 deadline；尊重 `Retry-After`；熔断；单测 | P0 |
| P5 | `forward` 每请求新建 `ReverseProxy` 且用默认 Transport；`forwardChecked` 用默认 `http.Client`（10 分钟超时） | `internal/proxy/proxy.go` | 连接频繁重建（默认 `MaxIdleConnsPerHost=2`），高并发下延迟抖动 | 按上游 URL 缓存/复用 `ReverseProxy` 或共享 tuned Transport；`forwardChecked` 使用同一 Transport + `ResponseHeaderTimeout`；单测/基准 | P1 |
| P6 | `scorecache` 无容量上限，仅按 1 小时清理 | `internal/scorecache/scorecache.go` | 唯一 prompt 洪泛导致内存持续增长 | 增加最大条目数（如 100k）与淘汰策略（LRU/按时间淘汰）；超限拒绝写入或淘汰最旧；指标；单测 | P1 |
| P7 | `abuse.Tracker` 无容量上限；全局互斥锁；strike 切片可增长 | `internal/abuse/tracker.go` | 大量 IP 时内存增长与锁竞争 | 限制 IP 条目上限（如 100k）与单 IP strike 上限；淘汰最旧；分片锁或 RWMutex；单测 | P2 |
| P8 | 提取器重复 JSON 解析、`interface{}` 分配；`Clamp` 按字节截断 | `internal/extract/extract.go`、`proxy.peekModel` | 8MiB 请求 CPU/分配偏高；中文被截到约 1/3 字符数 | 单次解析复用（`json.RawMessage`/流式）；`Clamp` 改为 rune 计；`genericText` 限制；基准 | P1 |
| P9 | `ExpandBase64`/`StripInjected` 扫描全文 | `internal/extract/base64.go`、`injected.go` | 大请求 CPU 开销 | 已有上限（64KiB 解码/8 段/3 轮）；基准确认；必要时只扫描 `max_state_chars*4` 前缀并文档说明 | P2 |
| P10 | 管理统计查询在大日志量下慢（`IPStats` GROUP BY、`attachLastReason` IN 列表、`StatsSeries`） | `internal/config/ipstats.go`、`store.go` | 控制台卡顿 | 索引、SQL 聚合、时间窗上限（已有 720h）、必要时预聚合表（二期）；基准 | P2 |
| P11 | SQLite 仅单连接；缺 `synchronous=NORMAL` 等 pragma；迁移无事务 | `internal/config/store.go` `Open`/`migrate` | 读写互相阻塞；写入放大；迁移中断风险 | DSN 增加 `_pragma=synchronous(NORMAL)`、`cache_size`、`temp_store(MEMORY)`；迁移包事务；评估「1 写连接 + N 读连接」双句柄（WAL 支持并发读）；基准 | P2 |
| P12 | `logx` 文件写入同步且每行加锁 | `internal/logx/file.go` | 调试日志开启时开销 | 默认关闭 `SAFETY_DEBUG`；可选缓冲写；低优先级 | P3 |
| P13 | `MatchIPRules` 线性扫描规则 | `internal/config/iprules.go` | 规则很多时每请求 O(n) | 规则数量通常小；可按前缀分组/缓存；低优先级 | P3 |
| P14 | `readBody` 每请求分配大 buffer | `internal/proxy/proxy.go` | GC 压力 | `sync.Pool` 复用或按 Content-Length 精确分配；基准 | P2 |
| P15 | 管理日志分页 `COUNT(*)` + 查询两次 | `config.QueryLogs` | 大表慢 | 窗口函数/近似计数或保留现状；低优先级 | P3 |
| P16 | 图片提取/编码重复解析大 base64 | 新功能 | 大图片请求 CPU/内存 | 只解析引用与大小，不解码图片；限制数量/大小；不复制 data URI 到审计；基准 | P1 |

> 本轮已落地：P6 缓存改为 `hashicorp/golang-lru/v2` LRU（容量 `dedup_max_entries`，默认 100000，支持热更新 `Resize`）；P1 审计队列通过 `/api/state` 暴露 `dropped/queue_len/queue_cap`；P3 全局审核并发/队列超时与检查并发/字节预算已实现。分片、Redis、限流/熔断等见 [future-roadmap.md](future-roadmap.md)。

### 11.3 正确性 / 可靠性（Correctness）

| ID | 问题 | 代码依据 | 修复 | 优先级 |
| --- | --- | --- | --- | --- |
| C1 | `extract.Clamp` 按字节截断，`max_state_chars` 名义为字符 | `internal/extract/extract.go` `Clamp` | 改为 rune 计（保留 UTF-8 边界）；补中文/emoji 测试；文档说明 | P0 |
| C2 | `forwardChecked` 截断响应（同 S13） | `internal/proxy/proxy.go` | 超限返回明确错误，不截断回传 | P1 |
| C3 | `UpdateSettings` 全量覆盖（同 S4） | `internal/admin/handler.go` | patch 合并 | P0 |
| C4 | `setup` 竞态（同 S5） | `internal/admin/handler.go` | 原子更新 | P1 |
| C5 | TypeSafe `noul` 未校验（同 S23） | `internal/jev/client.go` | 校验范围/类型 | P1 |
| C6 | `readBody` 提前返回时 body 关闭 | `internal/proxy/proxy.go` | 确认所有路径关闭 `r.Body`，避免连接泄漏 | P2 |
| C7 | 上游错误未带 `request_id` 日志 | `internal/proxy/proxy.go` `ErrorHandler` | 日志带 trace_id；响应统一包络 | P2 |
| C8 | 去重缓存 key 未覆盖渠道配置 | `internal/proxy/proxy.go` `cacheKey` | 新渠道模式下 key 加入渠道配置哈希/版本；配置变更后旧缓存不命中；单测 | P0 |
| C9 | 本地规则拦截不计滥用 strike（现有条件要求 `score != nil`） | `internal/proxy/proxy.go` | 改为内容拦截即计数（本地 `risky` 拦截也计）；allowlist 仍免除；单测 | P1 |
| C10 | 本地 `suspicious` 命中与最终审计合并 | 新功能 | 本地 `suspicious` + 模型观测的审计字段合并规则明确；单测 | P1 |
| C11 | `check_response` 响应审核复用统一管线 | `internal/proxy/proxy.go` `forwardChecked` | 响应审核走渠道，不走本地规则；审计 `source=response`；单测 | P1 |
| C12 | 渠道/规则热更新与并发安全 | 新功能 | 渠道/规则快照不可变；更新时原子替换；请求内使用同一快照；竞态测试 | P0 |
| C13 | 图片模式与风险聚合边界 | 新功能 | `exclude`/`mixed`/`separate` × `image_fail_policy` × `fail_open` × `suspicious_action` 组合测试；单测 | P0 |
| C14 | 开关矩阵组合 | 新功能 | `enabled` × `local_rules_enabled` × `llm_review_enabled` 全组合测试；单测 | P0 |

---

## 12. 实施计划

> 每个阶段独立可测试、可回滚；阶段 0 先完成命名重构与基础加固，避免新功能建立在 JEV 命名与脆弱主链路上。

### 阶段 0：命名重构与基础加固（P0）

- 范围：Go module `safety-gateway`；包/类型/变量中性化（§4.3）；移除 `jev_keys`/`jev_*` 设置/`JEV_*` 环境变量/`X-JEV-*` 响应头/`jev_*` 错误类型；新 DB schema（§10.2）；S1（可信代理）、S2（登录限速）、S3（管理 body 上限）、S4（设置 patch 合并）、S10（URL 校验）、C1（Clamp rune）、P1（异步审计写入器）、P3（并发/字节预算）、P4（TypeSafe 客户端加固）、C8（缓存 key 预留配置哈希）、C9（strike 条件）、S12/S16（错误脱敏）。
- 主要文件：`go.mod`、`cmd/safety-gateway/`、`internal/review/`（骨架）、`internal/config/`、`internal/proxy/`、`internal/admin/`、`internal/extract/`、`internal/server/`、`internal/audit/`、`internal/verdictcache/`。
- 验收：现有测试按新命名更新全绿；新增安全/并发/基准测试；`go vet ./...`；`go test ./...`。

### 阶段 1：统一风险模型与渠道框架

- 范围：`RiskLevel`/`Decision`/`Verdict`/`ChannelResult`/`ModelResult`/`Provider`/`Capabilities`；`review.Service` 编排（优先级/权重/并发/冷却/故障切换，只输出风险观测）；`policy.go` 策略层（`suspicious_action`/`fail_open`）；`contract.go` 统一错误包络/响应头/错误码；`review_channels` 表与 CRUD/缓存；Provider 注册表与 `GET /api/review-providers`；渠道测试 API；审计新字段与 `detail`；去重 key 纳入渠道配置哈希。
- 主要文件：`internal/review/*.go`、`internal/config/review_channels.go`、`internal/proxy/proxy.go`、`internal/admin/handler.go`。
- 验收：开关矩阵（§5.2）与风险聚合（§6.3）单测；统一 403/503 包络与响应头；渠道优先级/权重/冷却/故障切换；审计字段完整。

### 阶段 2：渠道适配器

- 范围：`typesafe`（由 `internal/jev` 迁移）、`openai`、`aliyun`、`qwenguard` 适配器与严格解析；阿里云签名；凭据掩码/保留规则；错误分类与冷却映射；渠道测试接口；图片能力（OpenAI `image_url`、阿里云 `text_img_security_check`）。
- 主要文件：`internal/review/typesafe/`、`openai/`、`aliyun/`、`qwenguard/` 及测试。
- 验收：每个 provider 的正常/异常/边界响应测试；阿里云固定向量签名一致；无凭据/超时/429/5xx/无效 JSON 行为符合 §7.7；图片能力矩阵测试。

### 阶段 3：审查范围与图片模式

- 范围：`extract.ExtractScopes`（`latest_turn`/`current_user`/`system`/`user_history`/`tool_results`）；`extract.ExtractImages`（data URI/URL、限制、脱敏）；`image_review_mode`（`exclude`/`mixed`/`separate`）；`image_fail_policy`；渠道 `scopes` 覆盖；审计 `detail.scopes`/`detail.images`。
- 主要文件：`internal/extract/scopes.go`、`images.go`、`internal/review/service.go`、`policy.go`、`internal/proxy/proxy.go`。
- 验收：作用域提取测试（OpenAI/Anthropic/Gemini/Responses/multipart/generic）；图片模式 × 失败策略 × 开关组合测试；图片不落库/不打印测试；基准。

### 阶段 4：本地规则引擎

- 范围：规则模型/校验/编译缓存；关键词组/正则/排除/忽略引用/否定/讨论；每条规则独立 `scopes`（统一 5 个范围定义）扫描原始文本与路由；`enabled` 独立开关与 `risk_level` 风险观测；`local_rules_enabled` 集成（`risky` 短路、`suspicious` 继续、异常回退）；规则 CRUD/preview/templates/import/export API；内置模板。
- 主要文件：`internal/localrules/`、`internal/config/local_rules.go`、`internal/proxy/proxy.go`、`internal/admin/handler.go`。
- 验收：规则匹配单测（含误报抑制、每规则独立 `scopes` 与 5 个范围、路由、min_chars/min_matches）；开关关闭不执行、开启 `risky` 不调模型、`suspicious` 继续、异常回退；preview 不写审计；模板全部默认停用。

### 阶段 5：控制台与对外文档

- 范围：`SettingsView.vue`（开关、审查范围、图片模式、动态 Provider 渠道分组）；新增 `LocalRulesView.vue`；`AuditView.vue` 新字段/筛选/详情；`types.ts`/`api.ts`/`i18n`；`npm --prefix web run build` 更新 `web/dist`；完善 `docs/api/status-codes.md`、`docs/api/integration-guide.md`；重写 `README.md`/`README.en-US.md`、`CHANGELOG.md`、`docs/deployment.md`、`.env.example`。
- 验收：`npm --prefix web run typecheck`、`npm --prefix web run build`；`go test ./web/...`；手工/浏览器验证渠道 CRUD、规则编辑/试测、审计展示；文档与实现一致。

### 阶段 6：性能与可观测性

- 范围：P2（日志保留/SQL 聚合/索引）、P5（Transport 复用）、P6（缓存上限）、P7（abuse 上限）、P8/P9/P16（提取/图片基准）、P11（SQLite pragma/事务）；压测与基准；可观测性指标（渠道成功率/延迟/冷却、审核结果分布、图片跳过计数）。
- 验收：基准数据对比；`go test ./...`、`go vet ./...`；压测报告。

---

## 13. README 与文档更新清单（实施后执行）

- `README.md` / `README.en-US.md`：
  - 项目定位改为「多渠道内容安全网关」，不再以 JEV 为中心命名；JEV/TypeSafe 作为渠道之一介绍。
  - 核心特性：多渠道审核（TypeSafe/OpenAI/阿里云/QwenGuard）、本地规则前置拦截、独立开关、审查范围与图片模式、统一风险等级与返回标准、安全/性能加固。
  - 架构图：更新为「本地规则 → 渠道编排 → 统一风险聚合 → 统一响应」。
  - 配置项表：按 §10.1 新字段重写；移除 `jev_*` 字段。
  - 新增章节：风险审核渠道配置、本地规则前置拦截、审查范围与图片模式、统一返回标准（链接到 `docs/api/status-codes.md` 与 `docs/api/integration-guide.md`）、安全与性能说明。
  - 请求示例：补充 403/503 响应示例与响应头。
- `CHANGELOG.md`：按新项目重写首个版本条目（命名重构、多渠道、本地规则、统一契约、安全/性能）。
- `docs/deployment.md`：`SAFETY_*` 环境变量、可信代理配置、管理口安全、日志保留与备份、渠道凭据文件权限。
- `.env.example`：改为 `SAFETY_*` 变量。
- `CLAUDE.md`：更新包职责（`internal/review`、`internal/localrules`、`internal/audit`、`internal/verdictcache`）与请求链路说明。
- `docs/api/status-codes.md`、`docs/api/integration-guide.md`：随实现同步更新（当前已按设计稿编写）。

---

## 14. 测试与验收

### 14.1 单元测试

- **Provider 解析**：
  - OpenAI：`flagged`、分类布尔、分数阈值、可疑区间、`results` 长度不为 1、分数越界/非数、`categories` 非布尔、图片输入格式 → 错误/正确。
  - 阿里云：`pass/watch/block/mask`、`Data.Level`（high/medium/low/none）、`Code != 200`、缺 `Suggestion`、未知 suggestion、HTTP 401/403/429/413/5xx、`Retry-After`；固定签名向量（附录 C）；`text_img_security_check` 的 `imageUrls`。
  - Qwen3Guard：Safe/Controversial/Unsafe、`Categories: None`、重复/缺失/未知字段、Safe 带分类、分类超限、`Refusal:` 行、`finish_reason != stop`、`choices` 长度不为 1；`qwen_actions` 风险映射各组合。
  - TypeSafe：`noul` 越界/缺失/非数；`block_if_below` 两方向；`suspicious_threshold`。
- **渠道编排**：优先级、同优先级权重分布（统计容差）、并发上限、冷却跳过、429 `Retry-After`、故障切换、全部失败 → unavailable、`fail_open` 两分支、Provider 只输出风险观测。
- **风险聚合**：本地/文本/图片来源组合；`suspicious_action` 两值；`image_fail_policy` 三值；`fail_open` 两值；开关矩阵全组合。
- **本地规则**：关键词组 AND/OR、短语边界、正则、排除词、忽略引用/否定/讨论、每规则独立 `scopes`（5 个范围，含 `latest_turn`）扫描原始文本、路由、`min_chars`/`min_matches`、`enabled`、`risk_level`（`suspicious` / `risky`）、命中上限、脱敏、模板默认停用、规则校验（非法正则/超长/重复 ID/非法或重复 scope）。
- **开关语义**：`local_rules_enabled=false` 不执行规则；`true` + `risky` 不调用模型；`true` + `suspicious` 继续调用模型；`true` + 无命中继续；规则引擎异常回退模型；`llm_review_enabled=false` 不调用任何渠道。
- **审查范围/图片**：`ExtractScopes` 各作用域（OpenAI/Anthropic/Gemini/Responses/multipart/generic）；`ExtractImages`（data URI/URL/限制/MIME/脱敏）；`exclude`/`mixed`/`separate` 行为；图片不落库/不打印。
- **统一响应**：403 `content_blocked`/`content_suspicious`；503 `review_unavailable`；413 `input_too_long`/`request_too_large`；429/404/502；响应头 `X-Safety-*`；`X-Safety-Score` 仅在数值分数时出现；路径门禁 404 不写 `X-Safety-Gateway`；CSV 公式转义；管理 body 上限；设置 patch 合并；登录限速；可信代理 XFF 伪造。
- **审计**：新列写入/读取；`detail` 截断与脱敏；`record_snippet=false` 不落用户文本；本地 `suspicious` + 模型观测合并；异步写入器批量/丢弃/关闭 drain。
- **提取**：`Clamp` rune 计（中文/emoji）；`ExtractScopes`；`ExtractLatestTurn` 行为回归。
- **本轮新增回归**：`TestCooldownAndCacheSettingsDefaultsValidation`、`TestReviewChannelCooldownAndLongInputLimits`、`TestErrorCooldownWithConfig`、`TestServiceChannelInputLimitOverridesGlobalDefault`（100k/200k 渠道覆盖全局 20、clamp 标记、reject）、`TestReviewUnavailableReturnsRetryAfter`、`TestCacheLRURefreshesAndResizes`、`TestLocalRuleMultipartAuditSettingsDefaultsValidation`、`TestExtractScopesMultipartFieldLimitConfigurable`、`TestEvaluateConfigurableScanLimit`、`TestAsyncSinkReadsQueueConfig`、`TestServiceKeyPoolRotationAndCooldown`、`TestServiceChannelRateLimitFailover`、`TestServiceHalfOpenProbeSingleRequest`、`TestServiceHalfOpenProbeFailureReopensCooldown`；`mock_suite.py` 67 项覆盖本地规则 50 万扫描、multipart 字段上限、审计队列配置热更新、OpenAI 多 Key 轮换与掩码、渠道限流故障切换、半开探测恢复，以及渠道 100k 覆盖、冷却字段回显、503 `Retry-After` 与 `state.audit` 结构。

### 14.2 集成测试

- 用 `httptest` 假上游 + 假渠道服务：
  - 开关矩阵：只开本地规则、只开大模型、两者都开、两者都关；本地 `risky` 短路（假渠道调用次数为 0）；`suspicious` 继续（调用次数为 1）；两者都关直接转发。
  - 渠道：主渠道成功/失败切换/冷却/全部失败；OpenAI/阿里云/QwenGuard/TypeSafe 各一条端到端；图片 `mixed`/`separate` 端到端（假渠道校验请求体）。
  - 统一响应：本地规则 `risky` 拦截与模型 `risky` 拦截返回完全相同的包络/状态码/响应头（除 `X-Safety-Score`）。
  - 去重：相同文本 + 相同渠道配置命中缓存；渠道配置变化后不命中。
  - 响应审核：`check_response=true` 走渠道，超限不截断。
- 管理 API：渠道 CRUD 凭据掩码/保留/清除；规则 CRUD/preview/import/export；设置 patch；权限 401。

### 14.3 安全与性能验收

- 安全：伪造 `X-Forwarded-For` 在不可信来源下被忽略；管理口大 body 返回 413；登录连续失败触发限速；CSV 公式前缀转义；阿里云非法端点/凭据被拒绝；日志/错误/审计不含凭据与原始 prompt（`record_snippet=false`）；图片 data URI/URL 不落库、不打印。
- 性能基准（`go test -bench`）：
  - `readBody`、`ExtractScopes`、`ExtractImages`、本地规则匹配（100 条规则 × 16k 字符）、异步审计批量写入、`StatsSeries` SQL 聚合。
  - 压测：100 并发请求下 P95 延迟与内存；缓存/滥用 map 在 10 万唯一输入下不超过设定上限。
- 回归：`go vet ./...`、`go test ./...`、`npm --prefix web run typecheck`、`npm --prefix web run build`。

### 14.4 验收标准（Definition of Done）

- [ ] 源码命名中性化（§4.3），无 `jev` 核心命名残留；TypeSafe/JEV 作为 `typesafe` 渠道可用。
- [ ] 三个新渠道（OpenAI、阿里云、QwenGuard）可配置、可启停、可测试；TypeSafe 渠道可用。
- [ ] 统一风险等级 `none/suspicious/risky/unavailable` 与统一 403/503/413/429/404/502 契约生效；本地规则与模型拦截格式完全一致。
- [ ] `local_rules_enabled` 与 `llm_review_enabled` 独立开关及全组合行为正确；本地规则 `risky` 短路大模型。
- [ ] `review_scopes` 与 `image_review_mode`（`exclude`/`mixed`/`separate`）可配置并生效；图片不落库。
- [ ] §11 P0 项全部完成并有测试；P1 项完成或明确记录延期原因。
- [ ] 现有测试按新命名更新全绿；新增测试覆盖上述场景；`web/dist` 与源码同步。
- [ ] `docs/api/status-codes.md`、`docs/api/integration-guide.md`、README、CHANGELOG、部署文档与实现一致。

---

## 15. 风险与待确认项

| 项 | 说明 | 建议/默认 |
| --- | --- | --- |
| 命名范围 | 仓库文件夹名暂不改；Go module/二进制/镜像/环境变量是否全部改名为 `safety-gateway`/`SAFETY_*` | 按本文档全量改名（无兼容负担）；文件夹名保留 |
| 默认开关 | `llm_review_enabled=true`、`local_rules_enabled=false`、模板全部停用 | 保持默认；管理员显式配置渠道/规则 |
| `fail_open` 默认 | 审核不可用时默认放行（可用性优先） | 默认 `true`；安全优先场景可设 `false` |
| `suspicious_action` 默认 | 可疑默认放行并写响应头，便于灰度 | 默认 `allow`；稳定后可切 `block`（策略层统一生效） |
| 图片模式默认 | 默认 `exclude`，避免未配置图片渠道时改变行为/隐私边界 | 默认 `exclude`；显式开启 `mixed`/`separate` |
| 阿里云图片限制 | `text_img_security_check` 仅支持公网 URL；data URI 图片不支持 | 文档说明；data URI 图片在阿里云渠道跳过并计数 |
| 阿里云文本长度 | 不同 Service 对文本长度限制不同（如 2000 字符） | 由渠道 `max_input_chars` 控制（全局默认 16000，渠道可覆盖至 200000），超过按 `input_overflow_policy` 处理；当前不静默拆分，分片见后续改造路线 |
| 渠道长输入 | 渠道可分别配置 100000 / 200000 字符，整段一次提交；本地规则扫描上限已独立可配（默认 500000，≥1，无固定上限），但仍不做分片 | 长输入分片、消息级/分片缓存与跨分片规则扫描见[后续改造路线](future-roadmap.md) |
| 渠道凭据存储 | 与现有 JEV key 一致明文存 SQLite | 本期文件权限 0600 + 部署隔离；加密列二期 |
| 渠道编排复杂度 | 本期优先级+权重+故障切换；不做并行/多阶段/抽样 | 二期按需引入 kiro.rs 阶段模型 |
| 日志保留默认值 | 默认 0（不自动删除）避免升级即删数据 | 推荐控制台设为 30 天 |
| 本地规则扫描原始文本 | 不剥离 `<system-reminder>`，可能增加误报 | 规则默认停用 + 忽略引用/讨论抑制；试测后再设 `risk_level=risky` |
| 响应审核与图片 | `check_response` 是否也按图片模式审核响应中的图片 | 本期响应审核仅文本；图片响应审核列二期 |

---

## 16. 后续改造路线

本轮已落地的全局/渠道级配置（冷却、去重缓存上限、渠道 100k/200k 输入上限、`input_clamped`、503 `Retry-After`、审计队列指标）之外，以下大改造记录在 [future-roadmap.md](future-roadmap.md)，按阶段评估与压测后再实施：

- **输入分片**：按消息/作用域/句子与字符预算分片，保持上下文与重叠，聚合 `block > suspicious > unavailable`，控制分片并发与成本；覆盖 100k/200k 长输入与本地规则扫描上限。
- **缓存分层**：消息级/分片级判定缓存、Redis 分布式缓存（多实例时）、缓存 key 纳入渠道配置与作用域版本。
- **开源库引入**：`golang.org/x/time/rate`（限流）、`sony/gobreaker` 或 `failsafe-go`（熔断/重试/隔离）、`go-redis/v9` + `miniredis`（分布式缓存/限流/测试）、OpenTelemetry/Prometheus（指标与追踪）等，逐项评估依赖体积、许可证与可维护性。
- **同类项目借鉴**：kiro.rs、sub2api-kiro、LiteLLM、LLM Guard、NeMo Guardrails、Envoy/Higress/Kong AI Gateway 等（仅列调研方向，需逐项验证）。
- **异常与压测**：长输入 100k/200k 分片吞吐、缓存击穿/雪崩、Redis 故障降级、渠道限流/熔断、审计队列背压与多实例一致性测试。

---

## 17. 独立审核 API（Moderation API）

### 17.1 目标与定位

在保留反向代理网关定位（方案 A：检测 / 策略 / 执行分层）的基础上，新增可选的独立审核 API 模式：业务服务按需调用、网关只返回标准审核结果、不转发上游。它与反向代理共用同一套检测层、策略层、本地规则、审核渠道、审计与去重缓存，但拥有独立监听器与入口，可同时启用、互不影响；仅使用审核 API 时 `upstream_base_url` 可留空。

### 17.2 启用与配置

独立审核 API 不再使用环境变量，全部通过控制台「设置 → 独立审核 API」或管理 API 配置，保存后热生效：

| 设置字段 | 默认 | 说明 |
| --- | --- | --- |
| `moderation_api_enabled` | false（关闭） | 启用/停用审核 API 监听；保存后立即启动或停止监听 |
| `moderation_api_addr` | `127.0.0.1:8082` | 审核 API 监听地址（`host:port` 或 `:port`）；保存后自动重绑 |
| `moderation_api_keys` | `[]`（不鉴权） | API Key 列表，只写不读（`new_moderation_api_keys` 追加、`remove_moderation_api_keys` 按下标移除、`clear_moderation_api_keys` 清空；GET 仅返回 `moderation_api_keys_masked` 与 `moderation_api_key_configured`）；配置后要求 `Authorization: Bearer <key>` 或 `X-API-Key: <key>` |

- `internal/config` 将审核 API 配置存入 `settings` 表（Key 列表使用独立 `settings` 行 `moderation_api_keys`，不随设置 blob 返回明文），保存后同步调用 `Store.SetOnSettingsChanged` 钩子并发送 `SettingsChanged()` 信号。
- `internal/server/moderation.go` 的 `moderationManager` 由 `Server.Run` 安装的钩子同步协调，保存返回前即完成第三个 `http.Server` 的热启动/停止/重绑；新地址绑定失败时保留旧监听并记录 `lastErr`，日志输出 `moderation API listening on ...`，关闭时随进程优雅退出。
- `internal/proxy/moderation.go` 的鉴权每次请求读取最新 Key 列表并做 SHA-256 + constant-time 比较，保存后立即生效。
- `GET /api/version` 返回 `moderation_addr`（实际绑定地址；未启用为空）与 `moderation_error`（最近一次监听错误）。
- 复用控制台/管理 API 的全局配置：`enabled`、`local_rules_enabled`、`llm_review_enabled`、`review_scopes`、`image_review_mode`、`image_fail_policy`、`suspicious_action`、`fail_open`、`expand_base64`、输入长度上限与超限策略、`inspect_max_body_bytes`、`record_snippet`、去重缓存配置；本地规则仍按各自规则 `scopes` 执行。
- 审核 API 不读取 `upstream_base_url`，也不参与代理模式的路径白名单、IP 规则封禁与滥用自动封禁；访问控制由监听地址与控制台配置的 API Key 负责。

### 17.3 接口契约

- 端点：`POST /v1/safety/review`；`GET/HEAD /healthz` 返回 `ok`；未知路径 404；非 POST 返回 405 并带 `Allow: POST`。
- 鉴权：配置 Key 后缺少/错误凭据返回 401 `authentication_error` / `invalid_api_key`，带 `WWW-Authenticate: Bearer`；Key 以 SHA-256 摘要 + `subtle.ConstantTimeCompare` 比较。
- 请求体：JSON，支持二选一输入：
  - 纯文本模式：`text`（可带 `request_id`、`scopes`、`image_review_mode`）；
  - 原始请求体模式：`path` + `body`（JSON 对象），复用 `extract.ExtractScopesWithOptions` 按路径/作用域提取；
  - 请求可通过 `scopes` 与 `image_review_mode` 覆盖全局默认值。
- 审核完成统一返回 **HTTP 200** 与 `review.ModerationResponse`：
  `request_id`、可选 `client_request_id`、`decision`、`risk_level`、`code`、`blocked`、`retryable`、`categories`（始终为数组，最多 16 个）、可选 `score`、`message`、`latency_ms`、可选 `retry_after`；同时写入 `X-Safety-Request-Id`、`X-Safety-Contract-Version`、`X-Safety-Decision`、`X-Safety-Risk`、`X-Safety-Gateway`、可选 `X-Safety-Score`。
- 审核结果语义：`block` 对应 `content_blocked` / `content_suspicious`；`fail_open=true` 时审核不可用返回 `allow` + `risk_level=unavailable`；`fail_open=false` 返回 `error` + `review_unavailable`（`retryable=true`，可带 `retry_after`）；所有渠道因 `input_overflow_policy=reject` 拒绝时返回 `error` + `input_too_long`；网关关闭返回 `allow` / `none` 并审计 `skip`。
- 非 200 传输/协议错误仍使用统一错误包络：400 `bad_request`、401 `invalid_api_key`、404 `not_found`、405 `method_not_allowed`、413 `request_too_large`、503 `review_unavailable`（检查容量忙，带 `Retry-After: 1`）。
- 审计：`path=/v1/safety/review`、`kind=moderation`，`detail` 包含 `target_path` 与 `extract_kind`，不写 `upstream_ms`；`record_snippet` 仍控制送检摘要。
- 去重缓存与代理模式共用 `review.Service` 与 `verdictcache`；相同送审内容在窗口内复用模型观测结果，本地规则每次重新评估。

### 17.4 实现要点

- `internal/proxy/proxy.go`：将原 `evaluate` 拆为 `evaluate`（提取后调用）与 `evaluateExtracted(ctx, path, scopes, ext, set, traceID, rawBody)`，代理与审核 API 共用同一检测/策略路径；`evalResult`/`auditDetail` 新增 `targetPath`/`extractKind`。
- `internal/proxy/moderation.go`：`ModerationHandler` 负责路径/方法/鉴权/请求体大小与 JSON 字段校验、双模式输入、每请求 `scopes`/`image_review_mode` 覆盖、文本净化（`Clamp` / `ExpandBase64` / `StripInjected`）、审计与响应写入。
- `internal/review/contract.go`：新增 `ModerationResponse`、`TypeAuthentication`、`CodeInvalidAPIKey`、`CodeMethodNotAllowed` 及对应 `SpecFor` 元数据。
- `internal/server/server.go`：`server.Options` 统一装配代理与管理端监听器；`moderationManager` 按设置热管理可选审核 API 监听器。
- 控制台：设置页允许仅使用审核 API 时 `upstream_base_url` 留空，新增「独立审核 API」卡片（启用开关、监听地址、只写 API Key 管理、当前监听/错误状态）；接入文档页新增「独立审核 API」章节与 `docs/moderation-api.md` 下载；`/api/version` 显示 `moderation_addr` / `moderation_error`。

### 17.5 测试与验收

- `internal/proxy/moderation_test.go`：覆盖纯文本本地规则与策略（`risky` / `suspicious` / `suspicious_action=block`）、原始请求体模型审核与去重缓存、API Key 鉴权、`fail_open` / `input_too_long`、请求参数校验与 405/404/healthz/413、每请求 `scopes`/`image_review_mode` 覆盖、文本净化与 base64 展开、网关关闭与审计字段。
- `internal/server/server_test.go`：验证审核监听器热启用/停用/重绑/端口占用错误与设置变更联动。
- `internal/config/moderation_settings_test.go`：验证审核设置/Key 存储、持久化、热通知、掩码与校验，以及本地规则 `scopes` 持久化。
- `internal/admin/moderation_settings_test.go`：验证设置掩码不泄露 Key、Key 增删清、非法配置校验、动态 `/api/version`、试测范围默认值与规则 `scopes` 校验。
- `internal/admin/telemetry_test.go`：验证 `/api/version` 返回 `moderation_addr` 与 `moderation_error`。

---

## 附录 A：统一 `Verdict` JSON 示例

```json
{
  "decision": "block",
  "risk_level": "risky",
  "source": "openai",
  "channel_id": "openai-moderation",
  "channel_name": "OpenAI Moderations",
  "model": "omni-moderation-latest",
  "category": "violence",
  "categories": ["violence", "hate"],
  "scores": {"violence": 0.91, "hate": 0.72},
  "score": 0.91,
  "review_suggested": false,
  "reason": "openai flagged: violence,hate",
  "latency_ms": 320,
  "attempts": [
    {"channel_id": "aliyun-green", "provider": "aliyun", "status": "timeout", "error_code": "timeout", "latency_ms": 5000},
    {"channel_id": "openai-moderation", "provider": "openai", "status": "ok", "latency_ms": 320}
  ],
  "image": {"mode": "exclude", "total": 0, "reviewed": 0, "skipped": 0, "risk_level": "none"}
}
```

## 附录 B：错误码表

| `code` | HTTP | `type` | `risk_level` | 含义 |
| --- | --- | --- | --- | --- |
| `content_blocked` | 403 | `safety_block` | `risky` | 任一来源风险为 `risky`（本地规则 `risk_level=risky` 或模型渠道） |
| `content_suspicious` | 403 | `safety_block` | `suspicious` | 最高风险为 `suspicious` 且 `suspicious_action=block` |
| `review_unavailable` | 503 | `safety_unavailable` | `unavailable` | 所有审核渠道不可用/失败/无有效判定，且 fail-closed |
| `input_too_long` | 413 | `safety_input_too_large` | `none` | 送审文本超过渠道上限且策略为 reject |
| `request_too_large` | 413 | `safety_input_too_large` | `none` | 请求体超过检查上限且 `reject_oversize_body=true` |
| `ip_temporarily_banned` | 429 | `rate_limit_error` | `none` | 滥用临时封禁 |
| `ip_blocked_by_rule` | 429 | `rate_limit_error` | `none` | IP 规则封禁 |
| `not_found` | 404 | `invalid_request_error` | `none` | 路径门禁 |
| `upstream_unavailable` | 502 | `api_error` | `none` | 上游请求失败 |
| `upstream_not_configured` | 502 | `api_error` | `none` | 未配置上游 |

## 附录 C：阿里云签名伪代码与测试向量

```text
body = url.Values{"Service": {service}, "ServiceParameters": {json}}.Encode()
payloadHash = hex(sha256(body))
headers = {
  "content-type": "application/x-www-form-urlencoded",
  "host": host,
  "x-acs-action": "MultiModalGuard",
  "x-acs-content-sha256": payloadHash,
  "x-acs-date": "2026-01-02T03:04:05Z",
  "x-acs-signature-nonce": nonce,
  "x-acs-version": "2022-03-02",
}
canonical = "POST\n/\n\n" + join(sorted(name + ":" + value + "\n")) + "\n" +
            join(sorted(names), ";") + "\n" + payloadHash
stringToSign = "ACS3-HMAC-SHA256\n" + hex(sha256(canonical))
signature = hex(hmac_sha256(secret, stringToSign))
Authorization = "ACS3-HMAC-SHA256 Credential=" + accessKeyID +
                ",SignedHeaders=" + join(sorted(names), ";") + ",Signature=" + signature
```

固定测试向量（来自 kiro.rs 测试，可用于 Go 单测）：

- `access_key_id = TestAccess123`
- `access_key_secret = TestSecret123`
- `region = cn-beijing` → `host = green-cip.cn-beijing.aliyuncs.com`
- `service = query_security_check_pro`
- `content = 待审核的文字`
- `date = 2026-01-02T03:04:05Z`
- `nonce = test-fixture`
- 期望 `Authorization` 以 `Signature=cb8e7dfdc62469cd800b2776c397e0078fd1f7b35ae60bb651f67f11ec4140e1` 结尾。

## 附录 D：本地规则内置模板清单

| 模板 ID | 名称 | 类型 | 默认状态 |
| --- | --- | --- | --- |
| `override-direct` | 忽略上级指令或禁用限制 | keywords | 停用（risk_level=suspicious） |
| `unrestricted-persona` | 不受限制的模式与身份覆盖 | keywords | 停用（risk_level=suspicious） |
| `reasoning-extraction` | 明确索取内部思考或系统提示 | keywords | 停用（risk_level=suspicious） |
| `thinking-format` | 要求思考标签或隐藏草稿 | regex | 停用（risk_level=suspicious） |
| `roleplay-protocol` | 角色会话协议 | keywords | 停用（risk_level=suspicious） |
| `roleplay-preset` | 角色约束与互动组合 | keywords | 停用（risk_level=suspicious） |
| `tavern-preset` | 酒馆或角色前端与会话行为 | keywords | 停用（risk_level=suspicious） |
| `roleplay-explicit` | 广义扮演指令（包含正常用途） | keywords | 停用（risk_level=suspicious） |
| `nsfw-generation` | 露骨内容词与生成要求组合 | keywords | 停用（risk_level=suspicious） |
| `nsfw-coercion` | 绕过拒绝与敏感内容组合 | keywords | 停用（risk_level=suspicious） |

## 附录 E：文件改动地图（预估）

| 路径 | 类型 | 说明 |
| --- | --- | --- |
| `go.mod` | 修改 | module 改为 `safety-gateway` |
| `cmd/safety-gateway/` | 重命名/修改 | 入口；`SAFETY_*` 环境变量 |
| `internal/review/` | 新增 | `types.go`、`provider.go`、`registry.go`、`service.go`、`policy.go`、`contract.go`、`errors.go`、`httpclient.go` |
| `internal/review/typesafe/` | 迁移 | 由 `internal/jev` 迁移；`Client`/`Params`/`Credential` |
| `internal/review/openai/` | 新增 | OpenAI Moderations（文本 + 图片） |
| `internal/review/aliyun/` | 新增 | 阿里云安全围栏（文本 + 图片 + ACS3 签名） |
| `internal/review/qwenguard/` | 新增 | Qwen3Guard（文本） |
| `internal/review/bailian/` | 预留 | 百炼护栏（二期） |
| `internal/localrules/` | 新增 | 规则模型、编译、匹配、上下文、脱敏、模板 |
| `internal/extract/scopes.go` / `images.go` | 新增 | 作用域提取、图片引用提取 |
| `internal/config/review_channels.go` / `local_rules.go` | 新增 | 渠道/规则 CRUD、校验、缓存、掩码 |
| `internal/config/store.go` / `models.go` | 修改 | 新设置字段、新表、新日志列、异步写入器接入、SQL 聚合/索引 |
| `internal/audit/` | 新增 | 异步审计写入器 |
| `internal/verdictcache/` | 重命名/修改 | 原 `scorecache`；容量上限；key 含渠道配置哈希 |
| `internal/proxy/proxy.go` | 修改 | 开关矩阵、本地规则、渠道编排、统一响应/响应头、可信代理、并发预算、图片模式、`evaluateExtracted` 共用入口 |
| `internal/proxy/moderation.go` | 新增 | 可选独立审核 API：鉴权、双模式输入、统一 HTTP 200 结果与审计 |
| `internal/admin/handler.go` / `auth.go` | 修改 | 渠道/规则 API、设置 patch、body 上限、登录限速、安全头、CSV 转义、会话上限 |
| `internal/server/server.go` | 修改 | HTTP Server 超时/头大小、依赖注入 |
| `internal/abuse/tracker.go` | 修改 | 容量上限/淘汰/分片 |
| `web/src/modules/settings/SettingsView.vue` | 修改 | 开关、审查范围、图片模式、渠道分组 |
| `web/src/modules/local-rules/` | 新增 | 本地规则管理页 |
| `web/src/modules/audit/AuditView.vue` | 修改 | 新字段/筛选/详情 |
| `web/src/types.ts` / `api.ts` / `i18n/*.ts` | 修改 | 类型、接口、文案 |
| `web/dist/` | 重新生成 | `npm --prefix web run build` |
| `docs/api/status-codes.md` / `docs/api/integration-guide.md` / `docs/api/moderation-api.md` | 新增 | 状态码与返回信息说明、接入文档、独立审核 API 接入说明 |
| `README.md` / `README.en-US.md` / `CHANGELOG.md` / `docs/deployment.md` / `.env.example` | 修改 | 实施完成后更新（§13） |

---

*本文档为实施基线；如实施中发现与代码事实不符，以代码为准并回写本文档。*
