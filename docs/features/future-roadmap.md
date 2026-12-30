# 后续改造路线：长输入分片、缓存分层、开源库与同类项目借鉴

> **状态**：部分已落地、其余规划中。已落地：本地规则 50 万字符可配扫描上限、multipart 单字段上限可配、审计队列容量/批量/间隔可配、渠道多 API Key 密钥池、渠道级令牌桶限流、冷却到期后的半开探测。未实施：长输入分片、消息级/分片级缓存、Redis/多实例、连续失败阈值熔断、自动重试/对冲、Prometheus/OTel。
> **记录日期**：2026-12-29
> **配套文档**：
> - [多渠道风险审核与本地规则前置拦截 · 功能设计文档](multi-channel-review-and-local-rules.md)
> - [状态码与返回信息说明](../api/status-codes.md)
> - [接入文档](../api/integration-guide.md)

---

## 1. 背景与当前边界

### 1.1 本轮已落地（后续基线）

- 四类 provider 模块：TypeSafe/JEV、OpenAI Moderations、阿里云 AI 安全围栏、自建 Qwen3Guard；同一 provider 可配置多个渠道。
- 渠道级配置：`max_input_chars`（0 继承全局，>0 覆盖至 200000，支持 100k/200k 长输入渠道）、`input_overflow_policy`（`clamp`/`reject`）、`cooldown_sec`（可空：`null` 继承全局、`0` 显式关闭默认冷却、`>0` 覆盖该渠道常规/限流/鉴权冷却）、`context_messages`（可空：`null` 继承全局、`0` 关闭最近上下文窗口、`1–20` 覆盖）、`rate_limit_rps` / `rate_limit_burst`（渠道级令牌桶限流，超出时直接故障切换）、`new_api_keys` / `remove_api_keys`（同一渠道最多 `review_channel_max_api_keys`（默认 20）个 Key 轮询，401/403/429 独立冷却并自动换下一个 Key）、`scopes`、`max_concurrency`、`timeout_ms` 等。
- 全局配置：`max_state_chars`（默认 16000，渠道未覆盖时的默认上限，1–200000）、`review_context_messages`（默认 0 关闭，1–20，模型审核最近上下文窗口）、`local_rules_max_scan_chars`（默认 500000，≥1，无固定上限，独立于大模型渠道）、`extract_max_chars`（1000000）、`inspect_max_body_bytes`（8388608）、`response_max_body_bytes`（33554432）、`image_max_count` / `image_max_bytes` / `image_max_total_bytes`（8 / 5242880 / 20971520）、`local_rule_max_bytes`（262144）、`local_rule_max_regex_instructions`（8192）、`local_rules_max_hits`（128）、`local_rules_max_context_chars`（240）、`local_rules_max_events`（32768）、`local_rules_batch_max`（500）、`review_channel_max_api_keys`（20）、`abuse_max_tracker_entries`（100000）、`abuse_max_strikes_per_ip`（1000）、`multipart_max_field_kb`（默认 2048 KiB，范围 64–8192）、`audit_queue_size` / `audit_batch_size` / `audit_flush_interval_ms`（8192 / 100 / 50，可热更新）、`review_cooldown_sec`（30）、`review_cooldown_rate_limit_sec`（60）、`review_cooldown_auth_sec`（300）、`review_retry_after_max_sec`（600）、`dedup_max_entries`（100000）。
- 去重缓存：进程内 LRU（`hashicorp/golang-lru/v2`），支持热更新 `Resize`；并发相同内容 singleflight 合并；缓存 key 含渠道配置哈希。
- 统一契约：403/503/413/429/404/502 错误包络与 `X-Safety-*` 响应头；503 `review_unavailable` 返回 `Retry-After`；审计 `detail.attempts[]` 记录 `input_clamped`。
- 可观测性：`GET /api/state` 返回 `audit: {dropped, queue_len, queue_cap}`；渠道健康含 `saturated`、`half_open` 与每个 Key 的冷却/成功/错误状态。
- 测试基线（本机 mock，非生产压测）：`mock_suite.py` 67 项通过（含本地规则 50 万扫描、multipart 字段上限、审计队列配置、多 Key 轮换、渠道限流、半开探测）；顺序 80 请求 avg 16.13ms / p95 30.66ms；并发 20×8 RPS 292.5 / p95 72.75ms；本地规则 30×8KB avg 17.29ms / p95 31.21ms；去重 100 次仅 1 次渠道调用；进程工作集约 51.0 MB。

### 1.2 当前明确限制

| 限制 | 现状 | 影响 | 计划 |
| --- | --- | --- | --- |
| 长文本整段提交 | 渠道上限 100k/200k 时仍整段一次送审 | 可能超过 provider 实际上下文/服务限制；长尾延迟高；单次失败即整段不可用；成本不可控 | §3 输入分片 |
| 本地规则扫描上限 | 已改为可配置 `local_rules_max_scan_chars`（默认 500000，≥1，无固定上限），逐作用域扫描 | 已覆盖常见长文本；超过配置上限的尾部仍不扫描 | §3.6（分片后跨片扫描）与 §8.3 |
| multipart 单字段上限 | 已改为可配置 `multipart_max_field_kb`（默认 2048 KiB，范围 64–8192）；文件上传本身不送审 | 已覆盖 200k 中文/500k 字符；更大字段需调高配置 | §8.2 |
| 缓存仅进程内 | `internal/verdictcache` LRU；无消息级/分片级缓存；无 Redis；无持久化 | 多实例不共享；进程重启丢失；重复前缀/分片重复送审 | §4 缓存分层 |
| 冷却仅内存 | 渠道冷却重启清零；已有冷却到期后的半开单探测，但无连续失败阈值熔断/状态持久化 | 重启后立即重新打故障渠道；仍以冷却时间为主 | §5 与 §8.1 |
| 限流仅渠道 RPS | 已有渠道级 `rate_limit_rps` / `rate_limit_burst` 令牌桶（超出直接切换，不排队）；无全局 RPS/TPM/日预算 | 突发流量超出渠道预算时会切渠道或返回不可用；无成本预算控制 | §5.1 |
| 审计队列无背压 | 容量/批量/间隔已可配并热更新（默认 8192 / 100 / 50ms）；队列满仍丢弃并计数，无阻塞背压 | 高并发时审计缺口；可按部署调大容量 | §8.1 |
| 无分布式/多实例 | 单实例 SQLite；单实例缓存与冷却 | 多实例部署时缓存不共享、限流/冷却不一致 | §4 Redis 可选 |
| 可观测性有限 | `/api/state` 审计队列与渠道健康；无 Prometheus/OTel | 难以做长期趋势、告警与追踪 | §9 |
| 无自动重试/对冲 | 失败按优先级故障切换；不重试同一渠道；不 hedge | 偶发网络抖动直接切换或失败 | §5.3 |

> 当前明确不做：分片、消息级/分片缓存、Redis、OpenTelemetry/Prometheus、连续失败阈值熔断、自动重试/对冲、多实例。以上留待后续按本文档评估、实现与压测。

---

## 2. 改造原则

1. **先单实例、后分布式**：分片与本地规则扫描扩展优先；Redis/多实例在确有多实例需求时再做，且必须可降级。
2. **默认安全、显式开启**：分片、Redis、限流/熔断、自动重试均提供开关；默认值保持当前行为（不静默改变审核语义）。
3. **契约稳定**：不改变现有 403/503/413/429/404/502 错误包络与 `X-Safety-*` 响应头；新增审计字段只做可选扩展；`X-Safety-Contract-Version` 仍为 `1`，如未来必须破坏性变更再升级版本。
4. **Provider 适配层不动**：分片、限流、熔断放在 `internal/review` 编排层；各 provider 子包仍接收单次 `ReviewRequest`（一个分片），降低适配器重复实现。
5. **可观测、可回滚**：每个阶段带指标、审计字段、开关与压测报告；出问题可关闭开关回退到整段/内存实现。
6. **不缓存/不记录敏感原文**：缓存 key 只存哈希；Redis 不存原始 prompt/图片/base64；审计只存数量、哈希前缀、状态与延迟。
7. **成本上限**：分片数量、分片并发、总超时预算必须有硬上限；超限显式拒绝或标记截断，不静默漏审。

---

## 3. P0：长输入分片（Chunking）

### 3.1 目标

- 让配置了 100k/200k `max_input_chars` 的渠道稳定处理超长文本，而不是整段一次送审。
- 保持上下文与跨边界语义，降低“把有害内容切到两半导致漏检”的风险。
- 控制分片数、并发与总超时，避免长文本把请求延迟和渠道成本放大到不可控。
- 与现有风险聚合、`fail_open`、`image_fail_policy`、本地规则、去重缓存、审计和统一响应契约兼容。

### 3.2 触发与开关（草案）

| 配置项 | 作用域 | 建议默认 | 说明 |
| --- | --- | --- | --- |
| `chunking_enabled` | 全局 | `false` | 分片总开关；关闭时保持当前整段提交行为 |
| `chunk_strategy` | 全局 | `sentence` | `sentence`（句/段边界优先）/ `paragraph` / `fixed`（固定 rune 窗口，仅兜底） |
| `chunk_max_chars` | 全局 | `16000` | 单个分片目标上限（rune 计）；实际不超过渠道有效上限 |
| `chunk_overlap_chars` | 全局 | `400` | 相邻分片重叠字符数；建议不超过 `chunk_max_chars` 的 25% |
| `chunk_max_count` | 全局 | `32` | 单次请求最多分片数；硬上限建议 128 |
| `chunk_concurrency` | 全局 | `4` | 同一请求内分片并发数；受渠道与全局审核并发信号量约束 |
| `chunk_overflow_policy` | 全局 | `reject`（待确认） | 超过 `chunk_max_count` 时：`reject` 返回 413 `input_too_long`；`clamp` 截断尾部并标记 `chunk_truncated=true`（不推荐静默默认） |
| `chunk_timeout_ms` | 全局 | `0`（继承） | 单请求分片总预算；0 表示使用请求剩余时间与渠道 `timeout_ms` 组合上限，建议设置硬上限 |
| `chunk_mode` | 渠道 | `inherit` | `inherit` / `off` / `auto`；`off` 时该渠道保持整段（超限按 `input_overflow_policy` 处理） |
| `chunk_max_chars` | 渠道 | `0`（继承） | 渠道级分片大小覆盖；0 继承全局，>0 不超过渠道 `max_input_chars` |

> 以上为设计草案，实施前需确认默认值与配置命名；最终以功能文档与实现为准。

### 3.3 分片算法

1. **只在需要时分片**：文本长度 ≤ 渠道有效上限（`max_input_chars` 或全局 `max_state_chars`）时不分片，保持现有行为与延迟。
2. **保持作用域边界**：`ScopeTexts` 中每个作用域独立分片，不把不同作用域拼成一个分片；分片元数据记录 `scope`、`chunk_index`、`chunk_total`、`start_rune`、`end_rune`、`hash`。
3. **优先级切分**：作用域/消息边界（由提取器提供）→ 段落边界（`\n\n`）→ 行边界（`\n`）→ 句子边界（中文 `。！？` 与英文 `.!?`，避免把小数点/缩写当边界）→ 空白/标点 → 固定 rune 窗口（UTF-8 rune 安全，不切开多字节字符与 emoji 组合序列）。
4. **代码块/URL/base64**：尽量不切在 fenced code block 内部或长 URL/base64 串中间；无法避免时允许退化为固定窗口，但需保证重叠与总长度上限。
5. **重叠**：相邻分片保留 `chunk_overlap_chars` 的重叠前缀，降低跨边界关键词/正则漏检；重叠部分也计入成本上限。
6. **确定性**：同一输入 + 同一配置 + 同一 `chunk_strategy` 必须得到相同分片（hash 可复现），便于缓存、审计与回归测试。
7. **空分片**：跳过仅含空白的分片；若全为空，按当前 `skip` 语义处理。
8. **与图片 pass 隔离**：`image_review_mode=separate` 的图片送检 pass 不携带文本、不分片；`mixed` 模式若同时有文本与图片，建议图片只随第一个分片发送或单独图片 pass（实施前明确，避免每片重复发送图片造成成本与隐私问题）。

### 3.4 编排与聚合

- **单渠道内**：按分片顺序或 `chunk_concurrency` 并发调用同一渠道；每个分片沿用渠道的 `timeout_ms`、阈值与 `qwen_actions`，只输出风险观测。
- **提前终止**：任一分片得到 `risky` 时，取消剩余分片并返回 `risky` 观测（节省成本）；审计记录已执行/已取消分片数。
- **聚合顺序**：分片结果按 `risky > unavailable > suspicious > none` 聚合为渠道风险观测，再由策略层 `review.Aggregate` 统一产出 `Decision`：
  - 任一分片 `risky` → 该渠道观测为 `risky`（策略层拦截）；
  - 否则任一分片 `unavailable` / 超时 / 无效响应 → 该渠道结果按 `unavailable` 处理，再由 `fail_open` / `image_fail_policy` 决定放行或 503（**不让已审核分片的 `none` 掩盖未审核分片**）；
  - 否则取最高 `suspicious` 风险与最高分数/分类并集；
  - 全部分片 `none` → 该渠道观测为 `none`。
- **分数**：TypeSafe 取最差分片 `noul`（最接近风险方向）；OpenAI 取最高分类分数并合并分类；阿里云/QwenGuard 无统一分数，不伪造。
- **故障切换**：同一渠道分片失败时，建议“任一分片不可用即该渠道不可用，切换下一渠道”，避免同一请求跨渠道拼接结果导致语义不一致。
- **总预算**：受 `chunk_timeout_ms`、渠道 `timeout_ms`、请求剩余 deadline 与 `review_queue_timeout_ms` 共同约束；超时后取消未完成分片，按 `unavailable` 处理。
- **并发**：分片并发占用渠道 `max_concurrency` 与全局 `review_max_concurrency` 信号量；一个长文本请求可能占用多个槽位，需在文档/控制台提示并压测排队影响。

### 3.5 审计与可观测性

- `detail.chunks`（可选，≤4 KiB 总 detail 限制内）记录：`enabled`、`strategy`、`max_chars`、`overlap_chars`；`count`、`executed`、`canceled`、`truncated`；每个分片的 `index`、`scope`、`status`、`risk_level`、`error_code`、`latency_ms`、`input_clamped`；不记录分片原文（如开启 `record_snippet`，仅记录摘要/哈希前缀，不落全部分片）。
- 响应头保持现有契约；如需要，可在审计/控制台展示 `chunks` 数量，不新增对外响应头（避免破坏契约）。
- 指标（§9 实施后）：分片请求数、平均分片数、分片失败率、提前终止率、分片延迟、被取消分片数、`chunk_truncated` 次数。

### 3.6 本地规则长文本

- 当前已有全局 `local_rules_max_scan_chars`（默认 500000，无固定上限），按作用域截断扫描；它独立于大模型渠道上限。后续分片实施后，需要按同一分片/窗口策略扫描所有分片并合并命中，避免只扫描前 50 万字符。
- 跨分片命中去重：同一规则同一位置只记一次；`min_matches` 统计跨分片合并后的不同命中词。
- 正则跨边界：通过重叠窗口降低漏检；明确“正则不保证跨分片匹配”，或在实施时对高风险正则做二次全量扫描（需评估 CPU 与 ReDoS，仍使用 RE2）。
- 关键词多模式匹配：规则数量增长后可评估 Aho-Corasick 预过滤（见 §6），不改变规则语义。
- 性能目标：100 条规则 × 200k 字符扫描需压测；必要时只扫描启用规则、按作用域预过滤、缓存编译结果。

### 3.7 分片测试计划

- **单元测试**：UTF-8/中文/emoji 不在 rune 中间切分；段落/行/句子/空白/固定窗口边界；代码块、URL、base64 长串；超长无标点文本；`chunk_overlap_chars=0` / 非 0；`chunk_max_count` 上限与 `reject`/`clamp`；确定性（重复调用 hash 相同）；空分片跳过。
- **聚合矩阵**：risky+suspicious、risky+unavailable、unavailable+none、all none、all unavailable；`fail_open` 两分支；本地 `suspicious` 与分片聚合；`suspicious_action` 两分支；图片 separate 不被分片影响。
- **Provider 契约**：mock 渠道断言每个分片 ≤ 渠道 `max_input_chars` 与 `chunk_max_chars`；TypeSafe 取最差分、OpenAI 分类并集、阿里云/QwenGuard 无分数。
- **取消/超时**：分片提前 block 取消剩余；请求取消不泄漏 goroutine；总预算超时。
- **审计/脱敏**：`detail.chunks` 结构、≤4 KiB、不含原文/base64；`record_snippet=false` 不落文本。
- **缓存交互**：分片前后去重 key 语义；渠道配置变更失效；分片配置变更失效（key 纳入分片版本/参数）。
- **压测**：100k/200k 中文与英文、混合文本；50/100 并发；记录分片 CPU/内存、端到端 P95、渠道调用数/成本、取消率；与本轮基线对比。

### 3.8 分片实施阶段

1. **P0.1**：分片器（纯函数 + 单测 + benchmark）；不接主链路。
2. **P0.2**：编排层接入、聚合、取消/预算、审计字段、配置与 UI；默认关闭，灰度开启。
3. **P0.3**：本地规则长文本扫描；provider 实际限制核对（阿里云各 Service、Qwen 上下文、OpenAI token 限制、TypeSafe 限制）；压测与文档。

---

## 4. P1：缓存分层与 Redis（可选）

### 4.1 现状

- `internal/verdictcache`：进程内 LRU，`dedup_max_entries` 默认 100000；TTL `dedup_window_sec` 默认 60s；并发相同内容 singleflight 合并；失败不缓存；缓存 key 覆盖文本与渠道配置哈希。
- 无消息级/分片级缓存；无 Redis；无持久化；多实例不共享；重启丢失。
- **不做分片时缓存仍然有必要**：客户端超时重试、接入方 SDK 重试、同一内容被多个请求重复提交、相同系统提示/工具结果重复出现时，缓存能直接复用判定，避免重复调用渠道和重复计费；并发 singleflight 还能避免“同时到达的相同重试”造成双倍调用。分片/消息级缓存是进一步优化重复前缀和长文本，不是缓存存在的前提。当前优先保持现有整段文本缓存 + 失败不缓存，暂不引入 Redis。

### 4.2 分层设计（草案）

| 层 | 范围 | Key 组成 | 默认 | 说明 |
| --- | --- | --- | --- | --- |
| L1 进程内 LRU | 单实例 | 规范化文本/分片 hash + 作用域 + 渠道配置 hash + 策略版本 | 已有 | O(1) 淘汰；容量/字节上限；热更新 `Resize` |
| L2 分片级缓存 | 单实例/Redis | `chunk_hash + scope + channel_config_hash + policy_version + chunker_version` | 后续 | 重复分片/重叠分片/长文本重试复用；只存判定元数据，不存原文 |
| L3 消息级缓存 | 单实例/Redis | `message_hash + role + scope + channel_config_hash + policy_version` | 后续 | 多轮重复消息/系统提示/工具结果复用；注意最新轮次语义与上下文变化 |
| L4 Redis 分布式 | 多实例 | 带前缀的 L2/L3 key | 可选 | 只在多实例部署时启用；故障降级到 L1；不缓存原始 prompt |

- **策略版本**：把阈值、`qwen_actions`、`instruction`、`suspicious_action`、`review_scopes`、`image_review_mode`、分片参数等纳入 hash/版本，任何变更自动失效。
- **缓存内容**：仅判定结果（risk_level/decision/categories/score/error_code/延迟参考/创建时间），不存原文、图片、base64、凭据；是否缓存拦截结果需确认合规策略（建议与当前语义一致：成功风险观测可缓存，unavailable 不缓存；如不允许缓存拦截，可配置 `cache_block_verdicts`）。
- **单飞与击穿**：单实例继续 singleflight；多实例可选 Redis 锁（SET NX PX）或允许少量重复调用（简单优先），并加随机 TTL 抖动避免雪崩。
- **容量与淘汰**：L1 条目上限 + 可选字节上限（按近似大小统计）；Redis 设置 maxmemory-policy 与 TTL；指标暴露 entries/hits/misses/evictions。
- **隐私**：key 使用 SHA-256（或带密钥 HMAC，防离线字典推断短文本）；Redis 访问需 TLS/密码/网络隔离；不把 key 原文写日志。

### 4.3 Redis 配置草案

| 配置项 | 建议默认 | 说明 |
| --- | --- | --- |
| `cache_backend` | `memory` | `memory` / `redis`；默认单实例内存 |
| `redis_url` | 空 | 仅 `cache_backend=redis` 时必填；支持 `rediss://`；凭据只从环境变量/密钥管理注入，不写日志 |
| `redis_key_prefix` | `safety-gateway:` | 多实例/多环境隔离 |
| `redis_timeout_ms` | `200` | 连接/读写超时；Redis 故障不得阻塞审核主链路 |
| `redis_fail_mode` | `fallback_memory` | `fallback_memory` / `bypass`；Redis 不可用时降级，不返回审核失败 |
| `redis_ttl_jitter_ratio` | `0.1` | TTL 抖动比例，防雪崩 |
| `cache_max_bytes` | `0`（不限） | L1 可选字节预算（需估算条目大小） |

- Redis 只作为缓存/可选分布式状态，不作为审核结果的唯一真相源；Redis 不可用不能导致 503 或错误拦截。
- 多实例一致性：渠道配置/策略变更通过版本号失效；不要求强一致；审计仍以各实例 SQLite/集中日志为准（多实例审计存储另行设计）。

### 4.4 缓存测试计划

- Key 稳定性/碰撞（不同文本/作用域/渠道配置/策略版本）；渠道配置变更失效；分片参数变更失效。
- LRU 淘汰、TTL、`Resize`、并发 singleflight（已有回归需保持）；失败不缓存；`risky`/`suspicious` 风险观测与策略决策语义。
- `miniredis` 模拟 Redis：命中/未命中/TTL/超时/断连降级/重启空缓存；并发击穿；TTL 抖动。
- 隐私：Redis 中不出现原文/base64/凭据；日志脱敏。
- 压测：缓存命中率、内存占用、Redis 延迟与故障时 P95；单实例 vs Redis 对比。

---

## 5. P1/P2：渠道限流、熔断与重试

### 5.1 Provider 级限流

- 已落地：渠道级 `rate_limit_rps`（0 不限，0–10000）与 `rate_limit_burst`（0 自动取 `ceil(rps)`，0–100000）令牌桶，超出时本次请求直接标记 `rate_limited` 并切换其他渠道，不排队等待；实现位于 `internal/review/service.go`，未引入额外依赖。
- 后续：全局 `review_rate_limit_rps` / `burst`、TPM/日预算（按字符或估算 token）、可选短等待令牌（受请求 deadline 约束）与限流指标；当前不引入 `golang.org/x/time/rate`。

### 5.2 熔断与半开

- 已落地：冷却到期后的半开探测——只放行一个探测请求，探测期间其他请求记录 `half_open` 并切换渠道；成功关闭冷却并恢复，失败重新冷却；健康状态暴露 `half_open` 与每 Key 冷却。
- 后续：连续失败阈值熔断（当前仍按单次失败进入冷却）、成功阈值、状态 `open/half_open/closed` 细分、状态持久化；候选库 `github.com/sony/gobreaker` / `github.com/failsafe-go/failsafe-go`，当前因逻辑简单未引入。

### 5.3 重试与对冲

- 当前：渠道失败即切换下一渠道，不重试同一渠道（避免放大故障）；只有同一渠道内的多 Key 轮换会在 401/403/429 时尝试下一个 Key，不重复调用同一个 Key。
- 评估结论：暂不做自动重试。审核调用可能计费，同一渠道立即重试会在上游故障/限流时放大流量，且已有优先级故障切换和冷却兜底；外部接入方重试由缓存/去重吸收。若未来要做，仅对幂等审核调用、网络抖动/5xx 做最多 1 次带退避+抖动的重试，尊重 `Retry-After`，不重试 400/413/422/401/403，并计入并发/限流/总预算。
- 对冲（hedged request）暂不做：成本翻倍、可能重复计费，且审核网关通常更看重稳定成本；仅在明确延迟 SLO 与预算后评估。
- 需要更新状态码/文档：重试不改变对外错误码；503 `Retry-After` 仍按剩余冷却/排队时间计算。

---

## 6. 开源库评估

> 原则：优先标准库与已有依赖；新增依赖需评估许可证（MIT/Apache-2.0/BSD 等）、维护活跃度、依赖体积、CGO/跨平台构建、安全公告与可替换性。以下为候选，不代表已引入（除标注“已采用”）。

| 库/方案 | 用途 | 评估要点 | 建议阶段 |
| --- | --- | --- | --- |
| `github.com/hashicorp/golang-lru/v2` | 进程内 LRU 缓存 | **已采用**；O(1) 淘汰、支持 `Resize`、MIT；当前用于 `verdictcache` | 已完成 |
| `golang.org/x/time/rate` | 渠道/全局令牌桶限流 | 渠道级令牌桶已用标准库自实现；引入第三方仅在需要全局/TPM 等复杂限流时再评估 | 暂不引入 |
| `github.com/sony/gobreaker`（或 `failsafe-go`） | 熔断/半开/重试策略 | 半开单探测已自实现；连续失败阈值熔断/自动重试仍未做，需要时再评估 | 暂不引入 |
| `github.com/redis/go-redis/v9` | Redis 客户端（缓存/限流/可选分布式状态） | 仅在 `cache_backend=redis` 时引入；需 TLS、超时、连接池、降级；注意版本兼容 | 多实例阶段 |
| `github.com/alicebob/miniredis/v2` | Redis 测试替身 | 仅测试依赖；覆盖命中/过期/断连/并发 | 随 Redis 引入 |
| `go.opentelemetry.io/otel` + Prometheus exporter | 指标/追踪 | 依赖较多；可先做轻量 Prometheus `/metrics` 或结构化日志，再评估 OTel；注意 label 基数与采样 | 可观测性阶段 |
| `github.com/pkoukk/tiktoken-go` 或 provider tokenizer | token 预算/上下文长度 | OpenAI tokenizer 需下载编码表/资源；Qwen tokenizer 另有一套；当前字符/rune 上限简单可靠，仅在上游 token 长度错误频发时评估 | 按需 |
| `modernc.org/sqlite` | 纯 Go SQLite 驱动 | **已采用**；无 CGO、跨平台；保持；不引入 CGO 驱动 | 保持 |
| `github.com/cespare/xxhash/v2` | 非加密快速哈希 | 当前缓存 key 用 SHA-256 更稳；xxhash 仅适合非安全场景，收益有限，暂不引入 | 不引入（暂） |
| `github.com/dlclark/regexp2` | 回溯正则 | 存在 ReDoS 风险；现有 RE2 线性时间已满足规则需求，不引入 | 不引入 |
| `github.com/google/cel-go` / `github.com/expr-lang/expr` | 复杂规则表达式 | 本地规则字段已覆盖当前需求；引入表达式语言会增加学习/审计/安全成本，暂不引入 | 暂不引入 |
| `github.com/valyala/fasthttp` | 高性能 HTTP | 现有 net/http + 流式反向代理足够；替换成本高、生态兼容风险大，不引入 | 不引入 |
| `github.com/stretchr/testify` | 测试断言 | 现有测试以标准库为主；非必要不引入，避免测试依赖扩散 | 暂不引入 |
| Aho-Corasick 多模式匹配实现（待选型） | 大量本地规则关键词预过滤 | 规则数量增长后再评估；需确认许可证/维护/内存；保持 RE2 正则语义 | 本地规则扩展时评估 |

**依赖治理**：引入前记录 ADR（目的、替代方案、许可证、版本锁定、回滚）；CI 增加 `go vet`、`go test`、`govulncheck`（如可用）与前端 `npm audit`；避免为单一小功能引入大框架。

---

## 7. 同类项目借鉴

> 以下为调研方向（部分项目仅按公开资料/既有参考记录，具体能力与许可证需实施前逐项验证；不照搬业务逻辑、账号池、计费或转售路由）。

| 项目/方向 | 可借鉴 | 不照搬/注意 | 适用阶段 |
| --- | --- | --- | --- |
| `kiro.rs` / `sub2api-kiro`（已有参考） | 请求筛查规则字段与模板、试测、作用域、第三方审核统一命中、失败语义、严格响应解析 | 会话保护、风险转池、处理费、账号池、复杂多阶段编排不照搬；二期按需引入 | 分片/规则扩展 |
| `LiteLLM`（Guardrails / Router） | 统一 provider 适配、fallback/retry、预算与用量、guardrail hooks 组合 | Python 运行时与庞大路由/计费体系不照搬；只借鉴网关编排与成本控制思路 | 限流/预算/路由 |
| `LLM Guard` | scanner/validator 管道、输入输出扫描器组合、PII/敏感信息脱敏、分块思路 | 不是反向代理网关；不引入其全部模型依赖；PII 扫描按需评估 | 本地规则/脱敏 |
| `NeMo Guardrails` | 输入/输出 rail 分层、可配置流程、流式输出审核思路 | Colang 对话编排复杂，不适合直接嵌入 Go 代理；只借鉴 rail 阶段划分 | 响应审核/流式 |
| `Guardrails AI` | validator 组合、结构化校验、失败重试/修复 | 偏应用侧输出校验；代理场景只借鉴 validator 组合思想 | 响应审核（可选） |
| `Envoy AI Gateway` / `Higress` / `Kong AI Gateway` / `Apache APISIX ai-proxy` | 网关层 token 限流/配额、多 provider fallback、语义缓存、可观测性、插件化 | 技术栈与插件模型不同；不整体迁移，按能力清单逐项验证 | 限流/缓存/可观测性 |
| `Cloudflare AI Gateway` / `Portkey` | 缓存策略、按 key 限流/预算、fallback/负载均衡、可观测性 | 云服务/SaaS 形态；仅借鉴策略模型，需核对公开文档与许可 | 缓存/限流 |
| `Microsoft Presidio` | PII 识别与脱敏（可选未来 scanner） | Python 生态、模型/规则依赖重；如需要先做轻量正则/规则版 PII 脱敏 | 本地规则扩展（可选） |
| Provider 官方文档（OpenAI Moderation、阿里云 AI 安全围栏、Qwen3Guard、TypeSafe） | 各服务真实长度/速率/响应限制、批量与多模态能力 | 以实际账号与版本为准；需真实凭据联调，不能只依赖 mock | 分片/Provider 调优 |

**借鉴方法**：先输出“能力对照表 + 差异说明 + 许可证/依赖评估”，再决定是否引入；不直接复制代码，保持本项目 Go 代码风格与安全边界。

---

## 8. 其他可靠性、性能与安全项

### 8.1 审计队列与背压

- 已落地：`audit_queue_size`（默认 8192，范围 256–65536）、`audit_batch_size`（默认 100，范围 1–1000）、`audit_flush_interval_ms`（默认 50，范围 10–5000）均可热更新；队列满时丢弃并计数；`/api/state` 暴露 `audit.dropped/queue_len/queue_cap`。
- 后续：背压策略 `drop`（当前）/ `block`（带短超时，避免无限阻塞请求）；指标/告警：丢弃率、队列水位、批量写入耗时；高水位日志采样；多实例审计集中化另行设计（不把 SQLite 单机当分布式存储）。

### 8.2 提取与请求体上限

- 已落地：multipart 单字段上限改为 `multipart_max_field_kb`（默认 2048 KiB，范围 64–8192），只影响 multipart/form-data 的文本字段提取；文件上传本身不送审；文本提取总上限由 `extract_max_chars` 控制（默认 1,000,000 字符，可配置）。
- 后续：流式截断并标记 `input_truncated`；与 `inspect_max_bytes`、`inspect_max_concurrency` 一起压测；200k 中文 UTF-8 约 600 KB，500k 字符约 1.5 MB，必要时调高 `multipart_max_field_kb`（最高 8192 KiB）；对 base64 展开设置与渠道上限关联的上限，避免展开后内存膨胀。
- 大请求体与长文本的内存复用（`sync.Pool` / 预分配）与 GC 压测；避免把完整文本复制多份到审计/日志/缓存 key。

### 8.3 本地规则性能

- 已落地：本地规则每个作用域扫描上限由 `local_rules_max_scan_chars` 控制（默认 500000，≥1，无固定上限），独立于大模型渠道；400k 偏移关键词命中已有单测覆盖。
- 规则数量与文本长度增长后：启用规则预过滤、规则编译缓存（已有按内容哈希）、关键词多模式匹配（Aho-Corasick 候选）、分片扫描；正则保持 RE2 线性时间；50 万字符 × 多规则/正则性能需压测。
- 规则命中上下文窗口跨分片时，使用重叠/邻近分片上下文；审计命中位置需明确是分片内偏移还是全局偏移（建议全局 rune 偏移）。

### 8.4 SQLite 与配置

- 单实例 SQLite 可评估 WAL/读写分离/连接池与批量清理；迁移包事务；长事务避免阻塞审计写入。
- 配置热更新保持原子快照；新增配置校验范围、默认值、旧库 additive migration；控制台回填与校验同步。
- 配置项增多后，设置页分组/搜索与“恢复默认值”能力；敏感配置（Redis URL、凭据）不回显。

### 8.5 安全与隐私

- 分片/缓存/Redis 均不得存储或打印原始 prompt、图片 base64、凭据；缓存 key 使用哈希并考虑 HMAC/命名空间。
- 分片边界可能被攻击者利用（把有害内容切到两半）→ 重叠 + 聚合策略 + 本地规则跨分片扫描 + 压测对抗样本。
- 管理口/导出/日志脱敏保持现有约束；新增指标 label 避免高基数（不把 IP/用户文本放 label）。
- 依赖安全：`govulncheck`、前端依赖审计、镜像最小化；第三方库许可证审查。

---

## 9. 可观测性（后续）

- 指标（建议 Prometheus 文本格式，管理口鉴权或独立内网端口）：审核请求（decision/risk/source/channel/provider 维度，避免高基数 label）、延迟直方图、失败原因；渠道 active/saturated、成功率、错误码、冷却中数量、熔断状态、限流等待、队列等待；缓存 entries/bytes、hits/misses/evictions、singleflight 合并数、Redis 错误/降级次数；分片请求数、平均分片数、提前终止、截断、取消、总预算超时；审计 dropped、queue_len、queue_cap、batch 延迟；本地规则命中/观察/拦截、扫描字符数、规则评估耗时。
- 追踪（可选 OTel）：请求级 trace，span 覆盖提取、本地规则、渠道尝试、分片、缓存；采样避免长文本/高并发开销；不记录原文。
- 日志：结构化字段（request_id、channel_id、status、latency、error_code），不打印 prompt/凭据；调试日志默认关闭。

---

## 10. 测试与压测计划

### 10.1 测试分层

| 层级 | 覆盖 | 工具/方式 |
| --- | --- | --- |
| 单元测试 | 分片器、聚合矩阵、缓存 key/淘汰/TTL、限流/熔断、本地规则长文本、配置校验 | `go test ./...`，纯函数优先 |
| 组件/集成 | mock provider 按分片返回 none/suspicious/risky/unavailable；Redis `miniredis`；取消/超时；审计 detail；统一错误包络 | `httptest` + 现有 mock 脚本 |
| 端到端 | 100k/200k 请求经代理→分片→mock 渠道→聚合；图片 separate；SSE；管理 API/控制台 | `mock_suite.py` 扩展、`e2e.py` |
| 异常/韧性 | 渠道超时/429/5xx、冷却/半开、Redis 断连、审计队列满、客户端断开、并发去重 | `mock_resilience.py` 扩展 |
| 性能 | 顺序/并发/长文本/缓存命中/本地规则 200k/审计写入 | 基准 + 压测脚本，记录 P50/P95/P99、RPS、内存、CPU、渠道调用数 |
| 安全 | 超长/畸形 UTF-8、multipart 边界、缓存隐私、Redis 未授权/断连、依赖漏洞 | 单元/集成 + `govulncheck` |

### 10.2 压测基线（本轮 mock 实测，供后续对比）

- 环境：本机 Windows，mock 渠道与 mock 上游，非生产网络/真实 provider；仅作回归基线，不代表线上性能。
- 顺序 80 请求：avg 16.13ms，p50 15.66ms，p95 30.66ms，p99 36.53ms，RPS 62.0。
- 并发 20×8：wall 0.55s，RPS 292.5，avg 62.14ms，p50 64.73ms，p95 72.75ms，p99 72.75ms，errors 0。
- 本地规则 30×8KB：avg 17.29ms，p95 31.21ms，RPS 57.8。
- 去重 100 相同请求：avg 14.11ms，p95 29.41ms，review_calls=1。
- 进程资源：working_set 51.0 MB，private 90.3 MB，CPU 7.73s；DB 0.35 MB，日志 0.3 MB。

### 10.3 后续压测场景（建议目标，需实测确认）

- 100k / 200k 中文、英文、混合文本：分片 CPU/内存、分片数、P95 端到端延迟、渠道调用数、提前终止比例。
- 50/100 并发长文本：全局审核并发与渠道并发饱和行为、队列等待、503 `Retry-After`、fail_open/fail_closed 分支。
- 本地规则 200k 文本 × 100 条规则：扫描耗时与命中正确性；必要时 Aho-Corasick 对比。
- 缓存：高并发相同/相似文本、缓存满 LRU 淘汰、TTL 过期、Redis 断连降级、击穿/雪崩。
- 故障：429（带/不带 Retry-After）、401/403、5xx、超时、无效响应、半开探测、冷却恢复。
- 审计：高并发写入、队列满丢弃计数、批量写入延迟、SQLite 文件增长与清理。
- 验收门槛（草案）：无 rune 截断损坏；聚合语义矩阵全部通过；分片/取消无 goroutine 泄漏；缓存/Redis 故障不导致 503；长文本压测资源与成本在预算内；所有现有 67 项 mock_suite 回归保持通过。

---

## 11. 实施顺序与里程碑（建议）

| 阶段 | 内容 | 产出 | 退出条件 |
| --- | --- | --- | --- |
| M0（当前） | 配置抽离、100k/200k 渠道上限、冷却/缓存上限、503 Retry-After、审计队列指标 | 本文档与现有代码 | 当前测试全绿，可上线基础版本 |
| M1 | 分片器纯函数 + 单测/benchmark；本地规则扫描上限配置 | `chunk` 包/测试 | 分片边界/确定性/性能达标 |
| M2 | 分片接入编排、聚合、取消/预算、审计 `detail.chunks`、设置页/API | 分片灰度版本 | mock/集成/压测通过，默认关闭 |
| M3 | 渠道限流（`x/time/rate`）与熔断/半开评估；审计队列可配/背压 | 韧性增强 | 故障注入与压测通过 |
| M4 | 分片级/消息级缓存；可选 Redis + miniredis；降级策略 | 缓存分层 | 多实例/故障/隐私测试通过 |
| M5 | Prometheus/OTel 可观测性；长期压测与容量规划 | 监控面板/告警 | 指标覆盖审核/渠道/缓存/分片/审计 |
| M6 | 按需引入同类项目能力（PII 脱敏、输出审核等） | ADR + 实现 | 许可证/依赖/安全评估通过 |

---

## 12. 待确认决策

1. 分片默认值：`chunk_max_chars` 默认 16000 还是按 provider 推荐值（如更小）？超限 `reject` 还是 `clamp` 默认？
2. 分片聚合：任一分片 unavailable 是否整渠道 unavailable（本文建议是，避免漏审）；是否允许部分 allow 放行？
3. 缓存 block 判定是否允许（合规/隐私）；TTL 与 `dedup_window_sec` 是否分片/消息分别配置。
4. Redis 是否真的需要（多实例计划、部署拓扑、TLS/网络隔离）；单实例是否长期维持。
5. 限流维度：RPS、TPM、日预算、按渠道/全局/API Key；超限是等待还是快速失败。
6. 本地规则长文本：全量扫描 200k 还是分片扫描；正则跨边界是否做二次扫描。
7. 可观测性：Prometheus 端口/鉴权/保留；是否引入 OTel（依赖与采样成本）。
8. 同类项目引入范围：只借鉴策略，还是引入某库/代码（需许可证与维护评估）。

---

## 13. 参考与调研入口

- 内部文档：[功能设计](multi-channel-review-and-local-rules.md)、[状态码](../api/status-codes.md)、[接入文档](../api/integration-guide.md)。
- 现有实现：`internal/review`（编排/冷却/聚合）、`internal/verdictcache`（LRU）、`internal/audit`（异步队列）、`internal/localrules`（规则扫描）、`internal/extract`（作用域/图片/表单提取）。
- 外部项目（调研方向，能力/版本/许可证需核实）：kiro.rs、sub2api-kiro、LiteLLM、LLM Guard、NeMo Guardrails、Guardrails AI、Envoy AI Gateway、Higress、Kong AI Gateway、Apache APISIX AI Proxy、Cloudflare AI Gateway、Portkey、Microsoft Presidio，以及各 provider 官方文档。

> 本文档只记录规划，不代表已实现；任何一项进入实施前，应先更新对应设计章节、配置校验、测试与文档，再提交代码。
