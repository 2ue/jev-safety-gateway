# 更新日志

按版本汇总项目变更，最新版本在前。

## v0.01

> 版本号自 `v0.01` 重新初始化；下方 `v1.0.1` / `v1.0.0` 为历史版本记录。

### 新增

- 独立审核 API（Moderation API，可选）：在控制台「设置 → 独立审核 API」配置启用开关、监听地址（默认 `127.0.0.1:8082`）与 API Key（只写不读，接口返回掩码），保存后热启动/停止/重绑/换 Key，无需环境变量或重启；提供 `POST /v1/safety/review`，支持纯文本 `text` 与原始请求体 `path` + `body` 双输入、每请求 `scopes`/`image_review_mode` 覆盖、可选 `Authorization: Bearer` 或 `X-API-Key` 鉴权；只送检不转发上游，复用本地规则/审核渠道/策略层/审计/去重缓存，审核完成统一返回 HTTP 200 标准结果（`decision`/`risk_level`/`code`/`blocked`/`retryable`/`categories`/`score`/`latency_ms` 等），传输/鉴权错误返回统一错误包络；`/api/version` 返回实际监听地址 `moderation_addr` 与最近监听错误 `moderation_error`；新增 `docs/api/moderation-api.md`，并在接入文档、状态码说明、README、部署指南、功能设计文档与控制台接入文档页同步说明。
- 可插拔多渠道审核：渠道作为 Provider 适配器接入，统一 `Name` / `Capabilities` / `NormalizeConfig` / `ValidateConfig` / `Review` 契约与注册表，内置 TypeSafe/JEV、OpenAI Moderations、阿里云 AI 安全围栏、自建 Qwen3Guard；新增 `GET /api/review-providers` 供控制台动态发现，新增渠道只需实现并注册 Provider，无需修改策略层或执行层；渠道支持优先级、权重、并发上限、超时、故障切换、冷却与测试。
- 检测 / 策略 / 执行分层：检测层（本地规则 + 审核渠道）只输出 `RiskLevel` 风险观测；策略层（`review.Aggregate`）统一产出确定 `Decision`（`allow` / `block` / `error`）；执行层（反向代理）只消费 `Decision` 执行转发、403 与 503/413。
- 本地规则前置拦截：关键词/正则规则支持边界、引用、否定、讨论、排除、窗口与 `min_matches`，内置 10 个默认停用的模板；规则使用独立 `enabled` 开关与 `risk_level`（`suspicious` / `risky`），不再有 `action` 字段；命中 `risky` 短路不调用模型，命中 `suspicious` 记录后继续送审并由 `suspicious_action` 统一决定。
- 统一风险等级（`none` / `suspicious` / `risky` / `unavailable`）与对外契约：统一错误包络、稳定错误码、`X-Safety-*` 响应头；新增 `docs/api/status-codes.md` 与 `docs/api/integration-guide.md`。
- 审查范围可配置（最新一轮 / 全部对话 / 系统提示 / 工具输出等）；图片支持 `exclude` / `mixed` / `separate` 三种模式与 `image_fail_policy`。
- 本地规则与大模型审核独立开关；`suspicious_action`、`fail_open`、`expose_review_details`、`trusted_proxies`、`log_retention_days` 等策略项。
- 控制台新增「本地规则」页、审核渠道管理、审查范围/图片模式配置；审计页新增来源/渠道/规则/风险/分类筛选与详情展示；仪表盘与 IP 分析新增风险分布、来源分布、规则命中与渠道使用统计。
- 本地规则批量操作：新增 `POST /api/local-rules/batch-create`、`batch-update`、`batch-delete`；控制台支持多选后批量设置风险等级（`suspicious` / `risky`）、批量启用/停用、批量修改字段、批量删除，以及按行批量新增关键词/正则规则。
- 控制台新增「接入文档」左侧菜单页：快速接入、统一响应与状态码、可插拔审核渠道（Provider）配置与扩展说明（含阿里云 AI 安全围栏与自建 Qwen3Guard）、独立审核 API、本地规则批量 API、审查范围/图片模式、审计排障与上线检查清单，并提供完整 Markdown 文档下载。
- 审核渠道支持同一 provider 配置多个渠道；禁用状态允许先保存占位配置（如阿里云暂未填 AccessKey、自建 Qwen 暂未启动），启用时再校验完整 provider 配置。
- 管理 API 新增 `/api/review-channels`、`/api/local-rules`（含 preview/templates/import/export）、`/api/logs/facets`、`/api/logs/export-token` 等；管理响应增加安全头、CSP、1 MiB 请求体限制、登录限速、会话上限与一次性导出 token。
- 全局与渠道级配置抽离：全局新增 `dedup_max_entries`（默认 100000）、`review_cooldown_sec`（30）、`review_cooldown_rate_limit_sec`（60）、`review_cooldown_auth_sec`（300）、`review_retry_after_max_sec`（600）；渠道新增 `cooldown_sec`（0 继承全局，>0 覆盖常规/限流/鉴权冷却，`Retry-After` 优先）。
- 渠道级长输入支持：`max_state_chars` 作为全局默认上限（1–200000），渠道 `max_input_chars` 为 0 时继承、>0 时单独覆盖至 200000（可分别配置 100000 / 200000 的长文本渠道）；文本提取上限提升至 1,000,000 字符，`clamp` 时审计尝试记录 `input_clamped`。
- 本地规则扫描上限独立可配：新增 `local_rules_max_scan_chars`（默认 500000，≥1，无固定上限，热更新），每个作用域单独截断扫描，与大模型渠道 `max_input_chars` / `max_state_chars` 无关；本地规则页新增对应配置卡片。
- 全局可配置限制与取消硬编码产品上限：本地规则不再限制规则总数、名称/分类长度、关键词组/关键词数量与长度、正则条数/长度、排除词/路由数量、上下文窗口 50–2000、`min_chars` 200000、`min_matches` 16、排序值 ±100000；保留的资源护栏全部改为全局配置：`extract_max_chars`（1000000）、`inspect_max_body_bytes`（8388608）、`response_max_body_bytes`（33554432）、`image_max_count` / `image_max_bytes` / `image_max_total_bytes`（8 / 5242880 / 20971520）、`local_rule_max_bytes`（262144）、`local_rule_max_regex_instructions`（8192）、`local_rules_max_hits`（128）、`local_rules_max_context_chars`（240）、`local_rules_max_events`（32768）、`local_rules_batch_max`（500）、`review_channel_max_api_keys`（20）、`abuse_max_tracker_entries`（100000）、`abuse_max_strikes_per_ip`（1000）；设置页新增「可配置限制」分组，本地规则页批量新增/表单校验同步读取全局配置；文档与测试同步更新。
- multipart 单字段上限可配：新增 `multipart_max_field_kb`（默认 2048 KiB，范围 64–8192），只限制 multipart/form-data 单个文本字段的提取长度；文件上传本身不送审，整个请求体仍受 `inspect_max_body_bytes`（默认 8 MiB，可配置）检查上限。
- 审计异步队列可配：新增 `audit_queue_size`（8192，256–65536）、`audit_batch_size`（100，1–1000）、`audit_flush_interval_ms`（50，10–5000），队列容量/批量/刷新间隔均支持热更新；`/api/state` 的 `audit.queue_cap` 反映当前配置。
- 渠道多 API Key 密钥池：`new_api_keys` 追加、`remove_api_keys` 按下标移除、`clear_api_keys` 清空、`api_keys_masked` 只读掩码（最多 `review_channel_max_api_keys` 个，默认 20）；请求轮询使用，Key 遇 401/403/429 只冷却该 Key 并在本次请求内自动换下一个 Key，全部 Key 冷却时跳过渠道（`key_cooldown`）。
- 渠道级限流与半开探测：新增渠道 `rate_limit_rps` / `rate_limit_burst` 令牌桶（超出时直接标记 `rate_limited` 并故障切换，不排队等待）；渠道冷却到期后只放行一个半开探测请求，探测期间其他请求记录 `half_open` 并切换渠道，成功恢复、失败重新冷却；健康接口返回 `half_open` 与每 Key 状态。
- 新增后续改造路线文档 [docs/features/future-roadmap.md](docs/features/future-roadmap.md)，记录分片、消息级/分片缓存、Redis、开源库评估、同类项目借鉴与压测计划。

### 发布

- 初始版本号设为 `0.01`；`.github/workflows/release.yml` 仅在推送 `v*` 标签时触发，自动构建 `linux/amd64` / `linux/arm64` Docker 镜像并推送至 `ghcr.io/2ue/jev-safety-gateway`（`0.01`、`latest`、`sha-<短提交>`），同时生成三平台发布包与 GitHub Release。

### 改进与修复

- 修复非 UTF-8 请求体导致的送检摘要/审核乱码：送检副本自动识别 UTF-8 BOM、UTF-16（含/不含 BOM 或 `charset` 声明）、GBK/GB18030（含 `charset` 声明或无声明自动回退）与显式 Big5 并转为 UTF-8，原请求/响应字节仍原样转发；同步覆盖代理 JSON、multipart 文本字段、独立审核 API、响应审计、管理 API JSON 与审计查询参数，并修复非 ASCII 密钥掩码截断。
- 渠道覆盖语义与 0 值区分：`cooldown_sec` 改为可空字段（`null`/省略继承全局、`0` 显式关闭默认冷却且仍尊重 `Retry-After`、`>0` 覆盖三类冷却）；新增全局 `review_context_messages`（0 关闭，1–20）与渠道 `context_messages`（可空：`null` 继承、`0` 关闭、`1–20` 覆盖），为模型审核附带最近 N 条 user/assistant/tool 历史消息（时间顺序、角色标签、字符预算内最新优先、与已选范围去重）；旧库自动重建 `review_channels.cooldown_sec` 可空列并把历史 `0` 迁移为 `NULL`。
- 组装优化：模型审核对文本完全相同的重叠范围去重（优先保留 `latest_turn`）；`user_history`/`tool_results` 超限时保留最新尾部而非旧前缀；本地规则对同一规则重复范围文本只扫描一次；最近上下文消息提取同样剥离 `<system-reminder>` 并按 `expand_base64` 展开，启用窗口时去重缓存 key 纳入完整对话消息哈希。
- 统一审查范围概念与交互：所有位置（全局默认、渠道、独立审核 API 请求、本地规则、规则试测）统一使用同一套 5 个范围定义（`latest_turn` / `current_user` / `system` / `user_history` / `tool_results`）与统一的多选组件，但各自独立配置——恢复本地规则每条规则独立的 `scopes` 字段（默认与模型审核一致为 `["latest_turn"]`，有效值至少 1 个且不可重复），表单/列表/批量新增/批量编辑/试测均支持选择；本地规则按各规则自身 `scopes` 扫描原始文本，独立于全局 `review_scopes`、渠道 `scopes` 与审核 API 请求 `scopes`；`local_rules_max_scan_chars` 保留为全局每作用域字符上限并在界面/文档中明确它不是另一个范围。
- 设置页允许 `upstream_base_url` 留空，便于仅启用独立审核 API；`GET /api/version` 新增 `moderation_addr`（实际绑定的审核 API 地址）与 `moderation_error`（最近一次监听错误）；Dockerfile/compose、systemd 与 `.env.example` 改为说明审核 API 在控制台配置并热生效，compose 保留 `127.0.0.1:8082:8082` 端口映射但不再需要审核相关环境变量（默认关闭）。
- 本地规则与渠道配置移除 `action` 语义：本地规则使用独立的 `enabled` 开关与 `risk_level`（`suspicious` / `risky`，默认 `suspicious`），渠道只输出风险观测；旧库迁移将 `local_rules.action='block'` 转为 `risk_level='risky'`、`action='observe'` 转为 `risk_level='suspicious'`、`action='off'` 转为 `enabled=0` 且 `risk_level='suspicious'`；旧 `qwen_actions` 值 `allow/observe/block` 在适配器中兼容映射为 `none/suspicious/risky`。控制台表格/表单/批量新增/批量编辑/批量操作、导入导出、模板（默认 `enabled=false`、`risk_level=suspicious`）及 API 文档同步调整。
- Provider 配置默认值统一由 `NormalizeConfig` 产出，控制台按 `GET /api/review-providers` 动态渲染渠道表单；本地规则预览按策略层 `Aggregate` 返回 `decision` 与 `risk_level`。
- 模块与命名中性化：Go module 改为 `safety-gateway`，入口改为 `cmd/safety-gateway`，二进制/服务名改为 `safety-gateway`，环境变量统一为 `SAFETY_*`；移除旧 `internal/jev`、`internal/scorecache` 与 JEV 密钥池。
- 审核结果去重缓存改为 `internal/verdictcache`，缓存 key 覆盖渠道配置哈希；审计写入改为异步批量 `internal/audit`。
- 相同内容去重增加并发合并：并发相同送审内容只触发一次渠道调用，等待者复用结果；失败不缓存，主请求取消时等待者自动接管。
- 请求体检查增加并发与字节预算；可信代理判断；图片提取限制与 URL 脱敏；CSV 导出公式注入转义；数据目录/数据库文件权限收紧为 0700/0600。
- 修复 `image_fail_policy=allow` 在仅图片、无图片渠道或图片渠道失败场景下误返回不可用的问题；`input_too_long` 始终返回 413。
- 修复弹窗/抽屉滚动穿透：统一引用计数锁定 body 滚动，弹窗与抽屉滚动区域及下拉列表增加 `overscroll-contain`。
- 修复代理转发响应中 `X-Safety-Request-Id` 与 `X-Safety-Contract-Version` 重复写入的问题。
- 渠道健康状态新增 `saturated` 字段：并发已满时控制台显示「并发已满」而不是「最近错误」。
- 去重缓存改为基于 `hashicorp/golang-lru/v2` 的 O(1) LRU 实现，容量由 `dedup_max_entries` 控制并支持热更新 `Resize`。
- 503 `review_unavailable` 返回 `Retry-After`：取本次尝试渠道的最短剩余冷却秒数；并发排队超时按 `review_queue_timeout_ms` 向上取整；检查容量忙固定返回 `Retry-After: 1`。
- `/api/state` 新增 `audit: {dropped, queue_len, queue_cap}` 异步审计队列指标；设置页新增冷却、重试上限、去重缓存上限与渠道冷却覆盖配置；审计详情展示 `input_clamped`。
- 修复正则规则在 `min_matches > 16` 时因固定只收集 8 个命中而永不命中的问题；本地规则预览不再固定截断为 16 条，改为按 `local_rules_max_hits` 返回并标记 `truncated`。
- 控制台设置页新增「可配置限制」分组（15 项全局限制）；本地规则页批量新增行数上限读取 `local_rules_batch_max`，表单移除硬编码的关键词组数/关键词数/长度/正则条数/排除词/路由/窗口/命中次数/排序范围校验；`local_rules_max_scan_chars` 输入不再限制上限。
- 内存与稳定性加固（取消本地规则限制后）：本地规则编译引擎缓存改为仅保留当前规则集（避免更新/删除大规则后旧编译结果滞留），按 Store 规则快照键缓存编译结果、避免每次请求序列化/哈希整份规则；评估时每个作用域只截断/小写/生成引用掩码一次，并为无排除词/否定/讨论的规则跳过上下文构造；滥用追踪容量下调时在下一次命中立即裁剪到新上限。补充规则集哈希/缓存、滥用容量裁剪与 413 小上限回归测试。
- 修复 separate 图片送检 pass 误携带文本的问题。
- 修复审核渠道 Provider 每次调用都新建 HTTP 客户端与连接池的问题：注册表改为复用共享 Provider 实例，压测下连接和句柄不再随请求线性增长，空闲连接按 90 秒超时回收。
- 提取阶段按 `MaxExtractChars`（1,000,000 字符）统一截断每个作用域，并优化 `Clamp` 与 `contentText` 避免为长文本复制整段 rune 切片/内容，显著降低大请求瞬时内存峰值。

## v1.0.1

汇总 `v1.0.0` 标签之后的提交及本次更新。

### 新增

- 路径白名单门禁：内置接口表与自定义路径前缀取并集，覆盖 OpenAI、Anthropic 和 Gemini 常用接口；未命中的请求返回 404，不读取请求体、不调用 JEV、不转发上游，并记录路径拦截审计。默认关闭。
- 路径前缀支持逗号分隔、去除空白和补齐前导 `/`；默认 `/v1/,/v1beta/`，留空回退到默认值。
- 可选将未知路径请求计入滥用次数，达到阈值后临时封禁来源 IP；默认关闭，不写入永久规则。IP 白名单免除封禁计数，仍受路径门禁限制。
- 审计列表与详情支持一键封禁来源 IP，支持按当前筛选条件导出 CSV；增加请求唯一标识，并通过 `X-JEV-Request-Id` 响应头关联请求与审计记录。
- 统计增加送检与上游耗时分解、后端聚合峰值 PPS、上一周期环比；密钥池显示各密钥的调用成功率。
- 有害内容触发自动封禁时，可选同步写入永久封禁规则，重启后继续生效。

### 改进与修复

- 控制台适配手机和平板：侧栏改为可收起抽屉，压缩顶栏并调整页面边距，支持遮罩、菜单选择和 Esc 关闭。
- 修复运行概览轮询刷新时的布局跳动，以及审计详情被压缩、无法滚动查看完整字段和送检摘要的问题。
- 使用统一确认弹框处理封禁和删除操作，支持键盘导航、取消操作与焦点恢复。
- 仪表盘、审计页和设置页接入新增统计数据，移除缺少数据来源的占位控件。
- 补充路径匹配、配置规范化、路径拦截、审计留痕和滥用封禁的自动化测试，包括 Anthropic 接口识别。

### 部署与维护

- nginx 示例增加扫描特征拦截（直接断连）、单 IP 限速和隐藏版本号；覆盖客户端传入的 `X-Forwarded-For`，配合仅允许经可信代理访问的部署方式，防止伪造来源 IP。
- Docker Compose 和中文快速开始示例将代理端口发布到 `127.0.0.1`，由 nginx 接收公网流量；补充公网加固、路径白名单配置和排障说明。
- Docker 快速开始改用 `docker run`；Compose 将数据库改为挂载整个 `./data/` 目录，增加只读 `./geoip/` 挂载，并补充目录权限、跨项目网络、旧卷迁移及完整数据库备份说明。
- 本地测试启动脚本支持自动加载测试 GeoIP 数据库及 `-NoGeoip` 开关；调整 GeoIP 环境变量示例，避免容器路径影响本地运行。
- 增加在线演示说明，移除独立的 `ci.yml` 工作流，保留发布工作流；版本号及安装示例更新为 `1.0.1`。

## v1.0.0

首个正式版本，对应 [`v1.0.0` 标签](https://github.com/dark-hxx/jev-safety-gateway/releases/tag/v1.0.0)（2026-09-25）。

### 网关与内容安全

- 提供基于 TypeSafe / JEV 的内容安全反向代理，兼容 OpenAI、Anthropic、Gemini 请求格式，支持聊天、Responses、图像、音频、视频、重排等接口的文本提取及未知路径的通用回退。
- 仅提取最新用户输入或工具返回内容；送检前剥离客户端注入上下文，可选解码 base64 内容，避免历史对话和客户端上下文稀释判定信号。
- 安全请求保持请求体和流式 SSE 响应透明转发；大请求默认透传，也可配置超限拒绝；可选响应内容检查。
- 支持安全阈值、判定指令、拦截提示、故障放行策略，以及多 JEV 密钥轮询、失败切换和相同内容判定缓存。
- 按来源 IP 统计有害请求并临时封禁；支持持久化 IP 黑白名单、CIDR、临时或永久手动规则。
- 审计日志与配置使用 SQLite 持久化；送检摘要默认不记录，支持按需开启摘要与逐请求调试日志。

### 管理控制台

- 内置 Vue 3 控制台，提供运行概览、网关安全配置、转发审计、IP 风险分析与规则管理，支持管理员口令登录。
- 审计支持判定状态、模型、来源 IP、路径、关键词和时间筛选及服务端分页；运行概览展示流量趋势、判定构成、风险分布与延迟分位。
- 支持可选的离线 GeoIP 国家与 ASN 解析、来源威胁地图及网关部署坐标。
- 提供深色、浅色、跟随系统主题与中英文切换；前端资源随 Go 程序内嵌，运行时无公网静态资源依赖。

### 构建与部署

- 提供 Docker、Linux systemd 和 Windows 原生服务部署方式，包含安装、升级、备份及本地测试打包脚本。
- 统一构建版本、提交号和时间信息，提供登录页版本展示及版本查询接口；支持文件日志轮转与服务优雅停止。
- 提供多平台发布包与容器镜像构建流程，并修复发布任务误下载 Docker 构建记录产物导致的失败。
