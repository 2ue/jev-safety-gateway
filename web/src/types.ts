/**
 * 后端数据模型的前端镜像。字段与 internal/config/models.go 一一对应，
 * 这里只做类型声明，不新增任何后端不存在的字段。
 */

export type RiskLevel = 'none' | 'suspicious' | 'risky' | 'unavailable'
export type Decision = 'allow' | 'block' | 'skip' | 'error'
export type Scope = 'latest_turn' | 'current_user' | 'system' | 'user_history' | 'tool_results'
/** 审核渠道 provider 由后端注册表提供，前端不限制枚举，便于扩展新渠道。 */
export type Provider = string
export type ImageReviewMode = 'exclude' | 'mixed' | 'separate'
export type ImageFailPolicy = 'inherit' | 'allow' | 'error'
export type SuspiciousAction = 'allow' | 'block'
export type Severity = 'low' | 'medium' | 'high' | 'critical'
export type MatchType = 'keywords' | 'regex'

/** 与 internal/config/models.go 的 `Settings` 对应。 */
export interface Settings {
  enabled: boolean
  upstream_base_url: string
  llm_review_enabled: boolean
  local_rules_enabled: boolean
  moderation_api_enabled: boolean
  moderation_api_addr: string
  moderation_api_keys_masked?: string[]
  moderation_api_key_configured?: boolean
  new_moderation_api_keys?: string[]
  remove_moderation_api_keys?: number[]
  clear_moderation_api_keys?: boolean
  review_scopes: string[]
  image_review_mode: ImageReviewMode
  image_fail_policy: ImageFailPolicy
  suspicious_action: SuspiciousAction
  fail_open: boolean
  expose_review_details: boolean
  check_response: boolean
  reject_oversize_body: boolean
  expand_base64: boolean
  max_state_chars: number
  review_context_messages: number
  review_max_concurrency: number
  review_queue_timeout_ms: number
  inspect_max_concurrency: number
  inspect_max_bytes: number
  multipart_max_field_kb: number
  extract_max_chars: number
  inspect_max_body_bytes: number
  response_max_body_bytes: number
  local_rules_max_scan_chars: number
  local_rule_max_bytes: number
  local_rule_max_regex_instructions: number
  local_rules_max_hits: number
  local_rules_max_context_chars: number
  local_rules_max_events: number
  local_rules_batch_max: number
  review_channel_max_api_keys: number
  image_max_count: number
  image_max_bytes: number
  image_max_total_bytes: number
  audit_queue_size: number
  audit_batch_size: number
  audit_flush_interval_ms: number
  trusted_proxies: string
  log_retention_days: number
  record_snippet: boolean
  dedup_enabled: boolean
  dedup_window_sec: number
  dedup_max_entries: number
  review_cooldown_sec: number
  review_cooldown_rate_limit_sec: number
  review_cooldown_auth_sec: number
  review_retry_after_max_sec: number
  abuse_enabled: boolean
  abuse_window_sec: number
  abuse_max_harmful: number
  abuse_ban_sec: number
  abuse_ban_permanent: boolean
  abuse_max_tracker_entries: number
  abuse_max_strikes_per_ip: number
  path_allowlist_enabled: boolean
  path_allowlist_prefixes: string
  abuse_count_unknown_path: boolean
  block_message: string
}

/** 渠道运行时健康状态（内存态，重启清零）。 */
export interface KeyHealth {
  masked: string
  available: boolean
  cooldown_until?: string
  succeeded: number
  errors: number
  last_error_code?: string
}

export interface ChannelHealth {
  channel_id: string
  available: boolean
  saturated?: boolean
  half_open?: boolean
  active: number
  succeeded: number
  errors: number
  cooldown_until?: string
  last_latency_ms: number
  last_error_code: string
  keys?: KeyHealth[]
}

/** 与 internal/config/models.go 的 `ReviewChannel` 对应。 */
export interface ReviewChannel {
  id: string
  name: string
  provider: Provider
  enabled: boolean
  priority: number
  weight: number
  max_concurrency: number
  timeout_ms: number
  base_url: string
  model: string
  /** 仅提交时使用：新增的 API Key 列表，会追加到已有 Key 后。 */
  new_api_keys?: string[]
  /** 仅提交时使用：要移除的已有 Key 下标（对应 api_keys_masked 的位置）。 */
  remove_api_keys?: number[]
  clear_api_keys?: boolean
  /** 列表返回的掩码列表，顺序与已有 Key 一致。 */
  api_keys_masked?: string[]
  /** 仅提交时使用；列表返回为空。 */
  access_key_id?: string
  /** 仅提交时使用；列表返回为空。 */
  access_key_secret?: string
  region: string
  instruction: string
  block_threshold: number
  suspicious_threshold: number
  block_if_below: boolean
  category_thresholds?: Record<string, number>
  qwen_actions?: Record<string, 'none' | 'suspicious' | 'risky'>
  scopes?: string[]
  supports_images: boolean
  max_input_chars: number
  input_overflow_policy: 'clamp' | 'reject'
  cooldown_sec: number | null
  context_messages: number | null
  rate_limit_rps: number
  rate_limit_burst: number
  api_key_configured?: boolean
  api_key_masked?: string
  access_key_id_masked?: string
  access_key_secret_configured?: boolean
  clear_aliyun_access_key?: boolean
  created_at?: string
  updated_at?: string
  /** 列表/详情接口附带；`/api/state` 的 `review_health` 也提供同一份数据。 */
  health?: ChannelHealth
}

/** 渠道探测结果（POST /api/review-channels/{id}/test）。 */
export interface ChannelTestResult {
  ok: boolean
  status: number
  risk_level: RiskLevel
  latency_ms: number
  error_code: string
  message: string
}

/** 与 internal/config/models.go 的 `LocalRule` 对应。 */
export interface LocalRule {
  id: string
  name: string
  category: string
  severity: Severity
  enabled: boolean
  risk_level: 'suspicious' | 'risky'
  match_type: MatchType
  scopes: string[]
  keyword_groups: string[][]
  patterns: string[]
  exclusions: string[]
  routes: string[]
  ignore_quoted: boolean
  ignore_negated: boolean
  ignore_discussion: boolean
  window_chars: number
  min_chars: number
  min_matches: number
  sort_order: number
  created_at?: string
  updated_at?: string
}

/** 内置规则模板：字段与 LocalRule 一致，可能附带说明。 */
export interface LocalRuleTemplate extends LocalRule {
  description?: string
}

/** 本地规则命中证据（审计 detail 与试测响应共用）。 */
export interface LocalRuleHit {
  rule_id: string
  rule_name: string
  category: string
  risk_level: RiskLevel
  severity?: string
  scope?: string
  matched?: string
  context?: string
}

/** 本地规则试测响应（POST /api/local-rules/preview）。 */
export interface LocalRulePreviewResponse {
  hits: LocalRuleHit[] | null
  blocked: boolean
  decision?: Decision
  risk_level: RiskLevel
  truncated: boolean
  note: string
}

/** 渠道尝试记录（审计 detail.attempts）。 */
export interface ChannelAttempt {
  channel_id: string
  channel_name?: string
  provider?: string
  model?: string
  status: string
  error_code?: string
  http_status?: number
  latency_ms?: number
  input_clamped?: boolean
}

/** 图片审核摘要（审计 detail.images）。 */
export interface ImageSummary {
  mode: string
  total: number
  reviewed: number
  skipped: number
  risk_level: RiskLevel
  text_risk?: RiskLevel
  image_risk?: RiskLevel
  providers?: string[]
  skipped_reason?: string
}

/** 送检作用域字符数（审计 detail.scopes）。 */
export interface ScopeDetail {
  scope: string
  chars: number
}

/** 审计 `detail` 列的 JSON 结构。 */
export interface LogDetail {
  local_hits?: LocalRuleHit[]
  attempts?: ChannelAttempt[]
  images?: ImageSummary
  scopes?: ScopeDetail[]
  cached?: boolean
  unavailable?: boolean
  error_code?: string
  truncated?: boolean
}

/** 与 internal/config/models.go 的 `LogEntry` 对应。 */
export interface LogEntry {
  id: number
  ts: string
  method: string
  path: string
  kind: string
  decision: Decision
  source: string
  channel_id?: string
  channel_name?: string
  rule_id?: string
  rule_name?: string
  risk_level: string
  categories?: string
  score?: number
  model: string
  latency_ms: number
  ip: string
  reason: string
  snippet: string
  detail?: string
  trace_id: string
  inspect_ms?: number
  upstream_ms?: number
}

/** 与 internal/config/models.go 的 `Stats` 对应。 */
export interface Stats {
  total: number
  allowed: number
  blocked: number
  skipped: number
  errors: number
  risk_none: number
  risk_suspicious: number
  risk_risky: number
  risk_unavailable: number
  local_blocked: number
  model_blocked: number
}

/** 与 internal/config/models.go 的 `StatBucket` 对应。 */
export interface StatBucket {
  ts: number
  total: number
  allowed: number
  blocked: number
  risk_none: number
  risk_suspicious: number
  risk_risky: number
  risk_unavailable: number
}

/** 来源分布条目。 */
export interface SourceCount {
  source: string
  count: number
}

/** 渠道使用情况。 */
export interface ChannelUsage {
  channel_id: string
  channel_name: string
  provider: string
  total: number
  blocked: number
  errors: number
  avg_latency_ms: number
}

/** 本地规则命中排行条目。 */
export interface RuleUsage {
  rule_id: string
  rule_name: string
  category: string
  hits: number
  blocked: number
}

/** `GET /api/stats` 的响应。 */
export interface StatsResponse extends Stats {
  bucket_seconds: number
  series: StatBucket[]
  score_buckets: number[]
  unscored: number
  peak_pps: number
  previous: Stats
  sources: SourceCount[]
  channels: ChannelUsage[]
  rules: RuleUsage[]
}

/** `GET /api/state` 的响应。 */
export interface StateResponse {
  settings: Settings
  channels: ReviewChannel[]
  local_rules_count: number
  stats24h: Stats
  review_health: ChannelHealth[]
  audit?: { dropped: number; queue_len: number; queue_cap: number }
}

/** `GET /api/logs` 的响应。 */
export interface LogsResponse {
  items: LogEntry[] | null
  total: number
}

/** 审计筛选下拉的可选值（GET /api/logs/facets）。 */
export interface LogFacets {
  sources: string[]
  channels: string[]
  rules: string[]
  risk_levels: string[]
  categories: string[]
}

/** 与 internal/config/models.go 的 `ModelCount` 对应。 */
export interface ModelCount {
  value: string
  count: number
}

/** `GET /api/logs/models` 的响应。 */
export interface LogModelsResponse {
  items: ModelCount[] | null
}

/** `GET /api/setup-status` 的响应。 */
export interface SetupStatus {
  needs_setup: boolean
  setup_token_required?: boolean
}

/** `GET /api/version` 的响应。 */
export interface VersionInfo {
  version: string
  commit: string
  built_at: string
  go: string
  proxy_addr: string
  admin_addr: string
  moderation_addr?: string
  moderation_error?: string
}

/** 与 internal/config/models.go 的 `LatencyStats` 对应。 */
export interface LatencyStats {
  count: number
  sampled: boolean
  p50: number
  p90: number
  p95: number
  p99: number
  avg: number
  min: number
  max: number
}

/** 与 internal/config/models.go 的 `IPStat` 对应。 */
export interface IPStat {
  ip: string
  total: number
  allowed: number
  blocked: number
  skipped: number
  errors: number
  risk_suspicious: number
  risk_risky: number
  risk_unavailable: number
  local_blocked: number
  model_blocked: number
  scored: number
  avg_score?: number
  min_score?: number
  first_seen: number
  last_seen: number
  last_reason: string
  danger: number
  level: string
  country?: string
  country_name?: string
  asn?: number
  asn_org?: string
}

/** 与 internal/config/models.go 的 `GeoBucket` 对应。 */
export interface GeoBucket {
  country: string
  name: string
  total: number
  blocked: number
}

/** 与 internal/config/models.go 的 `ASNBucket` 对应。 */
export interface ASNBucket {
  asn: number
  org: string
  total: number
  blocked: number
}

/** 与 internal/config/models.go 的 `IPStatsSummary` 对应。 */
export interface IPStatsSummary {
  distinct_ips: number
  blocked_ips: number
  crit: number
  high: number
  total_blocked: number
  total_events: number
}

/** 一条来自 abuse tracker 的实时临时封禁。 */
export interface BanEntry {
  ip: string
  until: number
  remain_sec: number
}

/** `GET /api/stats/ip?hours=&limit=` 的响应。 */
export interface IpStatsResponse extends IPStatsSummary {
  hours: number
  items: IPStat[] | null
  bans: BanEntry[]
  ban_count: number
  geo_enabled?: boolean
  asn_enabled?: boolean
  gateway?: { lat: number; lon: number }
  geo?: GeoBucket[]
  asn?: ASNBucket[]
}

/** 持久化 IP 规则。 */
export interface IPRule {
  id: number
  pattern: string
  is_cidr: boolean
  kind: 'block' | 'allow'
  expires_at?: string
  reason: string
  created_at: string
}

/** 新增规则的请求体。 */
export interface IPRuleInput {
  pattern: string
  kind: 'block' | 'allow'
  reason: string
  permanent: boolean
  duration_sec: number
}

/** GET /api/ip-rules 的响应。 */
export interface IPRulesResponse {
  items: IPRule[] | null
}
