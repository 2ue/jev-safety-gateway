/**
 * 管理接口客户端。只调用 internal/admin 已存在的路由：
 *   POST /api/login  POST /api/setup  GET /api/setup-status  POST /api/logout
 *   GET  /api/version   （免鉴权：登录页在登录前就要读构建信息与监听地址）
 *   GET  /api/state  GET/PUT /api/settings（PUT 为部分合并）
 *   GET /api/review-providers
 *   GET/POST /api/review-channels  PUT/DELETE /api/review-channels/{id}
 *   POST /api/review-channels/{id}/test
 *   GET/POST /api/local-rules  PUT/DELETE /api/local-rules/{id}
 *   POST /api/local-rules/preview  GET /api/local-rules/templates
 *   POST /api/local-rules/import  GET /api/local-rules/export
 *   POST /api/local-rules/batch-create|batch-update|batch-delete
 *   GET  /api/logs  GET /api/logs/facets  GET /api/logs/models
 *   POST /api/logs/export-token  GET /api/logs/export
 *   GET  /api/stats?hours=  GET /api/stats/latency?hours=  GET /api/stats/ip
 *   GET/POST /api/ip-rules  DELETE /api/ip-rules/{id}
 */
import { t } from './i18n'
import type {
  ChannelTestResult,
  IPRule,
  IPRuleInput,
  IPRulesResponse,
  IpStatsResponse,
  LatencyStats,
  LocalRule,
  LocalRulePreviewResponse,
  LocalRuleTemplate,
  LogEntry,
  LogFacets,
  LogModelsResponse,
  LogsResponse,
  ModelCount,
  ReviewChannel,
  Settings,
  SetupStatus,
  StatBucket,
  StateResponse,
  Stats,
  StatsResponse,
  VersionInfo,
} from './types'

const TOKEN_KEY = 'safety_admin_token'

let token = localStorage.getItem(TOKEN_KEY) || ''

export function hasToken(): boolean {
  return token !== ''
}

/** 鉴权相关路径不触发自动登出：这些路径上的 401 表示「口令错误 / 未登录」。 */
const AUTH_PATHS = ['/api/login', '/api/setup', '/api/setup-status', '/api/logout']

/** 会话失效时由 App 注册的回调，避免 api 层直接依赖视图层。 */
let onUnauthorized: (() => void) | null = null
export function setUnauthorizedHandler(fn: () => void): void {
  onUnauthorized = fn
}

async function request<T>(path: string, opts: RequestInit = {}): Promise<T> {
  const headers = new Headers(opts.headers)
  headers.set('Content-Type', 'application/json')
  if (token) headers.set('Authorization', 'Bearer ' + token)

  const res = await fetch(path, { ...opts, headers })
  const text = await res.text()
  let data: unknown = {}
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = {}
    }
  }
  const message = (data as { error?: string }).error

  if (res.status === 401 && !AUTH_PATHS.includes(path)) {
    clearToken()
    onUnauthorized?.()
    throw new Error(message || t('api.unauthorized'))
  }
  if (!res.ok) throw new Error(message || 'HTTP ' + res.status)
  return data as T
}

export function clearToken(): void {
  token = ''
  localStorage.removeItem(TOKEN_KEY)
}

function setToken(t: string): void {
  token = t
  localStorage.setItem(TOKEN_KEY, t)
}

// --- 认证 ---

export function setupStatus(): Promise<SetupStatus> {
  return request<SetupStatus>('/api/setup-status')
}

export async function setup(password: string, setupToken?: string): Promise<void> {
  const body: Record<string, string> = { password }
  if (setupToken) body.setup_token = setupToken
  const r = await request<{ token: string }>('/api/setup', {
    method: 'POST',
    body: JSON.stringify(body),
  })
  setToken(r.token)
}

export async function login(password: string): Promise<void> {
  const r = await request<{ token: string }>('/api/login', {
    method: 'POST',
    body: JSON.stringify({ password }),
  })
  setToken(r.token)
}

/** 登出：先撤销服务端会话，再清本地 token；失败不阻塞登出。 */
export async function logout(): Promise<void> {
  const t = token
  clearToken()
  if (!t) return
  try {
    await fetch('/api/logout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + t },
    })
  } catch {
    /* 网络失败不阻塞登出 */
  }
}

// --- 系统信息 ---

export function getVersion(): Promise<VersionInfo> {
  return request<VersionInfo>('/api/version')
}

// --- 状态 / 配置 ---

/** `GET /api/state`：归一化可能为 null 的数组字段。 */
export async function getState(): Promise<StateResponse> {
  const r = await request<StateResponse>('/api/state')
  return {
    ...r,
    channels: r.channels ?? [],
    review_health: r.review_health ?? [],
    local_rules_count: r.local_rules_count ?? 0,
  }
}

export function getSettings(): Promise<Settings> {
  return request<Settings>('/api/settings')
}

/** `PUT /api/settings` 为部分合并：只提交需要修改的字段。 */
export function saveSettings(patch: Partial<Settings>): Promise<Settings> {
  return request<Settings>('/api/settings', { method: 'PUT', body: JSON.stringify(patch) })
}

// --- 审核渠道 ---

export async function listReviewProviders(): Promise<string[]> {
  const r = await request<{ items: string[] | null }>('/api/review-providers')
  return r.items ?? []
}

export async function listReviewChannels(): Promise<ReviewChannel[]> {
  const r = await request<{ items: ReviewChannel[] | null }>('/api/review-channels')
  return r.items ?? []
}

export function createReviewChannel(ch: ReviewChannel): Promise<ReviewChannel> {
  return request<ReviewChannel>('/api/review-channels', { method: 'POST', body: JSON.stringify(ch) })
}

export function updateReviewChannel(id: string, ch: ReviewChannel): Promise<ReviewChannel> {
  return request<ReviewChannel>(`/api/review-channels/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(ch),
  })
}

export function deleteReviewChannel(id: string): Promise<{ ok: boolean }> {
  return request<{ ok: boolean }>(`/api/review-channels/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

export function testReviewChannel(id: string): Promise<ChannelTestResult> {
  return request<ChannelTestResult>(`/api/review-channels/${encodeURIComponent(id)}/test`, { method: 'POST' })
}

// --- 本地规则 ---

export async function listLocalRules(): Promise<LocalRule[]> {
  const r = await request<{ items: LocalRule[] | null }>('/api/local-rules')
  return r.items ?? []
}

export function createLocalRule(rule: LocalRule): Promise<LocalRule> {
  return request<LocalRule>('/api/local-rules', { method: 'POST', body: JSON.stringify(rule) })
}

export function updateLocalRule(id: string, rule: LocalRule): Promise<LocalRule> {
  return request<LocalRule>(`/api/local-rules/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(rule),
  })
}

export function deleteLocalRule(id: string): Promise<{ ok: boolean }> {
  return request<{ ok: boolean }>(`/api/local-rules/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

export interface LocalRulePreviewInput {
  text?: string
  body?: string
  path?: string
  scopes?: string[]
}

export function previewLocalRules(input: LocalRulePreviewInput): Promise<LocalRulePreviewResponse> {
  return request<LocalRulePreviewResponse>('/api/local-rules/preview', {
    method: 'POST',
    body: JSON.stringify(input),
  })
}

export async function listLocalRuleTemplates(): Promise<LocalRuleTemplate[]> {
  const r = await request<{ items: LocalRuleTemplate[] | null }>('/api/local-rules/templates')
  return r.items ?? []
}

export async function importLocalRules(rules: LocalRule[]): Promise<LocalRule[]> {
  const r = await request<{ items: LocalRule[] | null }>('/api/local-rules/import', {
    method: 'POST',
    body: JSON.stringify(rules),
  })
  return r.items ?? []
}

export async function exportLocalRules(): Promise<LocalRule[]> {
  const r = await request<{ items: LocalRule[] | null }>('/api/local-rules/export')
  return r.items ?? []
}

export async function batchCreateLocalRules(rules: LocalRule[]): Promise<LocalRule[]> {
  const r = await request<{ items: LocalRule[] | null }>('/api/local-rules/batch-create', {
    method: 'POST',
    body: JSON.stringify({ rules }),
  })
  return r.items ?? []
}

export type LocalRulePatch = Partial<Omit<LocalRule, 'id' | 'created_at' | 'updated_at'>>

export async function batchUpdateLocalRules(ids: string[], patch: LocalRulePatch): Promise<LocalRule[]> {
  const r = await request<{ items: LocalRule[] | null }>('/api/local-rules/batch-update', {
    method: 'POST',
    body: JSON.stringify({ ids, patch }),
  })
  return r.items ?? []
}

export function batchDeleteLocalRules(ids: string[]): Promise<{ deleted: number; missing: string[] }> {
  return request<{ deleted: number; missing: string[] }>('/api/local-rules/batch-delete', {
    method: 'POST',
    body: JSON.stringify({ ids }),
  })
}

// --- 统计 / 日志 ---

export function getStats(hours: number): Promise<StatsResponse> {
  return request<StatsResponse>(`/api/stats?hours=${encodeURIComponent(String(hours))}`)
}

export function getLatency(hours: number): Promise<LatencyStats> {
  return request<LatencyStats>(`/api/stats/latency?hours=${encodeURIComponent(String(hours))}`)
}

export async function getIpStats(hours: number, limit: number): Promise<IpStatsResponse> {
  const p = new URLSearchParams()
  p.set('hours', String(hours))
  p.set('limit', String(limit))
  const r = await request<IpStatsResponse>('/api/stats/ip?' + p.toString())
  return { ...r, items: r.items ?? [], bans: r.bans ?? [] }
}

export async function listIpRules(): Promise<IPRule[]> {
  const r = await request<IPRulesResponse>('/api/ip-rules')
  return r.items ?? []
}

export function addIpRule(input: IPRuleInput): Promise<IPRule> {
  return request<IPRule>('/api/ip-rules', { method: 'POST', body: JSON.stringify(input) })
}

export function deleteIpRule(id: number): Promise<{ ok: boolean }> {
  return request<{ ok: boolean }>(`/api/ip-rules/${id}`, { method: 'DELETE' })
}

/** `/api/logs` 的筛选条件，语义与 internal/config.LogFilter 一致（条件之间为「与」）。 */
export interface LogFilter {
  limit: number
  offset: number
  decision?: string
  source?: string
  channel_id?: string
  rule_id?: string
  risk_level?: string
  category?: string
  model?: string
  path?: string
  ip?: string
  q?: string
  since?: number
}

function appendLogFilter(p: URLSearchParams, f: LogFilter): void {
  if (f.decision) p.set('decision', f.decision)
  if (f.source) p.set('source', f.source)
  if (f.channel_id) p.set('channel_id', f.channel_id)
  if (f.rule_id) p.set('rule_id', f.rule_id)
  if (f.risk_level) p.set('risk_level', f.risk_level)
  if (f.category) p.set('category', f.category)
  if (f.model) p.set('model', f.model)
  if (f.path) p.set('path', f.path)
  if (f.ip) p.set('ip', f.ip)
  if (f.q) p.set('q', f.q)
  if (f.since && f.since > 0) p.set('since', String(f.since))
}

export function queryLogs(f: LogFilter): Promise<LogsResponse> {
  const p = new URLSearchParams()
  p.set('limit', String(f.limit))
  p.set('offset', String(f.offset))
  appendLogFilter(p, f)
  return request<LogsResponse>('/api/logs?' + p.toString())
}

export function queryLogFacets(since: number): Promise<LogFacets> {
  const p = new URLSearchParams()
  if (since > 0) p.set('since', String(since))
  return request<LogFacets>('/api/logs/facets?' + p.toString())
}

/** 一次性导出 token（60s 有效，单次使用）。 */
export async function createLogsExportToken(): Promise<string> {
  const r = await request<{ token: string }>('/api/logs/export-token', { method: 'POST' })
  return r.token
}

/** 拼出带一次性 token 的 CSV 导出 URL。 */
export function logsExportURL(f: LogFilter, exportToken: string): string {
  const p = new URLSearchParams()
  appendLogFilter(p, f)
  p.set('token', exportToken)
  return '/api/logs/export?' + p.toString()
}

/** 先换取一次性 token，再返回可直接交给 `<a download>` 的导出 URL。 */
export async function exportLogsURL(f: LogFilter): Promise<string> {
  const exportToken = await createLogsExportToken()
  return logsExportURL(f, exportToken)
}

export function queryLogModels(since: number): Promise<LogModelsResponse> {
  const p = new URLSearchParams()
  if (since > 0) p.set('since', String(since))
  return request<LogModelsResponse>('/api/logs/models?' + p.toString())
}

export type {
  ChannelTestResult,
  IPRule,
  IPRuleInput,
  IPRulesResponse,
  IpStatsResponse,
  LatencyStats,
  LocalRule,
  LocalRulePreviewResponse,
  LocalRuleTemplate,
  LogEntry,
  LogFacets,
  LogModelsResponse,
  LogsResponse,
  ModelCount,
  ReviewChannel,
  Settings,
  StatBucket,
  Stats,
  StatsResponse,
  StateResponse,
  VersionInfo,
}
