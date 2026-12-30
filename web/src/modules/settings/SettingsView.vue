<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import Icon from '../../components/Icon.vue'
import HintTip from '../../components/HintTip.vue'
import ScopePicker from '../../components/ScopePicker.vue'
import SelectMenu from '../../components/SelectMenu.vue'
import * as api from '../../api'
import { confirmDialog } from '../../confirm'
import { useConsole } from '../../console'
import { durationOf, providerBadge, providerLabel, riskStyle, scopeLabel } from '../../format'
import { useI18n } from '../../i18n'
import { useBodyScrollLock } from '../../scrollLock'
import type { MessageKey } from '../../i18n/zh'
import type { ChannelHealth, ChannelTestResult, Provider, ReviewChannel, Settings, VersionInfo } from '../../types'

/**
 * 网关与安全策略配置。
 *
 * 表单字段与后端 `Settings` 一一对应，读写走 `GET/PUT /api/settings`（PUT 为部分合并）；
 * 审核渠道走 `/api/review-channels` 及其子路径，凭据只写不读（列表仅返回掩码与配置状态）。
 */
const { settings, channels, reviewHealth, refresh, applySettings } = useConsole()
const { t } = useI18n()
const maxApiKeys = computed(() => Math.max(1, Number(settings.value.review_channel_max_api_keys) || 20))

function cloneSettings(s: Settings): Settings {
  return {
    ...s,
    review_scopes: [...(s.review_scopes ?? [])],
    moderation_api_keys_masked: [...(s.moderation_api_keys_masked ?? [])],
  }
}

const form = ref<Settings>(cloneSettings(settings.value))
const moderationNewKeysText = ref('')
const moderationKeptKeys = ref<{ index: number; masked: string }[]>([])
const moderationVersion = ref<VersionInfo | null>(null)

function syncModerationKeys(s: Settings): void {
  moderationNewKeysText.value = ''
  moderationKeptKeys.value = (s.moderation_api_keys_masked ?? []).map((masked, index) => ({ index, masked }))
}

watch(
  settings,
  (s) => {
    form.value = cloneSettings(s)
    syncModerationKeys(s)
  },
  { immediate: true },
)

const moderationNewKeys = computed(() =>
  moderationNewKeysText.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
)
const moderationRemovedKeyIndexes = computed(() => {
  const kept = new Set(moderationKeptKeys.value.map((k) => k.index))
  return (settings.value.moderation_api_keys_masked ?? [])
    .map((_, i) => i)
    .filter((i) => !kept.has(i))
})
const moderationKeysDirty = computed(
  () => moderationNewKeys.value.length > 0 || moderationRemovedKeyIndexes.value.length > 0,
)

const dirty = computed(() => JSON.stringify(form.value) !== JSON.stringify(settings.value) || moderationKeysDirty.value)

function removeModerationKeptKey(index: number): void {
  moderationKeptKeys.value = moderationKeptKeys.value.filter((k) => k.index !== index)
}

function clearModerationKeptKeys(): void {
  moderationKeptKeys.value = []
}

async function refreshModerationVersion(): Promise<void> {
  try {
    moderationVersion.value = await api.getVersion()
  } catch {
    /* 状态刷新失败不阻塞设置页 */
  }
}

const saving = ref(false)
const saveError = ref('')
const saveOk = ref('')

// --- 选项 ---

const suspiciousOptions = computed(() => [
  { value: 'allow', label: t('settings.suspiciousAllow') },
  { value: 'block', label: t('settings.suspiciousBlock') },
])

const imageModeOptions = computed(() => [
  { value: 'exclude', label: t('settings.imageMode.exclude') },
  { value: 'mixed', label: t('settings.imageMode.mixed') },
  { value: 'separate', label: t('settings.imageMode.separate') },
])

const imageFailOptions = computed(() => [
  { value: 'inherit', label: t('settings.imageFail.inherit') },
  { value: 'allow', label: t('settings.imageFail.allow') },
  { value: 'error', label: t('settings.imageFail.error') },
])

// --- 校验与保存 ---

const validationError = computed(() => {
  if (!form.value.review_scopes.length) return t('settings.err.scopes')
  const ints = [
    form.value.max_state_chars,
    form.value.review_context_messages,
    form.value.review_max_concurrency,
    form.value.review_queue_timeout_ms,
    form.value.inspect_max_concurrency,
    form.value.inspect_max_bytes,
    form.value.inspect_max_body_bytes,
    form.value.response_max_body_bytes,
    form.value.multipart_max_field_kb,
    form.value.extract_max_chars,
    form.value.local_rules_max_scan_chars,
    form.value.local_rule_max_bytes,
    form.value.local_rule_max_regex_instructions,
    form.value.local_rules_max_hits,
    form.value.local_rules_max_context_chars,
    form.value.local_rules_max_events,
    form.value.local_rules_batch_max,
    form.value.review_channel_max_api_keys,
    form.value.image_max_count,
    form.value.image_max_bytes,
    form.value.image_max_total_bytes,
    form.value.abuse_max_tracker_entries,
    form.value.abuse_max_strikes_per_ip,
    form.value.audit_queue_size,
    form.value.audit_batch_size,
    form.value.audit_flush_interval_ms,
    form.value.log_retention_days,
    form.value.dedup_window_sec,
    form.value.dedup_max_entries,
    form.value.review_cooldown_sec,
    form.value.review_cooldown_rate_limit_sec,
    form.value.review_cooldown_auth_sec,
    form.value.review_retry_after_max_sec,
    form.value.abuse_window_sec,
    form.value.abuse_max_harmful,
    form.value.abuse_ban_sec,
  ]
  if (ints.some((n) => !Number.isFinite(Number(n)) || Number(n) < 0)) return t('settings.err.number')
  if (form.value.max_state_chars < 1 || form.value.max_state_chars > 200000) return t('settings.err.number')
  if (form.value.review_context_messages > 20) return t('settings.err.number')
  if (form.value.review_max_concurrency > 10000 || form.value.inspect_max_concurrency > 10000) return t('settings.err.number')
  if (form.value.review_queue_timeout_ms > 60000) return t('settings.err.number')
  if (form.value.inspect_max_bytes > 1073741824) return t('settings.err.number')
  if (form.value.inspect_max_body_bytes < 1 || form.value.inspect_max_body_bytes > 1073741824) return t('settings.err.number')
  if (form.value.response_max_body_bytes < 1 || form.value.response_max_body_bytes > 1073741824) return t('settings.err.number')
  if (form.value.multipart_max_field_kb < 64 || form.value.multipart_max_field_kb > 8192) return t('settings.err.number')
  if (form.value.extract_max_chars < 1) return t('settings.err.number')
  if (form.value.local_rules_max_scan_chars < 1) return t('settings.err.number')
  if (form.value.local_rule_max_bytes < 1 || form.value.local_rule_max_bytes > 1073741824) return t('settings.err.number')
  if (form.value.local_rule_max_regex_instructions < 1) return t('settings.err.number')
  if (form.value.local_rules_max_hits < 1 || form.value.local_rules_max_context_chars < 1 || form.value.local_rules_max_events < 1 || form.value.local_rules_batch_max < 1) return t('settings.err.number')
  if (form.value.review_channel_max_api_keys < 1 || form.value.review_channel_max_api_keys > 100000) return t('settings.err.number')
  if (form.value.image_max_count < 1 || form.value.image_max_count > 100000) return t('settings.err.number')
  if (form.value.image_max_bytes < 1 || form.value.image_max_bytes > 1073741824 || form.value.image_max_total_bytes < 1 || form.value.image_max_total_bytes > 1073741824) return t('settings.err.number')
  if (form.value.abuse_max_tracker_entries < 1 || form.value.abuse_max_strikes_per_ip < 1) return t('settings.err.number')
  if (form.value.audit_queue_size < 256 || form.value.audit_queue_size > 65536) return t('settings.err.number')
  if (form.value.audit_batch_size < 1 || form.value.audit_batch_size > 1000) return t('settings.err.number')
  if (form.value.audit_flush_interval_ms < 10 || form.value.audit_flush_interval_ms > 5000) return t('settings.err.number')
  if (form.value.log_retention_days > 3650) return t('settings.err.number')
  if (form.value.dedup_enabled && (form.value.dedup_window_sec < 1 || form.value.dedup_window_sec > 86400)) return t('settings.err.number')
  if (form.value.dedup_max_entries < 100 || form.value.dedup_max_entries > 1000000) return t('settings.err.number')
  if (
    form.value.review_cooldown_sec > 86400 ||
    form.value.review_cooldown_rate_limit_sec > 86400 ||
    form.value.review_cooldown_auth_sec > 86400 ||
    form.value.review_retry_after_max_sec > 86400
  )
    return t('settings.err.number')
  if (form.value.abuse_enabled) {
    if (form.value.abuse_window_sec < 1 || form.value.abuse_window_sec > 86400) return t('settings.err.number')
    if (form.value.abuse_max_harmful < 1 || form.value.abuse_max_harmful > 1000) return t('settings.err.number')
    if (form.value.abuse_ban_sec < 1 || form.value.abuse_ban_sec > 2592000) return t('settings.err.number')
  }
  if (!form.value.moderation_api_addr.trim()) return t('settings.err.moderationAddr')
  if (moderationNewKeys.value.some((k) => [...k].length > 512 || /\s/.test(k))) return t('settings.err.apiKeyInvalid')
  return ''
})

async function save(): Promise<void> {
  saveError.value = ''
  saveOk.value = ''
  if (validationError.value) {
    saveError.value = validationError.value
    return
  }
  saving.value = true
  try {
    const payload: Partial<Settings> = {
      ...form.value,
      max_state_chars: Number(form.value.max_state_chars) || 0,
      review_context_messages: Number(form.value.review_context_messages) || 0,
      review_max_concurrency: Number(form.value.review_max_concurrency) || 0,
      review_queue_timeout_ms: Number(form.value.review_queue_timeout_ms) || 0,
      inspect_max_concurrency: Number(form.value.inspect_max_concurrency) || 0,
      inspect_max_bytes: Number(form.value.inspect_max_bytes) || 0,
      inspect_max_body_bytes: Number(form.value.inspect_max_body_bytes) || 0,
      response_max_body_bytes: Number(form.value.response_max_body_bytes) || 0,
      multipart_max_field_kb: Number(form.value.multipart_max_field_kb) || 0,
      extract_max_chars: Number(form.value.extract_max_chars) || 0,
      local_rules_max_scan_chars: Number(form.value.local_rules_max_scan_chars) || 0,
      local_rule_max_bytes: Number(form.value.local_rule_max_bytes) || 0,
      local_rule_max_regex_instructions: Number(form.value.local_rule_max_regex_instructions) || 0,
      local_rules_max_hits: Number(form.value.local_rules_max_hits) || 0,
      local_rules_max_context_chars: Number(form.value.local_rules_max_context_chars) || 0,
      local_rules_max_events: Number(form.value.local_rules_max_events) || 0,
      local_rules_batch_max: Number(form.value.local_rules_batch_max) || 0,
      review_channel_max_api_keys: Number(form.value.review_channel_max_api_keys) || 0,
      image_max_count: Number(form.value.image_max_count) || 0,
      image_max_bytes: Number(form.value.image_max_bytes) || 0,
      image_max_total_bytes: Number(form.value.image_max_total_bytes) || 0,
      abuse_max_tracker_entries: Number(form.value.abuse_max_tracker_entries) || 0,
      abuse_max_strikes_per_ip: Number(form.value.abuse_max_strikes_per_ip) || 0,
      audit_queue_size: Number(form.value.audit_queue_size) || 0,
      audit_batch_size: Number(form.value.audit_batch_size) || 0,
      audit_flush_interval_ms: Number(form.value.audit_flush_interval_ms) || 0,
      log_retention_days: Number(form.value.log_retention_days) || 0,
      dedup_window_sec: Number(form.value.dedup_window_sec) || 0,
      dedup_max_entries: Number(form.value.dedup_max_entries) || 0,
      review_cooldown_sec: Number(form.value.review_cooldown_sec) || 0,
      review_cooldown_rate_limit_sec: Number(form.value.review_cooldown_rate_limit_sec) || 0,
      review_cooldown_auth_sec: Number(form.value.review_cooldown_auth_sec) || 0,
      review_retry_after_max_sec: Number(form.value.review_retry_after_max_sec) || 0,
      abuse_window_sec: Number(form.value.abuse_window_sec) || 0,
      abuse_max_harmful: Number(form.value.abuse_max_harmful) || 0,
      abuse_ban_sec: Number(form.value.abuse_ban_sec) || 0,
    }
    delete payload.moderation_api_keys_masked
    delete payload.moderation_api_key_configured
    delete payload.new_moderation_api_keys
    delete payload.remove_moderation_api_keys
    delete payload.clear_moderation_api_keys
    if (moderationRemovedKeyIndexes.value.length) {
      payload.remove_moderation_api_keys = [...moderationRemovedKeyIndexes.value]
    }
    if (moderationNewKeys.value.length) {
      payload.new_moderation_api_keys = [...moderationNewKeys.value]
    }
    const updated = await api.saveSettings(payload)
    form.value = cloneSettings(updated)
    syncModerationKeys(updated)
    saveOk.value = t('settings.saved')
    await applySettings(updated)
    await refreshModerationVersion()
    window.setTimeout(() => (saveOk.value = ''), 2500)
  } catch (e) {
    saveError.value = e instanceof Error ? e.message : String(e)
  } finally {
    saving.value = false
  }
}

function reset(): void {
  form.value = cloneSettings(settings.value)
  syncModerationKeys(settings.value)
  saveError.value = ''
  saveOk.value = ''
}

const BAN_PRESETS = [
  { labelKey: 'settings.banPreset10m', sec: 600 },
  { labelKey: 'settings.banPreset1h', sec: 3600 },
  { labelKey: 'settings.banPreset24h', sec: 86400 },
] as const

// --- 审核渠道 ---

const channelBusy = ref(false)
const channelError = ref('')
const channelMsg = ref('')
const testingId = ref('')
const testResults = ref<Record<string, ChannelTestResult>>({})

/** 冷却倒计时展示用的墙钟（每 5 秒推进）。 */
const nowMs = ref(Date.now())
let clockTimer: number | undefined

const enabledChannels = computed(() => channels.value.filter((c) => c.enabled).length)

function healthOf(ch: ReviewChannel): ChannelHealth | undefined {
  return ch.health ?? reviewHealth.value.find((h) => h.channel_id === ch.id)
}

function cooldownRemain(h: ChannelHealth | undefined): string {
  if (!h?.cooldown_until) return ''
  const until = new Date(h.cooldown_until).getTime()
  if (Number.isNaN(until) || until <= nowMs.value) return ''
  return durationOf(Math.max(1, Math.ceil((until - nowMs.value) / 1000)))
}

type HealthKind = 'ok' | 'cooldown' | 'busy' | 'half_open' | 'error' | 'disabled'

function healthKind(ch: ReviewChannel): HealthKind {
  if (!ch.enabled) return 'disabled'
  const h = healthOf(ch)
  if (h?.half_open) return 'half_open'
  if (cooldownRemain(h)) return 'cooldown'
  if (h?.saturated) return 'busy'
  if (h && !h.available) return 'error'
  return 'ok'
}

function keysCooling(h: ChannelHealth | undefined): number {
  return (h?.keys ?? []).filter((k) => !k.available).length
}

function healthBadgeClass(kind: HealthKind): string {
  switch (kind) {
    case 'ok':
      return 'bg-secondary-container/30 text-secondary'
    case 'cooldown':
      return 'bg-tertiary-container/40 text-tertiary'
    case 'busy':
      return 'bg-tertiary-container/30 text-tertiary'
    case 'half_open':
      return 'bg-tertiary-container/30 text-tertiary'
    case 'error':
      return 'bg-error-container text-error'
    default:
      return 'bg-surface-bright text-on-surface-variant'
  }
}

function healthDotClass(kind: HealthKind): string {
  switch (kind) {
    case 'ok':
      return 'bg-secondary'
    case 'cooldown':
      return 'bg-tertiary'
    case 'busy':
      return 'bg-tertiary'
    case 'half_open':
      return 'bg-tertiary'
    case 'error':
      return 'bg-error'
    default:
      return 'bg-outline'
  }
}

function healthLabel(ch: ReviewChannel): string {
  const kind = healthKind(ch)
  if (kind === 'disabled') return t('settings.channel.healthDisabled')
  if (kind === 'cooldown') return t('settings.channel.healthCooldown')
  if (kind === 'busy') return t('settings.channel.healthBusy')
  if (kind === 'half_open') return t('settings.channel.healthHalfOpen')
  if (kind === 'error') return t('settings.channel.healthError')
  return t('settings.channel.healthOk')
}

function channelPayload(ch: ReviewChannel, overrides: Partial<ReviewChannel> = {}): ReviewChannel {
  return {
    id: ch.id,
    name: ch.name,
    provider: ch.provider,
    enabled: ch.enabled,
    priority: ch.priority,
    weight: ch.weight,
    max_concurrency: ch.max_concurrency,
    timeout_ms: ch.timeout_ms,
    base_url: ch.base_url,
    model: ch.model,
    new_api_keys: [],
    remove_api_keys: [],
    access_key_id: '',
    access_key_secret: '',
    region: ch.region,
    instruction: ch.instruction,
    block_threshold: ch.block_threshold,
    suspicious_threshold: ch.suspicious_threshold,
    block_if_below: ch.block_if_below,
    category_thresholds: ch.category_thresholds ?? {},
    qwen_actions: ch.qwen_actions ?? {},
    scopes: ch.scopes ?? [],
    supports_images: ch.supports_images,
    max_input_chars: ch.max_input_chars,
    input_overflow_policy: ch.input_overflow_policy,
    cooldown_sec: ch.cooldown_sec ?? null,
    context_messages: ch.context_messages ?? null,
    rate_limit_rps: ch.rate_limit_rps ?? 0,
    rate_limit_burst: ch.rate_limit_burst ?? 0,
    clear_aliyun_access_key: false,
    ...overrides,
  }
}

async function toggleChannel(ch: ReviewChannel, e?: Event): Promise<void> {
  channelError.value = ''
  channelMsg.value = ''
  channelBusy.value = true
  try {
    await api.updateReviewChannel(ch.id, channelPayload(ch, { enabled: !ch.enabled }))
    await refresh()
  } catch (err) {
    channelError.value = err instanceof Error ? err.message : String(err)
    const input = e?.target as HTMLInputElement | undefined
    if (input) input.checked = ch.enabled
  } finally {
    channelBusy.value = false
  }
}

async function testChannel(ch: ReviewChannel): Promise<void> {
  channelError.value = ''
  channelMsg.value = ''
  testingId.value = ch.id
  try {
    const res = await api.testReviewChannel(ch.id)
    testResults.value = { ...testResults.value, [ch.id]: res }
  } catch (e) {
    channelError.value = e instanceof Error ? e.message : String(e)
  } finally {
    testingId.value = ''
  }
}

async function removeChannel(ch: ReviewChannel): Promise<void> {
  channelError.value = ''
  channelMsg.value = ''
  if (
    !(await confirmDialog({
      title: t('settings.channel.deleteTitle'),
      message: t('settings.channel.deleteConfirm', { name: ch.name }),
      confirmText: t('settings.channel.delete'),
      danger: true,
    }))
  )
    return
  channelBusy.value = true
  try {
    await api.deleteReviewChannel(ch.id)
    await refresh()
  } catch (e) {
    channelError.value = e instanceof Error ? e.message : String(e)
  } finally {
    channelBusy.value = false
  }
}

// --- 渠道编辑弹窗 ---

interface ChannelForm {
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
  new_api_keys_text: string
  kept_api_keys: { index: number; masked: string }[]
  access_key_id: string
  access_key_secret: string
  region: string
  instruction: string
  block_threshold: number
  suspicious_threshold: number
  block_if_below: boolean
  category_thresholds_text: string
  qwen_safe: 'none' | 'suspicious' | 'risky'
  qwen_controversial: 'none' | 'suspicious' | 'risky'
  qwen_unsafe: 'none' | 'suspicious' | 'risky'
  scopes: string[]
  supports_images: boolean
  max_input_chars: number
  input_overflow_policy: 'clamp' | 'reject'
  cooldown_inherit: boolean
  cooldown_sec: number
  context_inherit: boolean
  context_messages: number
  rate_limit_rps: number
  rate_limit_burst: number
  clear_aliyun_access_key: boolean
}

const providers = ref<Provider[]>([])
const providerOptions = computed(() => {
  const list = providers.value.length ? providers.value : ['typesafe']
  return list.map((p) => ({ value: p, label: providerLabel(p) }))
})

const overflowOptions = computed(() => [
  { value: 'clamp', label: t('settings.channel.overflowClamp') },
  { value: 'reject', label: t('settings.channel.overflowReject') },
])

const KNOWN_PROVIDERS = new Set(['typesafe', 'openai', 'aliyun', 'qwenguard'])
const qwenRiskOptions = computed(() => [
  { value: 'none', label: t('risk.none') },
  { value: 'suspicious', label: t('risk.suspicious') },
  { value: 'risky', label: t('risk.risky') },
])

const modalOpen = ref(false)
useBodyScrollLock(() => modalOpen.value)
const editingChannel = ref<ReviewChannel | null>(null)
const modalError = ref('')
const modalSaving = ref(false)
const channelForm = ref<ChannelForm>(emptyChannelForm())
const providerDescription = computed(() => {
  const p = channelForm.value.provider
  const key = KNOWN_PROVIDERS.has(p) ? `settings.channel.providerDesc.${p}` : 'settings.channel.providerDesc.generic'
  return t(key as MessageKey)
})
const credentialReset = computed(() => {
  const orig = editingChannel.value
  if (!orig) return false
  return orig.provider !== channelForm.value.provider || orig.base_url !== channelForm.value.base_url.trim()
})
const formSupportsImages = computed(() => {
  const f = channelForm.value
  if (f.provider === 'openai') return f.model.trim().startsWith('omni-moderation')
  if (f.provider === 'aliyun') return f.model.trim() === 'text_img_security_check'
  if (KNOWN_PROVIDERS.has(f.provider)) return false
  return f.supports_images
})

function emptyChannelForm(): ChannelForm {
  return {
    id: '',
    name: '',
    provider: 'typesafe',
    enabled: true,
    priority: 100,
    weight: 1,
    max_concurrency: 0,
    timeout_ms: 5000,
    base_url: 'https://api.typesafe.ai',
    model: 'jev-latest',
    new_api_keys_text: '',
    kept_api_keys: [],
    access_key_id: '',
    access_key_secret: '',
    region: 'cn-beijing',
    instruction: '',
    block_threshold: 0.5,
    suspicious_threshold: 0,
    block_if_below: true,
    category_thresholds_text: '{}',
    qwen_safe: 'none',
    qwen_controversial: 'suspicious',
    qwen_unsafe: 'risky',
    scopes: [],
    supports_images: false,
    max_input_chars: 0,
    input_overflow_policy: 'clamp',
    cooldown_inherit: true,
    cooldown_sec: 0,
    context_inherit: true,
    context_messages: 0,
    rate_limit_rps: 0,
    rate_limit_burst: 0,
    clear_aliyun_access_key: false,
  }
}

function applyProviderDefaults(p: Provider): void {
  const f = channelForm.value
  f.provider = p
  f.new_api_keys_text = ''
  f.kept_api_keys = []
  f.access_key_id = ''
  f.access_key_secret = ''
  f.clear_aliyun_access_key = false
  f.block_if_below = true
  f.block_threshold = 0.5
  f.suspicious_threshold = 0
  f.supports_images = false
  switch (p) {
    case 'typesafe':
      f.base_url = 'https://api.typesafe.ai'
      f.model = 'jev-latest'
      break
    case 'openai':
      f.base_url = 'https://api.openai.com'
      f.model = 'omni-moderation-latest'
      f.block_threshold = 0.65
      f.suspicious_threshold = 0.5
      f.supports_images = true
      break
    case 'aliyun':
      f.region = 'cn-beijing'
      f.base_url = ''
      f.model = 'query_security_check_pro'
      break
    case 'qwenguard':
      f.base_url = 'http://127.0.0.1:8000/v1'
      f.model = 'Qwen/Qwen3Guard-Gen-4B'
      f.qwen_safe = 'none'
      f.qwen_controversial = 'suspicious'
      f.qwen_unsafe = 'risky'
      break
  }
}

function onProviderChange(value: string): void {
  const p = value as Provider
  if (!providerOptions.value.some((o) => o.value === p)) return
  applyProviderDefaults(p)
}

function removeKeptApiKey(index: number): void {
  channelForm.value.kept_api_keys = channelForm.value.kept_api_keys.filter((k) => k.index !== index)
}

function openCreateChannel(): void {
  editingChannel.value = null
  modalError.value = ''
  channelForm.value = emptyChannelForm()
  modalOpen.value = true
}

function openEditChannel(ch: ReviewChannel): void {
  editingChannel.value = ch
  modalError.value = ''
  const qa = ch.qwen_actions ?? {}
  channelForm.value = {
    id: ch.id,
    name: ch.name,
    provider: ch.provider,
    enabled: ch.enabled,
    priority: ch.priority,
    weight: ch.weight,
    max_concurrency: ch.max_concurrency,
    timeout_ms: ch.timeout_ms,
    base_url: ch.base_url,
    model: ch.model,
    new_api_keys_text: '',
    kept_api_keys: (ch.api_keys_masked ?? []).map((masked, index) => ({ index, masked })),
    access_key_id: '',
    access_key_secret: '',
    region: ch.region || 'cn-beijing',
    instruction: ch.instruction,
    block_threshold: ch.block_threshold,
    suspicious_threshold: ch.suspicious_threshold,
    block_if_below: ch.block_if_below,
    category_thresholds_text: JSON.stringify(ch.category_thresholds ?? {}, null, 2),
    qwen_safe: qa.safe || 'none',
    qwen_controversial: qa.controversial || 'suspicious',
    qwen_unsafe: qa.unsafe || 'risky',
    scopes: [...(ch.scopes ?? [])],
    supports_images: ch.supports_images,
    max_input_chars: ch.max_input_chars,
    input_overflow_policy: ch.input_overflow_policy,
    cooldown_inherit: ch.cooldown_sec === null || ch.cooldown_sec === undefined,
    cooldown_sec: ch.cooldown_sec ?? 0,
    context_inherit: ch.context_messages === null || ch.context_messages === undefined,
    context_messages: ch.context_messages ?? 0,
    rate_limit_rps: ch.rate_limit_rps ?? 0,
    rate_limit_burst: ch.rate_limit_burst ?? 0,
    clear_aliyun_access_key: false,
  }
  modalOpen.value = true
}

function closeChannelModal(): void {
  if (modalSaving.value) return
  modalOpen.value = false
}

function parseCategoryThresholds(text: string): Record<string, number> | null {
  const raw = text.trim()
  if (!raw) return {}
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return null
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null
  const out: Record<string, number> = {}
  for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
    if (!k.trim() || [...k].length > 96) return null
    if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > 1) return null
    out[k] = v
  }
  return out
}

function validateChannelForm(): string {
  const f = channelForm.value
  if (!editingChannel.value && !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(f.id.trim())) {
    return t('settings.err.channelId')
  }
  if (!f.name.trim() || [...f.name.trim()].length > 80) return t('settings.err.channelName')
  if (!Number.isFinite(f.priority) || f.priority < 1 || f.priority > 1000) return t('settings.err.channelNumber')
  if (!Number.isFinite(f.weight) || f.weight < 1 || f.weight > 1000) return t('settings.err.channelNumber')
  if (!Number.isFinite(f.max_concurrency) || f.max_concurrency < 0 || f.max_concurrency > 1000) return t('settings.err.channelNumber')
  if (!Number.isFinite(f.timeout_ms) || f.timeout_ms < 100 || f.timeout_ms > 30000) return t('settings.err.channelNumber')
  if (!Number.isFinite(f.block_threshold) || f.block_threshold < 0 || f.block_threshold > 1) return t('settings.err.threshold')
  if (!Number.isFinite(f.suspicious_threshold) || f.suspicious_threshold < 0 || f.suspicious_threshold > 1) return t('settings.err.threshold')
  if (!Number.isFinite(f.max_input_chars) || f.max_input_chars < 0 || f.max_input_chars > 200000) return t('settings.err.channelNumber')
  if (!f.cooldown_inherit && (!Number.isFinite(f.cooldown_sec) || f.cooldown_sec < 0 || f.cooldown_sec > 86400)) return t('settings.err.channelNumber')
  if (!f.context_inherit && (!Number.isFinite(f.context_messages) || f.context_messages < 0 || f.context_messages > 20)) return t('settings.err.channelNumber')
  if (!Number.isFinite(f.rate_limit_rps) || f.rate_limit_rps < 0 || f.rate_limit_rps > 10000) return t('settings.err.channelNumber')
  if (!Number.isFinite(f.rate_limit_burst) || f.rate_limit_burst < 0 || f.rate_limit_burst > 100000) return t('settings.err.channelNumber')
  if (f.rate_limit_rps === 0 && f.rate_limit_burst > 0) return t('settings.err.rateBurstRequiresRps')
  const newKeys = f.new_api_keys_text.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
  if (newKeys.length > maxApiKeys.value || f.kept_api_keys.length + newKeys.length > maxApiKeys.value) return t('settings.err.apiKeyCount', { n: maxApiKeys.value })
  if (newKeys.some((k) => k.length > 512 || /\s/.test(k))) return t('settings.err.apiKeyInvalid')
  if (!f.model.trim()) return t('settings.err.channelRequired')
  if (f.provider !== 'aliyun' && !f.base_url.trim()) return t('settings.err.channelRequired')
  if (f.provider === 'openai' && parseCategoryThresholds(f.category_thresholds_text) === null) {
    return t('settings.err.categoryThresholds')
  }
  if (f.provider === 'aliyun') {
    if (!f.region.trim() && !f.base_url.trim()) return t('settings.err.channelRequired')
    const credRe = /^[A-Za-z0-9]{1,128}$/
    const needsCreds = !editingChannel.value || credentialReset.value || f.clear_aliyun_access_key
    if (needsCreds && (!f.access_key_id.trim() || !f.access_key_secret.trim())) {
      return t('settings.err.channelRequired')
    }
    if (f.access_key_id.trim() && !credRe.test(f.access_key_id.trim())) return t('settings.err.channelRequired')
    if (f.access_key_secret.trim() && !credRe.test(f.access_key_secret.trim())) return t('settings.err.channelRequired')
  }
  return ''
}

async function saveChannel(): Promise<void> {
  modalError.value = ''
  const err = validateChannelForm()
  if (err) {
    modalError.value = err
    return
  }
  const f = channelForm.value
  const categoryThresholds = f.provider === 'openai' ? parseCategoryThresholds(f.category_thresholds_text) ?? {} : {}
  const qwenActions: Record<string, 'none' | 'suspicious' | 'risky'> =
    f.provider === 'qwenguard'
      ? { safe: f.qwen_safe, controversial: f.qwen_controversial, unsafe: f.qwen_unsafe }
      : {}
  const newKeys = f.new_api_keys_text.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
  const keptIndexes = new Set(f.kept_api_keys.map((k) => k.index))
  const removeKeyIndexes = (editingChannel.value?.api_keys_masked ?? [])
    .map((_, i) => i)
    .filter((i) => !keptIndexes.has(i))
  const payload: ReviewChannel = {
    id: f.id.trim(),
    name: f.name.trim(),
    provider: f.provider,
    enabled: f.enabled,
    priority: Number(f.priority),
    weight: Number(f.weight),
    max_concurrency: Number(f.max_concurrency),
    timeout_ms: Number(f.timeout_ms),
    base_url: f.base_url.trim(),
    model: f.model.trim(),
    new_api_keys: f.provider === 'aliyun' ? [] : newKeys,
    remove_api_keys: f.provider === 'aliyun' ? [] : removeKeyIndexes,
    access_key_id: f.provider === 'aliyun' ? f.access_key_id.trim() : '',
    access_key_secret: f.provider === 'aliyun' ? f.access_key_secret.trim() : '',
    region: f.provider === 'aliyun' ? f.region.trim() : '',
    instruction: f.provider === 'typesafe' ? f.instruction : '',
    block_threshold: Number(f.block_threshold),
    suspicious_threshold: Number(f.suspicious_threshold),
    block_if_below: f.block_if_below,
    category_thresholds: categoryThresholds,
    qwen_actions: qwenActions,
    scopes: [...f.scopes],
    supports_images: formSupportsImages.value,
    max_input_chars: Number(f.max_input_chars),
    input_overflow_policy: f.input_overflow_policy,
    cooldown_sec: f.cooldown_inherit ? null : Number(f.cooldown_sec),
    context_messages: f.context_inherit ? null : Number(f.context_messages),
    rate_limit_rps: Number(f.rate_limit_rps),
    rate_limit_burst: Number(f.rate_limit_burst),
    clear_aliyun_access_key: f.provider === 'aliyun' ? f.clear_aliyun_access_key : false,
  }
  modalSaving.value = true
  try {
    if (editingChannel.value) {
      await api.updateReviewChannel(editingChannel.value.id, payload)
    } else {
      await api.createReviewChannel(payload)
    }
    modalOpen.value = false
    channelMsg.value = t('common.saved')
    window.setTimeout(() => (channelMsg.value = ''), 2500)
    await refresh()
  } catch (e) {
    modalError.value = e instanceof Error ? e.message : String(e)
  } finally {
    modalSaving.value = false
  }
}

function testSummary(res: ChannelTestResult): string {
  if (res.ok) {
    return t('settings.channel.testOk', {
      risk: riskStyle(res.risk_level).label,
      ms: res.latency_ms,
    })
  }
  return t('settings.channel.testFail', {
    status: res.status,
    code: res.error_code || '-',
    msg: res.message || '-',
  })
}

async function loadProviders(): Promise<void> {
  try {
    const list = await api.listReviewProviders()
    const merged = [...list, ...channels.value.map((ch) => ch.provider)]
    providers.value = Array.from(new Set(merged.length ? merged : ['typesafe']))
  } catch {
    providers.value = ['typesafe']
  }
}

onMounted(() => {
  void loadProviders()
  void refreshModerationVersion()
  clockTimer = window.setInterval(() => (nowMs.value = Date.now()), 5000)
})
onBeforeUnmount(() => {
  if (clockTimer !== undefined) window.clearInterval(clockTimer)
})
</script>

<template>
  <div class="w-full px-margin-mobile py-margin-mobile md:px-margin md:py-margin flex flex-col gap-space-lg">
    <!-- 页头 -->
    <div class="flex flex-col lg:flex-row lg:items-end justify-between gap-space-md">
      <div class="flex flex-col gap-1">
        <h1 class="text-title-2 font-title-2 text-on-surface tracking-tight">{{ t('settings.title') }}</h1>
        <p class="text-subheadline font-subheadline text-on-surface-variant">{{ t('settings.sub') }}</p>
      </div>
      <div class="flex items-center gap-space-sm">
        <span v-if="dirty" class="inline-flex items-center gap-1 text-caption-1 font-caption-1 text-tertiary">
          <span class="h-1.5 w-1.5 rounded-full bg-tertiary"></span>
          {{ t('settings.dirty') }}
        </span>
        <button
          type="button"
          class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-subheadline font-subheadline text-on-surface transition-all disabled:opacity-50"
          :disabled="saving || !dirty"
          @click="reset"
        >
          <Icon name="refresh" class="text-[16px]" />
          <span>{{ t('settings.discard') }}</span>
        </button>
        <button
          type="button"
          class="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-primary-container hover:bg-primary-container/90 text-on-primary-container font-subheadline font-subheadline font-semibold shadow-md transition-all active:scale-[0.98] disabled:opacity-60"
          :disabled="saving"
          @click="save"
        >
          <Icon :name="saving ? 'loader' : 'check-circle'" class="text-[16px]" :class="saving ? 'animate-spin' : ''" />
          <span>{{ t('settings.save') }}</span>
        </button>
      </div>
    </div>

    <!-- 保存反馈 -->
    <div
      v-if="saveError || saveOk"
      class="flex items-center gap-2 px-space-md py-2.5 rounded-xl border"
      :class="saveError ? 'bg-error-container/20 border-error/40 text-error' : 'bg-secondary/10 border-secondary/30 text-secondary'"
    >
      <Icon :name="saveError ? 'alert-circle' : 'check-circle'" class="text-[16px]" />
      <span class="text-subheadline font-subheadline">{{ saveError || saveOk }}</span>
    </div>

    <!-- 分组 1：上游服务与审核开关 -->
    <section class="flex flex-col rounded-2xl bg-surface-container shadow-lg border border-hairline overflow-hidden">
      <div class="px-space-lg py-space-md border-b border-hairline flex items-center gap-space-sm">
        <div class="w-9 h-9 rounded-xl bg-primary/10 flex items-center justify-center text-primary">
          <Icon name="link" class="text-[18px]" />
        </div>
        <span class="text-headline font-headline text-on-surface">{{ t('settings.group1') }}</span>
      </div>

      <div class="px-space-lg py-space-md flex flex-col gap-space-md">
        <label class="flex flex-col gap-1.5">
          <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
            {{ t('settings.upstream') }}
            <HintTip :text="t('settings.upstreamTip')" />
          </span>
          <input
            v-model.trim="form.upstream_base_url"
            type="text"
            spellcheck="false"
            class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
            placeholder="https://api.example.com"
          />
        </label>

        <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-space-sm">
          <label class="flex items-start gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70 cursor-pointer">
            <input v-model="form.llm_review_enabled" type="checkbox" class="mt-0.5 h-4 w-4 accent-primary" />
            <span class="flex flex-col gap-0.5">
              <span class="inline-flex items-center gap-1.5 text-subheadline font-subheadline text-on-surface">
                {{ t('settings.llmReview') }}
                <HintTip :text="t('settings.llmReviewTip')" />
              </span>
            </span>
          </label>

          <label class="flex items-start gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70 cursor-pointer">
            <input v-model="form.local_rules_enabled" type="checkbox" class="mt-0.5 h-4 w-4 accent-primary" />
            <span class="flex flex-col gap-0.5">
              <span class="inline-flex items-center gap-1.5 text-subheadline font-subheadline text-on-surface">
                {{ t('settings.localRules') }}
                <HintTip :text="t('settings.localRulesTip')" />
              </span>
              <RouterLink :to="{ name: 'local-rules' }" class="text-caption-2 font-caption-2 text-primary hover:underline">
                {{ t('settings.localRulesGo') }} →
              </RouterLink>
            </span>
          </label>

          <label class="flex items-start gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70 cursor-pointer">
            <input v-model="form.fail_open" type="checkbox" class="mt-0.5 h-4 w-4 accent-primary" />
            <span class="flex flex-col gap-0.5">
              <span class="inline-flex items-center gap-1.5 text-subheadline font-subheadline text-on-surface">
                {{ t('settings.failOpen') }}
                <HintTip :text="t('settings.failOpenTip')" />
              </span>
            </span>
          </label>

          <label class="flex items-start gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70 cursor-pointer">
            <input v-model="form.expose_review_details" type="checkbox" class="mt-0.5 h-4 w-4 accent-primary" />
            <span class="flex flex-col gap-0.5">
              <span class="inline-flex items-center gap-1.5 text-subheadline font-subheadline text-on-surface">
                {{ t('settings.exposeDetails') }}
                <HintTip :text="t('settings.exposeDetailsTip')" />
              </span>
            </span>
          </label>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
          <div class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.suspiciousAction') }}
              <HintTip :text="t('settings.suspiciousActionTip')" />
            </span>
            <SelectMenu v-model="form.suspicious_action" :options="suspiciousOptions" :aria-label="t('settings.suspiciousAction')" />
          </div>

          <label class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.maxChars') }}
              <HintTip :text="t('settings.maxCharsTip')" />
            </span>
            <input
              v-model.number="form.max_state_chars"
              type="number"
              min="1"
              max="200000"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
            />
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.maxCharsHint') }}</span>
          </label>
        </div>

        <div class="flex flex-col gap-1.5">
          <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
            {{ t('settings.reviewScopes') }}
            <HintTip :text="t('settings.reviewScopesTip')" />
          </span>
          <ScopePicker v-model="form.review_scopes" :aria-label="t('settings.reviewScopes')" />
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.reviewScopesHint') }}</span>
        </div>

        <label class="flex flex-col gap-1.5">
          <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
            {{ t('settings.contextMessages') }}
            <HintTip :text="t('settings.contextMessagesTip')" />
          </span>
          <input
            v-model.number="form.review_context_messages"
            type="number"
            min="0"
            max="20"
            class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
          />
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.contextMessagesHint') }}</span>
        </label>

        <div class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
          <div class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.imageMode') }}
              <HintTip :text="t('settings.imageModeTip')" />
            </span>
            <SelectMenu v-model="form.image_review_mode" :options="imageModeOptions" :aria-label="t('settings.imageMode')" />
          </div>
          <div class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.imageFailPolicy') }}
              <HintTip :text="t('settings.imageFailPolicyTip')" />
            </span>
            <SelectMenu v-model="form.image_fail_policy" :options="imageFailOptions" :aria-label="t('settings.imageFailPolicy')" />
          </div>
        </div>
      </div>
    </section>

    <!-- 分组 1.5：独立审核 API -->
    <section class="flex flex-col rounded-2xl bg-surface-container shadow-lg border border-hairline overflow-hidden">
      <div class="px-space-lg py-space-md border-b border-hairline flex items-center justify-between flex-wrap gap-space-sm">
        <div class="flex items-center gap-space-sm">
          <div class="w-9 h-9 rounded-xl bg-primary/10 flex items-center justify-center text-primary">
            <Icon name="shield-lock" class="text-[18px]" />
          </div>
          <div class="flex flex-col">
            <span class="text-headline font-headline text-on-surface">{{ t('settings.groupModeration') }}</span>
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.moderationSub') }}</span>
          </div>
        </div>
        <span
          v-if="moderationVersion?.moderation_addr"
          class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-code-badge font-code-badge bg-secondary-container/30 text-secondary"
        >
          <span class="h-1.5 w-1.5 rounded-full bg-secondary"></span>
          {{ t('settings.moderationListening', { addr: moderationVersion.moderation_addr }) }}
        </span>
      </div>

      <div class="px-space-lg py-space-md flex flex-col gap-space-md">
        <div class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
          <label class="flex items-start gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70 cursor-pointer">
            <input v-model="form.moderation_api_enabled" type="checkbox" class="mt-0.5 h-4 w-4 accent-primary" />
            <span class="flex flex-col gap-0.5">
              <span class="inline-flex items-center gap-1.5 text-subheadline font-subheadline text-on-surface">
                {{ t('settings.moderationEnable') }}
                <HintTip :text="t('settings.moderationEnableTip')" />
              </span>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.moderationEnableHint') }}</span>
            </span>
          </label>

          <label class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.moderationAddr') }}
              <HintTip :text="t('settings.moderationAddrTip')" />
            </span>
            <input
              v-model.trim="form.moderation_api_addr"
              type="text"
              spellcheck="false"
              placeholder="127.0.0.1:8082"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset mono"
            />
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.moderationAddrHint') }}</span>
          </label>
        </div>

        <div
          v-if="moderationVersion?.moderation_error"
          class="flex items-center gap-2 px-space-md py-2.5 rounded-xl bg-error-container/20 border border-error/40 text-error"
        >
          <Icon name="alert-circle" class="text-[16px] shrink-0" />
          <span class="text-caption-1 font-caption-1 break-all">{{ t('settings.moderationError', { msg: moderationVersion.moderation_error }) }}</span>
        </div>
        <div
          v-else-if="form.moderation_api_enabled && moderationVersion?.moderation_addr"
          class="flex items-center gap-2 px-space-md py-2.5 rounded-xl bg-secondary/10 border border-secondary/30 text-secondary"
        >
          <Icon name="check-circle" class="text-[16px] shrink-0" />
          <span class="text-caption-1 font-caption-1 break-all">{{ t('settings.moderationLive', { addr: moderationVersion.moderation_addr }) }}</span>
        </div>

        <div class="flex flex-col gap-space-sm p-space-md rounded-xl bg-surface-container-low/70 shadow-inset">
          <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
            {{ t('settings.moderationKeys') }}
            <HintTip :text="t('settings.moderationKeysTip')" />
          </span>
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.moderationKeysHint') }}</span>
          <div v-if="moderationKeptKeys.length" class="flex items-center gap-space-xs flex-wrap">
            <span
              v-for="k in moderationKeptKeys"
              :key="k.index"
              class="inline-flex items-center gap-1.5 px-2 py-1 rounded-lg bg-surface-container-high text-caption-2 font-caption-2 text-on-surface-variant"
            >
              <span class="mono">{{ k.masked }}</span>
              <button
                type="button"
                class="text-outline hover:text-error transition-colors"
                :aria-label="t('settings.moderationKeyRemove')"
                @click="removeModerationKeptKey(k.index)"
              >
                ×
              </button>
            </span>
          </div>
          <span v-else class="text-caption-2 font-caption-2 text-outline">{{ t('settings.moderationKeysEmpty') }}</span>
          <div v-if="moderationKeptKeys.length" class="flex items-center">
            <button
              type="button"
              class="px-2 py-1 rounded-lg bg-surface-container-high hover:bg-error-container/40 text-caption-2 font-caption-2 text-on-surface-variant hover:text-error transition-colors"
              @click="clearModerationKeptKeys"
            >
              {{ t('settings.moderationKeysClear') }}
            </button>
          </div>
          <label class="flex flex-col gap-1.5">
            <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.moderationNewKeys') }}</span>
            <textarea
              v-model="moderationNewKeysText"
              rows="3"
              spellcheck="false"
              :placeholder="t('settings.moderationNewKeysPlaceholder')"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface text-code-body font-code-body leading-relaxed focus:outline-none focus:bg-surface-container-highest shadow-inset resize-y mono"
            ></textarea>
          </label>
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.moderationKeyNote') }}</span>
        </div>
      </div>
    </section>

    <!-- 分组 2：风险审核渠道 -->
    <section class="flex flex-col rounded-2xl bg-surface-container shadow-lg border border-hairline overflow-hidden">
      <div class="px-space-lg py-space-md border-b border-hairline flex items-center justify-between flex-wrap gap-space-sm">
        <div class="flex items-center gap-space-sm">
          <div class="w-9 h-9 rounded-xl bg-secondary/10 flex items-center justify-center text-secondary">
            <Icon name="hub" class="text-[18px]" />
          </div>
          <div class="flex flex-col">
            <span class="text-headline font-headline text-on-surface">{{ t('settings.groupChannels') }}</span>
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channelsSub') }}</span>
          </div>
        </div>
        <div class="flex items-center gap-space-xs flex-wrap">
          <span
            v-if="channelMsg"
            class="inline-flex items-center gap-1 text-caption-1 font-caption-1 text-secondary"
          >
            <Icon name="check-circle" class="text-[14px]" />
            {{ channelMsg }}
          </span>
          <button
            type="button"
            class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-primary-container hover:bg-primary-container/90 text-on-primary-container text-subheadline font-subheadline font-semibold shadow-md transition-all active:scale-[0.98]"
            @click="openCreateChannel"
          >
            <Icon name="plus" class="text-[16px]" />
            <span>{{ t('settings.channelsAdd') }}</span>
          </button>
        </div>
      </div>

      <div class="px-space-lg py-space-md flex flex-col gap-space-md">
        <div
          v-if="form.llm_review_enabled && enabledChannels === 0"
          class="flex items-center gap-2 px-space-md py-2.5 rounded-xl bg-tertiary-container/20 border border-tertiary/30 text-tertiary"
        >
          <Icon name="alert-triangle" class="text-[16px] shrink-0" />
          <span class="text-caption-1 font-caption-1">{{ t('settings.channelsNoEnabledWarn') }}</span>
        </div>

        <p v-if="channelError" class="text-caption-1 font-caption-1 text-error">{{ channelError }}</p>

        <div v-if="channels.length" class="flex flex-col gap-space-sm">
          <div
            v-for="ch in channels"
            :key="ch.id"
            class="flex flex-col gap-space-sm p-space-md rounded-xl bg-surface-container-low/70 border border-hairline"
          >
            <div class="flex items-start justify-between gap-space-sm flex-wrap">
              <div class="flex items-start gap-space-sm min-w-0">
                <span class="inline-flex items-center px-2 py-0.5 rounded-full text-code-badge font-code-badge shrink-0" :class="providerBadge(ch.provider)">
                  {{ providerLabel(ch.provider) }}
                </span>
                <div class="flex flex-col min-w-0">
                  <div class="flex items-center gap-2 flex-wrap">
                    <span class="text-subheadline font-subheadline text-on-surface">{{ ch.name }}</span>
                    <span class="text-caption-2 font-caption-2 text-outline mono">{{ ch.id }}</span>
                  </div>
                  <span class="text-caption-2 font-caption-2 text-outline mono truncate">
                    {{ ch.model || '-' }} · {{ ch.base_url || (ch.provider === 'aliyun' ? `green-cip.${ch.region}.aliyuncs.com` : '-') }}
                  </span>
                </div>
              </div>

              <div class="flex items-center gap-space-sm flex-wrap">
                <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-code-badge font-code-badge" :class="healthBadgeClass(healthKind(ch))">
                  <span class="h-1.5 w-1.5 rounded-full" :class="healthDotClass(healthKind(ch))"></span>
                  {{ healthLabel(ch) }}
                  <template v-if="healthKind(ch) === 'cooldown'"> · {{ cooldownRemain(healthOf(ch)) }}</template>
                </span>
                <span v-if="(healthOf(ch)?.keys?.length ?? 0) > 1" class="text-caption-2 font-caption-2 text-outline">
                  {{ t('settings.channel.keysHealthSummary', { total: healthOf(ch)?.keys?.length ?? 0, cooling: keysCooling(healthOf(ch)) }) }}
                </span>
                <label class="relative inline-flex items-center cursor-pointer" :title="t('settings.channel.enabled')">
                  <input
                    class="sr-only peer"
                    type="checkbox"
                    :checked="ch.enabled"
                    :disabled="channelBusy"
                    @change="toggleChannel(ch, $event)"
                  />
                  <span class="w-10 h-5 bg-surface-container-highest rounded-full peer peer-checked:bg-secondary-container peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all shadow-sm"></span>
                </label>
              </div>
            </div>

            <div class="flex items-center gap-space-md flex-wrap text-caption-2 font-caption-2 text-on-surface-variant">
              <span>{{ t('settings.channel.priority') }} <span class="mono text-on-surface">{{ ch.priority }}</span></span>
              <span>{{ t('settings.channel.weight') }} <span class="mono text-on-surface">{{ ch.weight }}</span></span>
              <span v-if="ch.scopes?.length">{{ t('settings.channel.scopes') }} <span class="text-on-surface">{{ ch.scopes.map(scopeLabel).join(', ') }}</span></span>
              <span v-if="ch.supports_images" class="text-secondary">{{ t('settings.channel.supportsImages') }}</span>
              <template v-if="healthOf(ch)">
                <span>{{ t('settings.channel.healthActive', { n: healthOf(ch)!.active }) }}</span>
                <span>{{ t('settings.channel.healthSucceeded', { n: healthOf(ch)!.succeeded }) }}</span>
                <span :class="healthOf(ch)!.errors ? 'text-error' : ''">{{ t('settings.channel.healthErrors', { n: healthOf(ch)!.errors }) }}</span>
                <span v-if="healthOf(ch)!.last_latency_ms">{{ t('settings.channel.healthLatency', { n: healthOf(ch)!.last_latency_ms }) }}</span>
                <span v-if="healthOf(ch)!.last_error_code" class="text-error" :title="t('settings.channel.healthLastError', { code: healthOf(ch)!.last_error_code })">
                  {{ healthOf(ch)!.last_error_code }}
                </span>
              </template>
            </div>

            <div
              v-if="testResults[ch.id]"
              class="flex items-center gap-1.5 px-space-sm py-1.5 rounded-lg text-caption-1 font-caption-1"
              :class="testResults[ch.id].ok ? 'bg-secondary/10 text-secondary' : 'bg-error-container/40 text-error'"
            >
              <Icon :name="testResults[ch.id].ok ? 'check-circle' : 'alert-circle'" class="text-[14px] shrink-0" />
              <span class="break-all">{{ testSummary(testResults[ch.id]) }}</span>
            </div>

            <div class="flex items-center gap-space-xs flex-wrap">
              <button
                type="button"
                class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-surface-container-high hover:bg-surface-container-highest text-caption-1 font-caption-1 text-on-surface transition-colors disabled:opacity-50"
                :disabled="testingId === ch.id"
                @click="testChannel(ch)"
              >
                <Icon :name="testingId === ch.id ? 'loader' : 'zap'" class="text-[14px]" :class="testingId === ch.id ? 'animate-spin' : ''" />
                <span>{{ testingId === ch.id ? t('settings.channel.testing') : t('settings.channel.test') }}</span>
              </button>
              <button
                type="button"
                class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-surface-container-high hover:bg-surface-container-highest text-caption-1 font-caption-1 text-on-surface transition-colors"
                @click="openEditChannel(ch)"
              >
                <Icon name="sliders" class="text-[14px]" />
                <span>{{ t('settings.channel.edit') }}</span>
              </button>
              <button
                type="button"
                class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-surface-container-high hover:bg-error-container/40 text-caption-1 font-caption-1 text-on-surface hover:text-error transition-colors"
                :disabled="channelBusy"
                @click="removeChannel(ch)"
              >
                <Icon name="trash" class="text-[14px]" />
                <span>{{ t('settings.channel.delete') }}</span>
              </button>
            </div>
          </div>
        </div>

        <div v-else class="flex flex-col items-center justify-center gap-1.5 py-space-lg rounded-xl bg-surface-container-low/50">
          <Icon name="hub" class="text-outline text-[24px]" />
          <span class="text-subheadline font-subheadline text-on-surface-variant">{{ t('settings.channelsEmpty') }}</span>
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channelsEmptyHint') }}</span>
        </div>
      </div>
    </section>

    <!-- 分组 3：性能与安全 -->
    <section class="flex flex-col rounded-2xl bg-surface-container shadow-lg border border-hairline overflow-hidden">
      <div class="px-space-lg py-space-md border-b border-hairline flex items-center gap-space-sm">
        <div class="w-9 h-9 rounded-xl bg-tertiary/10 flex items-center justify-center text-tertiary">
          <Icon name="gauge" class="text-[18px]" />
        </div>
        <span class="text-headline font-headline text-on-surface">{{ t('settings.groupPerf') }}</span>
      </div>

      <div class="px-space-lg py-space-md flex flex-col gap-space-md">
        <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-space-md">
          <label class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.reviewMaxConcurrency') }}
              <HintTip :text="t('settings.reviewMaxConcurrencyHint')" />
            </span>
            <input
              v-model.number="form.review_max_concurrency"
              type="number"
              min="0"
              max="10000"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
            />
          </label>

          <label class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.reviewQueueTimeout') }}
              <HintTip :text="t('settings.reviewQueueTimeoutHint')" />
            </span>
            <input
              v-model.number="form.review_queue_timeout_ms"
              type="number"
              min="0"
              max="60000"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
            />
          </label>

          <label class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.inspectMaxConcurrency') }}
              <HintTip :text="t('settings.inspectMaxConcurrencyHint')" />
            </span>
            <input
              v-model.number="form.inspect_max_concurrency"
              type="number"
              min="0"
              max="10000"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
            />
          </label>

          <label class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.inspectMaxBytes') }}
              <HintTip :text="t('settings.inspectMaxBytesHint')" />
            </span>
            <input
              v-model.number="form.inspect_max_bytes"
              type="number"
              min="0"
              max="1073741824"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
            />
          </label>

          <label class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.multipartMaxField') }}
              <HintTip :text="t('settings.multipartMaxFieldTip')" />
            </span>
            <input
              v-model.number="form.multipart_max_field_kb"
              type="number"
              min="64"
              max="8192"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
            />
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.multipartMaxFieldHint') }}</span>
          </label>

          <label class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.trustedProxies') }}
              <HintTip :text="t('settings.trustedProxiesTip')" />
            </span>
            <input
              v-model.trim="form.trusted_proxies"
              type="text"
              spellcheck="false"
              placeholder="127.0.0.1/32,10.0.0.0/8"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
            />
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.trustedProxiesHint') }}</span>
          </label>

          <label class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.logRetention') }}
              <HintTip :text="t('settings.logRetentionTip')" />
            </span>
            <input
              v-model.number="form.log_retention_days"
              type="number"
              min="0"
              max="3650"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
            />
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.logRetentionHint') }}</span>
          </label>
        </div>

        <div class="flex flex-col gap-space-xs">
          <span class="eyebrow">{{ t('settings.limitsGroup') }}</span>
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.limitsHint') }}</span>
          <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-space-md">
            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.limitExtractMaxChars') }}</span>
              <input v-model.number="form.extract_max_chars" type="number" min="1" class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset" />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.limitExtractMaxCharsHint') }}</span>
            </label>
            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.limitInspectMaxBodyBytes') }}</span>
              <input v-model.number="form.inspect_max_body_bytes" type="number" min="1" max="1073741824" class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset" />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.limitInspectMaxBodyBytesHint') }}</span>
            </label>
            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.limitResponseMaxBodyBytes') }}</span>
              <input v-model.number="form.response_max_body_bytes" type="number" min="1" max="1073741824" class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset" />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.limitResponseMaxBodyBytesHint') }}</span>
            </label>
            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.limitImageMaxCount') }}</span>
              <input v-model.number="form.image_max_count" type="number" min="1" max="100000" class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset" />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.limitImageMaxCountHint') }}</span>
            </label>
            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.limitImageMaxBytes') }}</span>
              <input v-model.number="form.image_max_bytes" type="number" min="1" max="1073741824" class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset" />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.limitImageMaxBytesHint') }}</span>
            </label>
            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.limitImageMaxTotalBytes') }}</span>
              <input v-model.number="form.image_max_total_bytes" type="number" min="1" max="1073741824" class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset" />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.limitImageMaxTotalBytesHint') }}</span>
            </label>
            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.limitLocalRuleMaxBytes') }}</span>
              <input v-model.number="form.local_rule_max_bytes" type="number" min="1" max="1073741824" class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset" />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.limitLocalRuleMaxBytesHint') }}</span>
            </label>
            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.limitLocalRuleRegex') }}</span>
              <input v-model.number="form.local_rule_max_regex_instructions" type="number" min="1" class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset" />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.limitLocalRuleRegexHint') }}</span>
            </label>
            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.limitLocalRulesMaxHits') }}</span>
              <input v-model.number="form.local_rules_max_hits" type="number" min="1" class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset" />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.limitLocalRulesMaxHitsHint') }}</span>
            </label>
            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.limitLocalRulesContext') }}</span>
              <input v-model.number="form.local_rules_max_context_chars" type="number" min="1" class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset" />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.limitLocalRulesContextHint') }}</span>
            </label>
            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.limitLocalRulesEvents') }}</span>
              <input v-model.number="form.local_rules_max_events" type="number" min="1" class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset" />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.limitLocalRulesEventsHint') }}</span>
            </label>
            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.limitLocalRulesBatch') }}</span>
              <input v-model.number="form.local_rules_batch_max" type="number" min="1" class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset" />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.limitLocalRulesBatchHint') }}</span>
            </label>
            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.limitChannelApiKeys') }}</span>
              <input v-model.number="form.review_channel_max_api_keys" type="number" min="1" max="100000" class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset" />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.limitChannelApiKeysHint') }}</span>
            </label>
            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.limitAbuseEntries') }}</span>
              <input v-model.number="form.abuse_max_tracker_entries" type="number" min="1" class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset" />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.limitAbuseEntriesHint') }}</span>
            </label>
            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.limitAbuseStrikes') }}</span>
              <input v-model.number="form.abuse_max_strikes_per_ip" type="number" min="1" class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset" />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.limitAbuseStrikesHint') }}</span>
            </label>
          </div>
        </div>

        <div class="flex flex-col gap-space-xs">
          <span class="eyebrow">{{ t('settings.auditQueueGroup') }}</span>
          <div class="grid grid-cols-1 md:grid-cols-3 gap-space-md">
            <label class="flex flex-col gap-1.5">
              <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
                {{ t('settings.auditQueueSize') }}
                <HintTip :text="t('settings.auditQueueTip')" />
              </span>
              <input
                v-model.number="form.audit_queue_size"
                type="number"
                min="256"
                max="65536"
                class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
              />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.auditQueueSizeHint') }}</span>
            </label>

            <label class="flex flex-col gap-1.5">
              <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
                {{ t('settings.auditBatchSize') }}
                <HintTip :text="t('settings.auditQueueTip')" />
              </span>
              <input
                v-model.number="form.audit_batch_size"
                type="number"
                min="1"
                max="1000"
                class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
              />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.auditBatchSizeHint') }}</span>
            </label>

            <label class="flex flex-col gap-1.5">
              <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
                {{ t('settings.auditFlushInterval') }}
                <HintTip :text="t('settings.auditQueueTip')" />
              </span>
              <input
                v-model.number="form.audit_flush_interval_ms"
                type="number"
                min="10"
                max="5000"
                class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
              />
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.auditFlushIntervalHint') }}</span>
            </label>
          </div>
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.auditQueueHint') }}</span>
        </div>

        <div class="flex flex-col gap-space-xs">
          <span class="eyebrow">{{ t('settings.cooldownGroup') }}</span>
          <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-space-md">
            <label class="flex flex-col gap-1.5">
              <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
                {{ t('settings.reviewCooldown') }}
                <HintTip :text="t('settings.reviewCooldownHint')" />
              </span>
              <input
                v-model.number="form.review_cooldown_sec"
                type="number"
                min="0"
                max="86400"
                class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
              />
            </label>

            <label class="flex flex-col gap-1.5">
              <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
                {{ t('settings.reviewCooldownRateLimit') }}
                <HintTip :text="t('settings.reviewCooldownRateLimitHint')" />
              </span>
              <input
                v-model.number="form.review_cooldown_rate_limit_sec"
                type="number"
                min="0"
                max="86400"
                class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
              />
            </label>

            <label class="flex flex-col gap-1.5">
              <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
                {{ t('settings.reviewCooldownAuth') }}
                <HintTip :text="t('settings.reviewCooldownAuthHint')" />
              </span>
              <input
                v-model.number="form.review_cooldown_auth_sec"
                type="number"
                min="0"
                max="86400"
                class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
              />
            </label>

            <label class="flex flex-col gap-1.5">
              <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
                {{ t('settings.reviewRetryAfterMax') }}
                <HintTip :text="t('settings.reviewRetryAfterMaxHint')" />
              </span>
              <input
                v-model.number="form.review_retry_after_max_sec"
                type="number"
                min="0"
                max="86400"
                class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
              />
            </label>
          </div>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-space-sm">
          <label class="flex items-start gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70 cursor-pointer">
            <input v-model="form.record_snippet" type="checkbox" class="mt-0.5 h-4 w-4 accent-primary" />
            <span class="flex flex-col gap-0.5">
              <span class="inline-flex items-center gap-1.5 text-subheadline font-subheadline text-on-surface">
                {{ t('settings.recordSnippet') }}
                <HintTip :text="t('settings.recordSnippetTip')" />
              </span>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.recordSnippetHint') }}</span>
            </span>
          </label>

          <label class="flex items-start gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70 cursor-pointer">
            <input v-model="form.dedup_enabled" type="checkbox" class="mt-0.5 h-4 w-4 accent-primary" />
            <span class="flex flex-col gap-0.5">
              <span class="inline-flex items-center gap-1.5 text-subheadline font-subheadline text-on-surface">
                {{ t('settings.dedup') }}
                <HintTip :text="t('settings.dedupTip')" />
              </span>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.dedupHint') }}</span>
            </span>
          </label>

          <label class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.dedupWindow') }}
              <HintTip :text="t('settings.dedupWindowTip')" />
            </span>
            <input
              v-model.number="form.dedup_window_sec"
              type="number"
              min="1"
              :disabled="!form.dedup_enabled"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest disabled:opacity-50 shadow-inset"
            />
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.dedupWindowHint') }}</span>
          </label>

          <label class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.dedupMaxEntries') }}
              <HintTip :text="t('settings.dedupMaxEntriesHint')" />
            </span>
            <input
              v-model.number="form.dedup_max_entries"
              type="number"
              min="100"
              max="1000000"
              :disabled="!form.dedup_enabled"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest disabled:opacity-50 shadow-inset"
            />
          </label>

          <label class="flex items-start gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70 cursor-pointer">
            <input v-model="form.expand_base64" type="checkbox" class="mt-0.5 h-4 w-4 accent-primary" />
            <span class="flex flex-col gap-0.5">
              <span class="inline-flex items-center gap-1.5 text-subheadline font-subheadline text-on-surface">
                {{ t('settings.base64') }}
                <HintTip :text="t('settings.base64Tip')" />
              </span>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.base64Hint') }}</span>
            </span>
          </label>

          <label class="flex items-start gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70 cursor-pointer">
            <input v-model="form.check_response" type="checkbox" class="mt-0.5 h-4 w-4 accent-primary" />
            <span class="flex flex-col gap-0.5">
              <span class="inline-flex items-center gap-1.5 text-subheadline font-subheadline text-on-surface">
                {{ t('settings.checkResponse') }}
                <HintTip :text="t('settings.checkResponseTip')" />
              </span>
              <span class="text-caption-2 font-caption-2 text-tertiary">{{ t('settings.checkResponseHint') }}</span>
            </span>
          </label>

          <label class="flex items-start gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70 cursor-pointer">
            <input v-model="form.reject_oversize_body" type="checkbox" class="mt-0.5 h-4 w-4 accent-primary" />
            <span class="flex flex-col gap-0.5">
              <span class="inline-flex items-center gap-1.5 text-subheadline font-subheadline text-on-surface">
                {{ t('settings.rejectOversize') }}
                <HintTip :text="t('settings.rejectOversizeTip')" />
              </span>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.rejectOversizeHint') }}</span>
            </span>
          </label>
        </div>
      </div>
    </section>

    <!-- 分组 4：安全防护与自动拉黑策略 -->
    <section class="flex flex-col rounded-2xl bg-surface-container shadow-lg border border-hairline overflow-hidden">
      <div class="px-space-lg py-space-md border-b border-hairline flex items-center justify-between flex-wrap gap-space-xs">
        <div class="flex items-center gap-space-sm">
          <div class="w-9 h-9 rounded-xl bg-error-container/40 flex items-center justify-center text-error">
            <Icon name="ban" class="text-[18px]" />
          </div>
          <span class="text-headline font-headline text-on-surface">{{ t('settings.group2') }}</span>
        </div>
        <label class="flex items-center gap-2 cursor-pointer">
          <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ form.abuse_enabled ? t('settings.abuseOn') : t('settings.abuseOff') }}</span>
          <span class="relative inline-flex items-center">
            <input v-model="form.abuse_enabled" class="sr-only peer" type="checkbox" />
            <span class="w-11 h-6 bg-surface-container-highest rounded-full peer peer-checked:bg-secondary-container peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-5 after:w-5 after:transition-all shadow-sm"></span>
          </span>
        </label>
      </div>

      <div class="px-space-lg py-space-md flex flex-col gap-space-md">
        <div class="grid grid-cols-1 md:grid-cols-3 gap-space-md">
          <label class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.abuseWindow') }}
              <HintTip :text="t('settings.abuseWindowTip')" />
            </span>
            <input
              v-model.number="form.abuse_window_sec"
              type="number"
              min="1"
              :disabled="!form.abuse_enabled"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest disabled:opacity-50 shadow-inset"
            />
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.abuseWindowHint') }}</span>
          </label>

          <label class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.abuseMax') }}
              <HintTip :text="t('settings.abuseMaxTip')" />
            </span>
            <input
              v-model.number="form.abuse_max_harmful"
              type="number"
              min="1"
              :disabled="!form.abuse_enabled"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest disabled:opacity-50 shadow-inset"
            />
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.abuseMaxHint') }}</span>
          </label>

          <div class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.banSec') }}
              <HintTip :text="t('settings.banPresetsTip')" />
            </span>
            <input
              v-model.number="form.abuse_ban_sec"
              type="number"
              min="1"
              :disabled="!form.abuse_enabled"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest disabled:opacity-50 shadow-inset"
            />
            <div class="flex items-center gap-space-xs flex-wrap">
              <button
                v-for="p in BAN_PRESETS"
                :key="p.sec"
                type="button"
                class="px-2 py-0.5 rounded-md bg-surface-container-high hover:bg-surface-container-highest text-caption-2 font-caption-2 text-on-surface-variant transition-colors"
                :disabled="!form.abuse_enabled"
                @click="form.abuse_ban_sec = p.sec"
              >
                {{ t(p.labelKey) }}
              </button>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.banNow', { v: durationOf(form.abuse_ban_sec || 0) }) }}</span>
            </div>
            <label class="flex items-start gap-2 cursor-pointer">
              <input v-model="form.abuse_ban_permanent" type="checkbox" :disabled="!form.abuse_enabled" class="mt-0.5 accent-primary" />
              <span class="flex flex-col gap-0.5">
                <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface">
                  {{ t('settings.banPermanent') }}
                  <HintTip :text="t('settings.banPermanentTip')" />
                </span>
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.banPermanentHint') }}</span>
              </span>
            </label>
          </div>
        </div>

        <div class="flex flex-col gap-space-sm p-space-md rounded-xl bg-surface-container-low/70 shadow-inset">
          <label class="flex items-start gap-2 cursor-pointer">
            <input v-model="form.path_allowlist_enabled" type="checkbox" class="mt-0.5 accent-primary" />
            <span class="flex flex-col gap-0.5">
              <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface">
                {{ t('settings.pathAllowlist') }}
                <HintTip :text="t('settings.pathAllowlistTip')" />
              </span>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.pathAllowlistHint') }}</span>
            </span>
          </label>

          <label class="flex flex-col gap-1.5">
            <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
              {{ t('settings.pathPrefixes') }}
              <HintTip :text="t('settings.pathPrefixesTip')" />
            </span>
            <input
              v-model="form.path_allowlist_prefixes"
              type="text"
              :disabled="!form.path_allowlist_enabled"
              placeholder="/v1/,/v1beta/"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface text-code-body font-code-body focus:outline-none focus:bg-surface-container-highest disabled:opacity-50 shadow-inset mono"
            />
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.pathPrefixesHint') }}</span>
          </label>

          <label class="flex items-start gap-2 cursor-pointer">
            <input
              v-model="form.abuse_count_unknown_path"
              type="checkbox"
              :disabled="!form.path_allowlist_enabled || !form.abuse_enabled"
              class="mt-0.5 accent-primary"
            />
            <span class="flex flex-col gap-0.5">
              <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface">
                {{ t('settings.countUnknownPath') }}
                <HintTip :text="t('settings.countUnknownPathTip')" />
              </span>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.countUnknownPathHint') }}</span>
            </span>
          </label>
        </div>

        <label class="flex flex-col gap-1.5">
          <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
            {{ t('settings.blockMessage') }}
            <HintTip :text="t('settings.blockMessageTip')" />
          </span>
          <textarea
            v-model="form.block_message"
            rows="3"
            class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface text-code-body font-code-body leading-relaxed focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset resize-y"
          ></textarea>
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.blockMessageHint') }}</span>
        </label>

        <div class="flex flex-col gap-space-sm p-space-md rounded-xl bg-surface-container-low/70 shadow-inset">
          <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
            {{ t('settings.statusCodes') }}
            <HintTip :text="t('settings.statusCodesTip')" />
          </span>
          <div class="grid grid-cols-1 md:grid-cols-2 gap-space-xs text-caption-1 font-caption-1">
            <div class="flex items-start gap-2">
              <span class="px-1.5 py-0.5 rounded bg-error-container text-error font-code-badge text-code-badge mono shrink-0">403</span>
              <span class="text-on-surface-variant">{{ t('settings.status403') }}</span>
            </div>
            <div class="flex items-start gap-2">
              <span class="px-1.5 py-0.5 rounded bg-tertiary-container/40 text-tertiary font-code-badge text-code-badge mono shrink-0">503</span>
              <span class="text-on-surface-variant">{{ t('settings.status503') }}</span>
            </div>
            <div class="flex items-start gap-2">
              <span class="px-1.5 py-0.5 rounded bg-tertiary-container/40 text-tertiary font-code-badge text-code-badge mono shrink-0">429</span>
              <span class="text-on-surface-variant">{{ t('settings.status429') }}</span>
            </div>
            <div class="flex items-start gap-2">
              <span class="px-1.5 py-0.5 rounded bg-surface-bright text-on-surface-variant font-code-badge text-code-badge mono shrink-0">413</span>
              <span class="text-on-surface-variant">{{ t('settings.status413') }}</span>
            </div>
            <div class="flex items-start gap-2">
              <span class="px-1.5 py-0.5 rounded bg-surface-bright text-on-surface-variant font-code-badge text-code-badge mono shrink-0">404</span>
              <span class="text-on-surface-variant">{{ t('settings.status404') }}</span>
            </div>
            <div class="flex items-start gap-2">
              <span class="px-1.5 py-0.5 rounded bg-surface-bright text-on-surface-variant font-code-badge text-code-badge mono shrink-0">502</span>
              <span class="text-on-surface-variant">{{ t('settings.status502') }}</span>
            </div>
          </div>
          <span class="text-caption-2 font-caption-2 text-outline mono">{{ t('settings.statusHeaders') }}</span>
        </div>

        <div class="flex items-start gap-1.5 p-space-md rounded-xl bg-surface-container-low/70 shadow-inset">
          <span class="inline-flex items-center gap-1.5 text-subheadline font-subheadline text-on-surface-variant">
            {{ t('settings.compliance') }}
            <HintTip :text="t('settings.complianceFoot')" />
          </span>
        </div>
      </div>
    </section>

    <!-- 渠道编辑弹窗 -->
    <Teleport to="body">
      <div v-if="modalOpen" class="fixed inset-0 z-50 flex items-center justify-center p-space-md">
        <div class="absolute inset-0 bg-black/40" @click="closeChannelModal"></div>
        <div class="relative w-full max-w-3xl max-h-[90vh] flex flex-col rounded-2xl bg-surface-container shadow-overlay border border-hairline overflow-hidden">
          <div class="shrink-0 px-space-lg py-space-md border-b border-hairline flex items-center justify-between gap-space-sm">
            <div class="flex items-center gap-space-sm">
              <div class="w-9 h-9 rounded-xl bg-primary/10 flex items-center justify-center text-primary">
                <Icon name="hub" class="text-[18px]" />
              </div>
              <span class="text-headline font-headline text-on-surface">
                {{ editingChannel ? t('settings.channel.modalEdit') : t('settings.channel.modalCreate') }}
              </span>
            </div>
            <button
              type="button"
              class="p-1 rounded-lg text-on-surface-variant hover:bg-surface-container-high transition-colors"
              :aria-label="t('common.close')"
              @click="closeChannelModal"
            >
              <Icon name="x" class="text-[18px]" />
            </button>
          </div>

          <div class="flex-1 min-h-0 overflow-auto overscroll-contain px-space-lg py-space-md flex flex-col gap-space-md">
            <div
              v-if="modalError"
              class="flex items-center gap-2 px-space-md py-2 rounded-xl bg-error-container/30 border border-error/40 text-error"
            >
              <Icon name="alert-circle" class="text-[16px] shrink-0" />
              <span class="text-caption-1 font-caption-1">{{ modalError }}</span>
            </div>

            <div class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.id') }}</span>
                <input
                  v-model.trim="channelForm.id"
                  type="text"
                  spellcheck="false"
                  :disabled="!!editingChannel"
                  placeholder="openai-moderation"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest disabled:opacity-50 shadow-inset"
                />
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.idHint') }}</span>
              </label>

              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.name') }}</span>
                <input
                  v-model="channelForm.name"
                  type="text"
                  :placeholder="t('settings.channel.namePlaceholder')"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface text-subheadline font-subheadline focus:outline-none focus:bg-surface-container-highest shadow-inset"
                />
              </label>

              <div class="flex flex-col gap-1.5">
                <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
                  {{ t('settings.channel.provider') }}
                  <HintTip :text="t('settings.channel.providerHint')" />
                </span>
                <SelectMenu
                  :model-value="channelForm.provider"
                  :options="providerOptions"
                  :aria-label="t('settings.channel.provider')"
                  @update:model-value="onProviderChange"
                />
                <span v-if="credentialReset" class="text-caption-2 font-caption-2 text-tertiary">{{ t('settings.channel.providerChangeHint') }}</span>
              </div>

              <div class="md:col-span-2 flex items-start gap-2 px-space-sm py-2 rounded-xl bg-surface-container-low/70 text-caption-2 font-caption-2 text-on-surface-variant">
                <Icon name="info" class="text-[14px] mt-0.5 shrink-0 text-primary" />
                <span>{{ providerDescription }}</span>
              </div>

              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.priority') }}</span>
                <input
                  v-model.number="channelForm.priority"
                  type="number"
                  min="1"
                  max="1000"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                />
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.priorityHint') }}</span>
              </label>

              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.weight') }}</span>
                <input
                  v-model.number="channelForm.weight"
                  type="number"
                  min="1"
                  max="1000"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                />
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.weightHint') }}</span>
              </label>

              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.maxConcurrency') }}</span>
                <input
                  v-model.number="channelForm.max_concurrency"
                  type="number"
                  min="0"
                  max="1000"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                />
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.maxConcurrencyHint') }}</span>
              </label>

              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.timeout') }}</span>
                <input
                  v-model.number="channelForm.timeout_ms"
                  type="number"
                  min="100"
                  max="30000"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                />
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.timeoutHint') }}</span>
              </label>

              <div class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.cooldown') }}</span>
                <label class="inline-flex items-center gap-2 text-caption-2 font-caption-2 text-on-surface-variant">
                  <input v-model="channelForm.cooldown_inherit" type="checkbox" class="h-4 w-4 accent-primary" />
                  <span>{{ t('settings.channel.cooldownInherit') }}</span>
                </label>
                <input
                  v-model.number="channelForm.cooldown_sec"
                  type="number"
                  min="0"
                  max="86400"
                  :disabled="channelForm.cooldown_inherit"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest disabled:opacity-50 shadow-inset"
                />
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.cooldownHint') }}</span>
              </div>

              <div class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.contextMessages') }}</span>
                <label class="inline-flex items-center gap-2 text-caption-2 font-caption-2 text-on-surface-variant">
                  <input v-model="channelForm.context_inherit" type="checkbox" class="h-4 w-4 accent-primary" />
                  <span>{{ t('settings.channel.contextInherit') }}</span>
                </label>
                <input
                  v-model.number="channelForm.context_messages"
                  type="number"
                  min="0"
                  max="20"
                  :disabled="channelForm.context_inherit"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest disabled:opacity-50 shadow-inset"
                />
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.contextMessagesHint') }}</span>
              </div>

              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.rateLimitRps') }}</span>
                <input
                  v-model.number="channelForm.rate_limit_rps"
                  type="number"
                  min="0"
                  max="10000"
                  step="0.1"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                />
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.rateLimitRpsHint') }}</span>
              </label>

              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.rateLimitBurst') }}</span>
                <input
                  v-model.number="channelForm.rate_limit_burst"
                  type="number"
                  min="0"
                  max="100000"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                />
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.rateLimitBurstHint') }}</span>
              </label>
            </div>

            <!-- Provider 专属字段 -->
            <div class="flex flex-col gap-space-md p-space-md rounded-xl bg-surface-container-low/70 shadow-inset">
              <span class="eyebrow">{{ providerLabel(channelForm.provider) }}</span>

              <div v-if="channelForm.provider === 'aliyun'" class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
                <label class="flex flex-col gap-1.5">
                  <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.region') }}</span>
                  <input
                    v-model.trim="channelForm.region"
                    type="text"
                    spellcheck="false"
                    placeholder="cn-beijing"
                    class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                  />
                  <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.regionHint') }}</span>
                </label>
                <label class="flex flex-col gap-1.5">
                  <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.baseUrl') }}</span>
                  <input
                    v-model.trim="channelForm.base_url"
                    type="text"
                    spellcheck="false"
                    placeholder="https://green-cip.cn-beijing.aliyuncs.com"
                    class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                  />
                  <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.baseUrlHint') }}</span>
                </label>
              </div>

              <div v-else class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
                <label class="flex flex-col gap-1.5">
                  <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.baseUrl') }}</span>
                  <input
                    v-model.trim="channelForm.base_url"
                    type="text"
                    spellcheck="false"
                    class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                  />
                  <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.baseUrlHint') }}</span>
                </label>
              </div>

              <div class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
                <label class="flex flex-col gap-1.5">
                  <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.model') }}</span>
                  <input
                    v-model.trim="channelForm.model"
                    type="text"
                    spellcheck="false"
                    class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                  />
                  <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.modelHint') }}</span>
                </label>

                <div v-if="channelForm.provider !== 'aliyun'" class="md:col-span-2 flex flex-col gap-1.5">
                  <span class="text-caption-1 font-caption-1 text-on-surface-variant">
                    {{ channelForm.provider === 'qwenguard' ? t('settings.channel.apiKeysOptional') : t('settings.channel.apiKeys') }}
                  </span>
                  <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.apiKeysHint') }}</span>
                  <div v-if="channelForm.kept_api_keys.length" class="flex flex-col gap-1.5">
                    <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.existingKeys') }}</span>
                    <div
                      v-for="k in channelForm.kept_api_keys"
                      :key="k.index"
                      class="flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-surface-container-high"
                    >
                      <span class="font-code-body text-code-body text-on-surface">{{ k.masked }}</span>
                      <button
                        type="button"
                        class="text-caption-1 font-caption-1 text-error hover:underline"
                        @click="removeKeptApiKey(k.index)"
                      >
                        {{ t('settings.channel.removeKey') }}
                      </button>
                    </div>
                  </div>
                  <span v-else-if="editingChannel" class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.apiKeyNotSet') }}</span>
                  <textarea
                    v-model="channelForm.new_api_keys_text"
                    rows="2"
                    spellcheck="false"
                    autocomplete="off"
                    :placeholder="t('settings.channel.newKeysPlaceholder')"
                    class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body leading-relaxed focus:outline-none focus:bg-surface-container-highest shadow-inset resize-y mono"
                  ></textarea>
                  <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.newKeysHint', { n: maxApiKeys }) }}</span>
                  <span v-if="credentialReset" class="text-caption-2 font-caption-2 text-tertiary">{{ t('settings.channel.keysResetHint') }}</span>
                </div>
              </div>

              <!-- 阿里云凭据 -->
              <div v-if="channelForm.provider === 'aliyun'" class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
                <label class="flex flex-col gap-1.5">
                  <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.accessKeyId') }}</span>
                  <input
                    v-model.trim="channelForm.access_key_id"
                    type="password"
                    autocomplete="off"
                    :placeholder="editingChannel?.access_key_id_masked ? t('settings.channel.keepSecret') : ''"
                    class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                  />
                </label>
                <label class="flex flex-col gap-1.5">
                  <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.accessKeySecret') }}</span>
                  <input
                    v-model.trim="channelForm.access_key_secret"
                    type="password"
                    autocomplete="off"
                    :placeholder="editingChannel?.access_key_secret_configured ? t('settings.channel.keepSecret') : ''"
                    class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                  />
                </label>
                <div v-if="editingChannel" class="md:col-span-2 flex flex-col gap-1.5">
                  <span class="text-caption-2 font-caption-2 text-outline">
                    {{ editingChannel.access_key_id_masked || editingChannel.access_key_secret_configured
                      ? t('settings.channel.accessKeyConfigured', {
                          id: editingChannel.access_key_id_masked || '-',
                          secret: editingChannel.access_key_secret_configured ? '✓' : '-',
                        })
                      : t('settings.channel.accessKeyNotSet') }}
                  </span>
                </div>
              </div>

              <!-- TypeSafe 专属 -->
              <template v-if="channelForm.provider === 'typesafe'">
                <label class="flex flex-col gap-1.5">
                  <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.instruction') }}</span>
                  <textarea
                    v-model="channelForm.instruction"
                    rows="3"
                    spellcheck="false"
                    class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body leading-relaxed focus:outline-none focus:bg-surface-container-highest shadow-inset resize-y"
                  ></textarea>
                  <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.instructionHint') }}</span>
                </label>
                <label class="flex items-start gap-space-sm p-space-sm rounded-xl bg-surface-container-high/60 cursor-pointer">
                  <input v-model="channelForm.block_if_below" type="checkbox" class="mt-0.5 h-4 w-4 accent-primary" />
                  <span class="flex flex-col gap-0.5">
                    <span class="text-subheadline font-subheadline text-on-surface">{{ t('settings.channel.blockIfBelow') }}</span>
                    <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.blockIfBelowHint') }}</span>
                  </span>
                </label>
              </template>

              <!-- 通用阈值：除 Aliyun / QwenGuard 外的 provider 均可配置 -->
              <div v-if="channelForm.provider !== 'aliyun' && channelForm.provider !== 'qwenguard'" class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
                <label class="flex flex-col gap-1.5">
                  <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.blockThreshold') }}</span>
                  <input
                    v-model.number="channelForm.block_threshold"
                    type="number"
                    min="0"
                    max="1"
                    step="0.01"
                    class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                  />
                </label>
                <label class="flex flex-col gap-1.5">
                  <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.suspiciousThreshold') }}</span>
                  <input
                    v-model.number="channelForm.suspicious_threshold"
                    type="number"
                    min="0"
                    max="1"
                    step="0.01"
                    class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                  />
                  <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.thresholdHint') }}</span>
                </label>
              </div>

              <label v-if="channelForm.provider === 'openai'" class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.categoryThresholds') }}</span>
                <textarea
                  v-model="channelForm.category_thresholds_text"
                  rows="3"
                  spellcheck="false"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body leading-relaxed focus:outline-none focus:bg-surface-container-highest shadow-inset resize-y mono"
                ></textarea>
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.categoryThresholdsHint') }}</span>
              </label>

              <!-- QwenGuard 风险等级映射 -->
              <div v-if="channelForm.provider === 'qwenguard'" class="flex flex-col gap-1.5">
                <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant">
                  {{ t('settings.channel.qwenActions') }}
                  <HintTip :text="t('settings.channel.qwenActionsHint')" />
                </span>
                <div class="grid grid-cols-1 md:grid-cols-3 gap-space-md">
                  <div class="flex flex-col gap-1.5">
                    <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.qwenSafe') }}</span>
                    <SelectMenu v-model="channelForm.qwen_safe" :options="qwenRiskOptions" :aria-label="t('settings.channel.qwenSafe')" />
                  </div>
                  <div class="flex flex-col gap-1.5">
                    <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.qwenControversial') }}</span>
                    <SelectMenu v-model="channelForm.qwen_controversial" :options="qwenRiskOptions" :aria-label="t('settings.channel.qwenControversial')" />
                  </div>
                  <div class="flex flex-col gap-1.5">
                    <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.qwenUnsafe') }}</span>
                    <SelectMenu v-model="channelForm.qwen_unsafe" :options="qwenRiskOptions" :aria-label="t('settings.channel.qwenUnsafe')" />
                  </div>
                </div>
              </div>

              <!-- 通用能力字段 -->
              <div class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
                <label class="flex flex-col gap-1.5">
                  <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.maxInputChars') }}</span>
                  <input
                    v-model.number="channelForm.max_input_chars"
                    type="number"
                    min="0"
                    max="200000"
                    class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                  />
                  <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.maxInputCharsHint') }}</span>
                </label>
                <div class="flex flex-col gap-1.5">
                  <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.overflowPolicy') }}</span>
                  <SelectMenu v-model="channelForm.input_overflow_policy" :options="overflowOptions" :aria-label="t('settings.channel.overflowPolicy')" />
                </div>
              </div>

              <div class="flex flex-col gap-space-sm">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('settings.channel.scopes') }}</span>
                <ScopePicker v-model="channelForm.scopes" :aria-label="t('settings.channel.scopes')" />
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.scopesHint') }}</span>
              </div>

              <div class="flex items-center gap-space-md flex-wrap">
                <label class="flex items-center gap-2 cursor-pointer">
                  <input v-model="channelForm.enabled" type="checkbox" class="h-4 w-4 accent-primary" />
                  <span class="text-caption-1 font-caption-1 text-on-surface">{{ t('settings.channel.enabled') }}</span>
                </label>
                <label v-if="!KNOWN_PROVIDERS.has(channelForm.provider)" class="flex items-center gap-2 cursor-pointer">
                  <input v-model="channelForm.supports_images" type="checkbox" class="h-4 w-4 accent-primary" />
                  <span class="text-caption-1 font-caption-1 text-on-surface">{{ t('settings.channel.supportsImages') }}</span>
                </label>
                <span v-else-if="formSupportsImages" class="inline-flex items-center px-2 py-0.5 rounded-full text-code-badge font-code-badge bg-secondary-container text-on-secondary-container">
                  {{ t('settings.channel.supportsImages') }}
                </span>
                <span class="inline-flex items-center gap-1 text-caption-2 font-caption-2 text-outline">
                  {{ t('settings.channel.supportsImagesHint') }}
                  <HintTip :text="t('settings.channel.supportsImagesHint')" />
                </span>
              </div>

              <span class="text-caption-2 font-caption-2 text-outline">{{ t('settings.channel.credentialsNote') }}</span>
            </div>
          </div>

          <div class="shrink-0 px-space-lg py-space-md border-t border-hairline flex items-center justify-end gap-space-sm">
            <button
              type="button"
              class="px-4 py-2 rounded-xl bg-surface-container-high hover:bg-surface-container-highest text-subheadline font-subheadline text-on-surface transition-colors disabled:opacity-50"
              :disabled="modalSaving"
              @click="closeChannelModal"
            >
              {{ t('common.cancel') }}
            </button>
            <button
              type="button"
              class="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-primary-container hover:bg-primary-container/90 text-on-primary-container text-subheadline font-subheadline font-semibold shadow-md transition-all active:scale-[0.98] disabled:opacity-60"
              :disabled="modalSaving"
              @click="saveChannel"
            >
              <Icon :name="modalSaving ? 'loader' : 'check-circle'" class="text-[16px]" :class="modalSaving ? 'animate-spin' : ''" />
              <span>{{ t('common.save') }}</span>
            </button>
          </div>
        </div>
      </div>
    </Teleport>
  </div>
</template>
