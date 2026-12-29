<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import Icon from '../../components/Icon.vue'
import NotConnected from '../../components/NotConnected.vue'
import SelectMenu from '../../components/SelectMenu.vue'
import * as api from '../../api'
import { confirmDialog } from '../../confirm'
import { useConsole } from '../../console'
import {
  actionStyle,
  clockOf,
  dateTimeOf,
  decisionStyle,
  methodClass,
  num,
  riskStyle,
  score,
  scoreWidth,
  scopeLabel,
  severityLabel,
  sourceLabel,
} from '../../format'
import { useI18n } from '../../i18n'
import { useBodyScrollLock } from '../../scrollLock'
import type { MessageKey } from '../../i18n/zh'
import type { LogDetail, LogEntry, LogFacets, ModelCount } from '../../types'

/**
 * 转发审计记录。
 *
 * 数据来自 `GET /api/logs`（decision / source / channel_id / rule_id / risk_level /
 * category / model / path / ip / q / since / limit / offset）、`GET /api/logs/facets`
 * （筛选下拉）、`GET /api/logs/models`（模型下拉）与 `GET /api/state` 的 `stats24h`。
 *
 * CSV 导出先 `POST /api/logs/export-token` 换取一次性 token（60s 有效），再拼到
 * `GET /api/logs/export?...&token=...` 上交给浏览器下载。
 */
const { settings, stats24h } = useConsole()
const { t } = useI18n()
const route = useRoute()

const snippetRecorded = computed(() => settings.value.record_snippet)
const snippetPlaceholder = computed(() => t('audit.snippetOff'))

const PAGE_SIZE = 50

const SINCE_OPTIONS: { labelKey: MessageKey; ms: number }[] = [
  { labelKey: 'audit.since.all', ms: 0 },
  { labelKey: 'audit.since.1h', ms: 3600_000 },
  { labelKey: 'audit.since.6h', ms: 6 * 3600_000 },
  { labelKey: 'audit.since.24h', ms: 24 * 3600_000 },
  { labelKey: 'audit.since.7d', ms: 7 * 86400_000 },
]

const DECISIONS: { value: string; labelKey: MessageKey; code: string }[] = [
  { value: '', labelKey: 'decision.all', code: 'ALL' },
  { value: 'allow', labelKey: 'decision.allow', code: 'ALLOWED' },
  { value: 'block', labelKey: 'decision.block', code: 'BLOCKED' },
  { value: 'skip', labelKey: 'decision.skip', code: 'SKIPPED' },
  { value: 'error', labelKey: 'decision.error', code: 'ERROR' },
]

const decision = ref('')
const source = ref('')
const channelId = ref('')
const ruleId = ref('')
const riskLevel = ref('')
const category = ref('')
const model = ref('')
const path = ref('')
const ip = ref(typeof route.query.ip === 'string' ? route.query.ip : '')
const q = ref('')
const sinceIdx = ref(0)
const offset = ref(0)

const modelOptions = ref<ModelCount[]>([])
const facets = ref<LogFacets>({ sources: [], channels: [], rules: [], risk_levels: [], categories: [] })

const items = ref<LogEntry[]>([])
const total = ref(0)
const loading = ref(false)
const loadError = ref('')
const exporting = ref(false)
const exportError = ref('')
const selected = ref<LogEntry | null>(null)

useBodyScrollLock(() => selected.value !== null)

const actionMsg = ref<{ text: string; ok: boolean } | null>(null)

const pages = computed(() => Math.max(1, Math.ceil(total.value / PAGE_SIZE)))
const page = computed(() => Math.floor(offset.value / PAGE_SIZE) + 1)
const canPrev = computed(() => offset.value > 0)
const canNext = computed(() => total.value > 0 && offset.value + PAGE_SIZE < total.value)

const sinceMs = computed(() => {
  const o = SINCE_OPTIONS[sinceIdx.value]
  return o.ms > 0 ? Date.now() - o.ms : 0
})

async function load(): Promise<void> {
  loading.value = true
  loadError.value = ''
  try {
    const res = await api.queryLogs(currentFilter())
    items.value = res.items ?? []
    total.value = res.total ?? 0
    if (!items.value.length && offset.value > 0 && total.value > 0) {
      offset.value = Math.max(0, (Math.ceil(total.value / PAGE_SIZE) - 1) * PAGE_SIZE)
      await load()
    }
  } catch (e) {
    loadError.value = e instanceof Error ? e.message : String(e)
    items.value = []
    total.value = 0
  } finally {
    loading.value = false
  }
}

function currentFilter(): api.LogFilter {
  return {
    limit: PAGE_SIZE,
    offset: offset.value,
    decision: decision.value,
    source: source.value,
    channel_id: channelId.value,
    rule_id: ruleId.value,
    risk_level: riskLevel.value,
    category: category.value,
    model: model.value.trim(),
    path: path.value.trim(),
    ip: ip.value.trim(),
    q: q.value.trim(),
    since: sinceMs.value,
  }
}

async function exportCsv(): Promise<void> {
  if (exporting.value) return
  exporting.value = true
  exportError.value = ''
  try {
    const href = await api.exportLogsURL(currentFilter())
    const a = document.createElement('a')
    a.href = href
    a.download = ''
    document.body.appendChild(a)
    a.click()
    a.remove()
  } catch (e) {
    exportError.value = t('audit.exportError', { msg: e instanceof Error ? e.message : String(e) })
  } finally {
    exporting.value = false
  }
}

let debounceTimer: number | undefined
function onFilterChange(): void {
  offset.value = 0
  if (debounceTimer !== undefined) window.clearTimeout(debounceTimer)
  debounceTimer = window.setTimeout(() => void load(), 300)
}

watch([decision, sinceIdx, source, channelId, ruleId, riskLevel, category, model, path, ip, q], onFilterChange)

async function loadModels(): Promise<void> {
  try {
    const res = await api.queryLogModels(sinceMs.value)
    modelOptions.value = res.items ?? []
  } catch {
    modelOptions.value = []
  }
}

async function loadFacets(): Promise<void> {
  try {
    const f = await api.queryLogFacets(sinceMs.value)
    facets.value = {
      sources: f.sources ?? [],
      channels: f.channels ?? [],
      rules: f.rules ?? [],
      risk_levels: f.risk_levels ?? [],
      categories: f.categories ?? [],
    }
  } catch {
    facets.value = { sources: [], channels: [], rules: [], risk_levels: [], categories: [] }
  }
}

watch(sinceIdx, () => {
  void loadModels()
  void loadFacets()
})

const modelChoices = computed<ModelCount[]>(() => {
  const cur = model.value.trim()
  if (!cur || modelOptions.value.some((m) => m.value === cur)) return modelOptions.value
  return [{ value: cur, count: 0 }, ...modelOptions.value]
})

const modelSelectOptions = computed(() => [
  { value: '', label: t('audit.filter.allModels') },
  ...modelChoices.value.map((m) => ({
    value: m.value,
    label: m.count > 0 ? `${m.value} (${num(m.count)})` : t('audit.filter.noRecent', { model: m.value }),
  })),
])

function withAll(values: string[], allLabel: string): { value: string; label: string }[] {
  return [{ value: '', label: allLabel }, ...values.map((v) => ({ value: v, label: v }))]
}

const sourceOptions = computed(() => withAll(facets.value.sources, t('audit.filter.allSources')))
const channelOptions = computed(() => withAll(facets.value.channels, t('audit.filter.allChannels')))
const ruleOptions = computed(() => withAll(facets.value.rules, t('audit.filter.allRules')))
const categoryOptions = computed(() => withAll(facets.value.categories, t('audit.filter.allCategories')))
const riskOptions = computed(() => {
  const values = facets.value.risk_levels.length
    ? facets.value.risk_levels
    : ['none', 'suspicious', 'risky', 'unavailable']
  return [
    { value: '', label: t('audit.filter.allRisks') },
    ...values.map((v) => ({ value: v, label: riskStyle(v).label })),
  ]
})

function go(delta: number): void {
  const next = offset.value + delta * PAGE_SIZE
  if (next < 0 || next >= total.value) return
  offset.value = next
  void load()
}

function refresh(): void {
  void load()
  void loadModels()
  void loadFacets()
}

// --- 活跃筛选条件 ---

interface Chip {
  label: string
  clear: () => void
}

const chips = computed<Chip[]>(() => {
  const out: Chip[] = []
  if (decision.value) {
    const d = DECISIONS.find((x) => x.value === decision.value)
    const name = d ? t(d.labelKey) : decision.value
    out.push({ label: t('audit.chip.decision', { v: name }), clear: () => (decision.value = '') })
  }
  if (source.value) out.push({ label: t('audit.chip.source', { v: sourceLabel(source.value) }), clear: () => (source.value = '') })
  if (channelId.value) out.push({ label: t('audit.chip.channel', { v: channelId.value }), clear: () => (channelId.value = '') })
  if (ruleId.value) out.push({ label: t('audit.chip.rule', { v: ruleId.value }), clear: () => (ruleId.value = '') })
  if (riskLevel.value) out.push({ label: t('audit.chip.risk', { v: riskStyle(riskLevel.value).label }), clear: () => (riskLevel.value = '') })
  if (category.value) out.push({ label: t('audit.chip.category', { v: category.value }), clear: () => (category.value = '') })
  if (model.value.trim()) out.push({ label: t('audit.chip.model', { v: model.value.trim() }), clear: () => (model.value = '') })
  if (ip.value.trim()) out.push({ label: t('audit.chip.ip', { v: ip.value.trim() }), clear: () => (ip.value = '') })
  if (path.value.trim()) out.push({ label: t('audit.chip.path', { v: path.value.trim() }), clear: () => (path.value = '') })
  if (q.value.trim()) out.push({ label: t('audit.chip.q', { v: q.value.trim() }), clear: () => (q.value = '') })
  if (sinceIdx.value > 0) {
    out.push({
      label: t('audit.chip.since', { v: t(SINCE_OPTIONS[sinceIdx.value].labelKey) }),
      clear: () => (sinceIdx.value = 0),
    })
  }
  return out
})

function clearAll(): void {
  decision.value = ''
  source.value = ''
  channelId.value = ''
  ruleId.value = ''
  riskLevel.value = ''
  category.value = ''
  model.value = ''
  ip.value = ''
  path.value = ''
  q.value = ''
  sinceIdx.value = 0
}

// --- 详情抽屉 ---

function openDetail(e: LogEntry): void {
  selected.value = e
}

function closeDetail(): void {
  selected.value = null
}

function onKeydown(e: KeyboardEvent): void {
  if (e.key === 'Escape' && selected.value) closeDetail()
}

function categoriesOf(e: LogEntry): string[] {
  return (e.categories || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
}

const detailParsed = computed<{ data: LogDetail | null; raw: string; invalid: boolean }>(() => {
  const raw = selected.value?.detail?.trim() ?? ''
  if (!raw) return { data: null, raw: '', invalid: false }
  try {
    const parsed = JSON.parse(raw) as LogDetail
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return { data: parsed, raw, invalid: false }
    }
    return { data: null, raw, invalid: true }
  } catch {
    return { data: null, raw, invalid: true }
  }
})

const detailLocalHits = computed(() => detailParsed.value.data?.local_hits ?? [])
const detailAttempts = computed(() => detailParsed.value.data?.attempts ?? [])
const detailImages = computed(() => detailParsed.value.data?.images ?? null)
const detailScopes = computed(() => detailParsed.value.data?.scopes ?? [])

// --- 处置 ---

let actionTimer: number | undefined

function flashAction(text: string, ok: boolean): void {
  if (actionTimer !== undefined) window.clearTimeout(actionTimer)
  actionMsg.value = { text, ok }
  actionTimer = window.setTimeout(() => (actionMsg.value = null), 6000)
}

async function banIp(ip: string): Promise<void> {
  const target = ip.trim()
  if (!target) return
  if (
    !(await confirmDialog({
      title: t('audit.action.ban', { ip: target }),
      message: t('audit.action.banConfirm', { ip: target }),
      confirmText: t('audit.action.banButton'),
      danger: true,
    }))
  )
    return
  actionMsg.value = null
  try {
    await api.addIpRule({
      pattern: target,
      kind: 'block',
      reason: t('audit.action.banReason'),
      permanent: false,
      duration_sec: 3600,
    })
    flashAction(t('audit.action.banOk', { ip: target }), true)
  } catch (e) {
    flashAction(t('audit.action.banFail', { msg: e instanceof Error ? e.message : String(e) }), false)
  }
}

onMounted(() => {
  void load()
  void loadModels()
  void loadFacets()
  window.addEventListener('keydown', onKeydown)
})
onBeforeUnmount(() => {
  if (debounceTimer !== undefined) window.clearTimeout(debounceTimer)
  if (actionTimer !== undefined) window.clearTimeout(actionTimer)
  window.removeEventListener('keydown', onKeydown)
})
</script>

<template>
  <div class="w-full px-margin-mobile py-margin-mobile md:px-margin md:py-margin flex flex-col gap-space-lg">
    <!-- 页头 -->
    <div class="flex flex-col lg:flex-row lg:items-end justify-between gap-space-md">
      <div class="flex flex-col gap-1">
        <h1 class="text-title-2 font-title-2 text-on-surface tracking-tight">{{ t('audit.title') }}</h1>
        <p class="text-subheadline font-subheadline text-on-surface-variant">{{ t('audit.sub') }}</p>
      </div>
      <div class="flex items-center gap-space-sm flex-wrap">
        <button
          type="button"
          class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-subheadline font-subheadline text-on-surface transition-all disabled:opacity-50"
          :disabled="exporting"
          @click="exportCsv"
        >
          <Icon :name="exporting ? 'loader' : 'download'" class="text-[16px]" :class="exporting ? 'animate-spin' : ''" />
          <span>{{ exporting ? t('audit.exporting') : t('audit.export') }}</span>
        </button>
        <button
          type="button"
          class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-subheadline font-subheadline text-on-surface transition-all disabled:opacity-50"
          :disabled="!chips.length"
          @click="clearAll"
        >
          <Icon name="filter-off" class="text-[16px]" />
          <span>{{ t('audit.clearFilters') }}</span>
        </button>
        <button
          type="button"
          class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-subheadline font-subheadline text-on-surface transition-all"
          :disabled="loading"
          @click="refresh"
        >
          <Icon name="refresh" class="text-[16px]" :class="loading ? 'animate-spin' : ''" />
          <span>{{ t('audit.refresh') }}</span>
        </button>
      </div>
    </div>

    <div
      v-if="exportError"
      class="flex items-center gap-2 px-space-md py-2.5 rounded-xl bg-error-container/20 border border-error/40 text-error"
    >
      <Icon name="alert-circle" class="text-[16px]" />
      <span class="text-subheadline font-subheadline">{{ exportError }}</span>
    </div>

    <!-- 24 小时真实计数 -->
    <section class="grid grid-cols-2 lg:grid-cols-4 gap-space-md">
      <div class="flex flex-col p-space-sm rounded-2xl bg-surface-container shadow-sm border border-hairline">
        <span class="eyebrow">{{ t('audit.stat.total') }}</span>
        <span class="text-title-3 font-title-3 text-on-surface mono">{{ num(stats24h.total) }}</span>
      </div>
      <div class="flex flex-col p-space-sm rounded-2xl bg-surface-container shadow-sm border border-hairline">
        <span class="eyebrow">{{ t('audit.stat.allowed') }}</span>
        <span class="text-title-3 font-title-3 text-secondary mono">{{ num(stats24h.allowed) }}</span>
      </div>
      <div class="flex flex-col p-space-sm rounded-2xl bg-surface-container shadow-sm border border-hairline">
        <span class="eyebrow">{{ t('audit.stat.blocked') }}</span>
        <span class="text-title-3 font-title-3 text-error mono">{{ num(stats24h.blocked) }}</span>
      </div>
      <div class="flex flex-col p-space-sm rounded-2xl bg-surface-container shadow-sm border border-hairline">
        <span class="eyebrow">{{ t('audit.stat.skipped') }}</span>
        <span class="text-title-3 font-title-3 text-on-surface-variant mono">{{ num(stats24h.skipped) }}</span>
      </div>
    </section>

    <!-- 筛选面板 -->
    <section class="flex flex-col gap-space-md p-space-md rounded-2xl bg-surface-container shadow-md border border-hairline">
      <div class="flex flex-col xl:flex-row xl:items-center gap-space-md flex-wrap">
        <div class="flex items-center gap-space-sm flex-wrap">
          <span class="eyebrow shrink-0">{{ t('audit.filter.decision') }}</span>
          <div class="inline-flex p-0.5 bg-surface-container-high rounded-lg flex-wrap">
            <button
              v-for="d in DECISIONS"
              :key="d.value"
              type="button"
              class="px-3 py-1 rounded-md text-caption-2 font-caption-2 transition-all"
              :class="decision === d.value ? 'bg-surface-bright text-on-surface shadow-sm font-semibold' : 'text-on-surface-variant hover:text-on-surface'"
              :title="d.code"
              @click="decision = d.value"
            >
              {{ t(d.labelKey) }}
            </button>
          </div>
        </div>

        <div class="flex items-center gap-space-sm flex-wrap">
          <span class="eyebrow shrink-0">{{ t('audit.filter.since') }}</span>
          <div class="inline-flex p-0.5 bg-surface-container-high rounded-lg flex-wrap">
            <button
              v-for="(o, i) in SINCE_OPTIONS"
              :key="o.labelKey"
              type="button"
              class="px-3 py-1 rounded-md text-caption-2 font-caption-2 transition-all"
              :class="sinceIdx === i ? 'bg-surface-bright text-on-surface shadow-sm font-semibold' : 'text-on-surface-variant hover:text-on-surface'"
              @click="sinceIdx = i"
            >
              {{ t(o.labelKey) }}
            </button>
          </div>
        </div>
      </div>

      <!-- 来源 / 渠道 / 规则 / 风险 / 分类 / 模型 -->
      <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-space-sm">
        <label class="flex flex-col gap-1.5">
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('audit.filter.source') }}</span>
          <SelectMenu v-model="source" :options="sourceOptions" :aria-label="t('audit.filter.source')" />
        </label>
        <label class="flex flex-col gap-1.5">
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('audit.filter.channel') }}</span>
          <SelectMenu v-model="channelId" :options="channelOptions" mono :aria-label="t('audit.filter.channel')" />
        </label>
        <label class="flex flex-col gap-1.5">
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('audit.filter.rule') }}</span>
          <SelectMenu v-model="ruleId" :options="ruleOptions" mono :aria-label="t('audit.filter.rule')" />
        </label>
        <label class="flex flex-col gap-1.5">
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('audit.filter.risk') }}</span>
          <SelectMenu v-model="riskLevel" :options="riskOptions" :aria-label="t('audit.filter.risk')" />
        </label>
        <label class="flex flex-col gap-1.5">
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('audit.filter.category') }}</span>
          <SelectMenu v-model="category" :options="categoryOptions" mono :aria-label="t('audit.filter.category')" />
        </label>
        <label class="flex flex-col gap-1.5">
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('audit.filter.model') }}</span>
          <SelectMenu v-model="model" :options="modelSelectOptions" mono :aria-label="t('audit.filter.model')" />
        </label>
      </div>

      <!-- 来源 IP / 路径 / 关键词 -->
      <div class="grid grid-cols-1 md:grid-cols-3 gap-space-sm">
        <label class="flex flex-col gap-1.5">
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('audit.filter.ip') }}</span>
          <input
            v-model="ip"
            type="text"
            :placeholder="t('audit.filter.ipPlaceholder')"
            spellcheck="false"
            class="w-full px-3 py-2 rounded-xl bg-surface-container-high text-on-surface text-subheadline font-subheadline focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset mono"
          />
        </label>
        <label class="flex flex-col gap-1.5">
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('audit.filter.path') }}</span>
          <input
            v-model="path"
            type="text"
            :placeholder="t('audit.filter.pathPlaceholder')"
            spellcheck="false"
            class="w-full px-3 py-2 rounded-xl bg-surface-container-high text-on-surface text-subheadline font-subheadline focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset mono"
          />
        </label>
        <label class="flex flex-col gap-1.5">
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('audit.filter.q', { snippet: snippetRecorded ? t('audit.filter.qSnippet') : '' }) }}</span>
          <input
            v-model="q"
            type="text"
            :placeholder="t('audit.filter.qPlaceholder')"
            spellcheck="false"
            class="w-full px-3 py-2 rounded-xl bg-surface-container-high text-on-surface text-subheadline font-subheadline focus:outline-none focus:bg-surface-container-highest transition-colors shadow-inset"
          />
        </label>
      </div>

      <div v-if="chips.length" class="flex items-center gap-space-xs flex-wrap">
        <span class="eyebrow">{{ t('audit.chips.title') }}</span>
        <button
          v-for="c in chips"
          :key="c.label"
          type="button"
          class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-surface-container-high hover:bg-surface-container-highest text-caption-2 font-caption-2 text-on-surface-variant transition-colors"
          @click="c.clear"
        >
          <span class="max-w-[16rem] truncate">{{ c.label }}</span>
          <Icon name="x" class="text-[12px]" />
        </button>
        <button type="button" class="text-caption-2 font-caption-2 text-primary hover:underline" @click="clearAll">
          {{ t('audit.chips.clearAll') }}
        </button>
      </div>
    </section>

    <!-- 列表 -->
    <section class="flex flex-col rounded-2xl bg-surface-container shadow-lg border border-hairline overflow-hidden">
      <div class="px-space-md py-space-sm border-b border-hairline flex items-center justify-between flex-wrap gap-space-xs">
        <div class="flex items-center gap-space-sm">
          <span class="text-subheadline font-subheadline text-on-surface">{{ t('audit.stream') }}</span>
          <span v-if="loading" class="text-caption-2 font-caption-2 text-outline">{{ t('audit.querying') }}</span>
        </div>
        <div class="flex items-center gap-space-sm">
          <span
            v-if="actionMsg"
            class="inline-flex items-center gap-1 text-caption-1 font-caption-1"
            :class="actionMsg.ok ? 'text-secondary' : 'text-error'"
          >
            <Icon :name="actionMsg.ok ? 'check-circle' : 'alert-circle'" class="text-[14px]" />
            {{ actionMsg.text }}
          </span>
          <span v-if="loadError" class="text-caption-1 font-caption-1 text-error">{{ loadError }}</span>
          <span v-else class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('audit.totalRecords', { n: num(total) }) }}</span>
        </div>
      </div>

      <div class="max-h-[32rem] overflow-auto">
        <table class="w-full min-w-[86rem] text-left border-collapse">
          <thead class="sticky top-0 z-10 bg-surface-container-high">
            <tr class="text-caption-2 font-caption-2 text-on-surface-variant">
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('audit.col.time') }}</th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('audit.col.path') }}</th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('audit.col.model') }}</th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('audit.col.decision') }}</th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('audit.col.risk') }}</th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('audit.col.source') }}</th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('audit.col.categories') }}</th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('audit.col.score') }}</th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('audit.col.latency') }}</th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('audit.col.ip') }}</th>
              <th class="px-space-sm py-2.5 font-medium">{{ t('audit.col.reason') }}</th>
              <th class="px-space-sm py-2.5 font-medium min-w-[14rem]">{{ t('audit.col.snippet') }}</th>
              <th class="px-space-sm py-2.5"><span class="sr-only">{{ t('audit.col.actions') }}</span></th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="e in items"
              :key="e.id"
              class="border-t border-hairline hover:bg-surface-container-high/60 cursor-pointer transition-colors align-top"
              @click="openDetail(e)"
            >
              <td class="px-space-sm py-2.5 whitespace-nowrap">
                <span class="font-code-body text-code-body text-on-surface mono">{{ clockOf(e.ts) }}</span>
                <span class="block text-caption-2 font-caption-2 text-outline mono">#{{ e.id }}</span>
              </td>
              <td class="px-space-sm py-2.5">
                <span class="inline-flex px-1.5 py-0.5 rounded text-code-badge font-code-badge mono" :class="methodClass(e.method)">
                  {{ e.method }}
                </span>
                <span class="block font-code-body text-code-body text-on-surface-variant mono truncate max-w-[18rem]" :title="e.path">
                  {{ e.path }}
                </span>
              </td>
              <td class="px-space-sm py-2.5">
                <span class="font-code-body text-code-body text-on-surface-variant mono">{{ e.model || '-' }}</span>
              </td>
              <td class="px-space-sm py-2.5 whitespace-nowrap">
                <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-code-badge font-code-badge" :class="decisionStyle(e.decision).badge">
                  <span class="h-1.5 w-1.5 rounded-full" :class="decisionStyle(e.decision).dot"></span>
                  <span>{{ decisionStyle(e.decision).label }}</span>
                </span>
                <span class="block text-caption-2 font-caption-2 text-outline mono">{{ decisionStyle(e.decision).code }}</span>
              </td>
              <td class="px-space-sm py-2.5 whitespace-nowrap">
                <span
                  v-if="e.risk_level"
                  class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-code-badge font-code-badge"
                  :class="riskStyle(e.risk_level).badge"
                >
                  <span class="h-1.5 w-1.5 rounded-full" :class="riskStyle(e.risk_level).dot"></span>
                  {{ riskStyle(e.risk_level).label }}
                </span>
                <span v-else class="text-caption-2 font-caption-2 text-outline">-</span>
              </td>
              <td class="px-space-sm py-2.5">
                <span class="text-caption-1 font-caption-1 text-on-surface">{{ sourceLabel(e.source) }}</span>
                <span v-if="e.channel_id || e.channel_name" class="block text-caption-2 font-caption-2 text-outline mono truncate max-w-[14rem]" :title="`${e.channel_name || ''} ${e.channel_id || ''}`">
                  {{ e.channel_name || e.channel_id }}
                </span>
                <span v-if="e.rule_id || e.rule_name" class="block text-caption-2 font-caption-2 text-outline truncate max-w-[14rem]" :title="`${e.rule_name || ''} ${e.rule_id || ''}`">
                  {{ e.rule_name || e.rule_id }}
                </span>
              </td>
              <td class="px-space-sm py-2.5">
                <div v-if="categoriesOf(e).length" class="flex items-center gap-1 flex-wrap max-w-[12rem]">
                  <span
                    v-for="c in categoriesOf(e).slice(0, 4)"
                    :key="c"
                    class="inline-flex px-1.5 py-0.5 rounded bg-surface-container-high text-caption-2 font-caption-2 text-on-surface-variant"
                  >
                    {{ c }}
                  </span>
                  <span v-if="categoriesOf(e).length > 4" class="text-caption-2 font-caption-2 text-outline">+{{ categoriesOf(e).length - 4 }}</span>
                </div>
                <span v-else class="text-caption-2 font-caption-2 text-outline">-</span>
              </td>
              <td class="px-space-sm py-2.5">
                <span class="font-code-body text-code-body mono" :class="decisionStyle(e.decision).text">{{ score(e.score) }}</span>
                <span class="block mt-1 w-14 h-1 bg-surface-container-highest rounded-full overflow-hidden">
                  <span class="block h-1 rounded-full" :class="decisionStyle(e.decision).bar" :style="{ width: scoreWidth(e.score) + '%' }"></span>
                </span>
              </td>
              <td class="px-space-sm py-2.5 whitespace-nowrap">
                <span class="font-code-body text-code-body text-on-surface-variant mono">{{ e.latency_ms }} ms</span>
              </td>
              <td class="px-space-sm py-2.5 whitespace-nowrap">
                <span class="font-code-body text-code-body text-on-surface-variant mono">{{ e.ip || '-' }}</span>
              </td>
              <td class="px-space-sm py-2.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant line-clamp-2">{{ e.reason || '-' }}</span>
              </td>
              <td class="px-space-sm py-2.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant line-clamp-2 break-all">{{ e.snippet || (snippetRecorded ? '-' : snippetPlaceholder) }}</span>
              </td>
              <td class="px-space-sm py-2.5 text-right">
                <span class="inline-flex items-center gap-1">
                  <button
                    v-if="e.ip"
                    type="button"
                    class="inline-flex items-center justify-center p-1 rounded-lg text-error hover:bg-error-container transition-colors"
                    :title="t('audit.action.ban', { ip: e.ip })"
                    :aria-label="t('audit.action.ban', { ip: e.ip })"
                    @click.stop="banIp(e.ip)"
                  >
                    <Icon name="ban" class="text-[15px]" />
                  </button>
                  <Icon name="chevron-right" class="text-outline text-[16px]" />
                </span>
              </td>
            </tr>
          </tbody>
        </table>

        <div v-if="!items.length && !loading" class="flex flex-col items-center justify-center gap-1.5 py-space-xl">
          <Icon name="search" class="text-outline text-[24px]" />
          <span class="text-subheadline font-subheadline text-on-surface-variant">{{ t('audit.empty') }}</span>
          <span class="text-caption-2 font-caption-2 text-outline">
            {{ chips.length ? t('audit.emptyFiltered') : t('audit.emptyNone') }}
          </span>
        </div>
      </div>

      <!-- 服务端分页 -->
      <div class="px-space-md py-space-sm border-t border-hairline flex items-center justify-between flex-wrap gap-space-sm">
        <span class="text-caption-1 font-caption-1 text-on-surface-variant">
          {{ items.length ? t('audit.paging.showing', { from: num(offset + 1), to: num(offset + items.length), total: num(total) }) : t('audit.totalRecords', { n: num(total) }) }}
          <span class="text-outline">{{ t('audit.paging.perPage', { n: PAGE_SIZE }) }}</span>
        </span>
        <div class="flex items-center gap-space-sm">
          <button
            type="button"
            class="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-surface-container-high hover:bg-surface-container-highest text-caption-1 font-caption-1 text-on-surface transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
            :disabled="!canPrev || loading"
            @click="go(-1)"
          >
            <Icon name="chevron-left" class="text-[14px]" />
            <span>{{ t('audit.prev') }}</span>
          </button>
          <span class="text-caption-1 font-caption-1 text-on-surface-variant whitespace-nowrap">
            {{ t('audit.paging.pageOf', { page, pages }) }}
          </span>
          <button
            type="button"
            class="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-surface-container-high hover:bg-surface-container-highest text-caption-1 font-caption-1 text-on-surface transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
            :disabled="!canNext || loading"
            @click="go(1)"
          >
            <span>{{ t('audit.next') }}</span>
            <Icon name="chevron-right" class="text-[14px]" />
          </button>
        </div>
      </div>
    </section>

    <!-- 详情抽屉 -->
    <Transition
      enter-active-class="transition-transform duration-200 ease-out"
      enter-from-class="translate-x-full"
      leave-active-class="transition-transform duration-150 ease-in"
      leave-to-class="translate-x-full"
    >
      <aside
        v-if="selected"
        class="fixed top-16 right-0 bottom-0 w-[460px] max-w-full z-40 bg-surface-container-low border-l border-hairline shadow-overlay flex flex-col"
      >
        <div class="shrink-0 px-space-md py-space-sm border-b border-hairline flex items-center justify-between gap-space-sm">
          <div class="flex items-center gap-space-xs min-w-0">
            <Icon name="search-check" class="text-primary text-[18px] shrink-0" />
            <div class="flex flex-col min-w-0">
              <span class="text-headline font-headline text-on-surface">{{ t('audit.detail.title') }}</span>
              <span class="text-caption-2 font-caption-2 text-outline mono truncate">#{{ selected.id }} · {{ selected.path }}</span>
            </div>
          </div>
          <button
            type="button"
            class="p-1 rounded-lg text-on-surface-variant hover:bg-surface-container-high transition-colors shrink-0"
            :aria-label="t('audit.detail.close')"
            @click="closeDetail"
          >
            <Icon name="x" class="text-[18px]" />
          </button>
        </div>

        <div class="flex-1 min-h-0 overflow-auto overscroll-contain px-space-md py-space-md flex flex-col gap-space-md">
          <!-- 判定结论 -->
          <div class="shrink-0 flex items-center justify-between gap-space-sm p-space-sm rounded-xl" :class="decisionStyle(selected.decision).badge">
            <div class="flex items-center gap-2 flex-wrap">
              <span class="h-2.5 w-2.5 rounded-full" :class="decisionStyle(selected.decision).dot"></span>
              <span class="text-headline font-headline">{{ decisionStyle(selected.decision).label }}</span>
              <span class="text-caption-2 font-caption-2 opacity-80 mono">{{ decisionStyle(selected.decision).code }}</span>
              <span
                v-if="selected.risk_level"
                class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-code-badge font-code-badge"
                :class="riskStyle(selected.risk_level).badge"
              >
                <span class="h-1.5 w-1.5 rounded-full" :class="riskStyle(selected.risk_level).dot"></span>
                {{ riskStyle(selected.risk_level).label }}
              </span>
            </div>
            <span class="text-title-3 font-title-3 mono shrink-0">{{ score(selected.score) }}</span>
          </div>

          <!-- 全部已持久化字段 -->
          <div class="shrink-0 flex flex-col rounded-xl bg-surface-container overflow-hidden">
            <div class="px-space-sm py-2 border-b border-hairline">
              <span class="eyebrow">{{ t('audit.detail.persisted') }}</span>
            </div>
            <dl class="divide-y divide-hairline">
              <div class="flex items-start justify-between gap-space-sm px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant shrink-0">{{ t('audit.field.id') }}</dt>
                <dd class="text-caption-1 font-caption-1 text-on-surface mono text-right">{{ selected.id }}</dd>
              </div>
              <div class="flex items-start justify-between gap-space-sm px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant shrink-0">{{ t('audit.field.time') }}</dt>
                <dd class="text-caption-1 font-caption-1 text-on-surface mono text-right">{{ dateTimeOf(selected.ts) }}</dd>
              </div>
              <div class="flex items-start justify-between gap-space-sm px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant shrink-0">{{ t('audit.field.method') }}</dt>
                <dd class="text-caption-1 font-caption-1 text-on-surface mono text-right">{{ selected.method }}</dd>
              </div>
              <div class="flex items-start justify-between gap-space-sm px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant shrink-0">{{ t('audit.field.path') }}</dt>
                <dd class="text-caption-1 font-caption-1 text-on-surface mono text-right break-all">{{ selected.path }}</dd>
              </div>
              <div class="flex items-start justify-between gap-space-sm px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant shrink-0">{{ t('audit.field.kind') }}</dt>
                <dd class="text-caption-1 font-caption-1 text-on-surface mono text-right">{{ selected.kind || '-' }}</dd>
              </div>
              <div class="flex items-start justify-between gap-space-sm px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant shrink-0">{{ t('audit.field.source') }}</dt>
                <dd class="text-caption-1 font-caption-1 text-on-surface text-right">{{ sourceLabel(selected.source) }}</dd>
              </div>
              <div class="flex items-start justify-between gap-space-sm px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant shrink-0">{{ t('audit.field.channel') }}</dt>
                <dd class="text-caption-1 font-caption-1 text-on-surface mono text-right break-all">
                  {{ selected.channel_name || selected.channel_id || '-' }}
                  <span v-if="selected.channel_name && selected.channel_id" class="block text-caption-2 font-caption-2 text-outline">{{ selected.channel_id }}</span>
                </dd>
              </div>
              <div class="flex items-start justify-between gap-space-sm px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant shrink-0">{{ t('audit.field.rule') }}</dt>
                <dd class="text-caption-1 font-caption-1 text-on-surface text-right break-all">
                  {{ selected.rule_name || selected.rule_id || '-' }}
                  <span v-if="selected.rule_name && selected.rule_id" class="block text-caption-2 font-caption-2 text-outline mono">{{ selected.rule_id }}</span>
                </dd>
              </div>
              <div class="flex items-start justify-between gap-space-sm px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant shrink-0">{{ t('audit.field.risk') }}</dt>
                <dd class="text-caption-1 font-caption-1 text-on-surface text-right">
                  <span v-if="selected.risk_level" class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-code-badge font-code-badge" :class="riskStyle(selected.risk_level).badge">
                    {{ riskStyle(selected.risk_level).label }}
                  </span>
                  <span v-else>-</span>
                </dd>
              </div>
              <div class="flex flex-col gap-1 px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('audit.field.categories') }}</dt>
                <dd v-if="categoriesOf(selected).length" class="flex items-center gap-1 flex-wrap">
                  <span
                    v-for="c in categoriesOf(selected)"
                    :key="c"
                    class="inline-flex px-1.5 py-0.5 rounded bg-surface-container-high text-caption-2 font-caption-2 text-on-surface-variant"
                  >
                    {{ c }}
                  </span>
                </dd>
                <dd v-else class="text-caption-1 font-caption-1 text-on-surface-variant">-</dd>
              </div>
              <div class="flex items-start justify-between gap-space-sm px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant shrink-0">{{ t('audit.field.model') }}</dt>
                <dd class="text-caption-1 font-caption-1 text-on-surface mono text-right break-all">{{ selected.model || '-' }}</dd>
              </div>
              <div class="flex items-start justify-between gap-space-sm px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant shrink-0">{{ t('audit.field.score') }}</dt>
                <dd class="text-caption-1 font-caption-1 text-on-surface mono text-right">{{ score(selected.score) }}</dd>
              </div>
              <div class="flex items-start justify-between gap-space-sm px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant shrink-0">{{ t('audit.field.traceId') }}</dt>
                <dd class="text-caption-1 font-caption-1 text-on-surface mono text-right break-all">{{ selected.trace_id || '-' }}</dd>
              </div>
              <div class="flex items-start justify-between gap-space-sm px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant shrink-0">{{ t('audit.field.latency') }}</dt>
                <dd class="text-caption-1 font-caption-1 text-on-surface mono text-right">{{ selected.latency_ms }} ms</dd>
              </div>
              <div class="flex items-start justify-between gap-space-sm px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant shrink-0">{{ t('audit.field.inspect') }}</dt>
                <dd class="text-caption-1 font-caption-1 text-on-surface mono text-right">
                  {{ selected.inspect_ms != null ? selected.inspect_ms + ' ms' : '-' }}
                </dd>
              </div>
              <div class="flex flex-col gap-0.5 px-space-sm py-2">
                <div class="flex items-start justify-between gap-space-sm">
                  <dt class="text-caption-1 font-caption-1 text-on-surface-variant shrink-0">{{ t('audit.field.upstream') }}</dt>
                  <dd class="text-caption-1 font-caption-1 text-on-surface mono text-right">
                    {{ selected.upstream_ms != null ? selected.upstream_ms + ' ms' : t('audit.field.notForwarded') }}
                  </dd>
                </div>
                <span v-if="selected.upstream_ms != null" class="text-caption-2 font-caption-2 text-outline text-right">
                  {{ t('audit.upstreamNote') }}
                </span>
              </div>
              <div class="flex items-start justify-between gap-space-sm px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant shrink-0">{{ t('audit.field.ip') }}</dt>
                <dd class="text-caption-1 font-caption-1 text-on-surface mono text-right">{{ selected.ip || '-' }}</dd>
              </div>
              <div class="flex flex-col gap-1 px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('audit.field.reason') }}</dt>
                <dd class="text-caption-1 font-caption-1 text-on-surface break-words">{{ selected.reason || '-' }}</dd>
              </div>
              <div class="flex flex-col gap-1 px-space-sm py-2">
                <dt class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('audit.field.snippet') }}</dt>
                <dd
                  v-if="selected.snippet"
                  class="max-h-40 overflow-auto rounded-lg bg-surface-container-low px-2 py-1.5 text-caption-1 font-caption-1 text-on-surface whitespace-pre-wrap break-words"
                >{{ selected.snippet }}</dd>
                <dd v-else class="text-caption-1 font-caption-1 text-on-surface-variant">{{ snippetRecorded ? '-' : snippetPlaceholder }}</dd>
                <span v-if="!snippetRecorded" class="text-caption-2 font-caption-2 text-outline">
                  {{ t('audit.snippetOffNote') }}
                </span>
              </div>
            </dl>
          </div>

          <!-- 审核详情 detail JSON -->
          <div class="shrink-0 flex flex-col rounded-xl bg-surface-container overflow-hidden">
            <div class="px-space-sm py-2 border-b border-hairline flex items-center justify-between gap-space-sm flex-wrap">
              <span class="eyebrow">{{ t('audit.detail.detailJson') }}</span>
              <div class="flex items-center gap-1.5 flex-wrap">
                <span v-if="detailParsed.data?.cached" class="inline-flex px-1.5 py-0.5 rounded bg-surface-bright text-caption-2 font-caption-2 text-on-surface-variant">{{ t('audit.detail.cached') }}</span>
                <span v-if="detailParsed.data?.unavailable" class="inline-flex px-1.5 py-0.5 rounded bg-tertiary-container/40 text-caption-2 font-caption-2 text-tertiary">{{ t('audit.detail.unavailable') }}</span>
                <span v-if="detailParsed.data?.error_code" class="inline-flex px-1.5 py-0.5 rounded bg-error-container text-caption-2 font-caption-2 text-error mono">{{ detailParsed.data.error_code }}</span>
              </div>
            </div>

            <div v-if="!detailParsed.raw" class="px-space-sm py-3 text-caption-1 font-caption-1 text-outline">
              {{ t('audit.detail.detailEmpty') }}
            </div>
            <div v-else-if="detailParsed.invalid" class="px-space-sm py-3 flex flex-col gap-1.5">
              <span class="text-caption-2 font-caption-2 text-tertiary">{{ t('audit.detail.detailInvalid') }}</span>
              <pre class="max-h-40 overflow-auto rounded-lg bg-surface-container-low px-2 py-1.5 text-caption-2 font-caption-2 text-on-surface whitespace-pre-wrap break-all">{{ detailParsed.raw }}</pre>
            </div>
            <div v-else class="flex flex-col divide-y divide-hairline">
              <span v-if="detailParsed.data?.truncated" class="px-space-sm py-2 text-caption-2 font-caption-2 text-tertiary">
                {{ t('audit.detail.truncated') }}
              </span>

              <template v-if="!detailParsed.data?.truncated">
              <!-- 本地规则命中 -->
              <div class="flex flex-col gap-space-xs px-space-sm py-2">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('audit.detail.localHits') }}</span>
                <div v-if="detailLocalHits.length" class="flex flex-col gap-space-xs">
                  <div v-for="(h, i) in detailLocalHits" :key="`${h.rule_id}-${i}`" class="flex flex-col gap-1 p-space-sm rounded-lg bg-surface-container-low">
                    <div class="flex items-center justify-between gap-space-sm flex-wrap">
                      <span class="text-caption-1 font-caption-1 text-on-surface">{{ h.rule_name || h.rule_id }}</span>
                      <div class="flex items-center gap-1.5">
                        <span class="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-code-badge font-code-badge" :class="actionStyle(h.action).badge">{{ actionStyle(h.action).label }}</span>
                        <span class="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-code-badge font-code-badge" :class="riskStyle(h.risk_level).badge">{{ riskStyle(h.risk_level).label }}</span>
                      </div>
                    </div>
                    <div class="flex items-center gap-space-sm flex-wrap text-caption-2 font-caption-2 text-outline">
                      <span v-if="h.rule_id" class="mono">{{ h.rule_id }}</span>
                      <span v-if="h.category">{{ h.category }}</span>
                      <span v-if="h.severity">{{ severityLabel(h.severity) }}</span>
                      <span v-if="h.scope">{{ scopeLabel(h.scope) }}</span>
                    </div>
                    <span v-if="h.matched" class="text-caption-2 font-caption-2 text-on-surface-variant break-all">
                      {{ t('audit.detail.matched') }}：<span class="mono">{{ h.matched }}</span>
                    </span>
                    <span v-if="h.context" class="text-caption-2 font-caption-2 text-on-surface-variant break-all whitespace-pre-wrap">
                      {{ t('audit.detail.context') }}：{{ h.context }}
                    </span>
                  </div>
                </div>
                <span v-else class="text-caption-2 font-caption-2 text-outline">{{ t('audit.detail.noHits') }}</span>
              </div>

              <!-- 渠道尝试 -->
              <div class="flex flex-col gap-space-xs px-space-sm py-2">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('audit.detail.attempts') }}</span>
                <div v-if="detailAttempts.length" class="flex flex-col gap-space-xs">
                  <div v-for="(a, i) in detailAttempts" :key="`${a.channel_id}-${i}`" class="flex flex-col gap-1 p-space-sm rounded-lg bg-surface-container-low">
                    <div class="flex items-center justify-between gap-space-sm flex-wrap">
                      <span class="text-caption-1 font-caption-1 text-on-surface">{{ a.channel_name || a.channel_id }}</span>
                      <span class="inline-flex px-1.5 py-0.5 rounded bg-surface-bright text-caption-2 font-caption-2 text-on-surface-variant mono">{{ a.status }}</span>
                    </div>
                    <div class="flex items-center gap-space-sm flex-wrap text-caption-2 font-caption-2 text-outline">
                      <span v-if="a.provider" class="mono">{{ a.provider }}</span>
                      <span v-if="a.model" class="mono">{{ a.model }}</span>
                      <span v-if="a.error_code" class="text-error mono">{{ a.error_code }}</span>
                      <span v-if="a.http_status">HTTP {{ a.http_status }}</span>
                      <span v-if="a.latency_ms != null">{{ a.latency_ms }} ms</span>
                      <span v-if="a.input_clamped" class="text-tertiary">{{ t('audit.detail.inputClamped') }}</span>
                    </div>
                  </div>
                </div>
                <span v-else class="text-caption-2 font-caption-2 text-outline">{{ t('audit.detail.noAttempts') }}</span>
              </div>

              <!-- 图片摘要 -->
              <div class="flex flex-col gap-space-xs px-space-sm py-2">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('audit.detail.images') }}</span>
                <div v-if="detailImages" class="flex flex-col gap-1 p-space-sm rounded-lg bg-surface-container-low text-caption-2 font-caption-2">
                  <div class="flex items-center gap-space-sm flex-wrap">
                    <span class="text-on-surface-variant">{{ t('audit.detail.imageMode') }}：<span class="mono text-on-surface">{{ detailImages.mode || '-' }}</span></span>
                    <span class="text-on-surface-variant">{{ t('audit.detail.imageTotal') }}：<span class="mono text-on-surface">{{ detailImages.total }}</span></span>
                    <span class="text-on-surface-variant">{{ t('audit.detail.imageReviewed') }}：<span class="mono text-on-surface">{{ detailImages.reviewed }}</span></span>
                    <span class="text-on-surface-variant">{{ t('audit.detail.imageSkipped') }}：<span class="mono text-on-surface">{{ detailImages.skipped }}</span></span>
                  </div>
                  <div class="flex items-center gap-space-sm flex-wrap">
                    <span v-if="detailImages.risk_level" class="text-on-surface-variant">{{ t('audit.detail.imageRisk') }}：<span :class="riskStyle(detailImages.risk_level).text">{{ riskStyle(detailImages.risk_level).label }}</span></span>
                    <span v-if="detailImages.text_risk" class="text-on-surface-variant">{{ t('audit.detail.imageTextRisk') }}：<span :class="riskStyle(detailImages.text_risk).text">{{ riskStyle(detailImages.text_risk).label }}</span></span>
                    <span v-if="detailImages.image_risk" class="text-on-surface-variant">{{ t('audit.detail.imageImageRisk') }}：<span :class="riskStyle(detailImages.image_risk).text">{{ riskStyle(detailImages.image_risk).label }}</span></span>
                  </div>
                  <span v-if="detailImages.providers?.length" class="text-on-surface-variant">
                    {{ t('audit.detail.imageProviders') }}：<span class="mono text-on-surface">{{ detailImages.providers.join(', ') }}</span>
                  </span>
                  <span v-if="detailImages.skipped_reason" class="text-on-surface-variant">
                    {{ t('audit.detail.imageSkippedReason') }}：<span class="mono text-on-surface">{{ detailImages.skipped_reason }}</span>
                  </span>
                </div>
                <span v-else class="text-caption-2 font-caption-2 text-outline">{{ t('audit.detail.noImages') }}</span>
              </div>

              <!-- 送检作用域 -->
              <div class="flex flex-col gap-space-xs px-space-sm py-2">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('audit.detail.scopes') }}</span>
                <div v-if="detailScopes.length" class="flex items-center gap-space-xs flex-wrap">
                  <span
                    v-for="s in detailScopes"
                    :key="s.scope"
                    class="inline-flex px-2 py-0.5 rounded-full bg-surface-container-low text-caption-2 font-caption-2 text-on-surface-variant"
                  >
                    {{ t('audit.detail.scopeChars', { scope: scopeLabel(s.scope), n: s.chars }) }}
                  </span>
                </div>
                <span v-else class="text-caption-2 font-caption-2 text-outline">{{ t('audit.detail.noScopes') }}</span>
              </div>
              </template>
            </div>
          </div>

          <!-- 未持久化字段 -->
          <div class="shrink-0 flex flex-col gap-space-sm p-space-sm rounded-xl border border-dashed border-outline-variant/60">
            <span class="eyebrow">{{ t('audit.detail.notPersisted') }}</span>
            <div class="flex flex-col gap-space-xs">
              <div class="flex items-center justify-between gap-space-sm">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('audit.missing.geo') }}</span>
                <NotConnected :reason="t('audit.missing.geoReason')" />
              </div>
            </div>
          </div>
        </div>

        <!-- 处置 -->
        <div class="shrink-0 px-space-md py-space-sm border-t border-hairline flex flex-col gap-space-xs">
          <span class="eyebrow">{{ t('audit.action.section') }}</span>
          <button
            v-if="selected.ip"
            type="button"
            class="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-error-container hover:bg-error-container/80 text-caption-1 font-caption-1 text-error transition-colors"
            @click="banIp(selected.ip)"
          >
            <Icon name="ban" class="text-[15px]" />
            <span>{{ t('audit.action.banButton') }}</span>
          </button>
          <span v-else class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('audit.action.banNoIp') }}</span>
          <span
            v-if="actionMsg"
            class="inline-flex items-center gap-1 text-caption-1 font-caption-1"
            :class="actionMsg.ok ? 'text-secondary' : 'text-error'"
          >
            <Icon :name="actionMsg.ok ? 'check-circle' : 'alert-circle'" class="text-[14px]" />
            {{ actionMsg.text }}
          </span>
        </div>
      </aside>
    </Transition>

    <!-- 抽屉遮罩 -->
    <Transition
      enter-active-class="transition-opacity duration-200"
      enter-from-class="opacity-0"
      leave-active-class="transition-opacity duration-150"
      leave-to-class="opacity-0"
    >
      <div v-if="selected" class="fixed inset-0 top-16 bg-black/40 z-30" @click="closeDetail"></div>
    </Transition>
  </div>
</template>
