<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import Icon from '../../components/Icon.vue'
import HintTip from '../../components/HintTip.vue'
import NotConnected from '../../components/NotConnected.vue'
import * as api from '../../api'
import { useConsole } from '../../console'
import { deltaPctText, num, pctText, providerBadge, providerLabel, sourceLabel } from '../../format'
import { useI18n } from '../../i18n'
import type { MessageKey } from '../../i18n/zh'
import type { ChannelUsage, RuleUsage, SourceCount, Stats, StatsResponse } from '../../types'
import TrendChart from './TrendChart.vue'
import ScoreDistribution from './ScoreDistribution.vue'

/**
 * 运行概览（驾驶舱）。
 *
 * 真实数据来源：`GET /api/stats?hours=`（区间总量、分桶序列、风险/分值分布、来源分布、
 * 渠道使用情况、本地规则命中排行）、`GET /api/stats/latency?hours=`（单请求总耗时分位数）
 * 与 `GET /api/state` 的 `stats24h`（首屏快照）。
 */
const { settings, channels, localRulesCount, stats24h } = useConsole()
const router = useRouter()
const { t } = useI18n()

function emptyStats(): Stats {
  return {
    total: 0,
    allowed: 0,
    blocked: 0,
    skipped: 0,
    errors: 0,
    risk_none: 0,
    risk_suspicious: 0,
    risk_risky: 0,
    risk_unavailable: 0,
    local_blocked: 0,
    model_blocked: 0,
  }
}

const RANGES: { label: string; hours: number; labelKey: MessageKey }[] = [
  { label: '1h', hours: 1, labelKey: 'range.1h' },
  { label: '6h', hours: 6, labelKey: 'range.6h' },
  { label: '24h', hours: 24, labelKey: 'range.24h' },
  { label: '7d', hours: 168, labelKey: 'range.7d' },
]

const rangeIdx = ref(2)
const range = computed(() => RANGES[rangeIdx.value])
const rangeText = computed(() => t(range.value.labelKey))

const stats = ref<Stats>({ ...emptyStats(), ...stats24h.value })
const series = ref<StatsResponse['series']>([])
const scoreBuckets = ref<number[]>([])
const unscored = ref(0)
const bucketSeconds = ref(0)
const peakPPS = ref(0)
const previous = ref<Stats | null>(null)
const sources = ref<SourceCount[]>([])
const channelsUsage = ref<ChannelUsage[]>([])
const rulesUsage = ref<RuleUsage[]>([])
const latency = ref<api.LatencyStats | null>(null)
const latencyError = ref('')
const loading = ref(false)
const loaded = ref(false)
const loadError = ref('')
const refreshedAt = ref<Date | null>(null)

async function loadStats(): Promise<void> {
  loading.value = true
  loadError.value = ''
  void loadLatency()
  try {
    const r = await api.getStats(range.value.hours)
    stats.value = {
      total: r.total ?? 0,
      allowed: r.allowed ?? 0,
      blocked: r.blocked ?? 0,
      skipped: r.skipped ?? 0,
      errors: r.errors ?? 0,
      risk_none: r.risk_none ?? 0,
      risk_suspicious: r.risk_suspicious ?? 0,
      risk_risky: r.risk_risky ?? 0,
      risk_unavailable: r.risk_unavailable ?? 0,
      local_blocked: r.local_blocked ?? 0,
      model_blocked: r.model_blocked ?? 0,
    }
    series.value = r.series ?? []
    scoreBuckets.value = r.score_buckets ?? []
    unscored.value = r.unscored ?? 0
    bucketSeconds.value = r.bucket_seconds ?? 0
    peakPPS.value = r.peak_pps ?? 0
    previous.value = r.previous ?? null
    sources.value = r.sources ?? []
    channelsUsage.value = r.channels ?? []
    rulesUsage.value = r.rules ?? []
    loaded.value = true
    refreshedAt.value = new Date()
  } catch (e) {
    loadError.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

async function loadLatency(): Promise<void> {
  try {
    latency.value = await api.getLatency(range.value.hours)
    latencyError.value = ''
  } catch (e) {
    latency.value = null
    latencyError.value = e instanceof Error ? e.message : String(e)
  }
}

const bucketLabel = computed(() => {
  const s = bucketSeconds.value
  if (!s) return ''
  if (s % 86400 === 0) return t('duration.days', { n: s / 86400 })
  if (s % 3600 === 0) return t('duration.hours', { n: s / 3600 })
  if (s % 60 === 0) return t('duration.minutes', { n: s / 60 })
  return t('duration.seconds', { n: s })
})

function selectRange(i: number): void {
  if (i === rangeIdx.value) return
  rangeIdx.value = i
  void loadStats()
}

let timer: number | undefined
onMounted(() => {
  if (stats24h.value) stats.value = { ...emptyStats(), ...stats24h.value }
  void loadStats()
  timer = window.setInterval(() => void loadStats(), 5000)
})
onBeforeUnmount(() => {
  if (timer !== undefined) window.clearInterval(timer)
})

const channelsEnabled = computed(() => channels.value.filter((c) => c.enabled).length)

const allowedRate = computed(() => pctText(stats.value.allowed, stats.value.total))
const blockedShare = computed(() => pctText(stats.value.blocked, stats.value.total))
const skippedShare = computed(() => pctText(stats.value.skipped, stats.value.total))
const errorShare = computed(() => pctText(stats.value.errors, stats.value.total))

const risk = computed(() => ({
  none: stats.value.risk_none,
  suspicious: stats.value.risk_suspicious,
  risky: stats.value.risk_risky,
  unavailable: stats.value.risk_unavailable,
}))

const sourcesMax = computed(() => Math.max(1, ...sources.value.map((s) => s.count)))
const rulesMax = computed(() => Math.max(1, ...rulesUsage.value.map((r) => r.hits)))

const adminHost = computed(() => (typeof location !== 'undefined' ? location.host : ''))

const totalDelta = computed(() => {
  const prev = previous.value
  if (!prev) return null
  return deltaPctText(stats.value.total, prev.total)
})
const totalDeltaUp = computed(() => (totalDelta.value ?? '').startsWith('+'))

const latencyDetail = computed(() => {
  const l = latency.value
  if (!l || l.count === 0) return ''
  return t('dash.latencyDetail', { p50: l.p50, p95: l.p95, count: num(l.count) })
})

const latencyCaption = computed(() => {
  if (latencyError.value) return t('dash.latencyFailedCaption')
  const l = latency.value
  if (!l || l.count === 0) return t('dash.latencyNoRecords')
  return l.sampled ? t('dash.latencySampled') : t('dash.latencyFull')
})
</script>

<template>
  <div class="w-full px-margin-mobile py-margin-mobile md:px-margin md:py-margin flex flex-col gap-space-lg">
    <!-- 环境辉光（纯装饰，无数据含义） -->
    <div class="relative w-full">
      <div class="absolute -top-12 -left-20 w-96 h-96 bg-primary/10 rounded-full blur-3xl pointer-events-none -z-10"></div>
      <div class="absolute top-20 right-0 w-80 h-80 bg-secondary/5 rounded-full blur-3xl pointer-events-none -z-10"></div>
    </div>

    <!-- 1. 驾驶舱横幅与实时遥测 -->
    <section class="relative overflow-hidden rounded-2xl bg-surface-container/90 backdrop-blur-2xl p-space-lg shadow-xl border border-hairline">
      <div class="flex flex-col lg:flex-row lg:items-center justify-between gap-space-md">
        <div class="flex items-start sm:items-center gap-space-md">
          <div class="relative flex items-center justify-center w-14 h-14 rounded-2xl bg-surface-bright shadow-inner">
            <Icon name="shield-lock" class="text-primary text-[32px]" />
            <span v-if="settings.enabled" class="absolute -top-1 -right-1 flex h-3.5 w-3.5">
              <span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-secondary opacity-75"></span>
              <span class="relative inline-flex rounded-full h-3.5 w-3.5 bg-secondary"></span>
            </span>
          </div>
          <div class="flex flex-col">
            <div class="flex items-center gap-space-xs flex-wrap">
              <h1 class="text-title-1 font-title-1 text-on-surface tracking-tight">{{ t('dash.title') }}</h1>
              <span class="inline-flex items-center px-2 py-0.5 rounded-full text-code-badge font-code-badge" :class="settings.llm_review_enabled ? 'bg-secondary/15 text-secondary' : 'bg-surface-bright text-on-surface-variant'">
                {{ t('dash.llmChip', { state: settings.llm_review_enabled ? t('common.on') : t('common.off') }) }}
              </span>
              <span class="inline-flex items-center px-2 py-0.5 rounded-full text-code-badge font-code-badge" :class="settings.local_rules_enabled ? 'bg-secondary/15 text-secondary' : 'bg-surface-bright text-on-surface-variant'">
                {{ t('dash.localChip', { state: settings.local_rules_enabled ? t('common.on') : t('common.off') }) }}
              </span>
              <span class="inline-flex items-center px-2 py-0.5 rounded-full text-caption-2 font-caption-2 bg-surface-bright text-on-surface-variant">
                {{ t('dash.adminHost', { host: adminHost }) }}
              </span>
            </div>
          </div>
        </div>

        <div class="grid grid-cols-2 sm:grid-cols-3 gap-space-sm bg-surface-container-high/60 p-space-sm rounded-xl">
          <div class="flex flex-col px-space-xs gap-0.5">
            <span class="eyebrow">{{ t('dash.forwarded', { range: rangeText }) }}</span>
            <span class="text-headline font-headline text-on-surface mono">{{ num(stats.total) }}</span>
          </div>
          <div class="flex flex-col px-space-xs gap-0.5">
            <span class="eyebrow">{{ t('dash.peakPps') }}</span>
            <span v-if="loaded" class="text-headline font-headline text-on-surface mono">
              {{ num(peakPPS) }}<span class="text-caption-2 font-caption-2 text-on-surface-variant ml-1">req/s</span>
            </span>
            <span v-else class="text-headline font-headline text-outline mono">—</span>
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('dash.peakPpsSub') }}</span>
          </div>
          <div class="flex flex-col px-space-xs gap-0.5">
            <span class="eyebrow">{{ t('dash.gwState') }}</span>
            <div class="flex items-center gap-1.5 mt-1">
              <span class="w-2 h-2 rounded-full" :class="settings.enabled ? 'bg-secondary' : 'bg-outline'"></span>
              <span class="text-caption-1 font-caption-1 font-semibold" :class="settings.enabled ? 'text-secondary' : 'text-outline'">
                {{ settings.enabled ? t('dash.active') : t('dash.disabled') }}
              </span>
            </div>
            <span class="text-caption-2 font-caption-2 text-outline">
              {{ settings.fail_open ? t('dash.failOpenOn') : t('dash.failCloseOn') }}
            </span>
          </div>
        </div>
      </div>
    </section>

    <!-- 2. 关键指标卡 -->
    <section class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-space-md">
      <div class="flex flex-col justify-between p-space-md rounded-2xl bg-surface-container shadow-md border border-hairline">
        <div class="flex items-center justify-between">
          <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('dash.card.total', { range: rangeText }) }}</span>
          <Icon name="swap-horiz" class="text-primary text-[18px]" />
        </div>
        <div class="my-space-sm">
          <div class="text-title-2 font-title-2 text-on-surface tracking-tight mono">{{ num(stats.total) }}</div>
          <div v-if="totalDelta" class="mt-0.5 flex items-center gap-1 text-caption-2 font-caption-2 text-on-surface-variant">
            <Icon :name="totalDeltaUp ? 'trending-up' : 'trending-down'" class="text-[14px]" />
            <span class="mono">{{ t('dash.card.totalDelta', { delta: totalDelta }) }}</span>
          </div>
          <div v-else-if="loaded" class="mt-0.5 text-caption-2 font-caption-2 text-outline">{{ t('dash.card.totalNoBase') }}</div>
        </div>
      </div>

      <div class="flex flex-col justify-between p-space-md rounded-2xl bg-surface-container shadow-md border border-hairline">
        <div class="flex items-center justify-between">
          <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('dash.card.allowed') }}</span>
          <span class="inline-flex items-center px-2 py-0.5 rounded-full text-code-badge font-code-badge bg-secondary/15 text-secondary">
            {{ t('dash.tag.normal') }}
          </span>
        </div>
        <div class="my-space-sm">
          <div class="text-title-2 font-title-2 text-on-surface tracking-tight mono">{{ allowedRate }}</div>
          <div class="text-caption-2 font-caption-2 text-outline mt-0.5">
            {{ t('dash.card.allowedCaption', { n: num(stats.allowed) }) }}
          </div>
        </div>
        <div class="w-full bg-surface-container-highest rounded-full h-1.5 overflow-hidden">
          <div class="bg-secondary h-1.5 rounded-full" :style="{ width: allowedRate === '-' ? '0%' : allowedRate }"></div>
        </div>
      </div>

      <div class="flex flex-col justify-between p-space-md rounded-2xl bg-surface-container shadow-md border border-hairline">
        <div class="flex items-center justify-between">
          <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('dash.card.blocked') }}</span>
          <span class="inline-flex items-center px-2 py-0.5 rounded-full text-code-badge font-code-badge bg-error-container text-error">
            {{ t('dash.tag.blocked') }}
          </span>
        </div>
        <div class="my-space-sm">
          <div class="text-title-2 font-title-2 text-error tracking-tight mono">{{ num(stats.blocked) }}</div>
          <div class="text-caption-2 font-caption-2 text-error/80 mt-0.5">
            {{ t('dash.card.blockedCaption', {
              share: blockedShare,
              local: num(stats.local_blocked),
              model: num(stats.model_blocked),
            }) }}
          </div>
        </div>
      </div>

      <div class="flex flex-col justify-between p-space-md rounded-2xl bg-surface-container shadow-md border border-hairline">
        <div class="flex items-center justify-between">
          <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('dash.card.skipped') }}</span>
          <Icon name="alt-route" class="text-outline text-[18px]" />
        </div>
        <div class="my-space-sm">
          <div class="text-title-2 font-title-2 text-on-surface tracking-tight mono">{{ num(stats.skipped) }}</div>
          <div class="text-caption-2 font-caption-2 text-outline mt-0.5">
            {{ t('dash.card.skippedCaption', { share: skippedShare }) }}
          </div>
        </div>
        <div class="w-full bg-surface-container-highest rounded-full h-1.5 overflow-hidden">
          <div class="bg-outline h-1.5 rounded-full" :style="{ width: skippedShare === '-' ? '0%' : skippedShare }"></div>
        </div>
      </div>

      <div class="flex flex-col justify-between p-space-md rounded-2xl bg-surface-container shadow-md border border-hairline">
        <div class="flex items-center justify-between">
          <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('dash.card.errors') }}</span>
          <span class="inline-flex items-center px-2 py-0.5 rounded-full text-code-badge font-code-badge bg-tertiary/15 text-tertiary">
            {{ t('dash.tag.failOpen') }}
          </span>
        </div>
        <div class="my-space-sm">
          <div class="text-title-2 font-title-2 text-tertiary tracking-tight mono">{{ num(stats.errors) }}</div>
          <div class="text-caption-2 font-caption-2 text-on-surface-variant mt-0.5">
            {{ t('dash.card.errorsCaption', { share: errorShare }) }}
          </div>
        </div>
        <div class="w-full bg-surface-container-highest rounded-full h-1.5 overflow-hidden">
          <div class="bg-tertiary h-1.5 rounded-full" :style="{ width: errorShare === '-' ? '0%' : errorShare }"></div>
        </div>
      </div>

      <div class="flex flex-col justify-between p-space-md rounded-2xl bg-surface-container shadow-md border border-hairline">
        <div class="flex items-center justify-between">
          <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('dash.card.latency') }}</span>
          <Icon name="gauge" class="text-primary text-[18px]" />
        </div>
        <div class="my-space-sm">
          <div v-if="latencyError" class="flex items-center gap-1.5 text-caption-1 font-caption-1 text-error">
            <Icon name="alert-circle" class="text-[16px] shrink-0" />
            <span class="break-all">{{ t('dash.latencyFailed') }}</span>
            <button
              type="button"
              class="shrink-0 px-2 py-0.5 rounded-md bg-error-container/40 hover:bg-error-container/60 text-caption-2 font-caption-2 transition-colors"
              @click="loadLatency"
            >
              {{ t('dash.latencyRetry') }}
            </button>
          </div>
          <template v-else-if="latency && latency.count > 0">
            <div class="text-title-2 font-title-2 text-primary tracking-tight mono">
              {{ latency.p99 }}<span class="text-caption-1 font-caption-1 text-on-surface-variant ml-1">ms</span>
            </div>
            <div class="text-caption-2 font-caption-2 text-on-surface-variant mt-0.5">{{ latencyDetail }}</div>
          </template>
          <NotConnected v-else :title="t('dash.latencyNoRecordsTitle')" :reason="t('dash.card.latencyReason')" />
        </div>
        <div class="flex items-center gap-1.5 text-caption-2 font-caption-2 text-outline">
          <span>{{ latencyCaption }}</span>
          <HintTip v-if="latency?.sampled" :text="t('dash.latencySampledTip')" />
          <HintTip v-else-if="latencyError" :text="latencyError" />
        </div>
      </div>
    </section>

    <!-- 3. 趋势与风险分布 -->
    <section class="grid grid-cols-1 xl:grid-cols-12 gap-space-lg">
      <div class="xl:col-span-7 flex flex-col p-space-lg rounded-2xl bg-surface-container shadow-lg border border-hairline">
        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-space-sm mb-space-md">
          <div class="flex flex-col">
            <span class="text-title-3 font-title-3 text-on-surface">{{ t('dash.trend', { range: rangeText }) }}</span>
            <span class="text-caption-1 font-caption-1 text-outline flex items-center gap-1.5">
              <span class="h-1.5 w-1.5 rounded-full bg-secondary animate-pulse"></span>
              {{ t('dash.refreshCycle', { time: refreshedAt ? refreshedAt.toLocaleTimeString() : '—' }) }}
            </span>
          </div>
          <div class="inline-flex p-0.5 bg-surface-container-high rounded-lg self-start">
            <button
              v-for="(r, i) in RANGES"
              :key="r.label"
              type="button"
              class="px-3 py-1 rounded-md text-caption-2 font-caption-2 transition-all"
              :class="i === rangeIdx ? 'bg-surface-bright text-on-surface shadow-sm font-semibold' : 'text-on-surface-variant hover:text-on-surface'"
              @click="selectRange(i)"
            >
              {{ r.label }}
            </button>
          </div>
        </div>

        <div class="flex items-center gap-space-md mb-space-sm text-caption-2 font-caption-2 flex-wrap">
          <div class="flex items-center gap-1.5">
            <span class="w-2.5 h-2.5 rounded-full bg-primary"></span>
            <span class="text-on-surface-variant">{{ t('dash.legend.total') }}</span>
          </div>
          <div class="flex items-center gap-1.5">
            <span class="w-2.5 h-2.5 rounded-full bg-secondary"></span>
            <span class="text-on-surface-variant">{{ t('dash.legend.allowed') }}</span>
          </div>
          <div class="flex items-center gap-1.5">
            <span class="w-2.5 h-2.5 rounded-full bg-error"></span>
            <span class="text-on-surface-variant">{{ t('dash.legend.blocked') }}</span>
          </div>
          <div class="flex items-center gap-1.5">
            <span class="w-2.5 h-2.5 rounded-full bg-tertiary"></span>
            <span class="text-on-surface-variant">{{ t('dash.legend.suspicious') }}</span>
          </div>
          <div class="flex items-center gap-1.5">
            <span class="w-2.5 h-2.5 rounded-full bg-error/60"></span>
            <span class="text-on-surface-variant">{{ t('dash.legend.risky') }}</span>
          </div>
          <div class="flex items-center gap-1.5">
            <span class="w-2.5 h-2.5 rounded-full bg-outline"></span>
            <span class="text-on-surface-variant">{{ t('dash.legend.unavailable') }}</span>
          </div>
        </div>

        <TrendChart :series="series" :bucket-seconds="bucketSeconds" :loaded="loaded" />

        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-space-xs pt-space-md text-caption-1 font-caption-1 text-on-surface-variant">
          <div class="flex items-center gap-1.5" :class="loadError ? 'text-error' : ''">
            <Icon :name="loadError ? 'alert-circle' : 'check-circle'" class="text-[16px]" :class="loadError ? 'text-error' : 'text-secondary'" />
            <span v-if="loadError">{{ t('dash.trendError', { msg: loadError }) }}</span>
            <span v-else>
              {{ t('dash.trendSummary', { range: rangeText, allowed: num(stats.allowed), blocked: num(stats.blocked) }) }}
            </span>
            <span class="shrink-0 inline-flex items-center">
              <Icon name="loader" class="text-[14px] text-outline" :class="loading ? 'animate-spin' : 'invisible'" />
              <span v-if="loading" class="sr-only">{{ t('dash.refreshing') }}</span>
            </span>
          </div>
          <span class="font-code-body text-code-body text-outline mono">
            GET /api/stats?hours={{ range.hours }}
            <template v-if="bucketLabel"> · {{ t('dash.bucketPer', { label: bucketLabel }) }}</template>
            <template v-if="series.length"> · {{ t('dash.bucketCount', { n: series.length }) }}</template>
          </span>
        </div>
      </div>

      <div class="xl:col-span-5 flex flex-col p-space-lg rounded-2xl bg-surface-container shadow-lg border border-hairline">
        <div class="flex items-center justify-between mb-space-sm">
          <div class="flex flex-col">
            <span class="text-title-3 font-title-3 text-on-surface">{{ t('dash.scoreTitle') }}</span>
            <span class="text-caption-1 font-caption-1 text-outline">{{ t('dash.scoreSub', { range: rangeText }) }}</span>
          </div>
          <Icon name="donut" class="text-outline text-[20px]" />
        </div>
        <ScoreDistribution :risk="risk" :counts="scoreBuckets" :unscored="unscored" :loaded="loaded" />
        <div class="flex items-center justify-end pt-space-xs">
          <button
            type="button"
            class="inline-flex items-center gap-1 text-caption-1 font-caption-1 text-primary hover:underline"
            @click="router.push({ name: 'audit' })"
          >
            {{ t('dash.viewAudit') }}
            <Icon name="chevron-right" class="text-[14px]" />
          </button>
        </div>
      </div>
    </section>

    <!-- 4. 来源分布与本地规则命中 Top -->
    <section class="grid grid-cols-1 xl:grid-cols-2 gap-space-lg">
      <div class="flex flex-col p-space-lg rounded-2xl bg-surface-container shadow-lg border border-hairline">
        <div class="flex items-center justify-between mb-space-md">
          <div class="flex flex-col">
            <span class="text-title-3 font-title-3 text-on-surface">{{ t('dash.sourcesTitle') }}</span>
            <span class="text-caption-1 font-caption-1 text-outline">{{ t('dash.sourcesSub', { range: rangeText }) }}</span>
          </div>
          <Icon name="layers" class="text-outline text-[20px]" />
        </div>
        <div v-if="sources.length" class="flex flex-col gap-space-sm">
          <div v-for="s in sources" :key="s.source" class="flex flex-col gap-1">
            <div class="flex items-center justify-between text-caption-2 font-caption-2">
              <span class="text-on-surface">{{ sourceLabel(s.source) }}</span>
              <div class="flex items-center gap-2 shrink-0">
                <span class="mono text-on-surface">{{ num(s.count) }}</span>
                <span class="mono text-outline w-14 text-right">{{ pctText(s.count, stats.total) }}</span>
              </div>
            </div>
            <div class="w-full bg-surface-container-highest rounded-full h-2 overflow-hidden">
              <div class="h-2 rounded-full bg-primary/70 transition-all" :style="{ width: `${(s.count / sourcesMax) * 100}%` }"></div>
            </div>
          </div>
        </div>
        <div v-else class="flex-1 flex items-center justify-center py-space-lg">
          <span class="text-caption-1 font-caption-1 text-outline">{{ t('dash.sourcesEmpty') }}</span>
        </div>
      </div>

      <div class="flex flex-col p-space-lg rounded-2xl bg-surface-container shadow-lg border border-hairline">
        <div class="flex items-center justify-between mb-space-md">
          <div class="flex flex-col">
            <span class="text-title-3 font-title-3 text-on-surface">{{ t('dash.rulesTitle') }}</span>
            <span class="text-caption-1 font-caption-1 text-outline">{{ t('dash.rulesSub', { range: rangeText }) }}</span>
          </div>
          <Icon name="rule" class="text-outline text-[20px]" />
        </div>
        <div v-if="rulesUsage.length" class="flex flex-col gap-space-sm">
          <div v-for="r in rulesUsage" :key="r.rule_id" class="flex flex-col gap-1">
            <div class="flex items-center justify-between gap-space-sm text-caption-2 font-caption-2">
              <div class="flex items-center gap-1.5 min-w-0">
                <span class="text-on-surface truncate">{{ r.rule_name || r.rule_id }}</span>
                <span v-if="r.category" class="text-outline shrink-0">{{ r.category }}</span>
              </div>
              <div class="flex items-center gap-2 shrink-0">
                <span class="mono text-on-surface">{{ t('dash.rulesHits', { n: num(r.hits) }) }}</span>
                <span class="mono text-error">{{ t('dash.rulesBlocked', { n: num(r.blocked) }) }}</span>
              </div>
            </div>
            <div class="w-full bg-surface-container-highest rounded-full h-2 overflow-hidden">
              <div class="h-2 rounded-full bg-tertiary transition-all" :style="{ width: `${(r.hits / rulesMax) * 100}%` }"></div>
            </div>
          </div>
        </div>
        <div v-else class="flex-1 flex items-center justify-center py-space-lg">
          <span class="text-caption-1 font-caption-1 text-outline">{{ t('dash.rulesEmpty') }}</span>
        </div>
      </div>
    </section>

    <!-- 5. 审核渠道使用情况 -->
    <section class="flex flex-col rounded-2xl bg-surface-container shadow-lg border border-hairline overflow-hidden">
      <div class="px-space-lg py-space-md border-b border-hairline flex items-center justify-between gap-space-sm flex-wrap">
        <div class="flex flex-col">
          <span class="text-title-3 font-title-3 text-on-surface">{{ t('dash.channelsTitle') }}</span>
          <span class="text-caption-1 font-caption-1 text-outline">{{ t('dash.channelsSub', { range: rangeText }) }}</span>
        </div>
        <Icon name="hub" class="text-outline text-[20px]" />
      </div>
      <div v-if="channelsUsage.length" class="overflow-auto">
        <table class="w-full min-w-[44rem] text-left border-collapse">
          <thead class="bg-surface-container-high">
            <tr class="text-caption-2 font-caption-2 text-on-surface-variant">
              <th class="px-space-md py-2.5 font-medium">{{ t('dash.channelsCol.name') }}</th>
              <th class="px-space-md py-2.5 font-medium">{{ t('dash.channelsCol.provider') }}</th>
              <th class="px-space-md py-2.5 font-medium text-right">{{ t('dash.channelsCol.total') }}</th>
              <th class="px-space-md py-2.5 font-medium text-right">{{ t('dash.channelsCol.blocked') }}</th>
              <th class="px-space-md py-2.5 font-medium text-right">{{ t('dash.channelsCol.errors') }}</th>
              <th class="px-space-md py-2.5 font-medium text-right">{{ t('dash.channelsCol.latency') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="c in channelsUsage" :key="c.channel_id" class="border-t border-hairline">
              <td class="px-space-md py-2.5">
                <span class="text-subheadline font-subheadline text-on-surface">{{ c.channel_name || c.channel_id }}</span>
                <span class="block text-caption-2 font-caption-2 text-outline mono">{{ c.channel_id }}</span>
              </td>
              <td class="px-space-md py-2.5">
                <span class="inline-flex items-center px-2 py-0.5 rounded-full text-code-badge font-code-badge" :class="providerBadge(c.provider)">
                  {{ c.provider ? providerLabel(c.provider) : '-' }}
                </span>
              </td>
              <td class="px-space-md py-2.5 text-right font-code-body text-code-body text-on-surface mono">{{ num(c.total) }}</td>
              <td class="px-space-md py-2.5 text-right font-code-body text-code-body mono" :class="c.blocked ? 'text-error' : 'text-on-surface-variant'">{{ num(c.blocked) }}</td>
              <td class="px-space-md py-2.5 text-right font-code-body text-code-body mono" :class="c.errors ? 'text-tertiary' : 'text-on-surface-variant'">{{ num(c.errors) }}</td>
              <td class="px-space-md py-2.5 text-right font-code-body text-code-body text-on-surface-variant mono">{{ Math.round(c.avg_latency_ms) }} ms</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-else class="flex items-center justify-center py-space-lg">
        <span class="text-caption-1 font-caption-1 text-outline">{{ t('dash.channelsEmpty') }}</span>
      </div>
    </section>

    <!-- 6. 运行实例与拓扑 -->
    <section class="flex flex-col gap-space-md">
      <div class="flex items-center justify-between flex-wrap gap-space-xs">
        <div class="flex items-center gap-2">
          <span class="text-title-3 font-title-3 text-on-surface">{{ t('dash.topology') }}</span>
          <span class="inline-flex items-center px-2 py-0.5 rounded-full text-caption-2 font-caption-2 bg-secondary/15 text-secondary">
            {{ t('dash.singleInstance') }}
          </span>
        </div>
        <span class="text-caption-2 font-caption-2 text-outline">{{ t('dash.storage') }}</span>
      </div>

      <div class="flex flex-col justify-between p-space-md rounded-2xl bg-surface-container shadow-md border border-hairline">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-2">
            <Icon name="server" class="text-secondary text-[20px]" />
            <div class="flex flex-col">
              <span class="text-headline font-headline text-on-surface leading-tight">{{ t('dash.node') }}</span>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('dash.nodeSub') }}</span>
            </div>
          </div>
          <span class="inline-flex items-center px-2 py-0.5 rounded-full text-code-badge font-code-badge bg-secondary/15 text-secondary">
            {{ settings.enabled ? t('dash.tag.healthy') : t('dash.tag.disabled') }}
          </span>
        </div>
        <div class="grid grid-cols-2 sm:grid-cols-4 gap-space-sm my-space-md bg-surface-container-low/70 p-space-sm rounded-xl">
          <div class="flex flex-col">
            <span class="eyebrow">{{ t('dash.nodeSwitch') }}</span>
            <span class="text-headline font-headline text-on-surface">{{ settings.enabled ? t('dash.nodeOn') : t('dash.nodeOff') }}</span>
          </div>
          <div class="flex flex-col">
            <span class="eyebrow">{{ t('dash.nodeChannels') }}</span>
            <span class="text-headline font-headline text-on-surface mono">{{ channelsEnabled }} / {{ channels.length }}</span>
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('dash.nodeChannelsSub') }}</span>
          </div>
          <div class="flex flex-col">
            <span class="eyebrow">{{ t('dash.nodeRules') }}</span>
            <span class="text-headline font-headline text-on-surface mono">{{ localRulesCount }}</span>
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('dash.nodeRulesSub') }}</span>
          </div>
          <div class="flex flex-col">
            <span class="eyebrow">{{ t('dash.nodeLlm') }}</span>
            <span class="text-headline font-headline text-on-surface">{{ settings.llm_review_enabled ? t('common.on') : t('common.off') }}</span>
            <span class="text-caption-2 font-caption-2 text-outline">{{ settings.local_rules_enabled ? t('dash.localChip', { state: t('common.on') }) : t('dash.localChip', { state: t('common.off') }) }}</span>
          </div>
        </div>
      </div>

      <div class="grid grid-cols-1 md:grid-cols-3 gap-space-md mt-space-xs">
        <button
          type="button"
          class="flex items-center justify-between p-space-md rounded-2xl bg-surface-container hover:bg-surface-container-high transition-all group shadow-sm border border-hairline text-left"
          @click="router.push({ name: 'settings' })"
        >
          <div class="flex items-center gap-space-md">
            <div class="w-10 h-10 rounded-xl bg-primary/10 flex items-center justify-center text-primary group-hover:bg-primary group-hover:text-on-primary transition-all">
              <Icon name="sliders" class="text-[22px]" />
            </div>
            <div class="flex flex-col">
              <span class="text-headline font-headline text-on-surface">{{ t('dash.ctaSettings') }}</span>
            </div>
          </div>
          <div class="flex items-center gap-1 text-on-surface-variant group-hover:text-primary transition-colors">
            <span class="text-caption-1 font-caption-1 font-medium">{{ t('dash.ctaSettingsGo') }}</span>
            <Icon name="chevron-right" class="text-[18px]" />
          </div>
        </button>

        <button
          type="button"
          class="flex items-center justify-between p-space-md rounded-2xl bg-surface-container hover:bg-surface-container-high transition-all group shadow-sm border border-hairline text-left"
          @click="router.push({ name: 'local-rules' })"
        >
          <div class="flex items-center gap-space-md">
            <div class="w-10 h-10 rounded-xl bg-tertiary/10 flex items-center justify-center text-tertiary group-hover:bg-tertiary group-hover:text-on-tertiary transition-all">
              <Icon name="rule" class="text-[22px]" />
            </div>
            <div class="flex flex-col">
              <span class="text-headline font-headline text-on-surface">{{ t('dash.ctaRules') }}</span>
            </div>
          </div>
          <div class="flex items-center gap-1 text-on-surface-variant group-hover:text-tertiary transition-colors">
            <span class="text-caption-1 font-caption-1 font-medium">{{ t('dash.ctaRulesGo') }}</span>
            <Icon name="chevron-right" class="text-[18px]" />
          </div>
        </button>

        <button
          type="button"
          class="flex items-center justify-between p-space-md rounded-2xl bg-surface-container hover:bg-surface-container-high transition-all group shadow-sm border border-hairline text-left"
          @click="router.push({ name: 'audit' })"
        >
          <div class="flex items-center gap-space-md">
            <div class="w-10 h-10 rounded-xl bg-secondary/10 flex items-center justify-center text-secondary group-hover:bg-secondary group-hover:text-on-secondary transition-all">
              <Icon name="search-check" class="text-[22px]" />
            </div>
            <div class="flex flex-col">
              <span class="text-headline font-headline text-on-surface">{{ t('dash.ctaAudit') }}</span>
            </div>
          </div>
          <div class="flex items-center gap-1 text-on-surface-variant group-hover:text-secondary transition-colors">
            <span class="text-caption-1 font-caption-1 font-medium">{{ t('dash.ctaAuditGo') }}</span>
            <Icon name="chevron-right" class="text-[18px]" />
          </div>
        </button>
      </div>
    </section>
  </div>
</template>
