<script setup lang="ts">
import { computed } from 'vue'
import HintTip from '../../components/HintTip.vue'
import { num } from '../../format'
import { useI18n } from '../../i18n'
import type { MessageKey } from '../../i18n/zh'

/**
 * 风险分布与数值分数分布。
 *
 * 风险分布来自 `Stats` 的 `risk_none` / `risk_suspicious` / `risk_risky` /
 * `risk_unavailable`（覆盖区间内全部记录）；数值分数直方图来自 `score_buckets`
 * 与 `unscored`（仅数值型渠道有分值）。只渲染后端计数，不估算、不外推。
 */
const props = defineProps<{
  risk: { none: number; suspicious: number; risky: number; unavailable: number }
  /** 五档计数，`[0,0.2)` … `[0.8,1.0]`。 */
  counts: number[]
  /** 区间内已送检但没有分值的记录数。 */
  unscored: number
  /** 是否已经拿到过响应。 */
  loaded: boolean
}>()

const { t } = useI18n()

const RISK_ROWS: { key: keyof typeof props.risk; labelKey: MessageKey; bar: string; text: string }[] = [
  { key: 'none', labelKey: 'risk.none', bar: 'bg-secondary', text: 'text-secondary' },
  { key: 'suspicious', labelKey: 'risk.suspicious', bar: 'bg-tertiary', text: 'text-tertiary' },
  { key: 'risky', labelKey: 'risk.risky', bar: 'bg-error', text: 'text-error' },
  { key: 'unavailable', labelKey: 'risk.unavailable', bar: 'bg-outline', text: 'text-on-surface-variant' },
]

const riskTotal = computed(
  () => (props.risk.none || 0) + (props.risk.suspicious || 0) + (props.risk.risky || 0) + (props.risk.unavailable || 0),
)
const maxRisk = computed(() => Math.max(1, ...RISK_ROWS.map((r) => props.risk[r.key] || 0)))

const riskRows = computed(() =>
  RISK_ROWS.map((r) => {
    const count = props.risk[r.key] || 0
    return {
      ...r,
      label: t(r.labelKey),
      count,
      width: (count / maxRisk.value) * 100,
      share: riskTotal.value > 0 ? `${((count / riskTotal.value) * 100).toFixed(1)}%` : '-',
    }
  }),
)

const SLOTS = [
  { label: '0.0 – 0.2', hintKey: 'score.hintLow', bar: 'bg-error', text: 'text-error' },
  { label: '0.2 – 0.4', hintKey: '', bar: 'bg-error/70', text: 'text-error' },
  { label: '0.4 – 0.6', hintKey: '', bar: 'bg-tertiary', text: 'text-tertiary' },
  { label: '0.6 – 0.8', hintKey: '', bar: 'bg-secondary/70', text: 'text-secondary' },
  { label: '0.8 – 1.0', hintKey: 'score.hintHigh', bar: 'bg-secondary', text: 'text-secondary' },
] as const

const sample = computed(() => props.counts.reduce((a, b) => a + (b || 0), 0))
const maxCount = computed(() => Math.max(1, ...props.counts.map((c) => c || 0)))

const rows = computed(() =>
  SLOTS.map((s, i) => {
    const count = props.counts[i] ?? 0
    return {
      ...s,
      hint: s.hintKey ? t(s.hintKey) : '',
      count,
      width: (count / maxCount.value) * 100,
      share: sample.value > 0 ? `${((count / sample.value) * 100).toFixed(1)}%` : '-',
    }
  }),
)

const evaluated = computed(() => sample.value + props.unscored)
const unscoredShare = computed(() =>
  evaluated.value > 0 ? `${((props.unscored / evaluated.value) * 100).toFixed(1)}%` : '-',
)
</script>

<template>
  <div class="flex-1 flex flex-col justify-center gap-space-sm my-space-sm">
    <div v-if="!loaded" class="h-40 flex items-center justify-center">
      <span class="text-caption-1 font-caption-1 text-outline">{{ t('common.loadingStats') }}</span>
    </div>

    <div v-else class="flex flex-col gap-space-sm">
      <!-- 风险等级分布 -->
      <div class="flex items-center justify-between text-caption-2 font-caption-2">
        <span class="text-on-surface-variant">{{ t('score.riskSample', { n: num(riskTotal) }) }}</span>
        <HintTip :text="t('score.riskTip')" />
      </div>
      <div v-for="r in riskRows" :key="r.key" class="flex flex-col gap-1">
        <div class="flex items-center justify-between text-caption-2 font-caption-2">
          <div class="flex items-center gap-1.5 min-w-0">
            <span class="h-2 w-2 rounded-full" :class="r.bar"></span>
            <span class="text-on-surface">{{ r.label }}</span>
          </div>
          <div class="flex items-center gap-2 shrink-0">
            <span class="mono text-on-surface">{{ num(r.count) }}</span>
            <span class="mono text-outline w-14 text-right">{{ r.share }}</span>
          </div>
        </div>
        <div class="w-full bg-surface-container-highest rounded-full h-2 overflow-hidden">
          <div class="h-2 rounded-full transition-all" :class="r.bar" :style="{ width: `${r.width}%` }"></div>
        </div>
      </div>

      <!-- 数值分数分布 -->
      <div class="flex items-center justify-between pt-space-sm mt-space-xs border-t border-hairline">
        <span class="text-caption-2 font-caption-2 text-on-surface-variant">{{ t('score.scoreTitle') }}</span>
        <span class="text-caption-2 font-caption-2 text-outline">{{ t('score.sample', { n: num(sample) }) }}</span>
      </div>
      <div v-for="r in rows" :key="r.label" class="flex flex-col gap-1">
        <div class="flex items-center justify-between text-caption-2 font-caption-2">
          <div class="flex items-center gap-1.5 min-w-0">
            <span class="mono text-on-surface">{{ r.label }}</span>
            <span v-if="r.hint" class="text-outline truncate">{{ r.hint }}</span>
          </div>
          <div class="flex items-center gap-2 shrink-0">
            <span class="mono text-on-surface">{{ num(r.count) }}</span>
            <span class="mono text-outline w-14 text-right">{{ r.share }}</span>
          </div>
        </div>
        <div class="w-full bg-surface-container-highest rounded-full h-1.5 overflow-hidden">
          <div class="h-1.5 rounded-full transition-all" :class="r.bar" :style="{ width: `${r.width}%` }"></div>
        </div>
      </div>

      <div class="flex items-center justify-between text-caption-2 font-caption-2 pt-space-xs border-t border-hairline">
        <div class="flex items-center gap-1.5">
          <span class="w-2 h-2 rounded-full bg-outline"></span>
          <span class="text-on-surface-variant">{{ t('score.unscored') }}</span>
        </div>
        <div class="flex items-center gap-2 shrink-0">
          <span class="mono text-on-surface-variant">{{ num(props.unscored) }}</span>
          <span class="mono text-outline w-14 text-right">{{ unscoredShare }}</span>
        </div>
      </div>

      <div class="flex items-center gap-1.5 text-caption-2 font-caption-2 text-outline">
        <span>{{ t('score.sample', { n: num(sample) }) }}</span>
        <HintTip :text="t('score.sampleTip')" />
      </div>
    </div>
  </div>
</template>
