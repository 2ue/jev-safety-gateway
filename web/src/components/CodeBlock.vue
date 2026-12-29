<script setup lang="ts">
import { ref } from 'vue'
import Icon from './Icon.vue'
import { t } from '../i18n'

const props = defineProps<{
  code: string
  label?: string
}>()

const copied = ref(false)
let timer: number | undefined

async function copy(): Promise<void> {
  try {
    await navigator.clipboard.writeText(props.code)
  } catch {
    const ta = document.createElement('textarea')
    ta.value = props.code
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    try {
      document.execCommand('copy')
    } catch {
      /* ignore */
    }
    document.body.removeChild(ta)
  }
  copied.value = true
  if (timer !== undefined) window.clearTimeout(timer)
  timer = window.setTimeout(() => (copied.value = false), 1600)
}
</script>

<template>
  <div class="rounded-xl bg-surface-container-low border border-hairline overflow-hidden">
    <div class="flex items-center justify-between gap-space-sm px-3 py-1.5 border-b border-hairline bg-surface-container-high/60">
      <span class="text-caption-2 font-caption-2 text-outline mono">{{ label || 'shell' }}</span>
      <button
        type="button"
        class="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-caption-2 font-caption-2 text-on-surface-variant hover:bg-surface-container-highest hover:text-on-surface transition-colors"
        @click="copy"
      >
        <Icon :name="copied ? 'check' : 'copy'" class="text-[13px]" />
        <span>{{ copied ? t('docs.copied') : t('docs.copy') }}</span>
      </button>
    </div>
    <pre class="p-3 overflow-auto overscroll-contain text-caption-1 font-caption-1 leading-relaxed text-on-surface mono whitespace-pre">{{ code }}</pre>
  </div>
</template>
