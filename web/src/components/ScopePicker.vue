<script setup lang="ts">
import Icon from './Icon.vue'
import { useI18n } from '../i18n'
import { SCOPE_OPTIONS } from '../scopes'

const props = withDefaults(
  defineProps<{
    modelValue: string[]
    disabled?: boolean
    compact?: boolean
    ariaLabel?: string
  }>(),
  { disabled: false, compact: false, ariaLabel: '' },
)
const emit = defineEmits<{ 'update:modelValue': [value: string[]] }>()
const { t } = useI18n()

function toggle(scope: string): void {
  if (props.disabled) return
  const next = [...props.modelValue]
  const i = next.indexOf(scope)
  if (i >= 0) next.splice(i, 1)
  else next.push(scope)
  emit('update:modelValue', next)
}
</script>

<template>
  <div class="flex items-center gap-space-xs flex-wrap" role="group" :aria-label="ariaLabel">
    <button
      v-for="s in SCOPE_OPTIONS"
      :key="s.value"
      type="button"
      class="inline-flex items-center gap-1.5 rounded-lg transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
      :class="[
        compact ? 'px-2 py-1 text-caption-2 font-caption-2' : 'px-3 py-1.5 text-caption-1 font-caption-1',
        modelValue.includes(s.value)
          ? 'bg-primary/15 text-primary font-semibold'
          : 'bg-surface-container-high text-on-surface-variant hover:bg-surface-container-highest',
      ]"
      :disabled="disabled"
      :aria-pressed="modelValue.includes(s.value)"
      @click="toggle(s.value)"
    >
      <Icon :name="modelValue.includes(s.value) ? 'check-circle' : 'plus'" :class="compact ? 'text-[13px]' : 'text-[14px]'" />
      <span>{{ t(s.labelKey) }}</span>
    </button>
  </div>
</template>
