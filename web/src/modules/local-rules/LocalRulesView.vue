<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import Icon from '../../components/Icon.vue'
import HintTip from '../../components/HintTip.vue'
import SelectMenu from '../../components/SelectMenu.vue'
import * as api from '../../api'
import { confirmDialog } from '../../confirm'
import { useConsole } from '../../console'
import { actionStyle, riskStyle, scopeLabel, severityLabel } from '../../format'
import { useI18n } from '../../i18n'
import { useBodyScrollLock } from '../../scrollLock'
import type { MessageKey } from '../../i18n/zh'
import type {
  LocalRule,
  LocalRuleAction,
  LocalRulePreviewResponse,
  LocalRuleTemplate,
  MatchType,
  Severity,
} from '../../types'

/**
 * 本地规则前置拦截。
 *
 * 规则 CRUD / 试测 / 模板 / 导入导出全部走 `/api/local-rules*`；
 * 顶部开关写回 `Settings.local_rules_enabled`（PUT /api/settings 部分合并）。
 */
const { settings, applySettings, refresh } = useConsole()
const { t } = useI18n()

const rules = ref<LocalRule[]>([])
const loading = ref(false)
const loadError = ref('')
const selectedIds = ref<string[]>([])
const batchBusy = ref(false)
const actionMsg = ref<{ text: string; ok: boolean } | null>(null)
let actionTimer: number | undefined

function flash(text: string, ok: boolean): void {
  if (actionTimer !== undefined) window.clearTimeout(actionTimer)
  actionMsg.value = { text, ok }
  actionTimer = window.setTimeout(() => (actionMsg.value = null), 4000)
}

const rulesEnabled = computed(() => settings.value.local_rules_enabled)
const switchBusy = ref(false)
const enabledCount = computed(() => rules.value.filter((r) => r.action !== 'off').length)

const scanLimitDraft = ref(0)
const scanLimitSaving = ref(false)
watch(
  () => settings.value.local_rules_max_scan_chars,
  (v) => {
    scanLimitDraft.value = v
  },
  { immediate: true },
)
const scanLimitDirty = computed(() => Number(scanLimitDraft.value) !== settings.value.local_rules_max_scan_chars)
const scanLimitValid = computed(() => {
  const n = Number(scanLimitDraft.value)
  return Number.isSafeInteger(n) && n >= 1
})
const batchMax = computed(() => {
  const n = Number(settings.value.local_rules_batch_max)
  return Number.isSafeInteger(n) && n >= 1 ? n : 500
})

async function saveScanLimit(): Promise<void> {
  if (!scanLimitValid.value || scanLimitSaving.value) {
    if (!scanLimitValid.value) flash(t('rules.scanLimitErr'), false)
    return
  }
  scanLimitSaving.value = true
  try {
    const updated = await api.saveSettings({ local_rules_max_scan_chars: Number(scanLimitDraft.value) })
    await applySettings(updated)
    flash(t('rules.scanLimitSaved'), true)
  } catch (err) {
    flash(t('rules.actionError', { msg: err instanceof Error ? err.message : String(err) }), false)
  } finally {
    scanLimitSaving.value = false
  }
}

/** 记住每条规则停用前的动作，便于启停切换时恢复。 */
const lastActive = ref<Record<string, 'observe' | 'block'>>({})

async function loadRules(): Promise<void> {
  loading.value = true
  loadError.value = ''
  try {
    const list = await api.listLocalRules()
    rules.value = list
    const existing = new Set(list.map((r) => r.id))
    selectedIds.value = selectedIds.value.filter((id) => existing.has(id))
    const next: Record<string, 'observe' | 'block'> = { ...lastActive.value }
    for (const r of list) {
      if (r.action === 'observe' || r.action === 'block') next[r.id] = r.action
    }
    lastActive.value = next
  } catch (e) {
    loadError.value = t('rules.loadError', { msg: e instanceof Error ? e.message : String(e) })
  } finally {
    loading.value = false
  }
}

async function toggleSwitch(e?: Event): Promise<void> {
  if (switchBusy.value) return
  switchBusy.value = true
  try {
    const updated = await api.saveSettings({ local_rules_enabled: !rulesEnabled.value })
    await applySettings(updated)
  } catch (err) {
    flash(t('rules.actionError', { msg: err instanceof Error ? err.message : String(err) }), false)
    const input = e?.target as HTMLInputElement | undefined
    if (input) input.checked = rulesEnabled.value
  } finally {
    switchBusy.value = false
  }
}

async function toggleRule(rule: LocalRule, e?: Event): Promise<void> {
  let next: LocalRuleAction
  if (rule.action === 'off') {
    next = lastActive.value[rule.id] ?? 'observe'
  } else {
    lastActive.value = { ...lastActive.value, [rule.id]: rule.action }
    next = 'off'
  }
  try {
    await api.updateLocalRule(rule.id, { ...rule, action: next })
    await loadRules()
  } catch (err) {
    flash(t('rules.actionError', { msg: err instanceof Error ? err.message : String(err) }), false)
    const input = e?.target as HTMLInputElement | undefined
    if (input) input.checked = rule.action !== 'off'
  }
}

async function removeRule(rule: LocalRule): Promise<void> {
  if (
    !(await confirmDialog({
      title: t('rules.deleteTitle'),
      message: t('rules.deleteConfirm', { name: rule.name }),
      confirmText: t('common.delete'),
      danger: true,
    }))
  )
    return
  try {
    await api.deleteLocalRule(rule.id)
    await loadRules()
    void refresh()
    flash(t('rules.deleted'), true)
  } catch (e) {
    flash(t('rules.actionError', { msg: e instanceof Error ? e.message : String(e) }), false)
  }
}

// --- 批量选择与批量操作 ---

const allSelected = computed(() => rules.value.length > 0 && rules.value.every((r) => selectedIds.value.includes(r.id)))
const someSelected = computed(() => selectedIds.value.length > 0 && !allSelected.value)

function toggleSelect(id: string): void {
  const i = selectedIds.value.indexOf(id)
  if (i >= 0) selectedIds.value.splice(i, 1)
  else selectedIds.value.push(id)
}

function toggleSelectAll(): void {
  if (allSelected.value) selectedIds.value = []
  else selectedIds.value = rules.value.map((r) => r.id)
}

function clearSelection(): void {
  selectedIds.value = []
}

async function batchSetAction(action: LocalRuleAction): Promise<void> {
  if (!selectedIds.value.length || batchBusy.value) return
  batchBusy.value = true
  try {
    const patch: api.LocalRulePatch =
      action === 'block'
        ? { action, risk_level: 'risky' }
        : action === 'observe'
          ? { action, risk_level: 'suspicious' }
          : { action }
    const saved = await api.batchUpdateLocalRules(selectedIds.value, patch)
    await loadRules()
    void refresh()
    flash(t('rules.batch.updated', { n: saved.length }), true)
  } catch (e) {
    flash(t('rules.actionError', { msg: e instanceof Error ? e.message : String(e) }), false)
  } finally {
    batchBusy.value = false
  }
}

async function batchRemove(): Promise<void> {
  if (!selectedIds.value.length || batchBusy.value) return
  if (
    !(await confirmDialog({
      title: t('rules.batch.deleteTitle'),
      message: t('rules.batch.deleteConfirm', { n: selectedIds.value.length }),
      confirmText: t('common.delete'),
      danger: true,
    }))
  )
    return
  batchBusy.value = true
  try {
    const res = await api.batchDeleteLocalRules(selectedIds.value)
    clearSelection()
    await loadRules()
    void refresh()
    flash(t('rules.batch.deleted', { n: res.deleted }), true)
  } catch (e) {
    flash(t('rules.actionError', { msg: e instanceof Error ? e.message : String(e) }), false)
  } finally {
    batchBusy.value = false
  }
}

// --- 批量修改弹窗 ---

const batchEditOpen = ref(false)
const batchEditError = ref('')
const batchEditSaving = ref(false)
const batchEdit = ref({
  setAction: false,
  action: 'observe' as LocalRuleAction,
  setSeverity: false,
  severity: 'high' as Severity,
  setRisk: false,
  risk_level: 'risky' as 'suspicious' | 'risky',
  setCategory: false,
  category: '',
  setScopes: false,
  scopes: ['current_user'],
  setSort: false,
  sort_order: 100,
})

function openBatchEdit(): void {
  if (!selectedIds.value.length) return
  batchEditError.value = ''
  batchEdit.value = {
    setAction: false,
    action: 'observe',
    setSeverity: false,
    severity: 'high',
    setRisk: false,
    risk_level: 'risky',
    setCategory: false,
    category: '',
    setScopes: false,
    scopes: ['current_user'],
    setSort: false,
    sort_order: 100,
  }
  batchEditOpen.value = true
}

function closeBatchEdit(): void {
  if (batchEditSaving.value) return
  batchEditOpen.value = false
}

function toggleBatchEditScope(scope: string): void {
  const list = batchEdit.value.scopes
  const i = list.indexOf(scope)
  if (i >= 0) list.splice(i, 1)
  else list.push(scope)
}

async function saveBatchEdit(): Promise<void> {
  batchEditError.value = ''
  const b = batchEdit.value
  const patch: api.LocalRulePatch = {}
  if (b.setAction) patch.action = b.action
  if (b.setSeverity) patch.severity = b.severity
  if (b.setRisk) patch.risk_level = b.risk_level
  if (b.setCategory) {
    const category = b.category.trim()
    if (!category) {
      batchEditError.value = t('rules.batch.err.category')
      return
    }
    patch.category = category
  }
  if (b.setScopes) {
    if (!b.scopes.length) {
      batchEditError.value = t('rules.form.err.scopes')
      return
    }
    patch.scopes = [...b.scopes]
  }
  if (b.setSort) {
    if (!Number.isSafeInteger(b.sort_order)) {
      batchEditError.value = t('rules.form.err.number')
      return
    }
    patch.sort_order = Number(b.sort_order)
  }
  if (!Object.keys(patch).length) {
    batchEditError.value = t('rules.batch.err.empty')
    return
  }
  batchEditSaving.value = true
  try {
    const saved = await api.batchUpdateLocalRules(selectedIds.value, patch)
    batchEditOpen.value = false
    await loadRules()
    void refresh()
    flash(t('rules.batch.updated', { n: saved.length }), true)
  } catch (e) {
    batchEditError.value = e instanceof Error ? e.message : String(e)
  } finally {
    batchEditSaving.value = false
  }
}

// --- 批量新增弹窗 ---

const batchAddOpen = ref(false)
const batchAddError = ref('')
const batchAddSaving = ref(false)
const batchAdd = ref({
  mode: 'keywords' as MatchType,
  id_prefix: 'custom',
  name_prefix: t('rules.batch.defaultNamePrefix'),
  category: 'custom',
  severity: 'high' as Severity,
  action: 'off' as LocalRuleAction,
  risk_level: 'risky' as 'suspicious' | 'risky',
  scopes: ['current_user'],
  text: '',
})

const batchAddLines = computed(() =>
  batchAdd.value.text
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0),
)

const batchAddPreview = computed(() => {
  const prefix = batchAdd.value.id_prefix.trim()
  return batchAddLines.value.slice(0, 5).map((line, i) => ({
    id: `${prefix}-${String(i + 1).padStart(3, '0')}`,
    line,
  }))
})

function openBatchAdd(): void {
  batchAddError.value = ''
  batchAdd.value = {
    mode: 'keywords',
    id_prefix: 'custom',
    name_prefix: t('rules.batch.defaultNamePrefix'),
    category: 'custom',
    severity: 'high',
    action: 'off',
    risk_level: 'risky',
    scopes: ['current_user'],
    text: '',
  }
  batchAddOpen.value = true
}

function closeBatchAdd(): void {
  if (batchAddSaving.value) return
  batchAddOpen.value = false
}

function toggleBatchAddScope(scope: string): void {
  const list = batchAdd.value.scopes
  const i = list.indexOf(scope)
  if (i >= 0) list.splice(i, 1)
  else list.push(scope)
}

async function saveBatchAdd(): Promise<void> {
  batchAddError.value = ''
  const b = batchAdd.value
  const prefix = b.id_prefix.trim()
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(prefix)) {
    batchAddError.value = t('rules.batch.err.prefix')
    return
  }
  const namePrefix = b.name_prefix.trim()
  if (!namePrefix) {
    batchAddError.value = t('rules.batch.err.namePrefix')
    return
  }
  const category = b.category.trim() || 'custom'
  if (!b.scopes.length) {
    batchAddError.value = t('rules.form.err.scopes')
    return
  }
  const lines = batchAddLines.value
  if (!lines.length) {
    batchAddError.value = t('rules.batch.err.lines')
    return
  }
  if (lines.length > batchMax.value) {
    batchAddError.value = t('rules.batch.err.linesLimit', { n: batchMax.value })
    return
  }
  const suffixLen = Math.max(3, String(lines.length).length)
  const maxPrefixLen = 64 - 1 - suffixLen
  if (prefix.length > maxPrefixLen) {
    batchAddError.value = t('rules.batch.err.prefix')
    return
  }
  const rulesToCreate: LocalRule[] = lines.map((line, i) => ({
    id: `${prefix}-${String(i + 1).padStart(3, '0')}`,
    name: `${namePrefix} ${i + 1}`,
    category,
    severity: b.severity,
    action: b.action,
    risk_level: b.risk_level,
    match_type: b.mode,
    scopes: [...b.scopes],
    keyword_groups: b.mode === 'keywords' ? [[line]] : [],
    patterns: b.mode === 'regex' ? [line] : [],
    exclusions: [],
    routes: [],
    ignore_quoted: true,
    ignore_negated: true,
    ignore_discussion: true,
    window_chars: 400,
    min_chars: 0,
    min_matches: 1,
    sort_order: 100,
  }))
  batchAddSaving.value = true
  try {
    const saved = await api.batchCreateLocalRules(rulesToCreate)
    batchAddOpen.value = false
    await loadRules()
    void refresh()
    flash(t('rules.batch.created', { n: saved.length }), true)
  } catch (e) {
    batchAddError.value = e instanceof Error ? e.message : String(e)
  } finally {
    batchAddSaving.value = false
  }
}

// --- 选项 ---

const RULE_SCOPES: { value: string; labelKey: MessageKey }[] = [
  { value: 'current_user', labelKey: 'scope.current_user' },
  { value: 'system', labelKey: 'scope.system' },
  { value: 'user_history', labelKey: 'scope.user_history' },
  { value: 'tool_results', labelKey: 'scope.tool_results' },
]

const severityOptions = computed(() => [
  { value: 'low', label: t('severity.low') },
  { value: 'medium', label: t('severity.medium') },
  { value: 'high', label: t('severity.high') },
  { value: 'critical', label: t('severity.critical') },
])

const actionOptions = computed(() => [
  { value: 'off', label: t('action.off') },
  { value: 'observe', label: t('action.observe') },
  { value: 'block', label: t('action.block') },
])

const riskOptions = computed(() => [
  { value: 'suspicious', label: t('risk.suspicious') },
  { value: 'risky', label: t('risk.risky') },
])

const matchTypeOptions = computed(() => [
  { value: 'keywords', label: t('matchType.keywords') },
  { value: 'regex', label: t('matchType.regex') },
])

// --- 规则编辑弹窗 ---

interface RuleForm {
  id: string
  name: string
  category: string
  severity: Severity
  action: LocalRuleAction
  risk_level: 'suspicious' | 'risky'
  match_type: MatchType
  scopes: string[]
  keyword_groups: string[][]
  patterns_text: string
  exclusions_text: string
  routes_text: string
  ignore_quoted: boolean
  ignore_negated: boolean
  ignore_discussion: boolean
  window_chars: number
  min_chars: number
  min_matches: number
  sort_order: number
}

function emptyRuleForm(): RuleForm {
  return {
    id: '',
    name: '',
    category: 'custom',
    severity: 'high',
    action: 'off',
    risk_level: 'risky',
    match_type: 'keywords',
    scopes: ['current_user'],
    keyword_groups: [[]],
    patterns_text: '',
    exclusions_text: '',
    routes_text: '',
    ignore_quoted: true,
    ignore_negated: true,
    ignore_discussion: true,
    window_chars: 400,
    min_chars: 0,
    min_matches: 1,
    sort_order: 100,
  }
}

const modalOpen = ref(false)
const editingId = ref('')
const modalError = ref('')
const modalSaving = ref(false)
const form = ref<RuleForm>(emptyRuleForm())
const keywordDrafts = ref<string[]>([''])

function openCreateRule(): void {
  editingId.value = ''
  modalError.value = ''
  form.value = emptyRuleForm()
  keywordDrafts.value = ['']
  modalOpen.value = true
}

function openEditRule(rule: LocalRule): void {
  editingId.value = rule.id
  modalError.value = ''
  form.value = {
    id: rule.id,
    name: rule.name,
    category: rule.category || 'custom',
    severity: rule.severity || 'high',
    action: rule.action || 'off',
    risk_level: rule.risk_level || 'risky',
    match_type: rule.match_type || 'keywords',
    scopes: [...(rule.scopes ?? ['current_user'])],
    keyword_groups: (rule.keyword_groups ?? []).map((g) => [...g]),
    patterns_text: (rule.patterns ?? []).join('\n'),
    exclusions_text: (rule.exclusions ?? []).join('\n'),
    routes_text: (rule.routes ?? []).join('\n'),
    ignore_quoted: rule.ignore_quoted,
    ignore_negated: rule.ignore_negated,
    ignore_discussion: rule.ignore_discussion,
    window_chars: rule.window_chars || 400,
    min_chars: rule.min_chars || 0,
    min_matches: rule.min_matches || 1,
    sort_order: rule.sort_order || 100,
  }
  if (!form.value.keyword_groups.length) form.value.keyword_groups = [[]]
  keywordDrafts.value = form.value.keyword_groups.map(() => '')
  modalOpen.value = true
}

function closeRuleModal(): void {
  if (modalSaving.value) return
  modalOpen.value = false
}

function toggleFormScope(scope: string): void {
  const list = form.value.scopes
  const i = list.indexOf(scope)
  if (i >= 0) list.splice(i, 1)
  else list.push(scope)
}

function addGroup(): void {
  form.value.keyword_groups.push([])
  keywordDrafts.value.push('')
}

function removeGroup(gi: number): void {
  form.value.keyword_groups.splice(gi, 1)
  keywordDrafts.value.splice(gi, 1)
}

function addKeyword(gi: number): void {
  const kw = (keywordDrafts.value[gi] ?? '').trim()
  if (!kw) return
  const group = form.value.keyword_groups[gi]
  if (!group.includes(kw)) group.push(kw)
  keywordDrafts.value[gi] = ''
}

function removeKeyword(gi: number, ki: number): void {
  form.value.keyword_groups[gi].splice(ki, 1)
}

function linesOf(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
}

function validateRuleForm(): string {
  const f = form.value
  if (!editingId.value && !/^[a-zA-Z0-9_-]{1,64}$/.test(f.id.trim())) return t('rules.form.err.id')
  if (!f.name.trim()) return t('rules.form.err.name')
  if (!f.scopes.length) return t('rules.form.err.scopes')
  if (f.match_type === 'keywords') {
    const groups = f.keyword_groups.map((g) => g.map((k) => k.trim()).filter(Boolean)).filter((g) => g.length > 0)
    if (!groups.length) return t('rules.form.err.keywords')
  } else {
    const patterns = linesOf(f.patterns_text)
    if (!patterns.length) return t('rules.form.err.patterns')
  }
  if (!Number.isSafeInteger(f.window_chars) || f.window_chars < 0) return t('rules.form.err.number')
  if (!Number.isSafeInteger(f.min_chars) || f.min_chars < 0) return t('rules.form.err.number')
  if (!Number.isSafeInteger(f.min_matches) || f.min_matches < 1) return t('rules.form.err.number')
  if (!Number.isSafeInteger(f.sort_order)) return t('rules.form.err.number')
  return ''
}

async function saveRule(): Promise<void> {
  modalError.value = ''
  const err = validateRuleForm()
  if (err) {
    modalError.value = err
    return
  }
  const f = form.value
  const keywordGroups =
    f.match_type === 'keywords'
      ? f.keyword_groups.map((g) => g.map((k) => k.trim()).filter(Boolean)).filter((g) => g.length > 0)
      : []
  const patterns = f.match_type === 'regex' ? linesOf(f.patterns_text) : []
  const payload: LocalRule = {
    id: f.id.trim(),
    name: f.name.trim(),
    category: f.category.trim() || 'custom',
    severity: f.severity,
    action: f.action,
    risk_level: f.risk_level,
    match_type: f.match_type,
    scopes: [...f.scopes],
    keyword_groups: keywordGroups,
    patterns,
    exclusions: linesOf(f.exclusions_text),
    routes: linesOf(f.routes_text),
    ignore_quoted: f.ignore_quoted,
    ignore_negated: f.ignore_negated,
    ignore_discussion: f.ignore_discussion,
    window_chars: Number(f.window_chars),
    min_chars: Number(f.min_chars),
    min_matches: Number(f.min_matches),
    sort_order: Number(f.sort_order),
  }
  modalSaving.value = true
  try {
    if (editingId.value) await api.updateLocalRule(editingId.value, payload)
    else await api.createLocalRule(payload)
    modalOpen.value = false
    await loadRules()
    void refresh()
    flash(t('rules.saved'), true)
  } catch (e) {
    modalError.value = e instanceof Error ? e.message : String(e)
  } finally {
    modalSaving.value = false
  }
}

// --- 内置模板 ---

const templatesOpen = ref(false)
const templatesLoading = ref(false)
const templatesError = ref('')
const templates = ref<LocalRuleTemplate[]>([])
const selectedTemplates = ref<string[]>([])
const importingTemplates = ref(false)

const allTemplatesSelected = computed(
  () => templates.value.length > 0 && templates.value.every((tpl) => selectedTemplates.value.includes(tpl.id)),
)

async function openTemplates(): Promise<void> {
  templatesOpen.value = true
  templatesError.value = ''
  selectedTemplates.value = []
  if (templates.value.length) return
  templatesLoading.value = true
  try {
    templates.value = await api.listLocalRuleTemplates()
  } catch (e) {
    templatesError.value = t('rules.templates.loadError', { msg: e instanceof Error ? e.message : String(e) })
  } finally {
    templatesLoading.value = false
  }
}

function toggleTemplate(id: string): void {
  const i = selectedTemplates.value.indexOf(id)
  if (i >= 0) selectedTemplates.value.splice(i, 1)
  else selectedTemplates.value.push(id)
}

function toggleAllTemplates(): void {
  if (allTemplatesSelected.value) selectedTemplates.value = []
  else selectedTemplates.value = templates.value.map((tpl) => tpl.id)
}

function templateKeywordCount(tpl: LocalRuleTemplate): number {
  return (tpl.keyword_groups ?? []).reduce((a, g) => a + g.length, 0)
}

function templateToRule(tpl: LocalRuleTemplate): LocalRule {
  return {
    id: tpl.id,
    name: tpl.name,
    category: tpl.category || 'custom',
    severity: tpl.severity || 'high',
    action: tpl.action || 'off',
    risk_level: tpl.risk_level || 'risky',
    match_type: tpl.match_type || 'keywords',
    scopes: [...(tpl.scopes ?? ['current_user'])],
    keyword_groups: (tpl.keyword_groups ?? []).map((g) => [...g]),
    patterns: [...(tpl.patterns ?? [])],
    exclusions: [...(tpl.exclusions ?? [])],
    routes: [...(tpl.routes ?? [])],
    ignore_quoted: tpl.ignore_quoted ?? true,
    ignore_negated: tpl.ignore_negated ?? true,
    ignore_discussion: tpl.ignore_discussion ?? true,
    window_chars: tpl.window_chars || 400,
    min_chars: tpl.min_chars || 0,
    min_matches: tpl.min_matches || 1,
    sort_order: tpl.sort_order || 100,
  }
}

async function importSelectedTemplates(): Promise<void> {
  if (!selectedTemplates.value.length || importingTemplates.value) return
  importingTemplates.value = true
  templatesError.value = ''
  try {
    const chosen = templates.value.filter((tpl) => selectedTemplates.value.includes(tpl.id)).map(templateToRule)
    const saved = await api.importLocalRules(chosen)
    templatesOpen.value = false
    await loadRules()
    void refresh()
    flash(t('rules.imported', { n: saved.length }), true)
  } catch (e) {
    templatesError.value = e instanceof Error ? e.message : String(e)
  } finally {
    importingTemplates.value = false
  }
}

// --- 试测 ---

const previewMode = ref<'text' | 'body'>('text')
const previewText = ref('')
const previewBody = ref('')
const previewPath = ref('/v1/chat/completions')
const previewScopes = ref<string[]>(['current_user'])
const previewing = ref(false)
const previewError = ref('')
const previewResult = ref<LocalRulePreviewResponse | null>(null)

const previewHits = computed(() => previewResult.value?.hits ?? [])

function togglePreviewScope(scope: string): void {
  const i = previewScopes.value.indexOf(scope)
  if (i >= 0) previewScopes.value.splice(i, 1)
  else previewScopes.value.push(scope)
}

async function runPreview(): Promise<void> {
  previewError.value = ''
  const text = previewText.value.trim()
  const body = previewBody.value.trim()
  if (previewMode.value === 'text' && !text) {
    previewError.value = t('rules.preview.err.empty')
    return
  }
  if (previewMode.value === 'body' && !body) {
    previewError.value = t('rules.preview.err.empty')
    return
  }
  previewing.value = true
  try {
    previewResult.value = await api.previewLocalRules({
      text: previewMode.value === 'text' ? previewText.value : undefined,
      body: previewMode.value === 'body' ? previewBody.value : undefined,
      path: previewPath.value.trim() || undefined,
      scopes: previewScopes.value.length ? [...previewScopes.value] : undefined,
    })
  } catch (e) {
    previewError.value = t('rules.preview.err.failed', { msg: e instanceof Error ? e.message : String(e) })
    previewResult.value = null
  } finally {
    previewing.value = false
  }
}

function clearPreview(): void {
  previewText.value = ''
  previewBody.value = ''
  previewResult.value = null
  previewError.value = ''
}

// --- 导入 / 导出 JSON ---

const importOpen = ref(false)
const importText = ref('')
const importError = ref('')
const importing = ref(false)

function openImport(): void {
  importText.value = ''
  importError.value = ''
  importOpen.value = true
}

function onImportFile(e: Event): void {
  const input = e.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  const reader = new FileReader()
  reader.onload = () => {
    importText.value = String(reader.result ?? '')
  }
  reader.readAsText(file)
}

async function runImport(): Promise<void> {
  importError.value = ''
  const raw = importText.value.trim()
  if (!raw) {
    importError.value = t('rules.import.err.empty')
    return
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch (e) {
    importError.value = t('rules.import.err.json', { msg: e instanceof Error ? e.message : String(e) })
    return
  }
  let list: LocalRule[]
  if (Array.isArray(parsed)) {
    list = parsed as LocalRule[]
  } else if (parsed && typeof parsed === 'object' && Array.isArray((parsed as { rules?: unknown }).rules)) {
    list = (parsed as { rules: LocalRule[] }).rules
  } else if (parsed && typeof parsed === 'object' && Array.isArray((parsed as { items?: unknown }).items)) {
    list = (parsed as { items: LocalRule[] }).items
  } else {
    importError.value = t('rules.import.err.shape')
    return
  }
  importing.value = true
  try {
    const saved = await api.importLocalRules(list)
    importOpen.value = false
    await loadRules()
    void refresh()
    flash(t('rules.imported', { n: saved.length }), true)
  } catch (e) {
    importError.value = e instanceof Error ? e.message : String(e)
  } finally {
    importing.value = false
  }
}

async function exportRules(): Promise<void> {
  try {
    const list = await api.exportLocalRules()
    if (!list.length) {
      flash(t('rules.export.empty'), false)
      return
    }
    const blob = new Blob([JSON.stringify(list, null, 2)], { type: 'application/json;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `local-rules-${Date.now()}.json`
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
    flash(t('rules.exported', { n: list.length }), true)
  } catch (e) {
    flash(t('rules.export.failed', { msg: e instanceof Error ? e.message : String(e) }), false)
  }
}

useBodyScrollLock(
  () => modalOpen.value || templatesOpen.value || importOpen.value || batchAddOpen.value || batchEditOpen.value,
)

onMounted(() => {
  void loadRules()
})
onBeforeUnmount(() => {
  if (actionTimer !== undefined) window.clearTimeout(actionTimer)
})
</script>

<template>
  <div class="w-full px-margin-mobile py-margin-mobile md:px-margin md:py-margin flex flex-col gap-space-lg">
    <!-- 页头 -->
    <div class="flex flex-col lg:flex-row lg:items-end justify-between gap-space-md">
      <div class="flex flex-col gap-1">
        <h1 class="text-title-2 font-title-2 text-on-surface tracking-tight">{{ t('rules.title') }}</h1>
        <p class="text-subheadline font-subheadline text-on-surface-variant">{{ t('rules.sub') }}</p>
      </div>
      <div class="flex items-center gap-space-sm flex-wrap">
        <button
          type="button"
          class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-subheadline font-subheadline text-on-surface transition-all disabled:opacity-50"
          :disabled="loading"
          @click="loadRules"
        >
          <Icon name="refresh" class="text-[16px]" :class="loading ? 'animate-spin' : ''" />
          <span>{{ t('rules.refresh') }}</span>
        </button>
        <button
          type="button"
          class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-subheadline font-subheadline text-on-surface transition-all"
          @click="openTemplates"
        >
          <Icon name="sparkles" class="text-[16px]" />
          <span>{{ t('rules.importTemplates') }}</span>
        </button>
        <button
          type="button"
          class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-subheadline font-subheadline text-on-surface transition-all"
          @click="openImport"
        >
          <Icon name="download" class="text-[16px]" />
          <span>{{ t('rules.importJson') }}</span>
        </button>
        <button
          type="button"
          class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-subheadline font-subheadline text-on-surface transition-all"
          @click="exportRules"
        >
          <Icon name="download" class="text-[16px]" />
          <span>{{ t('rules.exportJson') }}</span>
        </button>
        <button
          type="button"
          class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-subheadline font-subheadline text-on-surface transition-all"
          @click="openBatchAdd"
        >
          <Icon name="layers" class="text-[16px]" />
          <span>{{ t('rules.batchAdd') }}</span>
        </button>
        <button
          type="button"
          class="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-primary-container hover:bg-primary-container/90 text-on-primary-container text-subheadline font-subheadline font-semibold shadow-md transition-all active:scale-[0.98]"
          @click="openCreateRule"
        >
          <Icon name="plus" class="text-[16px]" />
          <span>{{ t('rules.add') }}</span>
        </button>
      </div>
    </div>

    <!-- 反馈 -->
    <div
      v-if="actionMsg"
      class="flex items-center gap-2 px-space-md py-2.5 rounded-xl border"
      :class="actionMsg.ok ? 'bg-secondary/10 border-secondary/30 text-secondary' : 'bg-error-container/20 border-error/40 text-error'"
    >
      <Icon :name="actionMsg.ok ? 'check-circle' : 'alert-circle'" class="text-[16px]" />
      <span class="text-subheadline font-subheadline">{{ actionMsg.text }}</span>
    </div>

    <!-- 顶部开关 -->
    <section class="flex flex-col md:flex-row md:items-center justify-between gap-space-md p-space-lg rounded-2xl bg-surface-container shadow-lg border border-hairline">
      <div class="flex items-start gap-space-md">
        <div class="w-10 h-10 rounded-xl flex items-center justify-center shrink-0" :class="rulesEnabled ? 'bg-secondary/15 text-secondary' : 'bg-surface-container-high text-outline'">
          <Icon name="shield-check" class="text-[20px]" />
        </div>
        <div class="flex flex-col gap-1">
          <div class="flex items-center gap-2 flex-wrap">
            <span class="text-headline font-headline text-on-surface">{{ t('rules.switchTitle') }}</span>
            <span class="inline-flex items-center px-2 py-0.5 rounded-full text-code-badge font-code-badge" :class="rulesEnabled ? 'bg-secondary/15 text-secondary' : 'bg-surface-bright text-on-surface-variant'">
              {{ rulesEnabled ? t('rules.switchOn') : t('rules.switchOff') }}
            </span>
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.count', { n: rules.length, enabled: enabledCount }) }}</span>
          </div>
          <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.switchDesc') }}</span>
        </div>
      </div>
      <label class="flex items-center gap-2 cursor-pointer shrink-0">
        <span class="relative inline-flex items-center">
          <input class="sr-only peer" type="checkbox" :checked="rulesEnabled" :disabled="switchBusy" @change="toggleSwitch($event)" />
          <span class="w-11 h-6 bg-surface-container-highest rounded-full peer peer-checked:bg-secondary-container peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-5 after:w-5 after:transition-all shadow-sm"></span>
        </span>
      </label>
    </section>

    <!-- 本地规则扫描上限 -->
    <section class="flex flex-col md:flex-row md:items-center justify-between gap-space-md p-space-lg rounded-2xl bg-surface-container shadow-lg border border-hairline">
      <div class="flex items-start gap-space-md">
        <div class="w-10 h-10 rounded-xl bg-primary/10 flex items-center justify-center text-primary shrink-0">
          <Icon name="search-check" class="text-[20px]" />
        </div>
        <div class="flex flex-col gap-1">
          <span class="text-headline font-headline text-on-surface">{{ t('rules.scanLimitTitle') }}</span>
          <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.scanLimitDesc') }}</span>
        </div>
      </div>
      <div class="flex flex-col sm:flex-row sm:items-end gap-space-sm shrink-0">
        <label class="flex flex-col gap-1.5">
          <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.scanLimitLabel') }}</span>
          <input
            v-model.number="scanLimitDraft"
            type="number"
            min="1"
            class="w-full sm:w-48 px-3 py-2 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
          />
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.scanLimitHint') }}</span>
        </label>
        <button
          type="button"
          class="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-primary-container hover:bg-primary-container/90 text-on-primary-container text-subheadline font-subheadline font-semibold shadow-md transition-all disabled:opacity-50 disabled:cursor-not-allowed"
          :disabled="!scanLimitDirty || !scanLimitValid || scanLimitSaving"
          @click="saveScanLimit"
        >
          <Icon name="check-circle" class="text-[16px]" />
          <span>{{ scanLimitSaving ? t('rules.scanLimitSaving') : t('rules.scanLimitSave') }}</span>
        </button>
      </div>
    </section>

    <!-- 试测面板 -->
    <section class="flex flex-col rounded-2xl bg-surface-container shadow-lg border border-hairline overflow-hidden">
      <div class="px-space-lg py-space-md border-b border-hairline flex items-center justify-between flex-wrap gap-space-sm">
        <div class="flex items-center gap-space-sm">
          <div class="w-9 h-9 rounded-xl bg-tertiary/10 flex items-center justify-center text-tertiary">
            <Icon name="search-check" class="text-[18px]" />
          </div>
          <div class="flex flex-col">
            <span class="text-headline font-headline text-on-surface">{{ t('rules.preview.title') }}</span>
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.preview.sub') }}</span>
          </div>
        </div>
        <div class="inline-flex p-0.5 bg-surface-container-high rounded-lg">
          <button
            type="button"
            class="px-3 py-1 rounded-md text-caption-2 font-caption-2 transition-all"
            :class="previewMode === 'text' ? 'bg-surface-bright text-on-surface shadow-sm font-semibold' : 'text-on-surface-variant hover:text-on-surface'"
            @click="previewMode = 'text'"
          >
            {{ t('rules.preview.modeText') }}
          </button>
          <button
            type="button"
            class="px-3 py-1 rounded-md text-caption-2 font-caption-2 transition-all"
            :class="previewMode === 'body' ? 'bg-surface-bright text-on-surface shadow-sm font-semibold' : 'text-on-surface-variant hover:text-on-surface'"
            @click="previewMode = 'body'"
          >
            {{ t('rules.preview.modeBody') }}
          </button>
        </div>
      </div>

      <div class="px-space-lg py-space-md grid grid-cols-1 xl:grid-cols-2 gap-space-lg">
        <div class="flex flex-col gap-space-sm">
          <label v-if="previewMode === 'text'" class="flex flex-col gap-1.5">
            <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.preview.textLabel') }}</span>
            <textarea
              v-model="previewText"
              rows="6"
              :placeholder="t('rules.preview.textPlaceholder')"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface text-code-body font-code-body leading-relaxed focus:outline-none focus:bg-surface-container-highest shadow-inset resize-y"
            ></textarea>
          </label>
          <label v-else class="flex flex-col gap-1.5">
            <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.preview.bodyLabel') }}</span>
            <textarea
              v-model="previewBody"
              rows="6"
              spellcheck="false"
              :placeholder="t('rules.preview.bodyPlaceholder')"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface text-code-body font-code-body leading-relaxed focus:outline-none focus:bg-surface-container-highest shadow-inset resize-y mono"
            ></textarea>
          </label>

          <div class="grid grid-cols-1 md:grid-cols-2 gap-space-sm">
            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.preview.pathLabel') }}</span>
              <input
                v-model.trim="previewPath"
                type="text"
                spellcheck="false"
                :placeholder="t('rules.preview.pathPlaceholder')"
                class="w-full px-3 py-2 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset mono"
              />
            </label>
            <div class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.preview.scopesLabel') }}</span>
              <div class="flex items-center gap-space-xs flex-wrap">
                <button
                  v-for="s in RULE_SCOPES"
                  :key="s.value"
                  type="button"
                  class="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-caption-2 font-caption-2 transition-colors"
                  :class="previewScopes.includes(s.value) ? 'bg-primary/15 text-primary font-semibold' : 'bg-surface-container-high text-on-surface-variant hover:bg-surface-container-highest'"
                  :aria-pressed="previewScopes.includes(s.value)"
                  @click="togglePreviewScope(s.value)"
                >
                  {{ t(s.labelKey) }}
                </button>
              </div>
            </div>
          </div>

          <div class="flex items-center gap-space-sm">
            <button
              type="button"
              class="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-primary-container hover:bg-primary-container/90 text-on-primary-container text-subheadline font-subheadline font-semibold shadow-md transition-all active:scale-[0.98] disabled:opacity-60"
              :disabled="previewing"
              @click="runPreview"
            >
              <Icon :name="previewing ? 'loader' : 'zap'" class="text-[16px]" :class="previewing ? 'animate-spin' : ''" />
              <span>{{ previewing ? t('rules.preview.running') : t('rules.preview.run') }}</span>
            </button>
            <button
              type="button"
              class="px-3 py-2 rounded-xl bg-surface-container-high hover:bg-surface-container-highest text-subheadline font-subheadline text-on-surface-variant transition-colors"
              @click="clearPreview"
            >
              {{ t('rules.preview.clear') }}
            </button>
          </div>
          <p v-if="previewError" class="text-caption-1 font-caption-1 text-error">{{ previewError }}</p>
        </div>

        <div class="flex flex-col gap-space-sm p-space-md rounded-xl bg-surface-container-low/70 shadow-inset min-h-[12rem]">
          <span class="eyebrow">{{ t('rules.preview.result') }}</span>
          <div v-if="!previewResult" class="flex-1 flex items-center justify-center">
            <span class="text-caption-1 font-caption-1 text-outline">{{ t('rules.preview.noHits') }}</span>
          </div>
          <template v-else>
            <div class="flex items-center gap-space-sm flex-wrap">
              <span
                class="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-caption-1 font-caption-1"
                :class="previewResult.blocked ? 'bg-error-container text-error' : 'bg-secondary-container/30 text-secondary'"
              >
                <Icon :name="previewResult.blocked ? 'ban' : 'check-circle'" class="text-[14px]" />
                {{ previewResult.blocked ? t('rules.preview.blocked') : t('rules.preview.allowed') }}
              </span>
              <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-code-badge font-code-badge" :class="riskStyle(previewResult.risk_level).badge">
                <span class="h-1.5 w-1.5 rounded-full" :class="riskStyle(previewResult.risk_level).dot"></span>
                {{ t('rules.preview.risk') }}：{{ riskStyle(previewResult.risk_level).label }}
              </span>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.preview.hits', { n: previewHits.length }) }}</span>
            </div>
            <span v-if="previewResult.truncated" class="text-caption-2 font-caption-2 text-tertiary">{{ t('rules.preview.truncated', { n: settings.local_rules_max_hits }) }}</span>
            <span v-if="previewResult.note" class="text-caption-2 font-caption-2 text-outline">{{ t('rules.preview.note') }}：{{ previewResult.note }}</span>

            <div v-if="previewHits.length" class="flex flex-col gap-space-xs">
              <div
                v-for="(h, i) in previewHits"
                :key="`${h.rule_id}-${i}`"
                class="flex flex-col gap-1 p-space-sm rounded-lg bg-surface-container"
              >
                <div class="flex items-center justify-between gap-space-sm flex-wrap">
                  <div class="flex items-center gap-1.5 min-w-0">
                    <span class="text-caption-1 font-caption-1 text-on-surface truncate">{{ h.rule_name || h.rule_id }}</span>
                    <span class="text-caption-2 font-caption-2 text-outline mono">{{ h.rule_id }}</span>
                  </div>
                  <div class="flex items-center gap-1.5 shrink-0">
                    <span class="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-code-badge font-code-badge" :class="actionStyle(h.action).badge">
                      {{ actionStyle(h.action).label }}
                    </span>
                    <span class="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-code-badge font-code-badge" :class="riskStyle(h.risk_level).badge">
                      {{ riskStyle(h.risk_level).label }}
                    </span>
                  </div>
                </div>
                <div class="flex items-center gap-space-sm flex-wrap text-caption-2 font-caption-2 text-outline">
                  <span v-if="h.category">{{ h.category }}</span>
                  <span v-if="h.severity">{{ severityLabel(h.severity) }}</span>
                  <span v-if="h.scope">{{ scopeLabel(h.scope) }}</span>
                </div>
                <span v-if="h.matched" class="text-caption-2 font-caption-2 text-on-surface-variant break-all">
                  {{ t('rules.preview.col.matched') }}：<span class="mono">{{ h.matched }}</span>
                </span>
                <span v-if="h.context" class="text-caption-2 font-caption-2 text-on-surface-variant break-all whitespace-pre-wrap">
                  {{ t('rules.preview.col.context') }}：{{ h.context }}
                </span>
              </div>
            </div>
            <span v-else class="text-caption-1 font-caption-1 text-outline">{{ t('rules.preview.noHits') }}</span>
          </template>
        </div>
      </div>
    </section>

    <!-- 规则列表 -->
    <section class="flex flex-col rounded-2xl bg-surface-container shadow-lg border border-hairline overflow-hidden">
      <div class="px-space-md py-space-sm border-b border-hairline flex flex-col gap-space-sm">
        <div class="flex items-center justify-between flex-wrap gap-space-xs">
          <div class="flex items-center gap-space-sm">
            <span class="text-subheadline font-subheadline text-on-surface">{{ t('rules.title') }}</span>
            <span v-if="loading" class="text-caption-2 font-caption-2 text-outline">{{ t('common.loading') }}</span>
          </div>
          <span v-if="loadError" class="text-caption-1 font-caption-1 text-error">{{ loadError }}</span>
          <span v-else class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.count', { n: rules.length, enabled: enabledCount }) }}</span>
        </div>

        <div
          v-if="selectedIds.length"
          class="flex items-center justify-between gap-space-sm flex-wrap p-space-sm rounded-xl bg-primary/10 border border-primary/20"
        >
          <span class="text-caption-1 font-caption-1 text-primary font-semibold">{{ t('rules.batch.selected', { n: selectedIds.length }) }}</span>
          <div class="flex items-center gap-space-xs flex-wrap">
            <button
              type="button"
              class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-error-container/50 hover:bg-error-container text-error text-caption-2 font-caption-2 transition-colors disabled:opacity-50"
              :disabled="batchBusy"
              @click="batchSetAction('block')"
            >
              <Icon name="ban" class="text-[13px]" />
              <span>{{ t('rules.batch.setBlock') }}</span>
            </button>
            <button
              type="button"
              class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-tertiary-container/40 hover:bg-tertiary-container/70 text-tertiary text-caption-2 font-caption-2 transition-colors disabled:opacity-50"
              :disabled="batchBusy"
              @click="batchSetAction('observe')"
            >
              <Icon name="eye" class="text-[13px]" />
              <span>{{ t('rules.batch.setObserve') }}</span>
            </button>
            <button
              type="button"
              class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-surface-container-high hover:bg-surface-container-highest text-on-surface-variant text-caption-2 font-caption-2 transition-colors disabled:opacity-50"
              :disabled="batchBusy"
              @click="batchSetAction('off')"
            >
              <Icon name="filter-off" class="text-[13px]" />
              <span>{{ t('rules.batch.setOff') }}</span>
            </button>
            <button
              type="button"
              class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-surface-container-high hover:bg-surface-container-highest text-on-surface text-caption-2 font-caption-2 transition-colors disabled:opacity-50"
              :disabled="batchBusy"
              @click="openBatchEdit"
            >
              <Icon name="sliders" class="text-[13px]" />
              <span>{{ t('rules.batch.edit') }}</span>
            </button>
            <button
              type="button"
              class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-error-container/40 hover:bg-error-container text-error text-caption-2 font-caption-2 transition-colors disabled:opacity-50"
              :disabled="batchBusy"
              @click="batchRemove"
            >
              <Icon name="trash" class="text-[13px]" />
              <span>{{ t('rules.batch.delete') }}</span>
            </button>
            <button
              type="button"
              class="px-2.5 py-1.5 rounded-lg text-caption-2 font-caption-2 text-on-surface-variant hover:text-on-surface transition-colors"
              @click="clearSelection"
            >
              {{ t('rules.batch.clear') }}
            </button>
          </div>
        </div>
      </div>

      <div class="overflow-auto overscroll-contain">
        <table class="w-full min-w-[72rem] text-left border-collapse">
          <thead class="sticky top-0 z-10 bg-surface-container-high">
            <tr class="text-caption-2 font-caption-2 text-on-surface-variant">
              <th class="px-space-sm py-2.5 w-10">
                <input
                  type="checkbox"
                  class="h-4 w-4 accent-primary align-middle"
                  :checked="allSelected"
                  :indeterminate.prop="someSelected"
                  :aria-label="t('rules.batch.selectAll')"
                  @change="toggleSelectAll"
                />
              </th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('rules.col.name') }}</th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('rules.col.category') }}</th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('rules.col.action') }}</th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('rules.col.risk') }}</th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('rules.col.matchType') }}</th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('rules.col.scopes') }}</th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('rules.col.routes') }}</th>
              <th class="px-space-sm py-2.5 font-medium whitespace-nowrap">{{ t('rules.col.sort') }}</th>
              <th class="px-space-sm py-2.5 font-medium text-right">{{ t('rules.col.actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="r in rules"
              :key="r.id"
              class="border-t border-hairline hover:bg-surface-container-high/60 transition-colors align-top"
              :class="selectedIds.includes(r.id) ? 'bg-primary/5' : ''"
            >
              <td class="px-space-sm py-2.5">
                <input
                  type="checkbox"
                  class="h-4 w-4 accent-primary align-middle"
                  :checked="selectedIds.includes(r.id)"
                  :aria-label="t('rules.batch.selectRule', { name: r.name })"
                  @change="toggleSelect(r.id)"
                />
              </td>
              <td class="px-space-sm py-2.5">
                <span class="text-subheadline font-subheadline text-on-surface">{{ r.name }}</span>
                <span class="block text-caption-2 font-caption-2 text-outline mono">{{ r.id }}</span>
              </td>
              <td class="px-space-sm py-2.5 whitespace-nowrap">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant mono">{{ r.category || '-' }}</span>
                <span class="block text-caption-2 font-caption-2 text-outline">{{ severityLabel(r.severity) }}</span>
              </td>
              <td class="px-space-sm py-2.5 whitespace-nowrap">
                <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-code-badge font-code-badge" :class="actionStyle(r.action).badge">
                  <span class="h-1.5 w-1.5 rounded-full" :class="actionStyle(r.action).dot"></span>
                  {{ actionStyle(r.action).label }}
                </span>
              </td>
              <td class="px-space-sm py-2.5 whitespace-nowrap">
                <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-code-badge font-code-badge" :class="riskStyle(r.risk_level).badge">
                  {{ riskStyle(r.risk_level).label }}
                </span>
              </td>
              <td class="px-space-sm py-2.5 whitespace-nowrap">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ r.match_type === 'regex' ? t('matchType.regex') : t('matchType.keywords') }}</span>
              </td>
              <td class="px-space-sm py-2.5">
                <div class="flex items-center gap-1 flex-wrap">
                  <span v-for="s in r.scopes" :key="s" class="inline-flex px-1.5 py-0.5 rounded bg-surface-container-high text-caption-2 font-caption-2 text-on-surface-variant">
                    {{ scopeLabel(s) }}
                  </span>
                </div>
              </td>
              <td class="px-space-sm py-2.5">
                <div class="flex items-center gap-1 flex-wrap">
                  <template v-if="r.routes?.length">
                    <span v-for="rt in r.routes" :key="rt" class="inline-flex px-1.5 py-0.5 rounded bg-surface-container-high text-caption-2 font-caption-2 text-on-surface-variant mono">
                      {{ rt }}
                    </span>
                  </template>
                  <span v-else class="text-caption-2 font-caption-2 text-outline">{{ t('rules.routesAll') }}</span>
                </div>
              </td>
              <td class="px-space-sm py-2.5 whitespace-nowrap">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant mono">{{ r.sort_order }}</span>
              </td>
              <td class="px-space-sm py-2.5 text-right">
                <div class="inline-flex items-center justify-end gap-1.5 flex-wrap">
                  <label class="relative inline-flex items-center cursor-pointer" :title="r.action === 'off' ? t('rules.toggleEnable') : t('rules.toggleDisable')">
                    <input class="sr-only peer" type="checkbox" :checked="r.action !== 'off'" @change="toggleRule(r, $event)" />
                    <span class="w-9 h-5 bg-surface-container-highest rounded-full peer peer-checked:bg-secondary-container peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all shadow-sm"></span>
                  </label>
                  <button
                    type="button"
                    class="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-surface-container-high hover:bg-surface-container-highest text-caption-2 font-caption-2 text-on-surface transition-colors"
                    @click="openEditRule(r)"
                  >
                    <Icon name="sliders" class="text-[13px]" />
                    <span>{{ t('common.edit') }}</span>
                  </button>
                  <button
                    type="button"
                    class="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-surface-container-high hover:bg-error-container/40 text-caption-2 font-caption-2 text-on-surface hover:text-error transition-colors"
                    @click="removeRule(r)"
                  >
                    <Icon name="trash" class="text-[13px]" />
                    <span>{{ t('common.delete') }}</span>
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>

        <div v-if="!rules.length && !loading" class="flex flex-col items-center justify-center gap-1.5 py-space-xl">
          <Icon name="rule" class="text-outline text-[24px]" />
          <span class="text-subheadline font-subheadline text-on-surface-variant">{{ t('rules.empty') }}</span>
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.emptyHint') }}</span>
        </div>
      </div>
    </section>

    <!-- 规则编辑弹窗 -->
    <Teleport to="body">
      <div v-if="modalOpen" class="fixed inset-0 z-50 flex items-center justify-center p-space-md">
        <div class="absolute inset-0 bg-black/40" @click="closeRuleModal"></div>
        <div class="relative w-full max-w-3xl max-h-[90vh] flex flex-col rounded-2xl bg-surface-container shadow-overlay border border-hairline overflow-hidden">
          <div class="shrink-0 px-space-lg py-space-md border-b border-hairline flex items-center justify-between gap-space-sm">
            <div class="flex items-center gap-space-sm">
              <div class="w-9 h-9 rounded-xl bg-primary/10 flex items-center justify-center text-primary">
                <Icon name="rule" class="text-[18px]" />
              </div>
              <span class="text-headline font-headline text-on-surface">
                {{ editingId ? t('rules.modal.edit') : t('rules.modal.create') }}
              </span>
            </div>
            <button
              type="button"
              class="p-1 rounded-lg text-on-surface-variant hover:bg-surface-container-high transition-colors"
              :aria-label="t('common.close')"
              @click="closeRuleModal"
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

            <span class="eyebrow">{{ t('rules.form.basic') }}</span>
            <div class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.id') }}</span>
                <input
                  v-model.trim="form.id"
                  type="text"
                  spellcheck="false"
                  :disabled="!!editingId"
                  placeholder="override-direct"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest disabled:opacity-50 shadow-inset"
                />
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.form.idHint') }}</span>
              </label>
              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.name') }}</span>
                <input
                  v-model="form.name"
                  type="text"
                  :placeholder="t('rules.form.namePlaceholder')"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface text-subheadline font-subheadline focus:outline-none focus:bg-surface-container-highest shadow-inset"
                />
              </label>
              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.category') }}</span>
                <input
                  v-model.trim="form.category"
                  type="text"
                  spellcheck="false"
                  :placeholder="t('rules.form.categoryPlaceholder')"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                />
              </label>
              <div class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.severity') }}</span>
                <SelectMenu v-model="form.severity" :options="severityOptions" :aria-label="t('rules.form.severity')" />
              </div>
              <div class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.action') }}</span>
                <SelectMenu v-model="form.action" :options="actionOptions" :aria-label="t('rules.form.action')" />
              </div>
              <div class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.risk') }}</span>
                <SelectMenu v-model="form.risk_level" :options="riskOptions" :aria-label="t('rules.form.risk')" />
              </div>
              <div class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.matchType') }}</span>
                <SelectMenu v-model="form.match_type" :options="matchTypeOptions" :aria-label="t('rules.form.matchType')" />
              </div>
            </div>

            <div class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.scopes') }}</span>
              <div class="flex items-center gap-space-xs flex-wrap">
                <button
                  v-for="s in RULE_SCOPES"
                  :key="s.value"
                  type="button"
                  class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-caption-1 font-caption-1 transition-colors"
                  :class="form.scopes.includes(s.value) ? 'bg-primary/15 text-primary font-semibold' : 'bg-surface-container-high text-on-surface-variant hover:bg-surface-container-highest'"
                  :aria-pressed="form.scopes.includes(s.value)"
                  @click="toggleFormScope(s.value)"
                >
                  <Icon :name="form.scopes.includes(s.value) ? 'check-circle' : 'plus'" class="text-[14px]" />
                  <span>{{ t(s.labelKey) }}</span>
                </button>
              </div>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.form.scopesHint') }}</span>
            </div>

            <!-- 关键词组 -->
            <div v-if="form.match_type === 'keywords'" class="flex flex-col gap-space-sm p-space-md rounded-xl bg-surface-container-low/70 shadow-inset">
              <div class="flex items-center justify-between gap-space-sm flex-wrap">
                <span class="inline-flex items-center gap-1.5 text-caption-1 font-caption-1 text-on-surface">
                  {{ t('rules.form.keywordGroups') }}
                  <HintTip :text="t('rules.form.keywordGroupsHint')" />
                </span>
                <button
                  type="button"
                  class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-surface-container-high hover:bg-surface-container-highest text-caption-1 font-caption-1 text-on-surface transition-colors"
                  @click="addGroup"
                >
                  <Icon name="plus" class="text-[14px]" />
                  <span>{{ t('rules.form.addGroup') }}</span>
                </button>
              </div>

              <div v-for="(group, gi) in form.keyword_groups" :key="gi" class="flex flex-col gap-2 p-space-sm rounded-lg bg-surface-container">
                <div class="flex items-center justify-between gap-space-sm">
                  <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.form.group', { n: gi + 1 }) }}</span>
                  <button
                    type="button"
                    class="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-caption-2 font-caption-2 text-on-surface-variant hover:bg-error-container/40 hover:text-error transition-colors"
                    @click="removeGroup(gi)"
                  >
                    <Icon name="trash" class="text-[13px]" />
                    <span>{{ t('rules.form.removeGroup') }}</span>
                  </button>
                </div>
                <div class="flex items-center gap-1.5 flex-wrap">
                  <span
                    v-for="(kw, ki) in group"
                    :key="`${kw}-${ki}`"
                    class="inline-flex items-center gap-1 pl-2 pr-1 py-0.5 rounded-full bg-primary/10 text-primary text-caption-2 font-caption-2"
                  >
                    <span class="max-w-[16rem] truncate">{{ kw }}</span>
                    <button
                      type="button"
                      class="inline-flex items-center justify-center rounded-full hover:bg-primary/20 p-0.5"
                      :aria-label="t('common.delete')"
                      @click="removeKeyword(gi, ki)"
                    >
                      <Icon name="x" class="text-[11px]" />
                    </button>
                  </span>
                  <span v-if="!group.length" class="text-caption-2 font-caption-2 text-outline">{{ t('rules.form.noKeywords') }}</span>
                </div>
                <div class="flex items-center gap-1.5">
                  <input
                    v-model="keywordDrafts[gi]"
                    type="text"
                    :placeholder="t('rules.form.keywordPlaceholder')"
                    class="flex-1 min-w-0 px-3 py-2 rounded-lg bg-surface-container-high text-on-surface text-caption-1 font-caption-1 focus:outline-none focus:bg-surface-container-highest shadow-inset"
                    @keydown.enter.prevent="addKeyword(gi)"
                  />
                  <button
                    type="button"
                    class="inline-flex items-center gap-1 px-3 py-2 rounded-lg bg-primary-container hover:bg-primary-container/90 text-on-primary-container text-caption-1 font-caption-1 font-semibold transition-colors"
                    @click="addKeyword(gi)"
                  >
                    <Icon name="plus" class="text-[14px]" />
                    <span>{{ t('rules.form.addKeyword') }}</span>
                  </button>
                </div>
              </div>
            </div>

            <!-- 正则 -->
            <label v-if="form.match_type === 'regex'" class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.patterns') }}</span>
              <textarea
                v-model="form.patterns_text"
                rows="4"
                spellcheck="false"
                class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body leading-relaxed focus:outline-none focus:bg-surface-container-highest shadow-inset resize-y mono"
              ></textarea>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.form.patternsHint') }}</span>
            </label>

            <div class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.exclusions') }}</span>
                <textarea
                  v-model="form.exclusions_text"
                  rows="3"
                  spellcheck="false"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body leading-relaxed focus:outline-none focus:bg-surface-container-highest shadow-inset resize-y"
                ></textarea>
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.form.exclusionsHint') }}</span>
              </label>
              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.routes') }}</span>
                <textarea
                  v-model="form.routes_text"
                  rows="3"
                  spellcheck="false"
                  placeholder="/v1/"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body leading-relaxed focus:outline-none focus:bg-surface-container-highest shadow-inset resize-y mono"
                ></textarea>
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.form.routesHint') }}</span>
              </label>
            </div>

            <div class="grid grid-cols-1 md:grid-cols-3 gap-space-sm">
              <label class="flex items-start gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70 cursor-pointer">
                <input v-model="form.ignore_quoted" type="checkbox" class="mt-0.5 h-4 w-4 accent-primary" />
                <span class="flex flex-col gap-0.5">
                  <span class="text-caption-1 font-caption-1 text-on-surface">{{ t('rules.form.ignoreQuoted') }}</span>
                  <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.form.ignoreQuotedHint') }}</span>
                </span>
              </label>
              <label class="flex items-start gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70 cursor-pointer">
                <input v-model="form.ignore_negated" type="checkbox" class="mt-0.5 h-4 w-4 accent-primary" />
                <span class="flex flex-col gap-0.5">
                  <span class="text-caption-1 font-caption-1 text-on-surface">{{ t('rules.form.ignoreNegated') }}</span>
                  <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.form.ignoreNegatedHint') }}</span>
                </span>
              </label>
              <label class="flex items-start gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70 cursor-pointer">
                <input v-model="form.ignore_discussion" type="checkbox" class="mt-0.5 h-4 w-4 accent-primary" />
                <span class="flex flex-col gap-0.5">
                  <span class="text-caption-1 font-caption-1 text-on-surface">{{ t('rules.form.ignoreDiscussion') }}</span>
                  <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.form.ignoreDiscussionHint') }}</span>
                </span>
              </label>
            </div>

            <div class="grid grid-cols-2 md:grid-cols-4 gap-space-md">
              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.windowChars') }}</span>
                <input
                  v-model.number="form.window_chars"
                  type="number"
                  min="0"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                />
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.form.windowCharsHint') }}</span>
              </label>
              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.minChars') }}</span>
                <input
                  v-model.number="form.min_chars"
                  type="number"
                  min="0"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                />
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.form.minCharsHint') }}</span>
              </label>
              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.minMatches') }}</span>
                <input
                  v-model.number="form.min_matches"
                  type="number"
                  min="1"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                />
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.form.minMatchesHint') }}</span>
              </label>
              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.sortOrder') }}</span>
                <input
                  v-model.number="form.sort_order"
                  type="number"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                />
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.form.sortOrderHint') }}</span>
              </label>
            </div>
          </div>

          <div class="shrink-0 px-space-lg py-space-md border-t border-hairline flex items-center justify-end gap-space-sm">
            <button
              type="button"
              class="px-4 py-2 rounded-xl bg-surface-container-high hover:bg-surface-container-highest text-subheadline font-subheadline text-on-surface transition-colors disabled:opacity-50"
              :disabled="modalSaving"
              @click="closeRuleModal"
            >
              {{ t('common.cancel') }}
            </button>
            <button
              type="button"
              class="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-primary-container hover:bg-primary-container/90 text-on-primary-container text-subheadline font-subheadline font-semibold shadow-md transition-all active:scale-[0.98] disabled:opacity-60"
              :disabled="modalSaving"
              @click="saveRule"
            >
              <Icon :name="modalSaving ? 'loader' : 'check-circle'" class="text-[16px]" :class="modalSaving ? 'animate-spin' : ''" />
              <span>{{ t('common.save') }}</span>
            </button>
          </div>
        </div>
      </div>
    </Teleport>

    <!-- 内置模板弹窗 -->
    <Teleport to="body">
      <div v-if="templatesOpen" class="fixed inset-0 z-50 flex items-center justify-center p-space-md">
        <div class="absolute inset-0 bg-black/40" @click="templatesOpen = false"></div>
        <div class="relative w-full max-w-2xl max-h-[85vh] flex flex-col rounded-2xl bg-surface-container shadow-overlay border border-hairline overflow-hidden">
          <div class="shrink-0 px-space-lg py-space-md border-b border-hairline flex items-center justify-between gap-space-sm">
            <div class="flex items-center gap-space-sm">
              <div class="w-9 h-9 rounded-xl bg-tertiary/10 flex items-center justify-center text-tertiary">
                <Icon name="sparkles" class="text-[18px]" />
              </div>
              <div class="flex flex-col">
                <span class="text-headline font-headline text-on-surface">{{ t('rules.templates.title') }}</span>
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.templates.sub') }}</span>
              </div>
            </div>
            <button
              type="button"
              class="p-1 rounded-lg text-on-surface-variant hover:bg-surface-container-high transition-colors"
              :aria-label="t('common.close')"
              @click="templatesOpen = false"
            >
              <Icon name="x" class="text-[18px]" />
            </button>
          </div>

          <div class="flex-1 min-h-0 overflow-auto overscroll-contain px-space-lg py-space-md flex flex-col gap-space-sm">
            <div class="flex items-center justify-between gap-space-sm">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.templates.count', { n: templates.length }) }}</span>
              <button
                v-if="templates.length"
                type="button"
                class="text-caption-1 font-caption-1 text-primary hover:underline"
                @click="toggleAllTemplates"
              >
                {{ t('rules.templates.selectAll') }}
              </button>
            </div>
            <p v-if="templatesError" class="text-caption-1 font-caption-1 text-error">{{ templatesError }}</p>
            <div v-if="templatesLoading" class="py-space-lg text-center text-caption-1 font-caption-1 text-outline">{{ t('common.loading') }}</div>
            <div v-else-if="!templates.length" class="py-space-lg text-center text-caption-1 font-caption-1 text-outline">{{ t('rules.templates.empty') }}</div>
            <div v-else class="flex flex-col gap-space-xs">
              <label
                v-for="tpl in templates"
                :key="tpl.id"
                class="flex items-start gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70 hover:bg-surface-container-high/70 cursor-pointer transition-colors"
              >
                <input
                  type="checkbox"
                  class="mt-0.5 h-4 w-4 accent-primary"
                  :checked="selectedTemplates.includes(tpl.id)"
                  @change="toggleTemplate(tpl.id)"
                />
                <span class="flex flex-col gap-0.5 min-w-0">
                  <span class="flex items-center gap-2 flex-wrap">
                    <span class="text-subheadline font-subheadline text-on-surface">{{ tpl.name }}</span>
                    <span class="text-caption-2 font-caption-2 text-outline mono">{{ tpl.id }}</span>
                    <span class="inline-flex px-1.5 py-0.5 rounded bg-surface-bright text-caption-2 font-caption-2 text-on-surface-variant">{{ tpl.category }}</span>
                    <span class="inline-flex px-1.5 py-0.5 rounded bg-surface-bright text-caption-2 font-caption-2 text-on-surface-variant">{{ tpl.match_type === 'regex' ? t('matchType.regex') : t('matchType.keywords') }}</span>
                    <span class="inline-flex px-1.5 py-0.5 rounded bg-surface-bright text-caption-2 font-caption-2 text-outline">{{ t('rules.templates.offNote') }}</span>
                  </span>
                  <span v-if="tpl.description" class="text-caption-2 font-caption-2 text-on-surface-variant">{{ tpl.description }}</span>
                  <span class="text-caption-2 font-caption-2 text-outline">
                    {{ tpl.match_type === 'regex' ? t('rules.templates.patterns', { n: (tpl.patterns ?? []).length }) : t('rules.templates.keywords', { n: templateKeywordCount(tpl) }) }}
                  </span>
                </span>
              </label>
            </div>
          </div>

          <div class="shrink-0 px-space-lg py-space-md border-t border-hairline flex items-center justify-end gap-space-sm">
            <button
              type="button"
              class="px-4 py-2 rounded-xl bg-surface-container-high hover:bg-surface-container-highest text-subheadline font-subheadline text-on-surface transition-colors"
              @click="templatesOpen = false"
            >
              {{ t('common.cancel') }}
            </button>
            <button
              type="button"
              class="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-primary-container hover:bg-primary-container/90 text-on-primary-container text-subheadline font-subheadline font-semibold shadow-md transition-all active:scale-[0.98] disabled:opacity-60"
              :disabled="!selectedTemplates.length || importingTemplates"
              @click="importSelectedTemplates"
            >
              <Icon :name="importingTemplates ? 'loader' : 'download'" class="text-[16px]" :class="importingTemplates ? 'animate-spin' : ''" />
              <span>{{ importingTemplates ? t('rules.templates.importing') : t('rules.templates.import') }}</span>
            </button>
          </div>
        </div>
      </div>
    </Teleport>

    <!-- 导入 JSON 弹窗 -->
    <Teleport to="body">
      <div v-if="importOpen" class="fixed inset-0 z-50 flex items-center justify-center p-space-md">
        <div class="absolute inset-0 bg-black/40" @click="importOpen = false"></div>
        <div class="relative w-full max-w-2xl max-h-[85vh] flex flex-col rounded-2xl bg-surface-container shadow-overlay border border-hairline overflow-hidden">
          <div class="shrink-0 px-space-lg py-space-md border-b border-hairline flex items-center justify-between gap-space-sm">
            <div class="flex items-center gap-space-sm">
              <div class="w-9 h-9 rounded-xl bg-primary/10 flex items-center justify-center text-primary">
                <Icon name="download" class="text-[18px]" />
              </div>
              <div class="flex flex-col">
                <span class="text-headline font-headline text-on-surface">{{ t('rules.import.title') }}</span>
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.import.sub') }}</span>
              </div>
            </div>
            <button
              type="button"
              class="p-1 rounded-lg text-on-surface-variant hover:bg-surface-container-high transition-colors"
              :aria-label="t('common.close')"
              @click="importOpen = false"
            >
              <Icon name="x" class="text-[18px]" />
            </button>
          </div>

          <div class="flex-1 min-h-0 overflow-auto overscroll-contain px-space-lg py-space-md flex flex-col gap-space-sm">
            <div class="flex items-center gap-space-sm">
              <label class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-surface-container-high hover:bg-surface-container-highest text-caption-1 font-caption-1 text-on-surface cursor-pointer transition-colors">
                <Icon name="download" class="text-[14px]" />
                <span>{{ t('rules.import.file') }}</span>
                <input type="file" accept="application/json,.json" class="sr-only" @change="onImportFile" />
              </label>
            </div>
            <textarea
              v-model="importText"
              rows="12"
              spellcheck="false"
              :placeholder="t('rules.import.placeholder')"
              class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body leading-relaxed focus:outline-none focus:bg-surface-container-highest shadow-inset resize-y mono"
            ></textarea>
            <p v-if="importError" class="text-caption-1 font-caption-1 text-error">{{ importError }}</p>
          </div>

          <div class="shrink-0 px-space-lg py-space-md border-t border-hairline flex items-center justify-end gap-space-sm">
            <button
              type="button"
              class="px-4 py-2 rounded-xl bg-surface-container-high hover:bg-surface-container-highest text-subheadline font-subheadline text-on-surface transition-colors"
              @click="importOpen = false"
            >
              {{ t('common.cancel') }}
            </button>
            <button
              type="button"
              class="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-primary-container hover:bg-primary-container/90 text-on-primary-container text-subheadline font-subheadline font-semibold shadow-md transition-all active:scale-[0.98] disabled:opacity-60"
              :disabled="importing"
              @click="runImport"
            >
              <Icon :name="importing ? 'loader' : 'check-circle'" class="text-[16px]" :class="importing ? 'animate-spin' : ''" />
              <span>{{ importing ? t('rules.import.submitting') : t('rules.import.submit') }}</span>
            </button>
          </div>
        </div>
      </div>
    </Teleport>

    <!-- 批量新增弹窗 -->
    <Teleport to="body">
      <div v-if="batchAddOpen" class="fixed inset-0 z-50 flex items-center justify-center p-space-md">
        <div class="absolute inset-0 bg-black/40" @click="closeBatchAdd"></div>
        <div class="relative w-full max-w-3xl max-h-[90vh] flex flex-col rounded-2xl bg-surface-container shadow-overlay border border-hairline overflow-hidden">
          <div class="shrink-0 px-space-lg py-space-md border-b border-hairline flex items-center justify-between gap-space-sm">
            <div class="flex items-center gap-space-sm">
              <div class="w-9 h-9 rounded-xl bg-primary/10 flex items-center justify-center text-primary">
                <Icon name="layers" class="text-[18px]" />
              </div>
              <div class="flex flex-col">
                <span class="text-headline font-headline text-on-surface">{{ t('rules.batchAddTitle') }}</span>
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.batchAddSub') }}</span>
              </div>
            </div>
            <button
              type="button"
              class="p-1 rounded-lg text-on-surface-variant hover:bg-surface-container-high transition-colors"
              :aria-label="t('common.close')"
              @click="closeBatchAdd"
            >
              <Icon name="x" class="text-[18px]" />
            </button>
          </div>

          <div class="flex-1 min-h-0 overflow-auto overscroll-contain px-space-lg py-space-md flex flex-col gap-space-md">
            <div
              v-if="batchAddError"
              class="flex items-center gap-2 px-space-md py-2 rounded-xl bg-error-container/30 border border-error/40 text-error"
            >
              <Icon name="alert-circle" class="text-[16px] shrink-0" />
              <span class="text-caption-1 font-caption-1">{{ batchAddError }}</span>
            </div>

            <div class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.matchType') }}</span>
              <div class="inline-flex p-0.5 bg-surface-container-high rounded-lg self-start">
                <button
                  type="button"
                  class="px-3 py-1.5 rounded-md text-caption-1 font-caption-1 transition-all"
                  :class="batchAdd.mode === 'keywords' ? 'bg-surface-bright text-on-surface shadow-sm font-semibold' : 'text-on-surface-variant hover:text-on-surface'"
                  @click="batchAdd.mode = 'keywords'"
                >
                  {{ t('matchType.keywords') }}
                </button>
                <button
                  type="button"
                  class="px-3 py-1.5 rounded-md text-caption-1 font-caption-1 transition-all"
                  :class="batchAdd.mode === 'regex' ? 'bg-surface-bright text-on-surface shadow-sm font-semibold' : 'text-on-surface-variant hover:text-on-surface'"
                  @click="batchAdd.mode = 'regex'"
                >
                  {{ t('matchType.regex') }}
                </button>
              </div>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.batchAddModeHint') }}</span>
            </div>

            <div class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.batch.idPrefix') }}</span>
                <input
                  v-model.trim="batchAdd.id_prefix"
                  type="text"
                  spellcheck="false"
                  placeholder="custom"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                />
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.batch.idPrefixHint') }}</span>
              </label>
              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.batch.namePrefix') }}</span>
                <input
                  v-model="batchAdd.name_prefix"
                  type="text"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface text-subheadline font-subheadline focus:outline-none focus:bg-surface-container-highest shadow-inset"
                />
              </label>
              <label class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.category') }}</span>
                <input
                  v-model.trim="batchAdd.category"
                  type="text"
                  placeholder="custom"
                  class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest shadow-inset"
                />
              </label>
              <div class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.severity') }}</span>
                <SelectMenu v-model="batchAdd.severity" :options="severityOptions" :aria-label="t('rules.form.severity')" />
              </div>
              <div class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.action') }}</span>
                <SelectMenu v-model="batchAdd.action" :options="actionOptions" :aria-label="t('rules.form.action')" />
              </div>
              <div class="flex flex-col gap-1.5">
                <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.risk') }}</span>
                <SelectMenu v-model="batchAdd.risk_level" :options="riskOptions" :aria-label="t('rules.form.risk')" />
              </div>
            </div>

            <div class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.form.scopes') }}</span>
              <div class="flex items-center gap-space-xs flex-wrap">
                <button
                  v-for="s in RULE_SCOPES"
                  :key="s.value"
                  type="button"
                  class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-caption-1 font-caption-1 transition-colors"
                  :class="batchAdd.scopes.includes(s.value) ? 'bg-primary/15 text-primary font-semibold' : 'bg-surface-container-high text-on-surface-variant hover:bg-surface-container-highest'"
                  :aria-pressed="batchAdd.scopes.includes(s.value)"
                  @click="toggleBatchAddScope(s.value)"
                >
                  <Icon :name="batchAdd.scopes.includes(s.value) ? 'check-circle' : 'plus'" class="text-[14px]" />
                  <span>{{ t(s.labelKey) }}</span>
                </button>
              </div>
            </div>

            <label class="flex flex-col gap-1.5">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">
                {{ batchAdd.mode === 'regex' ? t('rules.batch.linesRegex') : t('rules.batch.linesKeywords') }}
              </span>
              <textarea
                v-model="batchAdd.text"
                rows="10"
                spellcheck="false"
                :placeholder="batchAdd.mode === 'regex' ? t('rules.batch.linesRegexPlaceholder') : t('rules.batch.linesKeywordsPlaceholder')"
                class="w-full px-3 py-2.5 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body leading-relaxed focus:outline-none focus:bg-surface-container-highest shadow-inset resize-y mono"
              ></textarea>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.batch.linesHint', { n: batchMax }) }}</span>
            </label>

            <div v-if="batchAddLines.length" class="flex flex-col gap-1.5 p-space-sm rounded-xl bg-surface-container-low/70 shadow-inset">
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('rules.batch.preview', { n: batchAddLines.length }) }}</span>
              <div v-for="p in batchAddPreview" :key="p.id" class="flex items-center gap-space-sm text-caption-2 font-caption-2 min-w-0">
                <span class="mono text-primary shrink-0">{{ p.id }}</span>
                <span class="text-on-surface-variant truncate">{{ p.line }}</span>
              </div>
              <span v-if="batchAddLines.length > 5" class="text-caption-2 font-caption-2 text-outline">{{ t('rules.batch.more', { n: batchAddLines.length - 5 }) }}</span>
            </div>
          </div>

          <div class="shrink-0 px-space-lg py-space-md border-t border-hairline flex items-center justify-end gap-space-sm">
            <button
              type="button"
              class="px-4 py-2 rounded-xl bg-surface-container-high hover:bg-surface-container-highest text-subheadline font-subheadline text-on-surface transition-colors disabled:opacity-50"
              :disabled="batchAddSaving"
              @click="closeBatchAdd"
            >
              {{ t('common.cancel') }}
            </button>
            <button
              type="button"
              class="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-primary-container hover:bg-primary-container/90 text-on-primary-container text-subheadline font-subheadline font-semibold shadow-md transition-all active:scale-[0.98] disabled:opacity-60"
              :disabled="batchAddSaving || !batchAddLines.length"
              @click="saveBatchAdd"
            >
              <Icon :name="batchAddSaving ? 'loader' : 'check-circle'" class="text-[16px]" :class="batchAddSaving ? 'animate-spin' : ''" />
              <span>{{ batchAddSaving ? t('rules.batch.creating') : t('rules.batch.create', { n: batchAddLines.length }) }}</span>
            </button>
          </div>
        </div>
      </div>
    </Teleport>

    <!-- 批量修改弹窗 -->
    <Teleport to="body">
      <div v-if="batchEditOpen" class="fixed inset-0 z-50 flex items-center justify-center p-space-md">
        <div class="absolute inset-0 bg-black/40" @click="closeBatchEdit"></div>
        <div class="relative w-full max-w-2xl max-h-[85vh] flex flex-col rounded-2xl bg-surface-container shadow-overlay border border-hairline overflow-hidden">
          <div class="shrink-0 px-space-lg py-space-md border-b border-hairline flex items-center justify-between gap-space-sm">
            <div class="flex items-center gap-space-sm">
              <div class="w-9 h-9 rounded-xl bg-primary/10 flex items-center justify-center text-primary">
                <Icon name="sliders" class="text-[18px]" />
              </div>
              <div class="flex flex-col">
                <span class="text-headline font-headline text-on-surface">{{ t('rules.batchEditTitle') }}</span>
                <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.batchEditSub', { n: selectedIds.length }) }}</span>
              </div>
            </div>
            <button
              type="button"
              class="p-1 rounded-lg text-on-surface-variant hover:bg-surface-container-high transition-colors"
              :aria-label="t('common.close')"
              @click="closeBatchEdit"
            >
              <Icon name="x" class="text-[18px]" />
            </button>
          </div>

          <div class="flex-1 min-h-0 overflow-auto overscroll-contain px-space-lg py-space-md flex flex-col gap-space-md">
            <div
              v-if="batchEditError"
              class="flex items-center gap-2 px-space-md py-2 rounded-xl bg-error-container/30 border border-error/40 text-error"
            >
              <Icon name="alert-circle" class="text-[16px] shrink-0" />
              <span class="text-caption-1 font-caption-1">{{ batchEditError }}</span>
            </div>
            <span class="text-caption-2 font-caption-2 text-outline">{{ t('rules.batchEditHint') }}</span>

            <div class="flex flex-col gap-space-sm p-space-md rounded-xl bg-surface-container-low/70 shadow-inset">
              <label class="flex items-center gap-2 cursor-pointer">
                <input v-model="batchEdit.setAction" type="checkbox" class="h-4 w-4 accent-primary" />
                <span class="text-caption-1 font-caption-1 text-on-surface">{{ t('rules.form.action') }}</span>
              </label>
              <SelectMenu v-model="batchEdit.action" :options="actionOptions" :aria-label="t('rules.form.action')" :disabled="!batchEdit.setAction" />
            </div>

            <div class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
              <div class="flex flex-col gap-space-sm p-space-md rounded-xl bg-surface-container-low/70 shadow-inset">
                <label class="flex items-center gap-2 cursor-pointer">
                  <input v-model="batchEdit.setSeverity" type="checkbox" class="h-4 w-4 accent-primary" />
                  <span class="text-caption-1 font-caption-1 text-on-surface">{{ t('rules.form.severity') }}</span>
                </label>
                <SelectMenu v-model="batchEdit.severity" :options="severityOptions" :aria-label="t('rules.form.severity')" :disabled="!batchEdit.setSeverity" />
              </div>
              <div class="flex flex-col gap-space-sm p-space-md rounded-xl bg-surface-container-low/70 shadow-inset">
                <label class="flex items-center gap-2 cursor-pointer">
                  <input v-model="batchEdit.setRisk" type="checkbox" class="h-4 w-4 accent-primary" />
                  <span class="text-caption-1 font-caption-1 text-on-surface">{{ t('rules.form.risk') }}</span>
                </label>
                <SelectMenu v-model="batchEdit.risk_level" :options="riskOptions" :aria-label="t('rules.form.risk')" :disabled="!batchEdit.setRisk" />
              </div>
              <div class="flex flex-col gap-space-sm p-space-md rounded-xl bg-surface-container-low/70 shadow-inset">
                <label class="flex items-center gap-2 cursor-pointer">
                  <input v-model="batchEdit.setCategory" type="checkbox" class="h-4 w-4 accent-primary" />
                  <span class="text-caption-1 font-caption-1 text-on-surface">{{ t('rules.form.category') }}</span>
                </label>
                <input
                  v-model.trim="batchEdit.category"
                  type="text"
                  :disabled="!batchEdit.setCategory"
                  placeholder="custom"
                  class="w-full px-3 py-2 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest disabled:opacity-50 shadow-inset"
                />
              </div>
              <div class="flex flex-col gap-space-sm p-space-md rounded-xl bg-surface-container-low/70 shadow-inset">
                <label class="flex items-center gap-2 cursor-pointer">
                  <input v-model="batchEdit.setSort" type="checkbox" class="h-4 w-4 accent-primary" />
                  <span class="text-caption-1 font-caption-1 text-on-surface">{{ t('rules.form.sortOrder') }}</span>
                </label>
                <input
                  v-model.number="batchEdit.sort_order"
                  type="number"
                  :disabled="!batchEdit.setSort"
                  class="w-full px-3 py-2 rounded-xl bg-surface-container-high text-on-surface font-code-body text-code-body focus:outline-none focus:bg-surface-container-highest disabled:opacity-50 shadow-inset"
                />
              </div>
            </div>

            <div class="flex flex-col gap-space-sm p-space-md rounded-xl bg-surface-container-low/70 shadow-inset">
              <label class="flex items-center gap-2 cursor-pointer">
                <input v-model="batchEdit.setScopes" type="checkbox" class="h-4 w-4 accent-primary" />
                <span class="text-caption-1 font-caption-1 text-on-surface">{{ t('rules.form.scopes') }}</span>
              </label>
              <div class="flex items-center gap-space-xs flex-wrap">
                <button
                  v-for="s in RULE_SCOPES"
                  :key="s.value"
                  type="button"
                  class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-caption-1 font-caption-1 transition-colors disabled:opacity-50"
                  :class="batchEdit.scopes.includes(s.value) ? 'bg-primary/15 text-primary font-semibold' : 'bg-surface-container-high text-on-surface-variant hover:bg-surface-container-highest'"
                  :disabled="!batchEdit.setScopes"
                  :aria-pressed="batchEdit.scopes.includes(s.value)"
                  @click="toggleBatchEditScope(s.value)"
                >
                  <Icon :name="batchEdit.scopes.includes(s.value) ? 'check-circle' : 'plus'" class="text-[14px]" />
                  <span>{{ t(s.labelKey) }}</span>
                </button>
              </div>
            </div>
          </div>

          <div class="shrink-0 px-space-lg py-space-md border-t border-hairline flex items-center justify-end gap-space-sm">
            <button
              type="button"
              class="px-4 py-2 rounded-xl bg-surface-container-high hover:bg-surface-container-highest text-subheadline font-subheadline text-on-surface transition-colors disabled:opacity-50"
              :disabled="batchEditSaving"
              @click="closeBatchEdit"
            >
              {{ t('common.cancel') }}
            </button>
            <button
              type="button"
              class="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-primary-container hover:bg-primary-container/90 text-on-primary-container text-subheadline font-subheadline font-semibold shadow-md transition-all active:scale-[0.98] disabled:opacity-60"
              :disabled="batchEditSaving"
              @click="saveBatchEdit"
            >
              <Icon :name="batchEditSaving ? 'loader' : 'check-circle'" class="text-[16px]" :class="batchEditSaving ? 'animate-spin' : ''" />
              <span>{{ t('common.save') }}</span>
            </button>
          </div>
        </div>
      </div>
    </Teleport>
  </div>
</template>
