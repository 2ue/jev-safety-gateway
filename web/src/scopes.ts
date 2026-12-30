import type { MessageKey } from './i18n/zh'
import type { Scope } from './types'

/**
 * 全控制台统一的审查范围定义：全局默认、渠道覆盖、本地规则、试测与审核 API
 * 使用同一套 5 个范围及其顺序，避免不同页面出现不一致的选项集合。
 */
export const SCOPE_OPTIONS: { value: Scope; labelKey: MessageKey }[] = [
  { value: 'latest_turn', labelKey: 'scope.latest_turn' },
  { value: 'current_user', labelKey: 'scope.current_user' },
  { value: 'system', labelKey: 'scope.system' },
  { value: 'user_history', labelKey: 'scope.user_history' },
  { value: 'tool_results', labelKey: 'scope.tool_results' },
]
