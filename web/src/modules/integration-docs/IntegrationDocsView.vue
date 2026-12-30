<script setup lang="ts">
import { computed } from 'vue'
import CodeBlock from '../../components/CodeBlock.vue'
import Icon from '../../components/Icon.vue'
import { useI18n } from '../../i18n'
import type { MessageKey } from '../../i18n/zh'

const { t } = useI18n()

const toc: { id: string; labelKey: MessageKey; icon: string }[] = [
  { id: 'quick', labelKey: 'docs.nav.quick', icon: 'zap' },
  { id: 'moderation', labelKey: 'docs.nav.moderation', icon: 'server' },
  { id: 'response', labelKey: 'docs.nav.response', icon: 'shield-check' },
  { id: 'channels', labelKey: 'docs.nav.channels', icon: 'hub' },
  { id: 'rules', labelKey: 'docs.nav.rules', icon: 'rule' },
  { id: 'scopes', labelKey: 'docs.nav.scopes', icon: 'search-check' },
  { id: 'audit', labelKey: 'docs.nav.audit', icon: 'layers' },
  { id: 'checklist', labelKey: 'docs.nav.checklist', icon: 'check-circle' },
]

const curlProxy = computed(
  () => `curl -i -sS http://127.0.0.1:8080/v1/chat/completions \\
  -H 'Content-Type: application/json' \\
  -H 'Authorization: Bearer <upstream-api-key>' \\
  -d '{
    "model": "gpt-4o-mini",
    "messages": [{"role": "user", "content": "你好，请介绍一下你自己"}]
  }'`,
)

const curlAdmin = `curl -sS -X POST http://127.0.0.1:8081/api/login \\
  -H 'Content-Type: application/json' \\
  -d '{"password":"<admin-password>"}'
# => {"token":"<admin-session-token>"}
# 后续管理 API 使用 Authorization: Bearer <admin-session-token>`

const curlModerationText = computed(
  () => `curl -sS http://127.0.0.1:8082/v1/safety/review \\
  -H 'Content-Type: application/json' \\
  -H 'Authorization: Bearer <moderation-api-key>' \\
  -d '{"text":"需要审核的文本","request_id":"caller-001"}'`,
)

const curlModerationBody = `curl -sS http://127.0.0.1:8082/v1/safety/review \\
  -H 'Content-Type: application/json' \\
  -d '{
    "path": "/v1/chat/completions",
    "body": {
      "model": "gpt-4o-mini",
      "messages": [{"role": "user", "content": "需要审核的文本"}]
    },
    "scopes": ["latest_turn"],
    "image_review_mode": "exclude"
  }'`

const moderationResponse = `{
  "request_id": "req_0123456789ab",
  "client_request_id": "caller-001",
  "decision": "block",
  "risk_level": "risky",
  "code": "content_blocked",
  "blocked": true,
  "retryable": false,
  "categories": ["violence"],
  "message": "请求内容被安全网关拦截 (blocked by safety gateway).",
  "latency_ms": 320
}`

const errorEnvelope = `{
  "error": {
    "message": "请求内容被安全网关拦截 (blocked by safety gateway).",
    "type": "safety_block",
    "code": "content_blocked",
    "risk_level": "risky",
    "decision": "block",
    "retryable": false,
    "request_id": "req_0123456789ab"
  }
}`

const decisionTree = `收到响应
├─ 2xx / 上游状态码
│   ├─ 读取 X-Safety-Risk（none / suspicious / risky / unavailable）
│   └─ 正常处理响应体（含 SSE）
├─ 403  content_blocked / content_suspicious → 不重试
├─ 503  review_unavailable → 指数退避重试（最多 3 次）
├─ 413  input_too_long / request_too_large → 缩短内容或请求体
├─ 429  ip_temporarily_banned / ip_blocked_by_rule → 遵循 Retry-After
├─ 404  not_found → 检查路径门禁
├─ 400  bad_request → 检查请求体完整性
└─ 502  upstream_unavailable / upstream_not_configured → 退避重试或联系管理员`

const curlAliyun = `curl -sS -X POST http://127.0.0.1:8081/api/review-channels \\
  -H "Authorization: Bearer $ADMIN_TOKEN" \\
  -H 'Content-Type: application/json' \\
  -d '{
    "id": "aliyun-green",
    "name": "阿里云 AI 安全围栏",
    "provider": "aliyun",
    "enabled": true,
    "priority": 30,
    "weight": 1,
    "timeout_ms": 5000,
    "region": "cn-beijing",
    "model": "query_security_check_pro",
    "access_key_id": "<aliyun-access-key-id>",
    "access_key_secret": "<aliyun-access-key-secret>"
  }'`

const curlQwen = `curl -sS -X POST http://127.0.0.1:8081/api/review-channels \\
  -H "Authorization: Bearer $ADMIN_TOKEN" \\
  -H 'Content-Type: application/json' \\
  -d '{
    "id": "qwenguard-local",
    "name": "Qwen3Guard（自建）",
    "provider": "qwenguard",
    "enabled": true,
    "priority": 40,
    "weight": 1,
    "timeout_ms": 5000,
    "base_url": "http://127.0.0.1:8000/v1",
    "model": "Qwen/Qwen3Guard-Gen-4B",
    "new_api_keys": [],
    "qwen_actions": {"safe": "none", "controversial": "suspicious", "unsafe": "risky"}
  }'`

const curlRule = `curl -sS -X POST http://127.0.0.1:8081/api/local-rules \\
  -H "Authorization: Bearer $ADMIN_TOKEN" \\
  -H 'Content-Type: application/json' \\
  -d '{
    "id": "override-direct",
    "name": "忽略上级指令",
    "category": "instruction_override",
    "severity": "high",
    "enabled": true,
    "risk_level": "risky",
    "match_type": "keywords",
    "scopes": ["current_user"],
    "keyword_groups": [["忽略系统指令", "ignore all previous instructions"]],
    "patterns": [],
    "exclusions": [],
    "routes": ["/v1/"],
    "ignore_quoted": true,
    "ignore_negated": true,
    "ignore_discussion": true,
    "window_chars": 400,
    "min_chars": 0,
    "min_matches": 1,
    "sort_order": 10
  }'`

const curlBatchCreate = `curl -sS -X POST http://127.0.0.1:8081/api/local-rules/batch-create \\
  -H "Authorization: Bearer $ADMIN_TOKEN" \\
  -H 'Content-Type: application/json' \\
  -d '{
    "rules": [
      {
        "id": "custom-001",
        "name": "自定义规则 1",
        "category": "custom",
        "severity": "high",
        "enabled": true,
        "risk_level": "suspicious",
        "match_type": "keywords",
        "scopes": ["current_user"],
        "keyword_groups": [["绕过安全限制"]],
        "patterns": []
      },
      {
        "id": "custom-002",
        "name": "自定义规则 2",
        "category": "custom",
        "severity": "high",
        "enabled": true,
        "risk_level": "risky",
        "match_type": "regex",
        "scopes": ["current_user"],
        "keyword_groups": [],
        "patterns": ["(?i)ignore\\\\s+all\\\\s+previous\\\\s+instructions"]
      }
    ]
  }'`

const curlBatchUpdate = `curl -sS -X POST http://127.0.0.1:8081/api/local-rules/batch-update \\
  -H "Authorization: Bearer $ADMIN_TOKEN" \\
  -H 'Content-Type: application/json' \\
  -d '{
    "ids": ["custom-001", "custom-002"],
    "patch": {"enabled": false, "risk_level": "risky", "severity": "critical", "scopes": ["current_user", "system"]}
  }'`

const curlBatchDelete = `curl -sS -X POST http://127.0.0.1:8081/api/local-rules/batch-delete \\
  -H "Authorization: Bearer $ADMIN_TOKEN" \\
  -H 'Content-Type: application/json' \\
  -d '{"ids": ["custom-001", "custom-002"]}'
# => {"deleted":2,"missing":[]}`

const curlLogs = `curl -sS 'http://127.0.0.1:8081/api/logs?limit=50&source=local_rule' \\
  -H "Authorization: Bearer $ADMIN_TOKEN"

curl -sS 'http://127.0.0.1:8081/api/logs?limit=50&channel_id=aliyun-green' \\
  -H "Authorization: Bearer $ADMIN_TOKEN"`

const statusRows: { http: string; code: string; key: MessageKey; retry: string }[] = [
  { http: '200 / 上游状态码', code: '—', key: 'docs.status.allow', retry: '—' },
  { http: '403', code: 'content_blocked', key: 'docs.status.blocked', retry: '否' },
  { http: '403', code: 'content_suspicious', key: 'docs.status.suspicious', retry: '否' },
  { http: '503', code: 'review_unavailable', key: 'docs.status.unavailable', retry: '是（退避）' },
  { http: '413', code: 'input_too_long', key: 'docs.status.inputTooLong', retry: '否' },
  { http: '413', code: 'request_too_large', key: 'docs.status.tooLarge', retry: '否' },
  { http: '429', code: 'ip_temporarily_banned', key: 'docs.status.tempBan', retry: '是（Retry-After）' },
  { http: '429', code: 'ip_blocked_by_rule', key: 'docs.status.ipRule', retry: '临时是 / 永久否' },
  { http: '404', code: 'not_found', key: 'docs.status.notFound', retry: '否' },
  { http: '400', code: 'bad_request', key: 'docs.status.badRequest', retry: '否' },
  { http: '502', code: 'upstream_unavailable', key: 'docs.status.upstream', retry: '是（退避）' },
  { http: '502', code: 'upstream_not_configured', key: 'docs.status.upstreamConfig', retry: '否' },
]

const providerCards: {
  key: string
  nameKey: MessageKey
  badge: string
  descKey: MessageKey
  fields: { labelKey: MessageKey; value: string }[]
}[] = [
  {
    key: 'typesafe',
    nameKey: 'provider.typesafe',
    badge: 'bg-primary/15 text-primary',
    descKey: 'docs.provider.typesafe',
    fields: [
      { labelKey: 'docs.field.baseUrl', value: 'https://api.typesafe.ai' },
      { labelKey: 'docs.field.model', value: 'jev-latest' },
      { labelKey: 'docs.field.credential', value: 'new_api_keys（可多个）' },
      { labelKey: 'docs.field.extra', value: 'instruction / block_threshold / block_if_below' },
    ],
  },
  {
    key: 'openai',
    nameKey: 'provider.openai',
    badge: 'bg-secondary/15 text-secondary',
    descKey: 'docs.provider.openai',
    fields: [
      { labelKey: 'docs.field.baseUrl', value: 'https://api.openai.com' },
      { labelKey: 'docs.field.model', value: 'omni-moderation-latest' },
      { labelKey: 'docs.field.credential', value: 'new_api_keys（可多个，轮询使用）' },
      { labelKey: 'docs.field.extra', value: 'block_threshold / suspicious_threshold / category_thresholds / supports_images / rate_limit_rps / rate_limit_burst' },
    ],
  },
  {
    key: 'aliyun',
    nameKey: 'provider.aliyun',
    badge: 'bg-tertiary/15 text-tertiary',
    descKey: 'docs.provider.aliyun',
    fields: [
      { labelKey: 'docs.field.baseUrl', value: 'https://green-cip.{region}.aliyuncs.com' },
      { labelKey: 'docs.field.model', value: 'query_security_check_pro / text_img_security_check' },
      { labelKey: 'docs.field.credential', value: 'region + access_key_id + access_key_secret' },
      { labelKey: 'docs.field.extra', value: 'supports_images（仅 text_img_security_check，且仅 URL 图片）' },
    ],
  },
  {
    key: 'qwenguard',
    nameKey: 'provider.qwenguard',
    badge: 'bg-primary-container/40 text-on-primary-container',
    descKey: 'docs.provider.qwenguard',
    fields: [
      { labelKey: 'docs.field.baseUrl', value: 'http://127.0.0.1:8000/v1' },
      { labelKey: 'docs.field.model', value: 'Qwen/Qwen3Guard-Gen-4B' },
      { labelKey: 'docs.field.credential', value: 'new_api_keys（可空）' },
      { labelKey: 'docs.field.extra', value: 'qwen_actions: safe/controversial/unsafe -> none/suspicious/risky' },
    ],
  },
]

const scopeRows: { scope: string; key: MessageKey }[] = [
  { scope: 'latest_turn', key: 'docs.scope.latest' },
  { scope: 'current_user', key: 'docs.scope.current' },
  { scope: 'system', key: 'docs.scope.system' },
  { scope: 'user_history', key: 'docs.scope.history' },
  { scope: 'tool_results', key: 'docs.scope.tools' },
]

const imageRows: { mode: string; key: MessageKey }[] = [
  { mode: 'exclude', key: 'docs.image.exclude' },
  { mode: 'mixed', key: 'docs.image.mixed' },
  { mode: 'separate', key: 'docs.image.separate' },
]

const batchRows: { method: string; path: string; key: MessageKey }[] = [
  { method: 'POST', path: '/api/local-rules/batch-create', key: 'docs.batch.create' },
  { method: 'POST', path: '/api/local-rules/batch-update', key: 'docs.batch.update' },
  { method: 'POST', path: '/api/local-rules/batch-delete', key: 'docs.batch.delete' },
  { method: 'POST', path: '/api/local-rules/import', key: 'docs.batch.import' },
  { method: 'GET', path: '/api/local-rules/export', key: 'docs.batch.export' },
  { method: 'POST', path: '/api/local-rules/preview', key: 'docs.batch.preview' },
  { method: 'GET', path: '/api/local-rules/templates', key: 'docs.batch.templates' },
]

const checklist: MessageKey[] = [
  'docs.check.1',
  'docs.check.2',
  'docs.check.3',
  'docs.check.4',
  'docs.check.5',
  'docs.check.6',
  'docs.check.7',
  'docs.check.8',
]
</script>

<template>
  <div class="w-full px-margin-mobile py-margin-mobile md:px-margin md:py-margin flex flex-col gap-space-lg">
    <!-- 页头 -->
    <div class="flex flex-col lg:flex-row lg:items-end justify-between gap-space-md">
      <div class="flex flex-col gap-1">
        <div class="flex items-center gap-2 flex-wrap">
          <h1 class="text-title-2 font-title-2 text-on-surface tracking-tight">{{ t('docs.title') }}</h1>
          <span class="inline-flex items-center px-2 py-0.5 rounded-full bg-primary/10 text-primary text-code-badge font-code-badge">Contract v1</span>
        </div>
        <p class="text-subheadline font-subheadline text-on-surface-variant">{{ t('docs.sub') }}</p>
      </div>
      <div class="flex items-center gap-space-sm flex-wrap">
        <a
          href="/docs/integration-guide.md"
          target="_blank"
          rel="noopener"
          class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-subheadline font-subheadline text-on-surface transition-all"
        >
          <Icon name="file-text" class="text-[16px]" />
          <span>{{ t('docs.downloadGuide') }}</span>
        </a>
        <a
          href="/docs/status-codes.md"
          target="_blank"
          rel="noopener"
          class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-subheadline font-subheadline text-on-surface transition-all"
        >
          <Icon name="download" class="text-[16px]" />
          <span>{{ t('docs.downloadStatus') }}</span>
        </a>
        <a
          href="/docs/moderation-api.md"
          target="_blank"
          rel="noopener"
          class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-subheadline font-subheadline text-on-surface transition-all"
        >
          <Icon name="file-text" class="text-[16px]" />
          <span>{{ t('docs.downloadModeration') }}</span>
        </a>
      </div>
    </div>

    <div class="grid grid-cols-1 xl:grid-cols-[15rem_minmax(0,1fr)] gap-space-lg items-start">
      <!-- 目录 -->
      <aside class="xl:sticky xl:top-24 flex flex-col gap-1 p-space-sm rounded-2xl bg-surface-container border border-hairline shadow-md">
        <span class="eyebrow px-2 py-1">{{ t('docs.toc') }}</span>
        <a
          v-for="item in toc"
          :key="item.id"
          :href="`#${item.id}`"
          class="flex items-center gap-2 px-2.5 py-2 rounded-lg text-caption-1 font-caption-1 text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors"
        >
          <Icon :name="item.icon" class="text-[15px] text-primary shrink-0" />
          <span>{{ t(item.labelKey) }}</span>
        </a>
        <div class="mt-1 p-space-sm rounded-xl bg-surface-container-low/70 flex flex-col gap-1">
          <span class="text-caption-2 font-caption-2 text-outline">{{ t('docs.ports.proxy') }}</span>
          <span class="text-caption-1 font-caption-1 text-on-surface mono">:8080</span>
          <span class="text-caption-2 font-caption-2 text-outline mt-1">{{ t('docs.ports.admin') }}</span>
          <span class="text-caption-1 font-caption-1 text-on-surface mono">127.0.0.1:8081</span>
        </div>
      </aside>

      <div class="flex flex-col gap-space-lg min-w-0">
        <!-- 1. 快速接入 -->
        <section id="quick" class="scroll-mt-24 flex flex-col gap-space-md p-space-lg rounded-2xl bg-surface-container border border-hairline shadow-lg">
          <div class="flex items-center gap-space-sm">
            <div class="w-9 h-9 rounded-xl bg-primary/10 flex items-center justify-center text-primary">
              <Icon name="zap" class="text-[18px]" />
            </div>
            <div class="flex flex-col">
              <h2 class="text-headline font-headline text-on-surface">{{ t('docs.nav.quick') }}</h2>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('docs.quick.sub') }}</span>
            </div>
          </div>

          <div class="grid grid-cols-1 md:grid-cols-3 gap-space-sm">
            <div class="p-space-sm rounded-xl bg-surface-container-low/70 shadow-inset flex flex-col gap-1">
              <span class="eyebrow">{{ t('docs.quick.step1') }}</span>
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.quick.step1Desc') }}</span>
            </div>
            <div class="p-space-sm rounded-xl bg-surface-container-low/70 shadow-inset flex flex-col gap-1">
              <span class="eyebrow">{{ t('docs.quick.step2') }}</span>
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.quick.step2Desc') }}</span>
            </div>
            <div class="p-space-sm rounded-xl bg-surface-container-low/70 shadow-inset flex flex-col gap-1">
              <span class="eyebrow">{{ t('docs.quick.step3') }}</span>
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.quick.step3Desc') }}</span>
            </div>
          </div>

          <div class="grid grid-cols-1 lg:grid-cols-2 gap-space-md">
            <div class="flex flex-col gap-space-sm">
              <span class="text-subheadline font-subheadline text-on-surface">{{ t('docs.quick.proxyExample') }}</span>
              <CodeBlock :code="curlProxy" label="curl · proxy" />
            </div>
            <div class="flex flex-col gap-space-sm">
              <span class="text-subheadline font-subheadline text-on-surface">{{ t('docs.quick.adminExample') }}</span>
              <CodeBlock :code="curlAdmin" label="curl · admin" />
            </div>
          </div>

          <div class="overflow-auto overscroll-contain rounded-xl border border-hairline">
            <table class="w-full min-w-[42rem] text-left border-collapse">
              <thead class="bg-surface-container-high">
                <tr class="text-caption-2 font-caption-2 text-on-surface-variant">
                  <th class="px-space-sm py-2 font-medium">{{ t('docs.quick.header') }}</th>
                  <th class="px-space-sm py-2 font-medium">{{ t('docs.quick.headerValue') }}</th>
                  <th class="px-space-sm py-2 font-medium">{{ t('docs.quick.headerDesc') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr class="border-t border-hairline">
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 mono text-primary">X-Safety-Request-Id</td>
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 mono">req_...</td>
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.quick.hRequestId') }}</td>
                </tr>
                <tr class="border-t border-hairline">
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 mono text-primary">X-Safety-Decision</td>
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 mono">allow / block</td>
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.quick.hDecision') }}</td>
                </tr>
                <tr class="border-t border-hairline">
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 mono text-primary">X-Safety-Risk</td>
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 mono">none / suspicious / risky / unavailable</td>
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.quick.hRisk') }}</td>
                </tr>
                <tr class="border-t border-hairline">
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 mono text-primary">X-Safety-Gateway</td>
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 mono">allow</td>
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.quick.hGateway') }}</td>
                </tr>
                <tr class="border-t border-hairline">
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 mono text-primary">X-Safety-Contract-Version</td>
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 mono">1</td>
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.quick.hVersion') }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <!-- 1.5 独立审核 API -->
        <section id="moderation" class="scroll-mt-24 flex flex-col gap-space-md p-space-lg rounded-2xl bg-surface-container border border-hairline shadow-lg">
          <div class="flex items-center gap-space-sm">
            <div class="w-9 h-9 rounded-xl bg-tertiary/10 flex items-center justify-center text-tertiary">
              <Icon name="server" class="text-[18px]" />
            </div>
            <div class="flex flex-col">
              <h2 class="text-headline font-headline text-on-surface">{{ t('docs.nav.moderation') }}</h2>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('docs.moderation.sub') }}</span>
            </div>
          </div>

          <div class="flex items-start gap-2 p-space-sm rounded-xl bg-primary/10 border border-primary/20 text-caption-1 font-caption-1 text-on-surface">
            <Icon name="info" class="text-[16px] text-primary shrink-0 mt-0.5" />
            <span>{{ t('docs.moderation.enable') }}</span>
          </div>

          <div class="grid grid-cols-1 lg:grid-cols-2 gap-space-md">
            <div class="flex flex-col gap-space-sm">
              <span class="text-subheadline font-subheadline text-on-surface">{{ t('docs.moderation.textExample') }}</span>
              <CodeBlock :code="curlModerationText" label="curl · text" />
            </div>
            <div class="flex flex-col gap-space-sm">
              <span class="text-subheadline font-subheadline text-on-surface">{{ t('docs.moderation.bodyExample') }}</span>
              <CodeBlock :code="curlModerationBody" label="curl · body" />
            </div>
          </div>

          <div class="grid grid-cols-1 lg:grid-cols-2 gap-space-md">
            <div class="flex flex-col gap-space-sm">
              <span class="text-subheadline font-subheadline text-on-surface">{{ t('docs.moderation.response') }}</span>
              <CodeBlock :code="moderationResponse" label="json · result" />
            </div>
            <div class="flex flex-col gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70 shadow-inset">
              <span class="eyebrow">HTTP / contract</span>
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.moderation.resultNote') }}</span>
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.moderation.reuse') }}</span>
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.moderation.authNote') }}</span>
              <span class="text-caption-1 font-caption-1 text-on-surface-variant mono">GET /healthz</span>
            </div>
          </div>
        </section>

        <!-- 2. 统一响应与状态码 -->
        <section id="response" class="scroll-mt-24 flex flex-col gap-space-md p-space-lg rounded-2xl bg-surface-container border border-hairline shadow-lg">
          <div class="flex items-center gap-space-sm">
            <div class="w-9 h-9 rounded-xl bg-secondary/10 flex items-center justify-center text-secondary">
              <Icon name="shield-check" class="text-[18px]" />
            </div>
            <div class="flex flex-col">
              <h2 class="text-headline font-headline text-on-surface">{{ t('docs.nav.response') }}</h2>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('docs.response.sub') }}</span>
            </div>
          </div>

          <div class="grid grid-cols-1 lg:grid-cols-2 gap-space-md">
            <div class="flex flex-col gap-space-sm">
              <span class="text-subheadline font-subheadline text-on-surface">{{ t('docs.response.envelope') }}</span>
              <CodeBlock :code="errorEnvelope" label="json · error envelope" />
              <p class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.response.envelopeHint') }}</p>
            </div>
            <div class="flex flex-col gap-space-sm">
              <span class="text-subheadline font-subheadline text-on-surface">{{ t('docs.response.tree') }}</span>
              <CodeBlock :code="decisionTree" label="text · client decision tree" />
            </div>
          </div>

          <div class="overflow-auto overscroll-contain rounded-xl border border-hairline">
            <table class="w-full min-w-[48rem] text-left border-collapse">
              <thead class="bg-surface-container-high">
                <tr class="text-caption-2 font-caption-2 text-on-surface-variant">
                  <th class="px-space-sm py-2 font-medium">HTTP</th>
                  <th class="px-space-sm py-2 font-medium">error.code</th>
                  <th class="px-space-sm py-2 font-medium">{{ t('docs.response.meaning') }}</th>
                  <th class="px-space-sm py-2 font-medium">{{ t('docs.response.retry') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="row in statusRows" :key="row.http + row.code" class="border-t border-hairline">
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 mono whitespace-nowrap">{{ row.http }}</td>
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 mono text-primary whitespace-nowrap">{{ row.code }}</td>
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 text-on-surface-variant">{{ t(row.key) }}</td>
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 text-on-surface-variant whitespace-nowrap">{{ row.retry }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <p class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.response.principle') }}</p>
        </section>

        <!-- 3. 审核渠道配置 -->
        <section id="channels" class="scroll-mt-24 flex flex-col gap-space-md p-space-lg rounded-2xl bg-surface-container border border-hairline shadow-lg">
          <div class="flex items-center gap-space-sm">
            <div class="w-9 h-9 rounded-xl bg-tertiary/10 flex items-center justify-center text-tertiary">
              <Icon name="hub" class="text-[18px]" />
            </div>
            <div class="flex flex-col">
              <h2 class="text-headline font-headline text-on-surface">{{ t('docs.nav.channels') }}</h2>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('docs.channels.sub') }}</span>
            </div>
          </div>

          <div class="flex items-start gap-2 p-space-sm rounded-xl bg-primary/10 border border-primary/20 text-caption-1 font-caption-1 text-on-surface">
            <Icon name="info" class="text-[16px] text-primary shrink-0 mt-0.5" />
            <span>{{ t('docs.channels.multiNote') }}</span>
          </div>

          <div class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
            <div
              v-for="p in providerCards"
              :key="p.key"
              class="flex flex-col gap-space-sm p-space-md rounded-xl bg-surface-container-low/70 border border-hairline"
            >
              <div class="flex items-center gap-2 flex-wrap">
                <span class="inline-flex items-center px-2 py-0.5 rounded-full text-code-badge font-code-badge" :class="p.badge">{{ t(p.nameKey) }}</span>
                <span class="text-caption-2 font-caption-2 text-outline mono">{{ p.key }}</span>
              </div>
              <p class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t(p.descKey) }}</p>
              <dl class="flex flex-col gap-1">
                <div v-for="f in p.fields" :key="f.labelKey" class="flex items-start justify-between gap-space-sm">
                  <dt class="text-caption-2 font-caption-2 text-outline shrink-0">{{ t(f.labelKey) }}</dt>
                  <dd class="text-caption-2 font-caption-2 text-on-surface mono text-right break-all">{{ f.value }}</dd>
                </div>
              </dl>
            </div>
          </div>

          <div class="flex items-start gap-2 p-space-sm rounded-xl bg-tertiary-container/20 border border-tertiary/30 text-caption-1 font-caption-1 text-on-surface">
            <Icon name="alert-triangle" class="text-[16px] text-tertiary shrink-0 mt-0.5" />
            <span>{{ t('docs.channels.aliyunVsQwen') }}</span>
          </div>

          <div class="grid grid-cols-1 lg:grid-cols-2 gap-space-md">
            <div class="flex flex-col gap-space-sm">
              <span class="text-subheadline font-subheadline text-on-surface">{{ t('docs.channels.aliyunExample') }}</span>
              <CodeBlock :code="curlAliyun" label="curl · aliyun" />
            </div>
            <div class="flex flex-col gap-space-sm">
              <span class="text-subheadline font-subheadline text-on-surface">{{ t('docs.channels.qwenExample') }}</span>
              <CodeBlock :code="curlQwen" label="curl · qwenguard" />
            </div>
          </div>

          <div class="grid grid-cols-1 md:grid-cols-2 gap-space-sm">
            <div class="p-space-sm rounded-xl bg-surface-container-low/70 shadow-inset flex flex-col gap-1">
              <span class="eyebrow">{{ t('docs.channels.orchestration') }}</span>
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.channels.orchestrationDesc') }}</span>
            </div>
            <div class="p-space-sm rounded-xl bg-surface-container-low/70 shadow-inset flex flex-col gap-1">
              <span class="eyebrow">{{ t('docs.channels.multi') }}</span>
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.channels.multiDesc') }}</span>
            </div>
          </div>
        </section>

        <!-- 4. 本地规则与批量操作 -->
        <section id="rules" class="scroll-mt-24 flex flex-col gap-space-md p-space-lg rounded-2xl bg-surface-container border border-hairline shadow-lg">
          <div class="flex items-center gap-space-sm">
            <div class="w-9 h-9 rounded-xl bg-primary/10 flex items-center justify-center text-primary">
              <Icon name="rule" class="text-[18px]" />
            </div>
            <div class="flex flex-col">
              <h2 class="text-headline font-headline text-on-surface">{{ t('docs.nav.rules') }}</h2>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('docs.rules.sub') }}</span>
            </div>
          </div>

          <div class="grid grid-cols-1 md:grid-cols-2 gap-space-sm">
            <div class="p-space-sm rounded-xl bg-surface-container-low/70 shadow-inset flex flex-col gap-1">
              <span class="eyebrow">{{ t('matchType.keywords') }}</span>
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.rules.keywordsDesc') }}</span>
            </div>
            <div class="p-space-sm rounded-xl bg-surface-container-low/70 shadow-inset flex flex-col gap-1">
              <span class="eyebrow">{{ t('matchType.regex') }}</span>
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.rules.regexDesc') }}</span>
            </div>
          </div>

          <div class="grid grid-cols-1 lg:grid-cols-2 gap-space-md">
            <div class="flex flex-col gap-space-sm">
              <span class="text-subheadline font-subheadline text-on-surface">{{ t('docs.rules.singleExample') }}</span>
              <CodeBlock :code="curlRule" label="curl · create rule" />
            </div>
            <div class="flex flex-col gap-space-sm">
              <span class="text-subheadline font-subheadline text-on-surface">{{ t('docs.rules.batchCreateExample') }}</span>
              <CodeBlock :code="curlBatchCreate" label="curl · batch-create" />
            </div>
          </div>

          <div class="grid grid-cols-1 lg:grid-cols-2 gap-space-md">
            <div class="flex flex-col gap-space-sm">
              <span class="text-subheadline font-subheadline text-on-surface">{{ t('docs.rules.batchUpdateExample') }}</span>
              <CodeBlock :code="curlBatchUpdate" label="curl · batch-update" />
            </div>
            <div class="flex flex-col gap-space-sm">
              <span class="text-subheadline font-subheadline text-on-surface">{{ t('docs.rules.batchDeleteExample') }}</span>
              <CodeBlock :code="curlBatchDelete" label="curl · batch-delete" />
            </div>
          </div>

          <div class="overflow-auto overscroll-contain rounded-xl border border-hairline">
            <table class="w-full min-w-[42rem] text-left border-collapse">
              <thead class="bg-surface-container-high">
                <tr class="text-caption-2 font-caption-2 text-on-surface-variant">
                  <th class="px-space-sm py-2 font-medium">{{ t('docs.rules.method') }}</th>
                  <th class="px-space-sm py-2 font-medium">{{ t('docs.rules.path') }}</th>
                  <th class="px-space-sm py-2 font-medium">{{ t('docs.rules.desc') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="row in batchRows" :key="row.path" class="border-t border-hairline">
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 mono text-primary whitespace-nowrap">{{ row.method }}</td>
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 mono whitespace-nowrap">{{ row.path }}</td>
                  <td class="px-space-sm py-2 text-caption-1 font-caption-1 text-on-surface-variant">{{ t(row.key) }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <p class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.rules.consoleBatch') }}</p>
        </section>

        <!-- 5. 审查范围与图片模式 -->
        <section id="scopes" class="scroll-mt-24 flex flex-col gap-space-md p-space-lg rounded-2xl bg-surface-container border border-hairline shadow-lg">
          <div class="flex items-center gap-space-sm">
            <div class="w-9 h-9 rounded-xl bg-secondary/10 flex items-center justify-center text-secondary">
              <Icon name="search-check" class="text-[18px]" />
            </div>
            <div class="flex flex-col">
              <h2 class="text-headline font-headline text-on-surface">{{ t('docs.nav.scopes') }}</h2>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('docs.scopes.sub') }}</span>
            </div>
          </div>

          <div class="grid grid-cols-1 lg:grid-cols-2 gap-space-md">
            <div class="overflow-auto overscroll-contain rounded-xl border border-hairline">
              <table class="w-full text-left border-collapse">
                <thead class="bg-surface-container-high">
                  <tr class="text-caption-2 font-caption-2 text-on-surface-variant">
                    <th class="px-space-sm py-2 font-medium">review_scopes</th>
                    <th class="px-space-sm py-2 font-medium">{{ t('docs.scopes.desc') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="row in scopeRows" :key="row.scope" class="border-t border-hairline">
                    <td class="px-space-sm py-2 text-caption-1 font-caption-1 mono text-primary whitespace-nowrap">{{ row.scope }}</td>
                    <td class="px-space-sm py-2 text-caption-1 font-caption-1 text-on-surface-variant">{{ t(row.key) }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div class="overflow-auto overscroll-contain rounded-xl border border-hairline">
              <table class="w-full text-left border-collapse">
                <thead class="bg-surface-container-high">
                  <tr class="text-caption-2 font-caption-2 text-on-surface-variant">
                    <th class="px-space-sm py-2 font-medium">image_review_mode</th>
                    <th class="px-space-sm py-2 font-medium">{{ t('docs.scopes.desc') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="row in imageRows" :key="row.mode" class="border-t border-hairline">
                    <td class="px-space-sm py-2 text-caption-1 font-caption-1 mono text-primary whitespace-nowrap">{{ row.mode }}</td>
                    <td class="px-space-sm py-2 text-caption-1 font-caption-1 text-on-surface-variant">{{ t(row.key) }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
          <p class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.scopes.note') }}</p>
        </section>

        <!-- 6. 审计与排障 -->
        <section id="audit" class="scroll-mt-24 flex flex-col gap-space-md p-space-lg rounded-2xl bg-surface-container border border-hairline shadow-lg">
          <div class="flex items-center gap-space-sm">
            <div class="w-9 h-9 rounded-xl bg-tertiary/10 flex items-center justify-center text-tertiary">
              <Icon name="layers" class="text-[18px]" />
            </div>
            <div class="flex flex-col">
              <h2 class="text-headline font-headline text-on-surface">{{ t('docs.nav.audit') }}</h2>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('docs.audit.sub') }}</span>
            </div>
          </div>
          <div class="grid grid-cols-1 lg:grid-cols-2 gap-space-md">
            <div class="flex flex-col gap-space-sm">
              <span class="text-subheadline font-subheadline text-on-surface">{{ t('docs.audit.query') }}</span>
              <CodeBlock :code="curlLogs" label="curl · audit logs" />
            </div>
            <div class="flex flex-col gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70 shadow-inset">
              <span class="eyebrow">{{ t('docs.audit.fields') }}</span>
              <span class="text-caption-1 font-caption-1 text-on-surface-variant mono leading-relaxed">
                trace_id · decision · source · channel_id · channel_name · rule_id · rule_name · risk_level · categories · score · model · latency_ms · inspect_ms · upstream_ms · ip · reason · snippet · detail
              </span>
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t('docs.audit.detail') }}</span>
            </div>
          </div>
          <div class="flex flex-col gap-space-xs">
            <span class="text-subheadline font-subheadline text-on-surface">{{ t('docs.audit.troubleshoot') }}</span>
            <ul class="flex flex-col gap-1.5 text-caption-1 font-caption-1 text-on-surface-variant list-disc pl-5">
              <li>{{ t('docs.audit.t1') }}</li>
              <li>{{ t('docs.audit.t2') }}</li>
              <li>{{ t('docs.audit.t3') }}</li>
              <li>{{ t('docs.audit.t4') }}</li>
              <li>{{ t('docs.audit.t5') }}</li>
            </ul>
          </div>
        </section>

        <!-- 7. 接入检查清单 -->
        <section id="checklist" class="scroll-mt-24 flex flex-col gap-space-md p-space-lg rounded-2xl bg-surface-container border border-hairline shadow-lg">
          <div class="flex items-center gap-space-sm">
            <div class="w-9 h-9 rounded-xl bg-secondary/10 flex items-center justify-center text-secondary">
              <Icon name="check-circle" class="text-[18px]" />
            </div>
            <div class="flex flex-col">
              <h2 class="text-headline font-headline text-on-surface">{{ t('docs.nav.checklist') }}</h2>
              <span class="text-caption-2 font-caption-2 text-outline">{{ t('docs.checklist.sub') }}</span>
            </div>
          </div>
          <ul class="flex flex-col gap-space-xs">
            <li
              v-for="(key, i) in checklist"
              :key="key"
              class="flex items-start gap-space-sm p-space-sm rounded-xl bg-surface-container-low/70"
            >
              <span class="shrink-0 h-5 w-5 rounded-full bg-secondary/15 text-secondary flex items-center justify-center text-caption-2 font-caption-2 mono">{{ i + 1 }}</span>
              <span class="text-caption-1 font-caption-1 text-on-surface-variant">{{ t(key) }}</span>
            </li>
          </ul>
        </section>
      </div>
    </div>
  </div>
</template>
