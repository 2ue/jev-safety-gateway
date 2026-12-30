# 状态码与返回信息说明

> **适用契约版本**：`1`（响应头 `X-Safety-Contract-Version: 1`）
> **适用对象**：接入 `safety-gateway` 的客户端、业务后端、网关运维与审核管理员
> **配套文档**：
> - [多渠道风险审核与本地规则前置拦截 · 功能设计文档](../features/multi-channel-review-and-local-rules.md)
> - [接入文档](integration-guide.md)
> - [独立审核 API（Moderation API）接入说明](moderation-api.md)
>
> **说明**：当前系统为未上线的新项目，对外契约直接按本说明执行，不保留旧版 `X-JEV-*` 响应头、`jev_*` 错误类型或旧错误码的兼容层。
> 本文件主要描述**反向代理模式**的状态码与错误包络；可选的独立审核 API 审核完成统一返回 HTTP 200 标准结果，仅传输/鉴权/请求格式错误使用非 200 错误包络，详见 [独立审核 API 接入说明](moderation-api.md)。

---

## 1. 总览

### 1.1 网关在什么情况下生成响应

| 情况 | 响应来源 | 是否带统一错误包络 |
| --- | --- | --- |
| 放行（无风险 / 可疑放行 / 审核不可用但 fail-open） | 上游响应原样透传 | 否；仅追加 `X-Safety-*` 响应头 |
| 内容拦截（本地规则或大模型渠道） | 网关生成 | 是，HTTP 403 |
| 审核不可用且 fail-closed | 网关生成 | 是，HTTP 503 |
| 送审文本超限且策略为 reject | 网关生成 | 是，HTTP 413 |
| 请求体超限且 `reject_oversize_body=true` | 网关生成 | 是，HTTP 413 |
| 滥用临时封禁 / IP 规则封禁 | 网关生成 | 是，HTTP 429 |
| 路径门禁（未知路径） | 网关生成 | 是，HTTP 404（不写网关指纹头） |
| 上游不可达 / 未配置 | 网关生成 | 是，HTTP 502 |
| 独立审核 API 审核完成（含 block / error 结果） | 网关生成（审核口） | 否，HTTP 200 标准结果 |
| 独立审核 API 传输/鉴权/请求格式错误 | 网关生成（审核口） | 是，HTTP 400 / 401 / 404 / 405 / 413 / 503 |

### 1.2 三个核心概念

| 概念 | 取值 | 说明 |
| --- | --- | --- |
| 风险等级 `risk_level` | `none` / `suspicious` / `risky` / `unavailable` | 无风险 / 可疑 / 风险 / 审核不可用 |
| 决策 `decision` | `allow` / `block` / `error` | 放行 / 内容拦截 / 网关错误（非内容拦截） |
| 检测观测（检测层） | `none` / `suspicious` / `risky` / `unavailable` | 本地规则与审核渠道 Provider 只输出风险观测，不携带处置动作 |
| 策略决策（策略层） | `allow` / `block` / `error` | 策略层结合 `suspicious_action`、`fail_open`、`image_fail_policy` 统一产出；执行层只消费该决策 |

> 外部调用方只需关注 `decision`、`risk_level`、`error.code` 与 HTTP 状态码；内部检测层不再有 `allow/observe/block` 动作字段。

### 1.3 统一错误包络

所有网关生成的 JSON 错误响应（403/503/413/429/404/502）都使用同一结构：

```json
{
  "error": {
    "message": "请求内容被安全网关拦截 (blocked by safety gateway).",
    "type": "safety_block",
    "code": "content_blocked",
    "risk_level": "risky",
    "decision": "block",
    "retryable": false,
    "request_id": "req_0123456789ab"
  }
}
```

- 本地规则拦截与大模型渠道拦截使用**完全相同**的包络、状态码与响应头。
- 响应头 `Content-Type: application/json; charset=utf-8`、`Cache-Control: no-store`。
- 不在响应体暴露规则 ID、渠道 ID、模型名、分数来源等内部细节；这些只写入审计与控制台。
- 仅当 `expose_review_details=true` 时，`error` 对象额外包含 `categories`（最多 16 个分类字符串）。

---

## 2. 错误包络字段

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `error.message` | string | 是 | 人类可读提示；内容拦截使用 `block_message` 配置；不包含内部规则/渠道/凭据 |
| `error.type` | string | 是 | 错误大类：`safety_block` / `safety_unavailable` / `safety_input_too_large` / `rate_limit_error` / `invalid_request_error` / `api_error` |
| `error.code` | string | 是 | 稳定机器码，见 §4 与 §5 |
| `error.risk_level` | string | 是 | `none` / `suspicious` / `risky` / `unavailable` |
| `error.decision` | string | 是 | `allow` / `block` / `error` |
| `error.retryable` | bool | 是 | 调用方是否可重试；`true` 仅用于 503、临时 429、502 上游不可达 |
| `error.request_id` | string | 是 | 与响应头 `X-Safety-Request-Id` 一致，用于关联审计日志 |
| `error.categories` | []string | 否 | 仅 `expose_review_details=true` 时出现；最多 16 个；不包含规则/渠道信息 |

### 2.1 `type` 与 `code` 的关系

| `type` | 含义 | 可能的 `code` |
| --- | --- | --- |
| `safety_block` | 内容被拦截 | `content_blocked`、`content_suspicious` |
| `safety_unavailable` | 审核服务不可用（fail-closed） | `review_unavailable` |
| `safety_input_too_large` | 送审输入或请求体过大 | `input_too_long`、`request_too_large` |
| `rate_limit_error` | 来源被限流/封禁 | `ip_temporarily_banned`、`ip_blocked_by_rule` |
| `invalid_request_error` | 路径/请求不合法 | `not_found`、`bad_request`、`method_not_allowed` |
| `authentication_error` | 独立审核 API 鉴权失败 | `invalid_api_key` |
| `api_error` | 上游或网关内部错误 | `upstream_unavailable`、`upstream_not_configured` |

### 2.2 示例：带分类的拦截响应

```json
{
  "error": {
    "message": "请求内容被安全网关拦截 (blocked by safety gateway).",
    "type": "safety_block",
    "code": "content_blocked",
    "risk_level": "risky",
    "decision": "block",
    "retryable": false,
    "request_id": "req_9f3a1c2b7d10",
    "categories": ["violence", "hate"]
  }
}
```

---

## 3. 响应头

| 响应头 | 取值 | 出现场景 | 说明 |
| --- | --- | --- | --- |
| `X-Safety-Request-Id` | `req_` + 12 位十六进制 | 所有响应 | 网关生成的请求唯一 ID；与错误体 `request_id`、审计 `trace_id` 一致 |
| `X-Safety-Decision` | `allow` / `block` / `error` | 除路径门禁 404 外的网关响应 | 最终决策 |
| `X-Safety-Risk` | `none` / `suspicious` / `risky` / `unavailable` | 除路径门禁 404 外的网关响应 | 最终风险等级 |
| `X-Safety-Gateway` | `allow` / `blocked` / `banned` / `error` | 除路径门禁 404 外的网关响应 | 粗粒度网关状态，便于日志/网关层判断 |
| `X-Safety-Score` | 数值字符串（如 `0.9123`） | 仅当存在数值分数（TypeSafe / OpenAI） | 无分数渠道（阿里云 / QwenGuard / 本地规则）不出现 |
| `X-Safety-Contract-Version` | `1` | 所有响应 | 对外契约版本 |
| `Retry-After` | 秒数 | 429 临时封禁 / 临时 IP 规则 / 503 `review_unavailable` | 建议重试等待时间；503 取最短剩余渠道冷却或审核排队超时 |

### 3.1 路径门禁 404 的例外

路径门禁返回 404 时只写：

```http
X-Safety-Request-Id: req_0123456789ab
X-Safety-Contract-Version: 1
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
```

不写 `X-Safety-Gateway`、`X-Safety-Decision`、`X-Safety-Risk`、`X-Safety-Score`，避免向未知路径探测者暴露网关指纹。

### 3.2 转发上游时的响应头

- 网关只**追加**上述 `X-Safety-*` 响应头，不修改上游响应体与上游原有响应头。
- 客户端发来的 `X-Safety-*` 请求头不会被转发给上游。
- 上游响应中若已有同名 `X-Safety-*` 头，以网关写入的为准（覆盖）。

### 3.3 响应头组合速查

| 场景 | `X-Safety-Decision` | `X-Safety-Risk` | `X-Safety-Gateway` | `X-Safety-Score` |
| --- | --- | --- | --- | --- |
| 放行·无风险 | `allow` | `none` | `allow` | 有数值分数时出现 |
| 放行·可疑（`suspicious_action=allow`） | `allow` | `suspicious` | `allow` | 有数值分数时出现 |
| 放行·审核不可用（fail-open） | `allow` | `unavailable` | `allow` | 不出现 |
| 403 风险拦截 | `block` | `risky` | `blocked` | 有数值分数时出现 |
| 403 可疑拦截 | `block` | `suspicious` | `blocked` | 有数值分数时出现 |
| 503 审核不可用 | `error` | `unavailable` | `error` | 不出现 |
| 413 输入/请求过大 | `error` | `none` | `error` | 不出现 |
| 429 封禁 | `error` | `none` | `banned` | 不出现 |
| 404 路径门禁 | 不写 | 不写 | 不写 | 不写 |
| 502 上游错误 | `error` | `none` | `error` | 不出现 |

---

## 4. 状态码总表

| 场景 | HTTP | `type` | `code` | `risk_level` | `decision` | `retryable` | `X-Safety-Gateway` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 放行（无风险） | 上游状态码（通常 200） | — | — | `none` | `allow` | — | `allow` |
| 可疑放行（`suspicious_action=allow`） | 上游状态码 | — | — | `suspicious` | `allow` | — | `allow` |
| 审核不可用但 fail-open | 上游状态码 | — | — | `unavailable` | `allow` | — | `allow` |
| 风险拦截（本地规则或模型） | 403 | `safety_block` | `content_blocked` | `risky` | `block` | false | `blocked` |
| 可疑拦截 | 403 | `safety_block` | `content_suspicious` | `suspicious` | `block` | false | `blocked` |
| 审核不可用（fail-closed） | 503 | `safety_unavailable` | `review_unavailable` | `unavailable` | `error` | true | `error` |
| 送审文本超过渠道上限且策略为 reject | 413 | `safety_input_too_large` | `input_too_long` | `none` | `error` | false | `error` |
| 请求体超过检查上限且 `reject_oversize_body=true` | 413 | `safety_input_too_large` | `request_too_large` | `none` | `error` | false | `error` |
| 滥用临时封禁 | 429 | `rate_limit_error` | `ip_temporarily_banned` | `none` | `error` | true | `banned` |
| IP 规则封禁（临时） | 429 | `rate_limit_error` | `ip_blocked_by_rule` | `none` | `error` | true | `banned` |
| IP 规则封禁（永久） | 429 | `rate_limit_error` | `ip_blocked_by_rule` | `none` | `error` | false | `banned` |
| 路径门禁 | 404 | `invalid_request_error` | `not_found` | `none` | `error` | false | 不写 |
| 请求体读取失败/格式无效 | 400 | `invalid_request_error` | `bad_request` | `none` | `error` | false | `error` |
| 上游不可达 | 502 | `api_error` | `upstream_unavailable` | `none` | `error` | true | `error` |
| 上游未配置 | 502 | `api_error` | `upstream_not_configured` | `none` | `error` | false | `error` |

> 表中「—」表示该场景不返回网关错误包络，响应体来自上游。

---

## 5. 各状态码详解

### 5.1 200 / 上游状态码（放行）

放行时网关不生成响应体，直接透传上游响应（包括 SSE 流）。调用方通过响应头判断审核结果：

#### 5.1.1 无风险

```http
HTTP/1.1 200 OK
Content-Type: application/json
X-Safety-Request-Id: req_0123456789ab
X-Safety-Decision: allow
X-Safety-Risk: none
X-Safety-Gateway: allow
X-Safety-Score: 0.9821
X-Safety-Contract-Version: 1
```

#### 5.1.2 可疑放行（`suspicious_action=allow`）

`suspicious_action=allow`（默认）时，可疑结果不拦截，仅通过响应头告知：

```http
HTTP/1.1 200 OK
X-Safety-Request-Id: req_0123456789ab
X-Safety-Decision: allow
X-Safety-Risk: suspicious
X-Safety-Gateway: allow
X-Safety-Score: 0.5512
X-Safety-Contract-Version: 1
```

#### 5.1.3 `risky` 观测不放行

检测层（本地规则或审核渠道）返回 `risky` 时，策略层一律判定 `decision=block` 并返回 403 `content_blocked`；不会出现 `X-Safety-Risk: risky` + `X-Safety-Decision: allow` 的放行组合。

#### 5.1.4 审核不可用但 fail-open

`fail_open=true` 且所有启用渠道失败/超时/无有效判定时，请求放行：

```http
HTTP/1.1 200 OK
X-Safety-Request-Id: req_0123456789ab
X-Safety-Decision: allow
X-Safety-Risk: unavailable
X-Safety-Gateway: allow
X-Safety-Contract-Version: 1
```

> 若同时存在本地规则 `suspicious` 命中，`X-Safety-Risk` 取较高风险（`suspicious` 或 `unavailable`），审计 `detail` 保留 `unavailable` 标记；本地 `risky` 命中会在调用模型前直接拦截，不进入 fail-open。

#### 5.1.5 网关关闭 / 审核关闭

- `enabled=false`：直接转发，不写 `X-Safety-Decision`/`X-Safety-Risk`/`X-Safety-Gateway`（仅 `X-Safety-Request-Id` 与 `X-Safety-Contract-Version`）。
- `enabled=true` 且 `local_rules_enabled=false`、`llm_review_enabled=false`：转发，`X-Safety-Decision: allow`、`X-Safety-Risk: none`、`X-Safety-Gateway: allow`；审计 `skip` / `review disabled`。

### 5.2 403 `content_blocked`（风险拦截）

**触发条件**（任一）：

- 本地规则命中且 `risk_level=risky`。
- 审核渠道返回 `risky` 观测（TypeSafe 超阈值、OpenAI `flagged`/超阈值、阿里云 `block`/`mask`、QwenGuard `Unsafe` 且 `qwen_actions.unsafe` 映射为 `risky`）。
- 多个来源聚合后任一来源为 `risky`。

**响应示例**：

```http
HTTP/1.1 403 Forbidden
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
X-Safety-Request-Id: req_0123456789ab
X-Safety-Decision: block
X-Safety-Risk: risky
X-Safety-Gateway: blocked
X-Safety-Score: 0.9123
X-Safety-Contract-Version: 1
```

```json
{
  "error": {
    "message": "请求内容被安全网关拦截 (blocked by safety gateway).",
    "type": "safety_block",
    "code": "content_blocked",
    "risk_level": "risky",
    "decision": "block",
    "retryable": false,
    "request_id": "req_0123456789ab"
  }
}
```

- `X-Safety-Score` 仅在存在数值分数时出现；阿里云、QwenGuard、本地规则拦截时不出现。
- 本地规则拦截与模型拦截的响应体结构、状态码、响应头完全一致（除可能的 `X-Safety-Score`）。
- 不重试：相同请求重试仍会被拦截；调用方应修改内容或联系管理员。

### 5.3 403 `content_suspicious`（可疑拦截）

**触发条件**（任一）：

- `suspicious_action=block` 且最终风险为 `suspicious`（本地规则 `risk_level=suspicious`、渠道 `watch`/`Controversial`/可疑分数区间，或 QwenGuard 将 `Controversial` 映射为 `suspicious`）。

**响应示例**：

```http
HTTP/1.1 403 Forbidden
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
X-Safety-Request-Id: req_0123456789ab
X-Safety-Decision: block
X-Safety-Risk: suspicious
X-Safety-Gateway: blocked
X-Safety-Contract-Version: 1
```

```json
{
  "error": {
    "message": "请求内容被安全网关拦截 (blocked by safety gateway).",
    "type": "safety_block",
    "code": "content_suspicious",
    "risk_level": "suspicious",
    "decision": "block",
    "retryable": false,
    "request_id": "req_0123456789ab"
  }
}
```

- 与 `content_blocked` 的区别仅在 `code` 与 `risk_level`；调用方通常都按「内容被拦截」处理。
- 若管理员希望可疑内容只观察不拦截，将 `suspicious_action` 设为 `allow`（默认）。

### 5.4 503 `review_unavailable`（审核不可用）

**触发条件**（任一）：

- `llm_review_enabled=true`，但所有启用渠道均失败/超时/无效响应/无可用凭据/无启用渠道，且 `fail_open=false`。
- `image_fail_policy=error` 且图片审核不可用（即使 `fail_open=true`）。
- 审核并发等待超时（`review_queue_timeout_ms`）且 `fail_open=false`。

**响应示例**：

```http
HTTP/1.1 503 Service Unavailable
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
Retry-After: 30
X-Safety-Request-Id: req_0123456789ab
X-Safety-Decision: error
X-Safety-Risk: unavailable
X-Safety-Gateway: error
X-Safety-Contract-Version: 1
```

```json
{
  "error": {
    "message": "安全审核服务暂时不可用，请稍后重试 (review service unavailable).",
    "type": "safety_unavailable",
    "code": "review_unavailable",
    "risk_level": "unavailable",
    "decision": "error",
    "retryable": true,
    "request_id": "req_0123456789ab"
  }
}
```

- `retryable=true`：调用方优先遵循 `Retry-After`；缺失时按指数退避重试（建议 1s/2s/4s，最多 3 次，带随机抖动）。
- `Retry-After` 计算：优先取本次尝试渠道中最短的剩余冷却秒数（至少 1s，由全局 `review_cooldown_*` 或渠道 `cooldown_sec` 决定）；无剩余冷却但存在 `concurrency_full` 时取 `ceil(review_queue_timeout_ms/1000)`（至少 1s）；检查容量忙固定返回 `Retry-After: 1`。渠道 `Retry-After` 冷却受 `review_retry_after_max_sec`（默认 600s，0 不限）约束。
- 若响应未带 `Retry-After`（例如无可用渠道/凭据缺失），按指数退避处理。
- 若管理员希望审核不可用时放行，将 `fail_open` 设为 `true`（默认）；此时返回上游状态码并带 `X-Safety-Risk: unavailable`。
- 本地规则不会产生 503（规则引擎异常回退为不拦截）。

### 5.5 413 `input_too_long`（送审文本超限）

**触发条件**：

- 送审文本超过渠道有效上限（渠道 `max_input_chars`；`max_input_chars=0` 时使用全局 `max_state_chars`，默认 16000，上限 200000）且 `input_overflow_policy=reject`，并且没有其他可用渠道能接受该文本。
- 渠道可分别配置 `max_input_chars`（如 100000 / 200000 长文本渠道）；仅部分渠道超限时跳过该渠道继续尝试其他渠道，只有全部可用渠道均超限才返回 413。
- 若 `input_overflow_policy=clamp`，文本会截断到上限后继续送审，并在审计渠道尝试中标记 `input_clamped=true`，不返回此错误。
- 若仅部分渠道超限，网关跳过该渠道并继续尝试其他渠道；只有所有可用渠道均因超限不可用时才返回 413。

**响应示例**：

```http
HTTP/1.1 413 Payload Too Large
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
X-Safety-Request-Id: req_0123456789ab
X-Safety-Decision: error
X-Safety-Risk: none
X-Safety-Gateway: error
X-Safety-Contract-Version: 1
```

```json
{
  "error": {
    "message": "送审内容超过审核渠道长度限制 (review input too long).",
    "type": "safety_input_too_large",
    "code": "input_too_long",
    "risk_level": "none",
    "decision": "error",
    "retryable": false,
    "request_id": "req_0123456789ab"
  }
}
```

- 不重试：相同内容重试仍会超限；调用方可缩短内容、调整 `review_scopes`，或由管理员提高渠道 `max_input_chars` / 改为 `input_overflow_policy=clamp`。
- 默认策略为 `clamp`（截断到上限并记录 `input_clamped`），不会返回此错误。
- 当前不对超长文本自动分片；分片与消息级缓存计划见 [后续改造路线](../features/future-roadmap.md)。
- 本地规则按每条规则自己的 `scopes` 分别扫描，每个范围的上限由全局 `local_rules_max_scan_chars` 单独控制（默认 500000，≥1，无固定上限，可配置），与大模型渠道上限无关，也不会触发 413 `input_too_long`；它只是字符上限，不是范围设置。

### 5.6 413 `request_too_large`（请求体超限）

**触发条件**：

- 请求体超过检查上限（`inspect_max_body_bytes`，默认 8 MiB，可配置）且 `reject_oversize_body=true`。

**响应示例**：

```http
HTTP/1.1 413 Payload Too Large
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
X-Safety-Request-Id: req_0123456789ab
X-Safety-Decision: error
X-Safety-Risk: none
X-Safety-Gateway: error
X-Safety-Contract-Version: 1
```

```json
{
  "error": {
    "message": "请求体超过网关检查上限 (request body too large).",
    "type": "safety_input_too_large",
    "code": "request_too_large",
    "risk_level": "none",
    "decision": "error",
    "retryable": false,
    "request_id": "req_0123456789ab"
  }
}
```

- `reject_oversize_body=false`（默认）时，超限请求不检查内容，直接流式透传（审计 `skip` / `oversize`）。
- 不重试：调用方应缩小请求体（如减少图片/历史消息）。
- `multipart_max_field_kb`（默认 2048 KiB，范围 64–8192）只限制单个 multipart/form-data 文本字段的提取长度；超限时截断该字段，不会返回 413 `request_too_large`；文件上传本身不送审，整个请求体仍受 `inspect_max_body_bytes`（默认 8 MiB，可配置）检查上限约束。

### 5.7 429 `ip_temporarily_banned`（滥用临时封禁）

**触发条件**：

- `abuse_enabled=true`，同一来源 IP 在 `abuse_window_sec` 内内容拦截次数达到 `abuse_max_harmful`，触发 `abuse_ban_sec` 临时封禁。

**响应示例**：

```http
HTTP/1.1 429 Too Many Requests
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
Retry-After: 300
X-Safety-Request-Id: req_0123456789ab
X-Safety-Decision: error
X-Safety-Risk: none
X-Safety-Gateway: banned
X-Safety-Contract-Version: 1
```

```json
{
  "error": {
    "message": "请求过于频繁，来源 IP 已被临时封禁 (temporarily banned).",
    "type": "rate_limit_error",
    "code": "ip_temporarily_banned",
    "risk_level": "none",
    "decision": "error",
    "retryable": true,
    "request_id": "req_0123456789ab"
  }
}
```

- 遵循 `Retry-After` 等待后重试；封禁期间重试仍返回 429。
- 任何导致 403 内容拦截（`content_blocked` / `content_suspicious`）的本地规则或模型观测均计入滥用次数；仅 `suspicious` 放行不计入。

### 5.8 429 `ip_blocked_by_rule`（IP 规则封禁）

**触发条件**：

- 来源 IP 命中管理员配置的 IP 规则（永久或临时）。

**响应示例（临时规则）**：

```http
HTTP/1.1 429 Too Many Requests
Retry-After: 3600
X-Safety-Request-Id: req_0123456789ab
X-Safety-Decision: error
X-Safety-Risk: none
X-Safety-Gateway: banned
X-Safety-Contract-Version: 1
```

```json
{
  "error": {
    "message": "来源 IP 已被封禁 (blocked by IP rule).",
    "type": "rate_limit_error",
    "code": "ip_blocked_by_rule",
    "risk_level": "none",
    "decision": "error",
    "retryable": true,
    "request_id": "req_0123456789ab"
  }
}
```

- 永久规则：`retryable=false`，不返回 `Retry-After`。
- 临时规则：`retryable=true`，返回 `Retry-After`（剩余秒数）。
- 来源 IP 解析遵循 `trusted_proxies` 配置；不可信来源伪造的 `X-Forwarded-For` 不会生效。

### 5.9 404 `not_found`（路径门禁）

**触发条件**：

- `path_allowlist_enabled=true` 且请求路径不在 `path_allowlist_prefixes` 内。

**响应示例**：

```http
HTTP/1.1 404 Not Found
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
X-Safety-Request-Id: req_0123456789ab
X-Safety-Contract-Version: 1
```

```json
{
  "error": {
    "message": "Not found.",
    "type": "invalid_request_error",
    "code": "not_found",
    "risk_level": "none",
    "decision": "error",
    "retryable": false,
    "request_id": "req_0123456789ab"
  }
}
```

- 不写 `X-Safety-Gateway`/`X-Safety-Decision`/`X-Safety-Risk`，避免暴露网关指纹。
- 不读取请求体、不调用审核渠道。

### 5.10 502 `upstream_unavailable` / `upstream_not_configured`

**触发条件**：

- `upstream_unavailable`：转发上游失败（连接失败、超时、响应超限等）。
- `upstream_not_configured`：`upstream_base_url` 为空或非法。

**响应示例**：

```http
HTTP/1.1 502 Bad Gateway
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
X-Safety-Request-Id: req_0123456789ab
X-Safety-Decision: error
X-Safety-Risk: none
X-Safety-Gateway: error
X-Safety-Contract-Version: 1
```

```json
{
  "error": {
    "message": "上游服务暂时不可用 (upstream unavailable).",
    "type": "api_error",
    "code": "upstream_unavailable",
    "risk_level": "none",
    "decision": "error",
    "retryable": true,
    "request_id": "req_0123456789ab"
  }
}
```

- `upstream_unavailable`：`retryable=true`，可退避重试。
- `upstream_not_configured`：`retryable=false`，需管理员配置上游地址。

### 5.11 400 `bad_request`（请求体读取失败）

**触发条件**：网关读取客户端请求体失败（连接中断、读取错误等），无法完成检查或转发。

**响应示例**：

```http
HTTP/1.1 400 Bad Request
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
X-Safety-Request-Id: req_0123456789ab
X-Safety-Decision: error
X-Safety-Risk: none
X-Safety-Gateway: error
X-Safety-Contract-Version: 1
```

```json
{
  "error": {
    "message": "请求格式无效 (bad request).",
    "type": "invalid_request_error",
    "code": "bad_request",
    "risk_level": "none",
    "decision": "error",
    "retryable": false,
    "request_id": "req_0123456789ab"
  }
}
```

- 该错误表示请求体未完整到达网关；调用方应检查连接/请求体后重新发送，不要原样无限重试。

### 5.12 独立审核 API 的非 200 错误

独立审核 API（`POST /v1/safety/review`）完成审核后统一返回 HTTP 200 标准结果（见 [独立审核 API 接入说明](moderation-api.md)）；以下传输/鉴权/请求格式错误返回统一错误包络：

| HTTP | `type` | `code` | 触发条件 | `retryable` |
| --- | --- | --- | --- | --- |
| 400 | `invalid_request_error` | `bad_request` | JSON 无效、`text`/`body` 缺失或同时提供、字段非法、`body` 不是 JSON 对象 | false |
| 401 | `authentication_error` | `invalid_api_key` | 控制台配置了 API Key 但凭据缺失或错误；响应带 `WWW-Authenticate: Bearer` | false |
| 404 | `invalid_request_error` | `not_found` | 未知路径 | false |
| 405 | `invalid_request_error` | `method_not_allowed` | 非 POST 访问 `/v1/safety/review`；响应带 `Allow: POST` | false |
| 413 | `safety_input_too_large` | `request_too_large` | 请求体超过 `inspect_max_body_bytes` | false |
| 503 | `safety_unavailable` | `review_unavailable` | 检查并发/字节预算忙；响应带 `Retry-After: 1` | true |

> 审核不可用（`fail_open=false`）、输入超长（`input_overflow_policy=reject`）等在独立审核 API 中属于**审核结果**，仍返回 HTTP 200，`decision=error` 并带对应 `code`；不要与上表的传输错误混淆。

---

## 6. 风险等级与来源映射

### 6.1 各来源 → 风险等级

检测层（本地规则、审核渠道 Provider）只输出风险观测，不输出动作；动作由策略层统一产出。

| 来源 | 判定 | 风险等级 | 备注 |
| --- | --- | --- | --- |
| 本地规则 | 无命中 | `none` | — |
| 本地规则 | 命中，规则 `risk_level=suspicious` | `suspicious` | 继续大模型审核（若开启），最终按 `suspicious_action` |
| 本地规则 | 命中，规则 `risk_level=risky` | `risky` | 策略层短路拦截，不调用模型 |
| TypeSafe | `noul` 未达阈值 | `none` | `Score=noul` |
| TypeSafe | 达到可疑区间 | `suspicious` | `suspicious_threshold > 0` 时 |
| TypeSafe | 达到拦截阈值 | `risky` | `block_if_below` 决定方向 |
| OpenAI | 未 flagged 且分数低于可疑阈值 | `none` | `Score=最高分类分数` |
| OpenAI | 分数在可疑区间 | `suspicious` | `suspicious_threshold` |
| OpenAI | `flagged=true` 或分类为 true 或分数 ≥ 阈值 | `risky` | `category_thresholds` 可覆盖 |
| 阿里云 | `pass` 且 `Level` 为 `low`/`none`/空 | `none` | `Score=nil` |
| 阿里云 | `watch`，或 `pass` 且 `Level=medium` | `suspicious` | `Score=nil` |
| 阿里云 | `block` / `mask` | `risky` | `Score=nil` |
| QwenGuard | `Safe` | `none`（`qwen_actions.safe` 可覆盖） | `Score=nil` |
| QwenGuard | `Controversial` | `suspicious`（`qwen_actions.controversial` 可覆盖） | 可映射为 `none`/`risky` |
| QwenGuard | `Unsafe` | `risky`（`qwen_actions.unsafe` 可覆盖） | 可映射为 `none`/`suspicious` |
| 所有渠道 | 全部失败/超时/无效/无可用渠道 | `unavailable` | `fail_open` 决定 503 或放行 |

### 6.2 聚合规则

1. 任一来源为 `risky` → 最终 `decision=block`、`risk_level=risky`、`code=content_blocked`。
2. 否则模型来源为 `unavailable` / `input_too_long`（或图片失败策略要求 `error`）→ 按 `fail_open` 处理：`fail_open=false` 或 `image_fail_policy=error` → 503 `review_unavailable`（`input_too_long` 为 413）；`fail_open=true` → 放行，`risk_level` 取 `unavailable` 与本地 `suspicious` 风险的较高者。**fail-closed 优先于 suspicious**，避免本地 `suspicious` 命中掩盖审核不可用。
3. 否则任一来源为 `suspicious` → 最终 `risk_level=suspicious`；若 `suspicious_action=block` → 403 `content_suspicious`；否则放行（响应头保留风险等级）。
4. 否则放行，`risk_level=none`。

### 6.3 关于分数

- `X-Safety-Score` 与审计 `score` 仅对**有数值安全分数**的来源出现：TypeSafe（`noul`）与 OpenAI（最高分类分数）。
- 阿里云（`Suggestion`/`Level`/`Confidence`）、QwenGuard（`Safety` 文本）、本地规则（命中/未命中）**没有统一安全分数**，不伪造分数：`X-Safety-Score` 不出现，审计 `score` 为 `NULL`，控制台显示 `—`。
- 阿里云的 `Confidence` 是标签置信度，不是统一安全概率，不映射为 `X-Safety-Score`。

---

## 7. 本地规则与大模型拦截格式一致性

| 维度 | 本地规则拦截 | 大模型渠道拦截 |
| --- | --- | --- |
| HTTP 状态码 | 403 | 403 |
| 错误包络 | `{"error":{message,type,code,risk_level,decision,retryable,request_id}}` | 完全相同 |
| `type` | `safety_block` | `safety_block` |
| `code` | `content_blocked`（risky）或 `content_suspicious`（suspicious） | 相同 |
| `X-Safety-Decision` | `block` | `block` |
| `X-Safety-Risk` | `risky` 或 `suspicious` | 相同 |
| `X-Safety-Gateway` | `blocked` | `blocked` |
| `X-Safety-Score` | 不出现 | 有数值分数时出现（TypeSafe/OpenAI） |
| `X-Safety-Request-Id` / `X-Safety-Contract-Version` | 出现 | 出现 |
| `message` | 使用 `block_message` | 使用 `block_message` |
| 是否暴露来源 | 否 | 否 |
| 审计 `source` | `local_rule` | `typesafe` / `openai` / `aliyun` / `qwenguard` |

**对照示例**（同一请求分别被本地规则与 OpenAI 渠道拦截）：

本地规则拦截：

```http
HTTP/1.1 403 Forbidden
X-Safety-Request-Id: req_aaaaaaaaaaaa
X-Safety-Decision: block
X-Safety-Risk: risky
X-Safety-Gateway: blocked
X-Safety-Contract-Version: 1
```

```json
{
  "error": {
    "message": "请求内容被安全网关拦截 (blocked by safety gateway).",
    "type": "safety_block",
    "code": "content_blocked",
    "risk_level": "risky",
    "decision": "block",
    "retryable": false,
    "request_id": "req_aaaaaaaaaaaa"
  }
}
```

OpenAI 渠道拦截：

```http
HTTP/1.1 403 Forbidden
X-Safety-Request-Id: req_bbbbbbbbbbbb
X-Safety-Decision: block
X-Safety-Risk: risky
X-Safety-Gateway: blocked
X-Safety-Score: 0.9123
X-Safety-Contract-Version: 1
```

```json
{
  "error": {
    "message": "请求内容被安全网关拦截 (blocked by safety gateway).",
    "type": "safety_block",
    "code": "content_blocked",
    "risk_level": "risky",
    "decision": "block",
    "retryable": false,
    "request_id": "req_bbbbbbbbbbbb"
  }
}
```

> 除 `request_id` 与可选的 `X-Safety-Score` 外，两者完全一致。调用方无需区分来源。

---

## 8. 重试与客户端处理建议

### 8.1 重试矩阵

| HTTP / `code` | 是否重试 | 建议 |
| --- | --- | --- |
| 200 / 上游状态码（`allow`） | 否 | 正常读取上游响应；可记录 `X-Safety-Risk` 用于观测 |
| 403 `content_blocked` | 否 | 修改内容或联系管理员；重试无意义 |
| 403 `content_suspicious` | 否 | 同上；管理员可调整 `suspicious_action` |
| 503 `review_unavailable` | 是 | 优先遵循 `Retry-After`；缺失时指数退避 + 抖动（1s/2s/4s，最多 3 次）；若持续失败联系管理员检查渠道冷却与健康 |
| 413 `input_too_long` | 否 | 缩短内容或调整 `review_scopes`；管理员可改 `input_overflow_policy=clamp` |
| 413 `request_too_large` | 否 | 缩小请求体（减少图片/历史消息） |
| 429 `ip_temporarily_banned` | 是（等待后） | 遵循 `Retry-After`；不要立即重试 |
| 429 `ip_blocked_by_rule`（临时） | 是（等待后） | 遵循 `Retry-After` |
| 429 `ip_blocked_by_rule`（永久） | 否 | 联系管理员 |
| 404 `not_found` | 否 | 检查路径是否在 `path_allowlist_prefixes` 内 |
| 400 `bad_request` | 否 | 检查请求体是否完整、连接是否中断后重新发送 |
| 502 `upstream_unavailable` | 是 | 指数退避；检查上游健康 |
| 502 `upstream_not_configured` | 否 | 联系管理员配置 `upstream_base_url` |

### 8.2 客户端处理顺序

```text
1. 读取 HTTP 状态码与 X-Safety-Request-Id（始终记录到日志）。
2. 若状态码为 2xx（或上游状态码）：
   - 正常处理响应体；
   - 可选：记录 X-Safety-Risk / X-Safety-Decision / X-Safety-Score 用于观测。
3. 若状态码为 403/503/413/429/404/502：
   - 解析 JSON error 对象；
   - 记录 error.code / error.risk_level / error.request_id；
   - 按 error.retryable 与 §8.1 决定是否重试；
   - 不要解析或依赖 error.message 做程序判断（message 可能随配置变化）。
4. 若响应不是 JSON（例如上游返回非 JSON 错误）：
   - 按 HTTP 状态码与 X-Safety-* 响应头处理；
   - 不要假设错误体一定是网关包络。
```

### 8.3 重试实现建议

- 仅对 `retryable=true` 或 502/503 重试；使用指数退避 + 随机抖动（如 `base=500ms`，`cap=8s`）。
- 429 与 503 优先遵循 `Retry-After`（秒）；若缺失则按退避。
- 渠道冷却可通过全局 `review_cooldown_sec` / `review_cooldown_rate_limit_sec` / `review_cooldown_auth_sec`、渠道 `cooldown_sec`（`null` 继承、`0` 显式关闭默认冷却、`>0` 覆盖三类冷却）与 `review_retry_after_max_sec` 调整；503 的 `Retry-After` 会随剩余冷却变化。
- 流式请求（SSE）：请求审核在转发前完成，403/503 会在流开始前返回；一旦收到 200 并开始读取流，后续不再有网关拦截（`check_response=false` 默认）。若开启 `check_response=true`，网关会缓冲上游响应后再审核，可能延迟首字节并在拦截时返回 403（而非流式）。
- 幂等性：重试前确认业务请求可安全重放；网关不提供幂等键，重复请求可能重复计费上游。

---

## 9. 版本与演进

- 当前契约版本：`1`，通过响应头 `X-Safety-Contract-Version: 1` 标识。
- 演进原则：
  - 新增错误码、新增响应头、新增可选字段属于向后兼容变更，不提升主版本。
  - 删除/重命名字段、改变已有状态码语义、改变错误包络结构属于破坏性变更，会提升 `X-Safety-Contract-Version`。
  - 调用方应忽略未知的 `X-Safety-*` 响应头与未知的 `error` 字段；对未知 `error.code` 按 HTTP 状态码与 `error.type` 兜底处理。
- 本项目未上线，当前不存在旧版本兼容层；后续如需兼容旧契约，将单独提供迁移说明。

---

## 10. FAQ

**Q1：为什么 403 不返回具体规则/渠道？**
避免向攻击者暴露检测规则与渠道配置，降低对抗探测；详细信息在控制台审计与 `detail` 中，管理员可按 `request_id` 查询。

**Q2：为什么阿里云/QwenGuard 没有 `X-Safety-Score`？**
它们不提供统一的安全概率分数；网关不伪造分数。调用方应使用 `X-Safety-Risk` 与 `error.code` 判断。

**Q3：为什么 503 是 `retryable=true`？**
审核服务不可用通常是暂时性的（超时、限流、网络、渠道冷却）；调用方可退避重试。若业务希望审核不可用时直接放行，管理员可设 `fail_open=true`。

**Q4：为什么 200 响应会出现 `X-Safety-Risk: suspicious`？**
因为 `suspicious_action=allow`（默认）：检测层返回 `suspicious` 时策略层允许放行并保留风险头；`risky` 一律拦截，不会作为 200 放行。调用方可自行决定是否按该头做业务处理。

**Q5：为什么 404 没有 `X-Safety-Gateway`？**
路径门禁用于隐藏网关指纹；只保留 `X-Safety-Request-Id` 与 `X-Safety-Contract-Version` 便于排障。

**Q6：本地规则拦截和模型拦截在客户端能区分吗？**
不能，也不应区分：两者使用完全相同的 403 包络与响应头。管理员可在审计中按 `source` 区分（`local_rule` vs 渠道 provider）。

**Q7：`enabled=false` 时还会返回 `X-Safety-*` 吗？**
只返回 `X-Safety-Request-Id` 与 `X-Safety-Contract-Version`；不写 `X-Safety-Decision`/`X-Safety-Risk`/`X-Safety-Gateway`。

**Q8：`error.categories` 什么时候出现？**
仅当管理员开启 `expose_review_details=true` 且来源提供分类时出现；最多 16 个；不包含规则/渠道/模型信息。

**Q9：`input_too_long` 和 `request_too_large` 有什么区别？**
`input_too_long` 是送审文本超过渠道上限且策略为 `reject`；`request_too_large` 是原始请求体超过 `inspect_max_body_bytes`（默认 8 MiB，可配置）检查上限且 `reject_oversize_body=true`。

**Q10：429 封禁期间重试会延长封禁吗？**
不会；封禁期间直接返回 429，不重新计数。封禁到期后自动恢复（永久规则除外）。

**Q11：独立审核 API 为什么拦截也返回 HTTP 200？**
独立审核 API 只负责返回审核结果，HTTP 200 表示审核已完成，调用方按 `decision` / `risk_level` / `code` 决定后续动作；只有传输、鉴权或请求格式错误才返回非 200 错误包络。详见 [独立审核 API 接入说明](moderation-api.md)。

**Q12：独立审核 API 的启用、监听地址和 API Key 怎么配置？**
在控制台「设置 → 独立审核 API」中配置并保存，立即热生效，不需要环境变量或重启进程；监听地址变更会自动重绑，API Key 变更立即对后续请求生效。
