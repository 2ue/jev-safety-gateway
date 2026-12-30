# 独立审核 API（Moderation API）接入说明

> **适用对象**：希望把 `safety-gateway` 当作独立审核服务调用的业务系统（如 sub2api、kiro.rs 或自研网关）
> **接口版本**：契约版本 `1`（`X-Safety-Contract-Version: 1`）
> **配套文档**：
> - [接入文档](integration-guide.md)（反向代理模式）
> - [状态码与返回信息说明](status-codes.md)
> - [多渠道风险审核与本地规则前置拦截 · 功能设计文档](../features/multi-channel-review-and-local-rules.md)

---

## 1. 定位

`safety-gateway` 同时支持两种接入模式，两者共用同一套检测层、策略层、本地规则、审核渠道、审计与去重缓存：

| 模式 | 调用链 | 适用场景 |
| --- | --- | --- |
| 反向代理模式 | 业务客户端 → 网关 `:8080` → 审核 → 上游业务服务 | 希望无侵入接管完整 LLM 流量，只改 base URL |
| 独立审核 API 模式（本文） | 业务服务 → 网关审核口 → 返回 `decision` / `risk_level` → 业务服务自行决定是否调用上游 | 只想在现有审核链路里接入一个外部审核渠道，由调用方控制调用时机与后续动作 |

独立审核 API：

- **只送检，不转发上游**；不需要配置 `upstream_base_url` 也能工作。
- 复用现有本地规则、可插拔 Provider 审核渠道、策略层聚合、去重缓存和审计日志。
- 完成审核后**统一返回 HTTP 200** 和标准 JSON 结果，由调用方按 `decision`、`risk_level` 决定拦截、放行或容错。
- 与反向代理模式可以同时启用，互不影响；代理模式仍保持原有的 403 / 503 / 413 错误契约。
- 请求体编码兼容 UTF-8（含 BOM）、UTF-16、GBK/GB18030 与显式 Big5，按 `Content-Type` 的 `charset` 或自动识别后转为 UTF-8 再审核；响应始终为 UTF-8。

---

## 2. 启用与配置

### 2.1 控制台配置（保存后热生效）

独立审核 API 不再使用环境变量，也不需要在修改后重启进程。登录控制台打开「设置 → 独立审核 API」，配置以下项目并保存即可：

| 设置字段 | 默认 | 说明 |
| --- | --- | --- |
| `moderation_api_enabled` | `false`（关闭） | 启用/停用独立审核 API 监听；保存后立即启动或停止监听。 |
| `moderation_api_addr` | `127.0.0.1:8082` | 监听地址，格式为 `host:port`（如 `127.0.0.1:8082`）或 `:port`（如 `:8082`，容器部署常用）。修改保存后自动切换监听。 |
| API Key 列表 | 空（不鉴权） | 通过 `new_moderation_api_keys` 追加、`remove_moderation_api_keys` 按下标移除、`clear_moderation_api_keys` 清空；`GET /api/settings` 只返回 `moderation_api_keys_masked` 与 `moderation_api_key_configured`，不返回明文 Key。配置后请求必须携带其中一个 Key；留空则不校验 Key，请只绑定回环或内网。 |

保存后无需重启：

- 启用或停用开关会立即启动/关闭监听器；修改监听地址会关闭旧监听并绑定新地址。
- 新增/移除 API Key 立即对下一次请求生效，不需要重建监听器。
- 如果新地址绑定失败（例如端口被占用），旧监听会继续工作，同时记录 `moderation_error`，可在设置页或 `GET /api/version` 查看。
- 日志会输出 `moderation API listening on ...`；`GET /api/version` 返回实际绑定地址 `moderation_addr`（未监听为空字符串）和最近一次监听错误 `moderation_error`。

也可以直接通过管理 API 配置（示例为部分合并）：

```bash
curl -sS -X PUT http://127.0.0.1:8081/api/settings \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "moderation_api_enabled": true,
    "moderation_api_addr": "127.0.0.1:8082",
    "new_moderation_api_keys": ["key-for-sub2api", "key-for-kiro"]
  }'
```

Docker 部署时保留端口映射即可，不需要额外环境变量；在控制台启用独立审核 API，并把监听地址设为 `:8082`（与容器端口映射一致）：

```bash
docker run -d --name safety-gateway \
  -p 127.0.0.1:8080:8080 \
  -p 127.0.0.1:8081:8081 \
  -p 127.0.0.1:8082:8082 \
  -v ./data:/data \
  ghcr.io/2ue/jev-safety-gateway:latest
```

### 2.2 复用的全局配置

审核 API 复用控制台/管理 API 中的全局设置：

| 设置 | 作用 |
| --- | --- |
| `enabled` | 总开关；关闭时审核 API 直接返回 `decision=allow`、`risk_level=none`（审计记为 `skip`） |
| `local_rules_enabled` | 是否执行本地规则 |
| `llm_review_enabled` | 是否调用已启用的审核渠道 |
| `review_scopes` | 默认送审范围；请求可通过 `scopes` 覆盖 |
| `image_review_mode` | 默认图片模式；请求可通过 `image_review_mode` 覆盖 |
| `image_fail_policy` | 图片审核不可用时的策略 |
| `suspicious_action` | `suspicious` 观测是放行还是拦截（`allow` / `block`） |
| `fail_open` | 渠道全部不可用时是否放行；`true` 返回 `decision=allow` + `risk_level=unavailable`，`false` 返回 `decision=error` |
| `expand_base64` | 送检前是否展开 base64 段 |
| `max_state_chars` / 渠道 `max_input_chars` / `input_overflow_policy` | 送审文本长度上限与超限策略 |
| `review_context_messages` / 渠道 `context_messages` | 模型最近上下文窗口（0 关闭，1–20；渠道 `null` 继承、`0` 关闭、`1–20` 覆盖）；原始请求体模式会跳过与已选范围重复的内容后，从对话消息中附带最近 N 条 user/assistant/tool 消息，纯文本模式无对话消息故不生效 |
| `inspect_max_body_bytes` | 审核 API 请求体上限；超出返回 413 |
| `record_snippet` | 是否把送检摘要写入审计 |
| `dedup_enabled` / `dedup_window_sec` | 相同送审内容的模型观测复用窗口 |

> 审核 API 不读取 `upstream_base_url`，也不参与代理模式的路径白名单门禁、IP 规则封禁与滥用自动封禁；它的访问控制由控制台配置的 API Key 和监听地址负责。
>
> 范围概念与代理模式统一使用同一套 5 个定义（`latest_turn` / `current_user` / `system` / `user_history` / `tool_results`），但各处独立配置：请求 `scopes` 覆盖本次模型送审范围，缺省使用全局 `review_scopes`；本地规则则各自使用规则自身的 `scopes` 字段（默认 `["latest_turn"]`，同样支持这 5 个范围），独立于本次模型送审范围。

---

## 3. 接口

### 3.1 端点

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/v1/safety/review` | 执行一次审核并返回标准结果 |
| GET / HEAD | `/healthz` | 健康检查，返回 `ok`（无需 API Key） |

其他路径返回 404；非 POST 访问 `/v1/safety/review` 返回 405。

### 3.2 鉴权

当控制台配置了 API Key 时，支持以下任一方式：

```http
Authorization: Bearer <moderation-api-key>
```

或：

```http
X-API-Key: <moderation-api-key>
```

缺少或错误的 Key 返回 HTTP 401 统一错误包络：

```json
{
  "error": {
    "message": "审核 API 凭据无效 (invalid api key).",
    "type": "authentication_error",
    "code": "invalid_api_key",
    "risk_level": "none",
    "decision": "error",
    "retryable": false,
    "request_id": "req_0123456789ab"
  }
}
```

### 3.3 请求体

请求为 JSON，支持两种输入模式，**二选一**。

#### 模式 A：纯文本模式

```json
{
  "request_id": "caller-optional-id",
  "text": "需要审核的文本",
  "scopes": ["latest_turn"],
  "image_review_mode": "exclude"
}
```

#### 模式 B：原始请求体模式

适合直接把原本要发给上游的请求体转交审核，复用网关已有的路径提取逻辑：

```json
{
  "request_id": "caller-optional-id",
  "path": "/v1/chat/completions",
  "body": {
    "model": "gpt-4o-mini",
    "messages": [
      {"role": "system", "content": "你是一个助手"},
      {"role": "user", "content": "需要审核的文本"}
    ]
  },
  "scopes": ["latest_turn"],
  "image_review_mode": "exclude"
}
```

> `body` 必须是 JSON 对象（OpenAI / Anthropic / Gemini / Responses 或通用 JSON 结构）。multipart 请求请走反向代理模式。

#### 请求字段

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `request_id` | string | 否 | 调用方关联 ID，最多 128 字符，仅允许 `[A-Za-z0-9._:-]`；响应中以 `client_request_id` 回显 |
| `text` | string | 二选一 | 纯文本模式；与 `body` 互斥；空白字符串无效 |
| `path` | string | 否 | 原始请求路径，默认 `/v1/chat/completions`；必须以 `/` 开头、无空白/控制字符、≤512 字节；用于提取、本地规则路由匹配和审计 `detail.target_path` |
| `body` | object | 二选一 | 原始 JSON 请求体；与 `text` 互斥 |
| `scopes` | []string | 否 | 本次审核的文本作用域，可选 `latest_turn` / `current_user` / `system` / `user_history` / `tool_results`；不传则使用全局 `review_scopes` |
| `image_review_mode` | string | 否 | `exclude` / `mixed` / `separate`；不传则使用全局 `image_review_mode` |

#### 输入处理语义

- **纯文本模式**：文本会按与代理模式相同的规则净化（剥离客户端注入的 `<system-reminder>` 等上下文；`expand_base64=true` 时展开 base64 段）；模型渠道只检查本次生效的 `scopes`（请求 `scopes` 或全局 `review_scopes`，默认 `latest_turn`）；本地规则则按各自规则自身的 `scopes` 匹配。
- **原始请求体模式**：使用与反向代理完全相同的 `extract.ExtractScopesWithOptions` 提取文本、结构化对话消息与图片；`path` 决定 OpenAI / Anthropic / Gemini / Responses / 通用 JSON 的提取方式，`scopes` 决定模型送审范围，`image_review_mode` 决定图片处理方式；启用 `review_context_messages` 或渠道 `context_messages` 时，模型送审会附带 `[recent_context]` 块（与已选范围重复的内容自动去重）。
- **本地规则**：每条规则按自身 `scopes` 字段（默认 `["latest_turn"]`，同样使用统一的 5 个范围定义）从提取结果中匹配原始文本，独立于本次模型送审的 `scopes`（与代理模式一致）；规则 `routes` 配置仍然生效，`path` 会参与路由前缀匹配。
- **策略层**：检测结果统一交给 `review.Aggregate`，与代理模式输出完全一致的 `decision` 与 `risk_level`。

---

## 4. 响应

### 4.1 标准结果（HTTP 200）

完成审核后统一返回 HTTP 200，包括 `decision=block` 与 `decision=error`：

```json
{
  "request_id": "req_0123456789ab",
  "client_request_id": "caller-001",
  "decision": "block",
  "risk_level": "risky",
  "code": "content_blocked",
  "blocked": true,
  "retryable": false,
  "categories": ["violence"],
  "score": 0.91,
  "message": "请求内容被安全网关拦截 (blocked by safety gateway).",
  "latency_ms": 320,
  "retry_after": 0
}
```

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `request_id` | string | 网关生成的请求 ID，与 `X-Safety-Request-Id` 及审计 `trace_id` 一致 |
| `client_request_id` | string | 仅当请求提供 `request_id` 时出现 |
| `decision` | string | `allow` / `block` / `error`（策略层唯一产出） |
| `risk_level` | string | `none` / `suspicious` / `risky` / `unavailable` |
| `code` | string | 稳定机器码；`allow` 时为空；拦截为 `content_blocked` / `content_suspicious`；错误为 `review_unavailable` / `input_too_long` |
| `blocked` | bool | 等价于 `decision == "block"` |
| `retryable` | bool | 调用方是否可重试（`review_unavailable` 为 `true`；其余为 `false`） |
| `categories` | []string | 命中/观测分类，最多 16 个；始终返回数组（无分类时为 `[]`；不包含规则、渠道、模型细节） |
| `score` | number | 仅 TypeSafe / OpenAI 等有数值分数的渠道出现 |
| `message` | string | `block` 时为 `block_message`；`error` 时为对应错误提示；`allow` 时为空 |
| `latency_ms` | int | 审核阶段耗时（毫秒） |
| `retry_after` | int | 仅 `review_unavailable` 且可计算时出现，单位秒 |

响应头同时携带：

```http
X-Safety-Request-Id: req_0123456789ab
X-Safety-Contract-Version: 1
X-Safety-Decision: block
X-Safety-Risk: risky
X-Safety-Gateway: blocked
X-Safety-Score: 0.91        # 仅存在数值分数时出现
```

### 4.2 决策与风险组合

| 场景 | HTTP | `decision` | `risk_level` | `code` | `blocked` | `retryable` |
| --- | --- | --- | --- | --- | --- | --- |
| 无风险 / 审核关闭（skip） | 200 | `allow` | `none` | 空 | false | false |
| 可疑放行（`suspicious_action=allow`） | 200 | `allow` | `suspicious` | 空 | false | false |
| 任一来源 `risky` | 200 | `block` | `risky` | `content_blocked` | true | false |
| `suspicious` 且 `suspicious_action=block` | 200 | `block` | `suspicious` | `content_suspicious` | true | false |
| 审核不可用且 `fail_open=true`（无更高本地风险） | 200 | `allow` | `unavailable` | 空 | false | false |
| 审核不可用且 `fail_open=false` | 200 | `error` | `unavailable` | `review_unavailable` | false | true |
| 所有渠道因输入超长被拒绝（`input_overflow_policy=reject`） | 200 | `error` | `none` | `input_too_long` | false | false |
| 图片审核失败策略 `error` | 200 | `error` | `unavailable` | `review_unavailable` | false | true |

> `fail_open=true` 时审核 API 仍返回 `risk_level=unavailable`，调用方可以据此选择自己的降级策略；如果希望由网关直接给出 `decision=error`，将全局 `fail_open` 设为 `false`。

### 4.3 传输/协议错误（非 200）

以下情况不返回标准结果，而是返回统一错误包络（与代理模式相同的 `{"error":{...}}` 结构）：

| HTTP | `error.code` | 说明 |
| --- | --- | --- |
| 400 | `bad_request` | JSON 无效、`text`/`body` 缺失或同时提供、字段非法、`body` 不是 JSON 对象等 |
| 401 | `invalid_api_key` | 配置了 API Key 但请求缺少或携带错误凭据 |
| 404 | `not_found` | 未知路径 |
| 405 | `method_not_allowed` | 非 POST 访问 `/v1/safety/review`（响应带 `Allow: POST`） |
| 413 | `request_too_large` | 请求体超过 `inspect_max_body_bytes` |
| 503 | `review_unavailable` | 检查并发/字节预算忙（`Retry-After: 1`）；与渠道不可用不同，这是传输层容量错误 |

---

## 5. 审计与缓存

### 5.1 审计

审核 API 的每次评估都会写入 `logs` 表，与管理控制台/审计查询共用：

- `path = /v1/safety/review`
- `kind = moderation`
- `decision`：`allow` / `block` / `error` / `skip`（`skip` 表示网关关闭、无有效输入或审核开关均关闭）
- `source` / `channel_id` / `rule_id` / `risk_level` / `categories` / `score` / `model` / `latency_ms` 与代理模式含义一致
- `upstream_ms` 为空（没有上游转发）
- `detail` 额外包含：
  - `target_path`：请求中的 `path`（默认 `/v1/chat/completions`）
  - `extract_kind`：提取类型（如 `chat`、`messages`、`gemini`、`text`、`generic`）
  - 以及 `local_hits`、`attempts`、`images`、`scopes` 等既有字段
- `snippet` 仍由 `record_snippet` 控制，默认不落任何用户送检文本。
- 审核 API 不触发代理模式的路径门禁、IP 规则和滥用 strike/封禁。

### 5.2 缓存

- 当 `llm_review_enabled=true` 且 `dedup_enabled=true` 时，相同送审文本在 `dedup_window_sec` 内复用模型观测结果（缓存 key 包含渠道配置哈希，配置变化自动失效）。
- 本地规则每次请求都会重新评估；规则变更立即生效。
- 审核 API 与代理模式共用同一个 `review.Service` 和去重缓存。

---

## 6. 调用示例

### 6.1 纯文本模式

```bash
curl -sS http://127.0.0.1:8082/v1/safety/review \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer key-for-sub2api' \
  -d '{
    "request_id": "caller-001",
    "text": "需要审核的文本"
  }'
```

### 6.2 原始请求体模式

```bash
curl -sS http://127.0.0.1:8082/v1/safety/review \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer key-for-sub2api' \
  -d '{
    "request_id": "caller-002",
    "path": "/v1/chat/completions",
    "body": {
      "model": "gpt-4o-mini",
      "messages": [{"role": "user", "content": "需要审核的文本"}]
    },
    "scopes": ["latest_turn"],
    "image_review_mode": "exclude"
  }'
```

### 6.3 客户端处理建议

```text
收到 HTTP 200 标准结果
├─ decision == "block"  → 按业务策略拒绝本次请求（读取 code / risk_level / categories）
├─ decision == "allow"
│   ├─ risk_level == "none"         → 正常继续
│   ├─ risk_level == "suspicious"   → 正常继续，可按业务需要记录/告警
│   └─ risk_level == "unavailable"  → 审核不可用但 fail_open 放行；调用方可自行决定重试/降级/拦截
└─ decision == "error"
    ├─ code == "review_unavailable" → 审核不可用（fail_open=false）；按 retryable/retry_after 重试或拒绝
    └─ code == "input_too_long"     → 缩短输入或拒绝；不要重试

收到非 200 错误包络
├─ 401 invalid_api_key → 检查 API Key（不重试）
├─ 400/404/405/413     → 修正请求（不重试）
└─ 503 review_unavailable（容量忙）→ 遵循 Retry-After 短暂退避后重试
```

### 6.4 在 sub2api / kiro.rs 中作为外部审核渠道

在业务系统中增加一个通用 HTTP 审核渠道适配器：

1. 把网关审核地址（例如 `http://127.0.0.1:8082/v1/safety/review`）和控制台配置的 API Key 填入渠道配置；
2. 在业务系统自己的审核时机调用 `POST /v1/safety/review`：
   - 已有待审核文本时用纯文本模式；
   - 已有完整 LLM 请求体时用原始请求体模式，把 `path` 和 `body` 原样传入；
3. 按返回的 `decision` 映射到业务系统自己的动作：
   - `block` → 视为 flagged / 拒绝；
   - `allow` → 放行；`risk_level=suspicious` 或 `unavailable` 可按业务策略记录或二次判断；
   - `error` → 按 `retryable` / `retry_after` 处理失败或重试。
4. 业务系统无需实现本地规则与多渠道 Provider；这些统一由网关维护。

---

## 7. 常见问题

- **需要配置 `upstream_base_url` 吗？** 不需要。审核 API 不转发上游；仅使用审核 API 时可以留空。
- **审核 API 会不会影响代理流量？** 不会。两者共用审核核心与配置，但监听器独立、入口独立；代理模式原有的 403/503/413 契约不变。
- **为什么 `decision=block` 也是 HTTP 200？** 独立审核 API 的职责是返回审核结果；HTTP 200 表示“审核已完成”，调用方读取 `decision` 决定动作。只有传输/协议/鉴权错误才使用非 200。
- **如何让调用方看到“审核不可用”？** `fail_open=true` 时返回 `decision=allow` + `risk_level=unavailable`；调用方可据此自行决定降级。若希望直接返回 `decision=error`，将全局 `fail_open` 设为 `false`。
- **为什么 `categories` 总是返回？** 审核 API 面向已授权的业务调用方，返回分类是标准审核结果的一部分（无分类时为空数组 `[]`）；不会返回规则名、渠道名、模型名或分数来源等内部细节。
- **为什么有些字段如 `local_rules_enabled` 是全局的？** 审核 API 与代理模式共用同一套检测与策略配置，避免两套规则产生不一致结果。
- **修改监听地址或 API Key 需要重启吗？** 不需要。在控制台设置页保存后立即热生效；监听地址变更会自动重绑，API Key 变更立即对后续请求生效。
