# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

Safety Gateway is a content-safety reverse proxy for LLM API traffic. It sits between clients and an OpenAI-compatible upstream (e.g. new-api), extracts text and images according to configurable review scopes, and runs a three-layer pipeline: the **detection layer** (local rules and pluggable review-channel Provider adapters) only emits `RiskLevel` observations; the **policy layer** (`internal/review/policy.go` `Aggregate`) is the single place that turns observations into a deterministic `Decision`; the **execution layer** (`internal/proxy`) only consumes `Decision` to forward transparently or return a unified error response. Review channels are pluggable Provider adapters (built-in TypeSafe/JEV, OpenAI Moderations, Alibaba Cloud AI Safety Guardrail, self-hosted Qwen3Guard; discovered via `GET /api/review-providers`). It also offers an optional **standalone moderation API** (`POST /v1/safety/review`, enabled and configured in the console under Settings → Standalone Moderation API with hot reload — no environment variables or restart): callers submit `text` or `path` + `body`, get a standard HTTP 200 verdict (`decision` / `risk_level` / `code` / `categories` / `blocked` / `retryable`), and no upstream forwarding happens; it reuses the same review core, local rules, channels, audit and dedup cache. Written in pure Go (no CGO — SQLite is `modernc.org/sqlite`).

## Build & Run

Requires Go 1.23+.

```bash
go mod tidy                          # first time / after dependency changes (generates go.sum)
go build -o safety-gateway ./cmd/safety-gateway   # produces safety-gateway.exe on Windows
go vet ./...                         # static checks
go test ./...                        # unit tests

# run locally — the DB lands in ./data/safety-gateway.db relative to the working directory
SAFETY_PROXY_ADDR=:8080 SAFETY_ADMIN_ADDR=127.0.0.1:8081 ./safety-gateway
# PowerShell: .\safety-gateway.exe    (defaults are already :8080 and 127.0.0.1:8081)
# Optional standalone moderation API (off by default): enable it in the console under
# Settings → Standalone Moderation API (listen address and API keys); changes apply live.
# The admin default is loopback on purpose: the console has no protection beyond its
# own login. Docker overrides it to :8081 (Dockerfile ENV) because the port mapping,
# not the bind, is what keeps it private there.

# admin console frontend — ONLY needed when web/src changes; web/dist is committed
npm --prefix web install             # first time
npm --prefix web run build           # regenerate web/dist (then rebuild the Go binary)
npm --prefix web run typecheck       # vue-tsc --noEmit

# Docker
docker compose up -d --build
```

Success prints `proxy listening on :8080` and `admin listening on 127.0.0.1:8081`; once the standalone moderation API is enabled in the console it also prints `moderation API listening on ...`.

`go build` and `go test` never need Node: `web/dist` is committed and embedded, and the `web` package tests
assert the embedded bundle exists, its assets are present, and no external CDN/font reference sneaked in.
When `web/src` changes, rebuild `web/dist` in the same commit so the binary and the source stay in sync.

## Deployment

Three supported targets, all documented in `docs/deployment.md` (install / upgrade / backup per target, plus
the single-instance constraint):

- **Docker / compose** — `Dockerfile`, `docker-compose.yml`. The image sets `SAFETY_ADMIN_ADDR=:8081`; the host
  port mapping `127.0.0.1:8081:8081` is what keeps the console private there. The optional moderation API is off
  by default; compose maps `127.0.0.1:8082:8082` and the console enables it at runtime (set listen address `:8082`
  to match the container port mapping; no environment variables are involved).
- **Linux bare metal** — `deploy/systemd/safety-gateway.service` (dedicated user, `StateDirectory`,
  hardening), `deploy/systemd/env.example`, `deploy/linux/install.sh` (idempotent; re-running it is the
  upgrade path; it never deletes or overwrites the DB or the config file). The unit leaves the moderation
  listener off; enable it in the console and save (default address `127.0.0.1:8082`), with no systemd drop-in
  or restart required.
- **Windows service** — native, no nssm: `cmd/safety-gateway/entry_windows.go` detects the SCM via
  `svc.IsWindowsService()` and maps Stop/Shutdown onto the same context `server.Run` already watches, so
  `sc.exe stop` drains in-flight requests exactly like Ctrl+C. Installed by `scripts/install-service.ps1`
  (`sc.exe create` + failure actions + the service's registry `Environment` value); removed by
  `scripts/uninstall-service.ps1`, which preserves the DB unless `-Purge`.

`main.go` holds `serve(ctx)` — the whole program minus process-level concerns — and `main()`. `entry_windows.go`
(`//go:build windows`) and `entry_other.go` (`//go:build !windows`) each define `runMain()`, which is the only
platform-specific piece.

**Version injection** uses `web/package.json`'s `version` for local builds; tagged releases use the `v*` tag without its leading `v`.
`scripts/build-local-test.ps1` reads it, and the Dockerfile derives it the same way when no `--build-arg VERSION`
is passed — so a plain `docker compose up -d --build` reports a real version instead of `dev`. `commit` and
`buildTime` cannot be derived in Docker (`.git` is excluded by `.dockerignore`), so CI and compose pass them as
build args. `.github/workflows/release.yml` runs only on `v*` tags, builds all three targets, creates the GitHub Release, and pushes the multi-arch (`linux/amd64`, `linux/arm64`) image to GHCR.

**Logging**: `internal/logx` writes to stderr by default. `SAFETY_LOG_FILE` additionally writes to that file with
size-based rotation (10 MiB, 3 backups) — the Windows service needs it because the SCM discards stderr. Linux
uses journald and must not set it.

**Single instance only.** `internal/abuse` counts strikes in process memory and `internal/config` serializes on
one SQLite connection, so two processes on the same DB both lose ban state and contend for the file lock. No
replicas, and no rolling upgrade with two instances online.

## Two (or three) listeners, one process

The process runs two independent HTTP servers (`internal/server`), plus an optional third:
- **Proxy (`:8080`, public)** — the filtering reverse proxy that all client LLM traffic hits. Sits behind nginx (`nginx/gateway.conf`). Exposes `/healthz`.
- **Admin (`127.0.0.1:8081`, private)** — the config API under `/api/*` plus the embedded console. The default bind is loopback (`SAFETY_ADMIN_ADDR`); Docker sets it to `:8081` and relies on the host port mapping instead. All `/api/*` routes except `login`/`setup`/`setup-status`/`version` require a bearer token from `POST /api/login`. The console uses history-mode routing, so non-`api/` paths that miss a real file fall back to `index.html` (`spaFileServer` in `internal/admin/handler.go`); unknown `/api/*` paths still 404.
- **Moderation API (optional, off by default)** — configured in the console (Settings → Standalone Moderation API: `moderation_api_enabled`, `moderation_api_addr`, write-only API keys) and hot-reloaded by `internal/server/moderation.go` (`moderationManager` is reconciled synchronously by the `Store.SetOnSettingsChanged` hook installed in `Server.Run`, so the listener state is applied before the settings save returns), so enabling, disabling, rebinding the address or rotating keys takes effect immediately without restart. Serves `POST /v1/safety/review` and `GET/HEAD /healthz` through `proxy.NewModerationHandler`. When API keys are configured, callers must present one via `Authorization: Bearer <key>` or `X-API-Key: <key>`. It does **not** check `upstream_base_url`, does not forward upstream, and does not participate in the proxy path gate, IP rules or abuse bans. `/api/version` exposes the actual bound address as `moderation_addr` and the latest bind error as `moderation_error`.

The gateway does **not** authenticate client apikeys — that remains the upstream's job. It only does content safety filtering.

## Request flow (the core path)

`internal/proxy/proxy.go` `ServeHTTP` → `decide`:
1. If an IP is already abuse-banned or blocked by an IP rule, reject with 429 before any review call (fast path).
2. **Path gate** — when `PathAllowlistEnabled` is on, a path that is neither in `extract`'s endpoint table nor under one of `PathAllowlistPrefixes` is rejected with a 404 and **no upstream hop** (`writeNotFound`). The row is `kind=path` / `decision=block`, so the console can tell a scanner apart from a content block. It never sees `/healthz` (the proxy mux registers that path ahead of `proxyHandler`), and the IP allowlist does **not** exempt it. With `AbuseCountUnknownPath` on, each such rejection also records an abuse strike. Both settings default **off**. The path-gate 404 carries only `X-Safety-Request-Id` and `X-Safety-Contract-Version` (no gateway fingerprint headers).
3. Buffer the body so it can be both inspected and forwarded (`readBody`). Bodies up to `maxInspectBody` (8 MiB) are held in memory; a larger one keeps only a prefix for logging and **streams the unread remainder through untouched** (`requestBody.reader()` re-joins prefix + remainder). `RejectOversizeBody` (default off) switches this to a fail-closed 413 instead.
4. `decide` returns one of four decisions logged to SQLite: **allow / block / skip / error**.
   - Skips non-POST/PUT/PATCH, a disabled gateway, an un-inspectable content type, bodies with no extractable input, and oversize bodies (logged as `skip` / `oversize`) — these forward untouched.
   - **Extraction** (`internal/extract`): `ExtractScopes` pulls text according to `review_scopes` (default `latest_turn`; supports `current_user`, `system`, `user_history`, `tool_results`), and `ExtractImages` collects images (data URIs, URLs, Anthropic/Responses/Gemini/generic shapes) with limits (8 images, 5 MiB each, 20 MiB total, 2048 URL chars, MIME allowlist). `StripInjected` removes `<system-reminder>` blocks; `ExpandBase64` decodes base64 runs before review. `Clamp` is rune-safe truncation to `MaxStateChars`.
   - **Local rules** (`internal/localrules`): when `local_rules_enabled` is on, the engine evaluates rules with `enabled=true` against the raw extracted text of **each rule's own `scopes`** (default `["current_user"]`; same five scope definitions as model review — `latest_turn` / `current_user` / `system` / `user_history` / `tool_results`), independent of global `review_scopes`, channel `scopes` and per-request moderation API `scopes`. Rules support keywords/regex, boundaries, quotes, negation, discussion, exclusions, windows and `min_matches`, and only emit a risk observation (`risk_level=suspicious|risky`); there is no `action` field. A `risky` hit short-circuits the policy layer to `Decision=block` (403, no model call); a `suspicious` hit is recorded and review continues. Local rules never scan images. Old DBs migrate `action='block'` → `risk_level='risky'`, `action='observe'` → `risk_level='suspicious'`, `action='off'` → `enabled=0` + `risk_level='suspicious'`.
   - **LLM review** (`internal/review`): when `llm_review_enabled` is on, `review.Service.Review` selects enabled channels by priority/weight, enforces per-channel and global concurrency, applies cooldowns after failures, and fails over to the next channel. Provider adapters implement `Name`, `Capabilities`, `NormalizeConfig`, `ValidateConfig` and `Review`; `Review` only returns a `ChannelResult{RiskLevel}` observation (`none` / `suspicious` / `risky`), never an action. Image modes: `exclude` (drop images), `mixed` (text + images in one pass), `separate` (text pass and image-only pass); `image_fail_policy` is `inherit` / `allow` / `error`.
   - **Aggregation** (`internal/review/policy.go`): `risky > unavailable/input-too-long > suspicious > clean allow`. Any `risky` observation yields `Decision=block`; `input_too_long` always returns 413 even with `fail_open=true`; `fail_open=false` or `image_fail_policy=error` returns 503 `review_unavailable`; `suspicious` yields `Decision=allow` unless `suspicious_action=block`, which returns 403 `content_suspicious`. Fail-closed takes precedence over local suspicious. On fail-open the verdict keeps the higher of local risk and `unavailable`.
   - **Dedup** (`internal/verdictcache`): text-only requests can reuse a successful verdict within `dedup_window_sec`; the cache key includes the channel configuration hash so config changes invalidate old entries.
   - **Audit** (`internal/audit`): rows are written asynchronously in batches; `detail` JSON stores local hits, channel attempts, image summary and scopes. The audit row stores the submission text only when `RecordSnippet` is on (default **off**); `SAFETY_DEBUG` is gated by the same switch.
5. A genuine content block records an abuse "strike"; enough strikes in the window ban the IP.
6. Safe requests forward via `httputil.ReverseProxy` with `FlushInterval` set so **SSE streaming is preserved**. `ContentLength` is re-set from the client's original framing (`-1` stays chunked). Contract headers (`X-Safety-Request-Id`, `X-Safety-Contract-Version`, `X-Safety-Decision`, `X-Safety-Risk`, `X-Safety-Gateway`, and `X-Safety-Score` when a score exists) are added on the **response** only — never on the request forwarded upstream.

**Critical:** enabling `CheckResponse` switches to `forwardChecked`, which buffers the entire upstream response to audit it — this **breaks streaming**. Off by default.

### Standalone moderation flow (`POST /v1/safety/review`)

`internal/proxy/moderation.go` `ModerationHandler.ServeHTTP` reuses `Handler.evaluateExtracted` and the same `review.Service` / policy layer / local rules / audit / dedup cache as the proxy:

1. `/healthz` returns `ok`; unknown paths 404; non-POST on `/v1/safety/review` returns 405 with `Allow: POST`; invalid/missing API key (when configured) returns 401 `authentication_error` / `invalid_api_key` with `WWW-Authenticate: Bearer`.
2. Request JSON is capped by `inspect_max_body_bytes` (oversize → 413 `request_too_large`) and validated: exactly one of `text` (non-blank) or `body` (JSON object, optional `path` defaulting to `/v1/chat/completions`) is required; `request_id`, `path`, `scopes` and `image_review_mode` are validated/overridable per request.
3. Text mode uses `textScopesResult` (`Clamp` + optional `ExpandBase64` + `StripInjected`; all five scopes filled for local-rule matching, only requested scopes assembled for the model). Raw-body mode uses `extract.ExtractScopesWithOptions` with the caller's `path`/`scopes`/`image_review_mode`.
4. `evaluateExtracted` runs local rules + LLM review + `review.Aggregate`; the result is audited as `kind=moderation`, `path=/v1/safety/review`, with `detail.target_path` and `detail.extract_kind` (no `upstream_ms`).
5. Evaluated outcomes **always return HTTP 200** with `review.ModerationResponse` (`request_id`, optional `client_request_id`, `decision`, `risk_level`, optional `code`, `blocked`, `retryable`, `categories` always an array, optional `score`, optional `message`, `latency_ms`, optional `retry_after`) plus the usual `X-Safety-*` headers. Transport/protocol failures (400/401/404/405/413/503) use the unified `review.WriteError` envelope. A disabled gateway returns allow/none and audits `skip`; `fail_open=true` unavailable returns allow + `risk_level=unavailable`; `fail_open=false` returns error + `review_unavailable`; input overflow returns error + `input_too_long`.

## Package responsibilities

- `internal/config` — SQLite store (`store.go`) + data models (`models.go`). Single-connection (`SetMaxOpenConns(1)`) WAL-mode DB. Settings are JSON-blobbed into a `settings` table and cached in memory; `review_channels`, `local_rules`, `ip_rules` and `logs` are normal tables. `Settings()` returns a cached copy; `UpdateSettings` validates + persists + refreshes the cache. `review_channels.go` and `local_rules.go` hold CRUD, masking, validation and patch logic. `ipstats.go` holds log queries, filters, facets, usage stats, CSV export and pruning. Data directory is 0700 and DB files 0600.
- `internal/extract` — path-based extraction. `extract.go` holds the endpoint table (`endpoints`, first match wins), `Extract`, `Output`, `Clamp`, `StripInjected`, `ExpandBase64`; `scopes.go` implements `ExtractScopes` / `AssembleText` for chat, Anthropic, Responses, Gemini, multipart and generic payloads; `images.go` implements `ExtractImages` and `RedactImageURL`. Unknown paths fall back to `genericText` (collects every string leaf, skipping `data:` URIs) so nothing goes unchecked; non-JSON, non-form bodies yield nothing. `KnownPath` is how `internal/proxy` asks "is this an endpoint we know?".
- `internal/localrules` — local rule engine (`localrules.go`), validation (`validate.go`) and 10 built-in templates (`templates.go`, all `enabled=false`, `risk_level=suspicious`). `NewEngine` caches compiled rules by hash; `Evaluate` returns hits with rule id/name/risk level/category/matched term/context. Supports keyword and regex matching, boundaries, quotes, negation, discussion, exclusions, window and `min_matches`, plus redaction.
- `internal/review` — review core: `types.go` (`RiskLevel`, `Decision`, `Scope`, `ImageRef`, `Verdict`, `ChannelResult`, `ModelResult`), `provider.go` (Provider interface incl. `NormalizeConfig`, capabilities, `ReviewRequest`), `registry.go` (provider registry + `ProviderNames()`), `errors.go` (`ProviderError`, error classification), `contract.go` (unified error envelope, headers, error codes, `ModerationResponse`), `policy.go` (the policy layer: risk aggregation and `suspicious_action` / `fail_open` / `image_fail_policy`), `config_adapter.go` (`NormalizeChannel` / `ChannelConfigFrom`, applies provider defaults and legacy `qwen_actions` risk values), `httpclient.go`, `service.go` (switches, channel selection, failover, concurrency, cooldown, cache; emits risk observations only). Providers: `typesafe` (TypeSafe/JEV `POST {base}/v1/systemone` with `noul`), `openai` (Moderations API, text + images), `aliyun` (AI Safety Guardrail, ACS3 signing, text + images), `qwenguard` (self-hosted Qwen3Guard, text; `qwen_actions` maps Safe/Controversial/Unsafe to `none/suspicious/risky`).
- `internal/verdictcache` — process-local TTL cache for text-only verdicts.
- `internal/proxy` — execution layer: `proxy.go` (filtering reverse proxy: consumes `Decision` → forward/403/503, local rules, channel orchestration, audit, trusted proxies, concurrency budget) and `moderation.go` (optional standalone moderation API handler reusing `evaluateExtracted`; no upstream forwarding).
- `internal/audit` — asynchronous batched audit writer with `Add`, `Flush`, `Dropped`, `Close`.
- `internal/abuse` — in-memory, process-local sliding-window strike counter + temporary IP bans, with entry and per-IP strike caps. Resets on restart (fine for single-instance).
- `internal/logx` — leveled logging (`Debug` gated by `SAFETY_DEBUG`). `file.go` adds `SAFETY_LOG_FILE`: when set, output goes to that file *and* to stderr, rotating at 10 MiB with 3 backups. It uses a hand-rolled tee rather than `io.MultiWriter` because the latter stops at the first error — under the Windows SCM stderr is an invalid handle, and its write error would swallow every line before it reached the file.
- `internal/admin` — config API + embedded UI. In-memory bearer sessions with sliding 12h expiry and absolute 24h TTL, max 64 sessions (`auth.go`); bcrypt admin password hash stored in the `settings` table; setup token (`SAFETY_SETUP_TOKEN`) and login rate limiting. Routes include `/api/review-providers` (registered provider names), `/api/review-channels` (CRUD + test), `/api/local-rules` (CRUD + preview + templates + import/export), `/api/logs` (filters + facets + export-token + CSV export), `/api/settings` patch, `/api/stats/*`. Admin responses carry security headers (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, CSP with inline-script SHA-256 hash). Request bodies are capped at 1 MiB.
- `web` — the admin console frontend: a Vue 3 + Vite + TypeScript + Tailwind project. `web/src` holds the source (router, per-screen modules, components, API wrapper); `web/dist` is the committed build output embedded via `//go:embed` (`embed.go`). `go build` needs no Node — only rebuild `web/dist` (`npm --prefix web run build`) when the source changes. Offline by construction: no CDN, no bundled font files.

## Scoring semantics (easy to get backwards)

TypeSafe/JEV's `noul` score means **higher = safer** when the instruction is phrased "is this safe?". `BlockIfBelow=true` marks `risky` when `score < threshold`. If you rephrase `SafetyInstruction` as "is this harmful?", you must flip `BlockIfBelow` to false (marks `risky` when `score >= threshold`). Other providers normalize their own scores/categories into the unified `RiskLevel` observation only; `Decision` is produced solely by `review.Aggregate`.

`FailOpen` controls behavior when all review channels are unreachable: true forwards anyway (with `unavailable` risk, or the higher local risk), false returns 503. `SuspiciousAction=block` turns a `suspicious` observation into a 403. `ImageFailPolicy` controls image-review failures: `inherit` follows `FailOpen`, `allow` skips image review and allows, `error` returns 503 even with `FailOpen=true`. `input_too_long` always returns 413.

## Configuration model

Settings are runtime-editable from the admin console and persisted in SQLite — they are the source of truth. `load()` decodes the stored blob **on top of `DefaultSettings()`**, so a key missing from the blob (a setting added by a newer build) keeps its default instead of silently reading as the zero value. Environment variables (`SAFETY_UPSTREAM_URL`, `SAFETY_ADMIN_PASSWORD`, `SAFETY_SETUP_TOKEN`) only **bootstrap first-run values and never overwrite existing DB values** (see `bootstrap` in `cmd/safety-gateway/main.go`). Infra vars `SAFETY_DB_PATH` / `SAFETY_PROXY_ADDR` / `SAFETY_ADMIN_ADDR` / `SAFETY_LOG_FILE` / `SAFETY_DEBUG` / `SAFETY_GEOIP_*` / `SAFETY_GATEWAY_LAT` / `SAFETY_GATEWAY_LON` are read every start. Review channels, local rules and the standalone moderation API (enable switch, listen address, API keys — stored in SQLite, write-only in the console, exposed only as masked values) are configured in the console/API and hot-reloaded, not via environment variables.

## Notes

- **绝不删除 `data/` 下的任何文件**（`safety-gateway.db` 及其 `-wal` / `-shm`）。这是本地运行态：
  不受版本控制、`rm` 不进回收站、本机没有卷影副本——删掉就是永久丢失，无法找回。清理任务、打包脚本、
  "清空输出目录" 一类操作一律不得把它作为目标；需要重置配置时必须先取得用户明确同意，并先备份副本。
  注意 `safety-gateway.db-wal` 可能远大于主库（实测主库 40 KB / WAL 3.4 MB），数据主要落在 WAL 里，
  单独留下主库没有意义——三者必须作为一个整体保护。本地 test 启动脚本（`scripts/start-local-test.ps1`）
  默认就把库写在这个仓库根 `data/` 下，`-DbPath` 换了位置也一样受此规则保护。
  （测试包内 `out/<pkg>/data/` 是一次性构建产物，不受此限。）
- Default `BlockMessage` is Chinese; the README is Chinese. Match the existing language in user-facing strings.
- Logging to SQLite is best-effort (errors ignored) — never let logging failures break the request path.
- Design docs: `docs/features/multi-channel-review-and-local-rules.md`, `docs/api/status-codes.md`, `docs/api/integration-guide.md`, `docs/api/moderation-api.md`.

<comet-ambient-resume>
<!-- Managed by Comet. Edits inside this block may be replaced by comet init/update. -->
<!-- Contract: comet.resume_probe.v2 -->

## Comet Ambient Resume

在这个仓库中，开始处理需要改动或调查的任务前，如果可能存在活跃 Comet workflow，把当前用户请求传入只读探针：`comet resume-probe . --stdin --json`。

- 如果用户通过宿主明确调用任意 Comet Skill（例如 `@comet`、`/comet`、`@comet-native` 或 `/comet-hotfix`），显式调用优先于本恢复协议；不要运行 resume probe，直接进入被调用的 Skill。
- 如果用户通过宿主明确调用的是非 Comet 的 Skill 或斜杠命令，任务意图已由该调用明确：不要运行 resume probe，直接执行该 Skill。
- 如果你正在 Comet 流程内（包括正在等待用户回复你在流程中提出的问题），不要运行 resume probe；把这类回复（例如方案/选项选择）当作当前 change 的继续，直接按用户的选择推进。
- 只信任返回的 `workflow`、`skill` 和 `entrySource`；它们只由项目配置或无配置兼容回退决定。不得扫描或切换另一套 workflow。
- 如果 probe 返回 `auto_resume`，简短说明选中的 active change，并进入 `nextCommand` 指向的永久入口。不要把状态命令当作恢复入口直接推进。
- 如果 probe 返回 `ask_user`，只问一个简短问题并等待用户回复。
- 如果当前请求未明确调用 Comet Skill，且 probe 返回 `out_of_scope` 或 `none`，不要进入 Comet workflow。
- `out_of_scope` 或 `none` 只表示不要因为这个新请求进入 Comet workflow；它绝不表示要暂停或退出一个已在进行的 Comet 流程。
- 如果配置或状态无效且没有 `nextCommand`，停止并报告原因；不要猜测另一个 workflow。
- 不能只因为存在 active change 就把无关任务挂到该 change。Native 的未提交改动由 Native 入口检查，不由探针自动归因。
</comet-ambient-resume>
