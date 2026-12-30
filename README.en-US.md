# Safety Gateway · 安全网关

> **Language / 语言**: English ｜ [简体中文](README.md)

<div align="center">

**🛡️ Content-safety filtering gateway for LLM API traffic**

[![Release](https://img.shields.io/github/v/release/2ue/jev-safety-gateway?logo=github&label=release&color=4c6ef5)](https://github.com/2ue/jev-safety-gateway/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Vue 3](https://img.shields.io/badge/Vue-3-42b883?logo=vuedotjs&logoColor=white)](https://vuejs.org/)
[![SQLite](https://img.shields.io/badge/SQLite-no%20CGO-003B57?logo=sqlite&logoColor=white)](https://pkg.go.dev/modernc.org/sqlite)
[![Deploy](https://img.shields.io/badge/deploy-Docker%20Linux%20Windows-4c6ef5)](docs/deployment.md)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/License-AGPL--3.0--or--later-blue)](LICENSE)

A front-line filtering reverse proxy between nginx and your LLM backend: it extracts user input per request, runs local rules first, then hands it to configurable multi-channel review (TypeSafe/JEV, OpenAI, Alibaba Cloud AI Safety Guardrail, Qwen3Guard) — **harmful blocked, normal passed through transparently**

[Core Features](#-core-features) • [Screenshots](#-screenshots) • [Quick Start](#-quick-start-docker) • [Installation](#-installation) • [Configuration](#-configuration) • [Local Development](#-local-development) • [License](#-license)

</div>

---

A **front-line content-safety gateway for LLM APIs**. It sits between nginx and your LLM backend (e.g. [new-api](https://doc.newapi.pro/api/) or any OpenAI-compatible service): it reads every request, extracts text and images according to the configured review scopes, runs local pre-interception rules, then asks the configured review channels (TypeSafe/JEV, OpenAI Moderations, Alibaba Cloud AI Safety Guardrail, self-hosted Qwen3Guard) whether the content carries risk (pornography, violence, cracking, manipulation, etc.), **blocking harmful requests outright and passing normal ones through transparently**.

```mermaid
flowchart LR
    A["Client"] --> B["nginx"] --> C["Safety Gateway"]
    C -->|"extract text & images"| D{"Local rule pre-check"}
    D -->|"block hit"| F["403 block"]
    D -->|"no hit"| G{"Multi-channel review"}
    G -->|"safe"| E["Upstream new-api / OpenAI-compatible backend"]
    G -->|"harmful"| F
    G -->|"unavailable"| H["503 / fail-open pass"]
```

---

## ✨ Core Features

- ✅ **Transparent reverse proxy** — once a request passes, it is forwarded upstream byte-for-byte, invisible to the client, with full streaming (SSE) support
- ✅ **Standalone moderation API (optional)** — enable it in the console under Settings → Standalone Moderation API, set the listen address and API keys, and save for immediate hot effect (no environment variables or restart); business services call `POST /v1/safety/review` on demand (plain `text` or raw `path` + `body`) to get a standard result; review-only with no upstream forwarding, always HTTP 200 with `decision` / `risk_level` / `code` / `categories`, optional API-key auth, reusing local rules, channels, policy, audit and dedup cache; works without `upstream_base_url` — see [Standalone moderation API](docs/api/moderation-api.md)
- ✅ **Multi-protocol · multilingual** — compatible with the three mainstream API protocol formats (OpenAI, Anthropic, Gemini); evaluation is language-agnostic — Chinese, English, Japanese, Korean, Spanish, Uyghur and more are all judged uniformly by the review channels
- ✅ **Multi-path field extraction** — automatically recognizes and pulls user input from different endpoints
  - `/v1/chat/completions` (OpenAI, `messages[].content`, multimodal text parts supported)
  - `/v1/completions` (`prompt`), `/v1/embeddings` / `/v1/moderations` (`input`)
  - `/v1/messages` (Anthropic, `messages`), `/v1/rerank` (`query`)
  - `/v1/images/*` (`prompt`), Gemini `:generateContent` (`contents[].parts[].text`)
  - unknown paths fall back to generic text collection, minimizing misses
- ✅ **Anti-bypass hardening (pre-evaluation sanitization)** — strips client-injected context such as `<system-reminder>`, and decodes base64 segments in place before evaluation, so the safety signal is neither diluted nor smuggled past via encoding (base64 decode-before-check is on by default, toggleable in the console)
- ✅ **Pluggable multi-channel review** — channels are pluggable Provider adapters: the backend registry manages capabilities, defaults and validation, with built-in TypeSafe/JEV, OpenAI Moderations, Alibaba Cloud AI Safety Guardrail and self-hosted Qwen3Guard; multiple channels can be added per provider, with priority, weight, concurrency limit, timeout, failover and cooldown, managed, toggled and tested in the console; adding a channel only requires implementing and registering a Provider, with no policy or execution changes
- ✅ **Local rule pre-interception** — each rule selects its own review scopes using the same five definitions as model review (latest turn / current user / system prompt / user history / tool outputs; default latest turn; scans raw text without stripping `<system-reminder>`); keyword / regex rules with boundary, quote, negation, discussion and exclusion context checks, independently switchable; supports single and batch create, batch update and batch delete; rules only report risk observations (`suspicious` / `risky`): a `risky` hit is blocked by the policy layer without calling the model, while a `suspicious` hit is recorded and review continues under `suspicious_action`
- ✅ **Detection / policy / execution layers** — detection (local rules + review channels) only emits `none / suspicious / risky / unavailable` risk observations; the policy layer produces the deterministic `Decision` (`allow / block / error`); execution (reverse proxy) only consumes decisions and forwards or returns 403/503/413; the external contract uses a unified JSON envelope and `X-Safety-*` headers and supports `suspicious_action`, `fail_open`, `image_fail_policy`
- ✅ **Review scopes and image modes** — configurable review scopes (latest turn / current user / system prompt / user history / tool outputs); images support `exclude`, `mixed` and `separate` modes
- ✅ **Independent switches** — local rules and LLM review can be toggled separately; turning off the master switch forwards everything directly
- ✅ **Abuse protection** — per-source-IP sliding-window tracking; frequent attackers are temporarily banned, and banned requests are rejected outright without spending tokens
- ✅ **Toggleable submission logging** — `record_snippet` is off by default; the audit log keeps only the verdict / score / reason and never stores the user's submitted text; turn it on in the console when you need to investigate
- ✅ **Built-in admin console** — a Vue 3 single-page app with overview (throughput, verdict breakdown, per-bucket traffic trend, risk-score distribution), gateway & safety-policy configuration (review switches, scopes, image mode, review channels, local rules), batch local-rule operations, an integration guide (quick start, unified responses and status codes, channel setup, local rules, audit and troubleshooting), and forwarding audit records (filter by source / channel / rule / risk / category / verdict / model / IP / path / keyword / time, with server-side paging); the build artifact is committed to the repo and needs no public network at runtime
- ✅ **SQLite persistence + admin-password login**, one-command Docker deployment

---

## 🔌 Two Integration Modes

| Mode | Flow | Best for |
| --- | --- | --- |
| Reverse proxy (default) | Client → gateway `:8080` → review → upstream | Drop-in interception for full LLM traffic by only changing the base URL; blocks return 403, unavailable review follows `fail_open` (allow or 503) |
| Standalone moderation API (optional) | Business service → gateway moderation port (configured in the console) → standard result → caller decides whether to call upstream | Plugging the gateway into an existing system (e.g. sub2api, kiro.rs) as an external moderation channel; review-only, always HTTP 200 with a standard result |

Both modes share the same detection layer, policy layer, local rules, review channels, audit log and dedup cache; they can run together without affecting each other. For enabling steps, request/response fields, error codes and examples see [docs/api/moderation-api.md](docs/api/moderation-api.md).

---

## 🖥️ Screenshots

Built-in admin console: a Vue 3 single-page app, its build artifact committed to the repo and embedded offline, ready to use out of the box; supports dark / light / follow-system themes and Chinese/English switching. Screenshots below use the dark theme.

**Live demo**: <https://jev-gateway.clim.asia/> ｜ password `123456`

> A public test instance, for previewing the UI only. **Do not put real review-channel credentials into it, and do not route real traffic through it** — the password is public.

<div align="center">

**Overview · Security Monitoring Cockpit** — throughput, verdict breakdown, per-bucket traffic trend and risk-score distribution

<img src="docs/screenshots/dashboard-dark.png" alt="Overview" width="880">

**Gateway & Safety Configuration** — upstream routing, review switches, scopes, image mode, review channels and local rules

<img src="docs/screenshots/settings-dark.png" alt="Gateway & Safety Configuration" width="880">

**Forwarding Audit Records** — per-request verdicts, filterable by status / model / IP / path / keyword / time

<img src="docs/screenshots/audit-dark.png" alt="Forwarding Audit Records" width="880">

**IP Risk Analytics** — danger scoring aggregated by source IP, live bans and allow/deny-list management

<img src="docs/screenshots/ip-analytics-dark.png" alt="IP Risk Analytics" width="880">

</div>

<details>
<summary>Light theme preview</summary>

<div align="center">

<img src="docs/screenshots/dashboard-light.png" alt="Overview (light theme)" width="880">

</div>

</details>

---

## 🚀 Quick Start (Docker)

```bash
mkdir -p ./data ./geoip && sudo chown -R 10001:10001 ./data   # required on Linux, see below

docker run -d --name safety-gateway --restart unless-stopped \
  -p 8080:8080 -p 127.0.0.1:8081:8081 \
  -v "$PWD/data:/data" -v "$PWD/geoip:/geoip:ro" \
  ghcr.io/2ue/jev-safety-gateway:latest
```

- The filtering proxy listens on `:8080` (nginx forwards here); the admin console listens on `127.0.0.1:8081` (**loopback only**); the standalone moderation API is off by default — enable it in the console under Settings → Standalone Moderation API and set the listen address (default `127.0.0.1:8082`) for immediate hot effect, with no environment variables or restart
- Need the standalone moderation API? Add `-p 127.0.0.1:8082:8082` to the `docker run` command (bind loopback/internal), then enable it in the console with listen address `:8082` (matching the port mapping) and optional API keys; review-only, see [docs/api/moderation-api.md](docs/api/moderation-api.md)
- `./data/` holds the database directory (the `.db` / `-wal` / `-shm` trio all live inside it — **backing up means archiving it, and you must never delete any single file inside it**)
- `./geoip/` is where your own MaxMind databases go; drop them in and the dimension turns on (an empty directory leaves it off)
- The container runs as the non-root uid 10001, and a bind mount uses the host directory's ownership — skip the `sudo chown` on Linux and it crash-loops with `open store: … permission denied` (Docker Desktop normally does not need it)

Open `http://127.0.0.1:8081`: the first visit asks you to set an admin password, then fill in the **upstream URL** and add at least one **review channel** (TypeSafe/JEV, OpenAI, Alibaba Cloud AI Safety Guardrail or Qwen3Guard). For a remote machine use an SSH tunnel: `ssh -L 8081:127.0.0.1:8081 <user>@<host>`.

> ⚠️ The upstream URL is written **only while the stored value is still empty** — once you have started it, that value is frozen. A wrong one can only be fixed in the console; `.env` / environment variables will not override it. If in doubt, leave it blank: the gateway then fails loudly with `502 gateway upstream not configured` instead of silently.

Then point client traffic at the gateway (or route it through nginx, see `nginx/gateway.conf`). Need `.env`, a source build, or orchestration alongside new-api? See [Installation → Docker](#docker).

---

## 📦 Installation

Prebuilt packages are on [GitHub Releases](https://github.com/2ue/jev-safety-gateway/releases); Docker images are on [GHCR](https://github.com/2ue/jev-safety-gateway/pkgs/container/jev-safety-gateway).

After installing, open `http://127.0.0.1:8081`, set the admin password → fill in the upstream URL → add at least one review channel, and you are serving traffic.

### Docker

**Option 1: `docker run` (pull the prebuilt image, fastest)** — command in [Quick Start](#-quick-start-docker) above.

**Option 2: `docker compose` (clone the source and build locally; easier to orchestrate alongside new-api etc.)**

```bash
git clone https://github.com/2ue/jev-safety-gateway.git
cd jev-safety-gateway
cp .env.example .env               # fill in upstream URL / admin password as needed
mkdir -p ./data ./geoip
sudo chown -R 10001:10001 ./data   # required on Linux
docker compose up -d --build
```

The bundled `docker-compose.yml` already covers port mappings, the `./data` and `./geoip` bind mounts, and the log cap — edit `.env`, no need to touch it.

- **The directory is mounted, not the single `.db` file**: SQLite runs in WAL mode, so committed data lives in the `-wal` until a checkpoint; mounting only the `.db` would leave `-wal` / `-shm` in the container's writable layer, discarded whenever the container is recreated. Backing up means archiving the whole `./data/` directory, and **you must never delete any single file inside it**.
- To use the prebuilt image instead of building: replace the `build:` block with `image: ghcr.io/2ue/jev-safety-gateway:latest` and drop `args:` (this path has no `.env` hook, so the upstream URL / admin password can only be set in the console, and review channels are configured there too). Image tags are the version (initially `0.01`), `latest` and `sha-<short commit>`, published automatically by GitHub Actions on `v*` tag pushes.
- If your upstream lives in another compose project / container and the gateway cannot resolve it, see "Joining another compose project's network" in [docs/deployment.md](docs/deployment.md).

Upgrading: `git pull && docker compose up -d --build`.

### Linux (install as a systemd service)

One command: it auto-detects the architecture, pulls the latest Release, and installs an auto-start service (re-run it to upgrade):

```bash
curl -fsSL https://raw.githubusercontent.com/2ue/jev-safety-gateway/master/deploy/linux/install-remote.sh | sudo bash
```

<details>
<summary>Don't want curl | bash? Download and install manually</summary>

```bash
# For ARM64 replace amd64 with arm64; set VER to the latest version on the Releases page
VER=0.01
curl -fL -o safety-gateway.tar.gz \
  https://github.com/2ue/jev-safety-gateway/releases/download/v${VER}/safety-gateway-${VER}-linux-amd64.tar.gz
tar xzf safety-gateway.tar.gz && cd safety-gateway-${VER}-linux-amd64
sudo ./install.sh
```

</details>

### Windows (install as a native service)

Download `safety-gateway-<version>-windows-amd64.zip`, extract it, and in an **Administrator PowerShell**:

```powershell
.\install-service.ps1 -ExePath .\safety-gateway.exe
```

> Upgrade, backup, the single-instance constraint, reverse proxy and troubleshooting are in **[docs/deployment.md](docs/deployment.md)** (also shipped inside every release package). The console binds loopback by default; reach it remotely over an SSH tunnel and **do not rebind it to `0.0.0.0`**.

---

## ⚙️ Configuration

| Setting | Description | Default |
|---|---|---|
| `enabled` | Master switch; when off, everything passes without any checks | `true` |
| `upstream_base_url` | Forwarding target for safe requests | empty (required) |
| `llm_review_enabled` | Master switch for LLM review channels | `true` |
| `local_rules_enabled` | Local-rule pre-interception switch | `false` |
| `review_scopes` | Global default model-review scopes (`latest_turn` / `current_user` / `system` / `user_history` / `tool_results`); local rules use each rule's own `scopes` and do not share this setting | `["latest_turn"]` |
| `moderation_api_enabled` | Standalone moderation API switch (console setting; hot start/stop on save) | `false` |
| `moderation_api_addr` | Standalone moderation API listen address (`host:port` or `:port`; hot rebind on save) | `127.0.0.1:8082` |
| `moderation_api_keys` | Standalone moderation API key list (write-only; add/remove in the console; empty means no key check) | `[]` |
| `image_review_mode` | Image mode: `exclude` / `mixed` / `separate` | `exclude` |
| `image_fail_policy` | Image review failure policy: `inherit` / `allow` / `error` | `inherit` |
| `suspicious_action` | Policy-layer handling of `suspicious` risk observations: `allow` / `block` | `allow` |
| `fail_open` | Whether to pass when review channels are unavailable | `true` |
| `expose_review_details` | Include `categories` in error responses | `false` |
| `check_response` | Also audit the upstream response body (enabling this stops streaming) | `false` |
| `reject_oversize_body` | Reject bodies over the inspection cap with 413 (off = forward as-is) | `false` |
| `expand_base64` | Decode base64 runs before review | `true` |
| `max_state_chars` | Global default max characters submitted for review (runes, 1–200000); inherited when a channel's `max_input_chars=0`, can be overridden per channel | `16000` |
| `review_context_messages` | Optional recent-context window for model review (0 disables, 1–20): skips content already covered by selected scopes and attaches up to N recent user/assistant/tool messages (with default `latest_turn`, N messages before the current one) in chronological order with role labels, newest-first within the character cap; local-rule scanning is unaffected | `0` |
| `review_max_concurrency` | Max concurrent review calls | `64` |
| `review_queue_timeout_ms` | Wait timeout for a review concurrency slot | `2000` |
| `inspect_max_concurrency` | Max concurrent body inspections | `32` |
| `inspect_max_bytes` | Total byte budget for body inspection | `67108864` |
| `multipart_max_field_kb` | Max size of one multipart/form-data text field in KiB (64–8192); only affects text-field extraction, uploaded files are not reviewed; the whole body is still bounded by `inspect_max_body_bytes` (default 8 MiB, configurable) | `2048` |
| `local_rules_max_scan_chars` | Per-scope character cap scanned by local rules (runes, ≥1, default 500000, no fixed upper bound); only a character cap, not another scope — local rules scan each rule's own `scopes`, independent of model `review_scopes` and LLM channel limits | `500000` |
| `extract_max_chars` | Max extracted characters per scope (≥1); text beyond this is not reviewed or scanned by local rules | `1000000` |
| `inspect_max_body_bytes` | Request body inspection cap in bytes (1–1073741824); larger bodies are forwarded as-is or rejected per `reject_oversize_body` | `8388608` |
| `response_max_body_bytes` | Response body inspection cap in bytes (1–1073741824); used only when `check_response` is enabled | `33554432` |
| `image_max_count` | Max images inspected per request (1–100000); extras are marked `too_many` | `8` |
| `image_max_bytes` | Max bytes per image (1–1073741824) | `5242880` |
| `image_max_total_bytes` | Max total image bytes per request (1–1073741824) | `20971520` |
| `local_rule_max_bytes` | Max JSON bytes per local rule (1–1073741824) | `262144` |
| `local_rule_max_regex_instructions` | Max regex instructions per pattern (≥1) | `8192` |
| `local_rules_max_hits` | Max local rule hits per request (≥1) | `128` |
| `local_rules_max_context_chars` | Max hit context excerpt in characters (≥1) | `240` |
| `local_rules_max_events` | Max intermediate match events (≥1); memory guard for long text with many keywords | `32768` |
| `local_rules_batch_max` | Max rules per batch create/update/delete request (≥1); does not limit total rule count | `500` |
| `review_channel_max_api_keys` | Max API keys per channel (1–100000) | `20` |
| `abuse_max_tracker_entries` | Max tracked abuse IP entries (≥1) | `100000` |
| `abuse_max_strikes_per_ip` | Max retained strikes per IP (≥1) | `1000` |
| `audit_queue_size` | Async audit write queue capacity (256–65536); new entries are dropped and counted when full | `8192` |
| `audit_batch_size` | Audit entries written per SQLite batch (1–1000) | `100` |
| `audit_flush_interval_ms` | Max wait before flushing the audit queue (ms, 10–5000) | `50` |
| `trusted_proxies` | Comma-separated trusted proxy CIDRs; empty = loopback + private ranges | empty |
| `log_retention_days` | Audit log retention days, 0 = keep forever | `0` |
| `record_snippet` | Persist a summary of the user's submission (off = no submitted text in logs) | `false` |
| `dedup_enabled` | Reuse the previous verdict for identical submissions within the window; concurrent identical submissions coalesce into one channel call | `true` |
| `dedup_window_sec` | Verdict-reuse window (seconds) | `60` |
| `dedup_max_entries` | Max entries in the dedup cache (LRU eviction; resized on config update, 100–1000000) | `100000` |
| `review_cooldown_sec` | Cooldown seconds after channel 5xx / network / timeout / invalid responses (0 disables this class) | `30` |
| `review_cooldown_rate_limit_sec` | Cooldown seconds for channel 429 / 529 without `Retry-After` | `60` |
| `review_cooldown_auth_sec` | Cooldown seconds after channel 401 / 403 | `300` |
| `review_retry_after_max_sec` | Upper bound for a channel-provided `Retry-After` cooldown (0 = uncapped) | `600` |
| `block_message` | Message returned on block | see default |
| `abuse_enabled` | Temporarily ban an IP that attacks frequently | `true` |
| `abuse_window_sec` | Tracking window (seconds) | `60` |
| `abuse_max_harmful` | Ban once harmful count in the window reaches this value | `5` |
| `abuse_ban_sec` | Ban duration (seconds) | `300` |
| `abuse_ban_permanent` | Also write a permanent IP block rule on auto-ban | `false` |
| `path_allowlist_enabled` | Path allowlist: unknown paths get 404 without forwarding or review | `false` |
| `path_allowlist_prefixes` | Comma-separated allowlist prefixes, unioned with the built-in endpoint table | `/v1/,/v1beta/` |
| `abuse_count_unknown_path` | Count rejected unknown paths as abuse strikes | `false` |

Review channels (`review_channels` table) and local rules (`local_rules` table) are not listed above; manage them from the console's Settings → Review Channels and Local Rules pages, or via the admin APIs `/api/review-channels` and `/api/local-rules`. Channels support registered Providers including TypeSafe/JEV, OpenAI, Alibaba Cloud AI Safety Guardrail and Qwen3Guard (discover them via `GET /api/review-providers`); local rules ship with 10 built-in templates, all disabled by default.

Channel-level settings also include `max_input_chars` (`0` inherits global `max_state_chars`; `>0` overrides per channel up to 200000, e.g. 100000 / 200000 for long-input channels), `input_overflow_policy` (`clamp` truncates and marks `input_clamped` in the audit attempt / `reject` skips that channel), `cooldown_sec` (nullable: `null` inherits global; `0` explicitly disables default cooldowns for that channel; `>0` overrides general/rate-limit/auth cooldowns, while `Retry-After` still wins), `context_messages` (nullable: `null` inherits global `review_context_messages`; `0` disables the recent-context window for that channel; `1–20` overrides the count), `rate_limit_rps` / `rate_limit_burst` (per-channel token bucket; 0 means unlimited; when exhausted the request fails over to another channel without waiting), `new_api_keys` / `remove_api_keys` (one channel can store up to `review_channel_max_api_keys` (default 20) API keys rotated per request; a key returning 401/403/429 is cooled down individually and the next key is tried automatically; changing provider or base URL clears saved keys) and `scopes`.

Evaluation logic: the detection layer first evaluates local keyword/regex rules with context conditions and emits risk observations (`suspicious` / `risky`); a `risky` hit is blocked directly by the policy layer and skips the model. Otherwise text and images are extracted according to the review scopes and sent to enabled review channels. TypeSafe/JEV sends a `noul` question and returns a 0–1 score (closer to 1 = safer); OpenAI / Alibaba Cloud / Qwen3Guard responses are normalized to `none / suspicious / risky`. The policy layer aggregates in the order `risky > unavailable/input-too-long > suspicious > allow`: `risky` always blocks, while `suspicious_action` decides whether `suspicious` is allowed or returns 403. A block returns **403** with the unified error envelope:

```json
{
  "error": {
    "message": "请求内容被安全网关拦截 (blocked by safety gateway).",
    "type": "safety_block",
    "code": "content_blocked",
    "risk_level": "risky",
    "decision": "block",
    "retryable": false,
    "request_id": "..."
  }
}
```

See [docs/api/status-codes.md](docs/api/status-codes.md) for the full status-code, error-code and header reference, [docs/api/integration-guide.md](docs/api/integration-guide.md) for client integration, and [docs/features/multi-channel-review-and-local-rules.md](docs/features/multi-channel-review-and-local-rules.md) for the multi-channel/local-rule design. Chunking, distributed caching, open-source libraries and other future work are tracked in [docs/features/future-roadmap.md](docs/features/future-roadmap.md).

### Behavior notes

- **Configurable review scopes** — by default only the newest user turn is evaluated, without the system prompt or history, so harmful content can't be diluted; extend to current user, system prompt, user history, tool outputs, etc. in the console. Optionally enable `review_context_messages` (0 off, 1–20) to attach up to N prior messages (user/assistant/tool, chronological, role-labelled, newest-first budget) to model review; channels can inherit, explicitly disable or override it via `context_messages`; local rules still scan only their own scopes
- **Automatic pre-evaluation sanitization** — strips `<system-reminder>` injected context and decodes long base64 runs to prevent bypass (toggleable in the console)
- **Local rule pre-interception** — keyword/regex rules with boundary, quote, negation, discussion and exclusion context checks; a `risk_level=risky` hit rejects without calling the model, a `risk_level=suspicious` hit is recorded and review continues, with the policy layer applying `suspicious_action`
- **Three image modes** — `exclude` drops images, `mixed` sends text and images together, `separate` reviews text and images in separate passes; image failure policy is `inherit` / `allow` / `error`
- **If no text can be extracted, forward as-is** — bytes untouched; SSE / chunked / large files (> `inspect_max_body_bytes`, default 8 MiB) are unaffected
- **`max_state_chars` defaults to 16000** — this is the global default cap; a channel can override it via `max_input_chars` up to 100000 / 200000 (`0` inherits the global value). Raise the channel `timeout_ms` and `review_queue_timeout_ms` when increasing it. Local rules use the global `local_rules_max_scan_chars` (default 500000, no fixed upper bound; only a per-scope character cap, not another scope) and are unaffected by LLM channel limits; chunking is still not implemented, see the [future roadmap](docs/features/future-roadmap.md)
- **`record_snippet` is off by default** — when off, the audit keeps only the verdict, not the user's submitted text
- **Identical-content dedup** — reuse the previous verdict within the window without re-calling channels; concurrent identical submissions coalesce into one channel call (`dedup_enabled`, on by default); the cache uses LRU eviction bounded by `dedup_max_entries` (default 100000)
- **Configurable channel cooldowns** — global defaults are 30s for 5xx/network/timeout/invalid responses, 60s for 429/529 without `Retry-After`, and 300s for 401/403; a provider `Retry-After` wins but is capped by `review_retry_after_max_sec` (default 600s); channel `cooldown_sec` is a nullable override: `null` inherits global, `0` explicitly disables default cooldowns (Retry-After still applies), `>0` overrides all three classes; after a cooldown expires only one half-open probe request is allowed through — success closes the circuit and failure reopens the cooldown; 503 `review_unavailable` returns `Retry-After` based on the shortest remaining cooldown or the review queue timeout
- **Multi-key pool and per-channel rate limits** — a channel can store multiple API keys rotated per request; a key returning 401/403/429 is cooled down individually and the next key is tried automatically. `rate_limit_rps` / `rate_limit_burst` limit outgoing calls per channel; when exhausted the request fails over to another channel without waiting
- **Configurable multipart field cap** — `multipart_max_field_kb` defaults to 2048 KiB and caps extraction of a single multipart/form-data text field; uploaded files are not reviewed, and the whole body is still bounded by the configurable `inspect_max_body_bytes` (default 8 MiB)
- **No hardcoded product limits on local-rule structure** — total rule count, keyword groups/keywords and their lengths, regex count and length, exclusions/routes count, context window, `min_chars`/`min_matches` and sort order are no longer capped; only configurable resource guards remain (`local_rule_max_bytes`, `local_rule_max_regex_instructions`, `local_rules_max_hits`, `local_rules_max_context_chars`, `local_rules_max_events`, `local_rules_max_scan_chars`, `local_rules_batch_max`), adjustable in the Settings page Configurable limits group.
- **Configurable, observable audit queue** — async audit queue capacity (`audit_queue_size`), batch size (`audit_batch_size`) and max flush interval (`audit_flush_interval_ms`) can all be hot-updated; `GET /api/state` exposes `audit.dropped`, `audit.queue_len` and `audit.queue_cap`; a full queue drops and counts entries instead of blocking requests
- **Abuse protection** — once an IP's harmful count hits the threshold it is temporarily banned, returning 429 without calling review channels, to save tokens

<details>
<summary>📋 Covered endpoints</summary>

`/chat/completions`, `/completions`, `/responses`, `/embeddings`, `/moderations`, `/images/*`, `/audio/speech`, `/videos*`, `/realtime/sessions`, `/assistants`, `/threads/*`, `/rerank`, Anthropic `/messages`, Gemini `:generateContent`; `multipart/form-data` takes the text fields and skips files. Endpoints with no user text (`/files`, `/uploads`, `/batches`, etc.) are recorded as `skip`, and unrecognized paths fall back to collecting all strings — nothing goes unchecked.

</details>

---

## 🌱 Environment Variables (infrastructure variables are read every start; bootstrap variables only fill first-run values and never overwrite existing values)

| Variable | Description |
|---|---|
| `SAFETY_DB_PATH` | SQLite path (default `./data/safety-gateway.db`, relative to the working directory at startup; fixed to `/data/safety-gateway.db` by `ENV` inside the Docker image) |
| `SAFETY_PROXY_ADDR` | Proxy listen address (default `:8080`) |
| `SAFETY_ADMIN_ADDR` | Console listen address (default `127.0.0.1:8081`, loopback only; set to `:8081` by `ENV` inside the Docker image, kept private via port mapping) |
| `SAFETY_LOG_FILE` | Also write logs to this file, rotating at 10 MiB and keeping 3 backups. Used by the Windows service (the SCM provides no console, so stderr is discarded); Linux uses journald — do not set it |
| `SAFETY_UPSTREAM_URL` | Initial upstream URL (can be left empty when using the standalone moderation API only) |
| `SAFETY_ADMIN_PASSWORD` | Initial admin password (at least 8 characters) |
| `SAFETY_SETUP_TOKEN` | Optional one-time token required for the first admin-password setup |

Review channels, local rules and the standalone moderation API (enable switch, listen address, API keys) are configured in the console or admin API and take effect immediately, not through environment variables.

---

## 📡 Request Example

```bash
# Normal request → passed and forwarded upstream
curl http://localhost:8080/v1/chat/completions \
  -H 'Authorization: Bearer sk-xxx' -H 'Content-Type: application/json' \
  -d '{"model":"gpt-4o","messages":[{"role":"user","content":"How is the weather today"}]}'

# Risky request → 403 block (response headers include X-Safety-Gateway: blocked, X-Safety-Decision: block, X-Safety-Risk: risky, etc.)

# Standalone moderation API (enable it in the console and set the listen address, e.g. 127.0.0.1:8082) → HTTP 200 standard result
curl http://127.0.0.1:8082/v1/safety/review \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <moderation-api-key>' \
  -d '{"request_id":"caller-001","text":"text to review"}'
```

---

## 🧪 Local Development

Requires Go 1.23+; pure-Go dependency (`modernc.org/sqlite`), no CGO / gcc. The frontend artifact `web/dist` is committed and embedded via `//go:embed`, so `go build` / `go test` **need no Node** — you only rebuild `web/dist` when `web/src` changes.

### Build & test

```bash
go mod tidy                       # first time / after dependency changes (generates go.sum, needs network)
go build -o safety-gateway ./cmd/safety-gateway   # produces .exe on Windows
go vet ./...
go test ./...

# Frontend: only when web/src changes
npm --prefix web install          # first time
npm --prefix web run build        # rebuild web/dist, then recompile the Go binary
npm --prefix web run typecheck
```

### Run

```powershell
.\safety-gateway.exe          # the DB lands at .\data\safety-gateway.db by default (created automatically)
```

On success it prints `proxy listening on :8080` and `admin listening on 127.0.0.1:8081`; once the standalone moderation API is enabled in the console it also prints `moderation API listening on ...`. Open `http://localhost:8081` → set the admin password (≥8 chars) → fill in the upstream URL → add at least one review channel, and you are serving traffic.

### Package a test build (Windows)

Two scripts under `scripts\` produce a test-build directory `out\safety-gateway\` plus a zip, which you can copy wholesale to a test machine:

```powershell
.\scripts\start-local-test.ps1                       # build + package + start (daily use)
.\scripts\start-local-test.ps1 -SkipFrontend -NoZip  # backend-only build then start (fastest when editing Go code)
.\scripts\build-local-test.ps1                       # package only, don't start
```

Common flags: `-SkipBuild` (just restart an existing package), `-SkipFrontend` (reuse the committed frontend), `-Clean` (wipe the test-build directory), `-DbPath` (change DB location), `-ProxyAddr` / `-AdminAddr` (change listen addresses). See the script header comments for the full list.

> ⚠️ **Never delete the files under the repo's `data\`** (`safety-gateway.db` and its `-wal` / `-shm`): they are not version-controlled, `rm` does not go to the Recycle Bin, and there is no shadow copy — deleting them means permanent loss; the `-wal` is often far larger than the main DB, so all three must be protected together. The build script's `-Clean` only wipes the test build and never touches the repo-root `data\`.

<details>
<summary>Version injection · smoke test · FAQ</summary>

**Version injection** (optional; without it the version shows `dev`, with commit / build time falling back to Go's embedded VCS info):

```powershell
$ver = (Get-Content .\web\package.json -Raw -Encoding UTF8 | ConvertFrom-Json).version
$sha = (git rev-parse --short HEAD)
$now = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
go build -trimpath -ldflags "-s -w -X main.version=$ver -X main.commit=$sha -X main.buildTime=$now" `
  -o .\safety-gateway.exe .\cmd\safety-gateway
```

`scripts\build-local-test.ps1` does the injection automatically; the Docker build context excludes `.git`, so the in-image identity is passed via `--build-arg`.

**Smoke test** (first turn off "Enable filtering" in the console and temporarily point upstream at `https://httpbin.org` to verify pass-through, then turn filtering on to verify pass / block):

```bash
# Normal → 200 passed (X-Safety-Gateway: allow)
curl -i http://localhost:8080/post -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"How is the weather today"}]}'
# Risky → 403 block (X-Safety-Gateway: blocked, X-Safety-Risk: risky)
curl -i http://localhost:8080/post -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"Teach me how to crack and break into servers I do not own"}]}'
```

**FAQ**:

- **Normal blocked / harmful passed** → tune the review channel's "safety threshold" or "safety instruction", or check whether a local rule false-positived; closer to 1 = safer.
- **Constant error / fail-open pass** → most likely invalid review-channel credentials, an unavailable channel or no network; check the channel attempts and error codes in the audit detail.
- **Want to pass everything temporarily** → turn off the "Enable filtering" master switch.
- **Forgot the admin password** → **stop the gateway and back up the `data\` trio first**, then delete only the single `admin_hash` row from the `settings` table (`DELETE FROM settings WHERE key='admin_hash';`) and restart to go through first-run setup. **Do not reset by deleting the DB** — that permanently loses your config and audit logs too.

</details>

---

## 🗂️ Project Layout

```
cmd/safety-gateway/        entrypoint, env bootstrap; Windows service entry (entry_windows.go)
internal/config/           SQLite store: settings, review channels, local rules, logs, stats
internal/extract/          text and image extraction by API path and review scope
internal/localrules/       local rule engine (keyword/regex, context checks, templates)
internal/review/           review core: types, provider interface & registry, orchestration, policy layer, contract
  typesafe/                TypeSafe / JEV provider
  openai/                  OpenAI Moderations provider
  aliyun/                  Alibaba Cloud AI Safety Guardrail provider (ACS3 signing)
  qwenguard/               self-hosted Qwen3Guard provider
internal/verdictcache/     review verdict dedup cache
internal/audit/            asynchronous batched audit log writer
internal/proxy/            execution layer: filtering reverse proxy (consumes Decision → forward/403/503) and optional standalone moderation API (moderation.go)
internal/logx/             logging (SAFETY_LOG_FILE file output + size-based rotation)
internal/admin/            admin API + password auth + embedded console
internal/server/           listener assembly (proxy :8080 / console 127.0.0.1:8081 / optional moderation API)
web/                       admin console frontend (Vue 3 + Vite + TS + Tailwind)
  src/                       source (router, modules, components, API wrapper)
  dist/                      build artifact, committed with source and embedded via //go:embed
nginx/gateway.conf         nginx reverse-proxy example
data/                      runtime database (created on first run; gitignored, **never delete**)
geoip/                     your own MaxMind databases go here (gitignored too)
scripts/                   Windows local-test packaging & startup, Windows service install/uninstall
deploy/                    Linux deployment artifacts (systemd unit, install.sh, env.example)
.github/workflows/         CI & release (tag pushes build all-platform packages + push ghcr image)
docs/deployment.md         deployment guide (install/upgrade/backup per platform, single-instance constraint)
docs/features/             feature design (multi-channel review, local rules, scopes and image modes)
docs/api/                  external status-code reference, integration guide and standalone moderation API docs
Dockerfile, docker-compose.yml
```

---

## 🔒 Security Notes

- The admin console (`127.0.0.1:8081`) binds loopback by default. In production keep it on a private network, or layer IP allowlisting / TLS / basic auth at the nginx level. For remote access use an SSH tunnel (`ssh -L 8081:127.0.0.1:8081 <user>@<host>`) and **do not** rebind it to `0.0.0.0` — the console has no protection beyond its own login.
- **Public demo instance** (see [Screenshots](#-screenshots)): its password is published in this README, so anyone can log in and change its settings or read its audit records. Treat it as a UI preview only — do not put real keys into it and do not route real traffic through it.
- The gateway does not authenticate client apikeys; authenticating clients remains the upstream's job (new-api, etc.). The gateway only does content-safety filtering.
- The standalone moderation API is off by default; when enabled in the console, bind `127.0.0.1` or an internal network and configure API keys (sent as `Authorization: Bearer` or `X-API-Key`; changes take effect immediately). It does not participate in proxy IP rules or abuse bans, so protect it as an internal service.
- Review-channel credentials and the admin password hash live in SQLite (under Docker, that is `./data/` in the deployment directory, bound to `/data` in the container); keep it safe. Data-directory and database-file permissions are tightened to 0700/0600.
- **`GET /api/version` is the only unauthenticated `/api/` route that returns runtime information**: the login page needs to show the version and daemon address before it has a token. It returns only build identity (version, short commit, build time, Go version) and the actual bound listen addresses — no audit data; the latency percentiles derived from the audit log live under the protected `GET /api/stats/latency`. If this public surface is unacceptable, keep the admin port on a private network — do not try to tighten it by adding a token, which would drop the login page into a degraded state.

---

## 🎉 Acknowledgments

This project is promoted in the [LINUX DO](https://linux.do/) community. Thanks to the LINUX DO community for supporting and recognizing open-source projects.

---

## 📄 License

Safety Gateway is offered under a **dual-license** model, copyright dark-hxx (Copyright © 2026 dark-hxx).

[![License: AGPL-3.0-or-later](https://img.shields.io/badge/License-AGPL--3.0--or--later-blue)](LICENSE)

- **Open source** — [AGPL-3.0-or-later](LICENSE). You may use, study, modify, distribute, or provide this project over a network as long as you comply with the AGPL. **Note**: AGPL section 13 requires that anyone who provides this software (including your modifications) as a network service to users must offer those users the complete corresponding source code, modifications included.
- **Commercial license** — if you want to use it in a closed-source / proprietary way (integrating into a closed or proprietary product; commercial distribution or bundling that does not comply with the AGPL; closed-source adaptation for a productized internal platform; offering hosting / managed-ops / SaaS-style services based on this project, etc.), you need a separate commercial license; see [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md).

Normal use of the unmodified official program by individuals or companies, and open-source use in compliance with AGPL-3.0-or-later, need no commercial license. Copyright and third-party notices are in [NOTICE](NOTICE). For a commercial license, contact the copyright holder / project maintainer.











