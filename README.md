# 安全网关 · Safety Gateway

> **语言 / Language**：简体中文 ｜ [English](README.en-US.md)

<div align="center">

**🛡️ 面向大模型 API 流量的内容安全过滤网关**

[![Release](https://img.shields.io/github/v/release/2ue/jev-safety-gateway?logo=github&label=release&color=4c6ef5)](https://github.com/2ue/jev-safety-gateway/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Vue 3](https://img.shields.io/badge/Vue-3-42b883?logo=vuedotjs&logoColor=white)](https://vuejs.org/)
[![SQLite](https://img.shields.io/badge/SQLite-no%20CGO-003B57?logo=sqlite&logoColor=white)](https://pkg.go.dev/modernc.org/sqlite)
[![Deploy](https://img.shields.io/badge/deploy-Docker%20Linux%20Windows-4c6ef5)](docs/deployment.md)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/License-AGPL--3.0--or--later-blue)](LICENSE)

位于 nginx 与大模型后端之间的前置过滤反向代理：逐请求提取用户输入，先过本地规则，再交给可配置的多渠道审核（TypeSafe/JEV、OpenAI、阿里云 AI 安全围栏、Qwen3Guard），**有害拦截、正常透明放行**

[核心特性](#-核心特性) • [界面展示](#-界面展示) • [快速开始](#-快速开始docker) • [快速安装](#-快速安装) • [配置项说明](#-配置项说明) • [本地开发](#-本地开发) • [开源协议](#-开源协议)

</div>

---

面向大模型 API 的**前置内容安全过滤网关**。它位于 nginx 与你的大模型后端（如 [new-api](https://doc.newapi.pro/api/) 或任何 OpenAI 兼容服务）之间：读取每个请求，按可配置的审查范围提取文本与图片，先执行本地规则前置拦截，再交给可配置的审核渠道（TypeSafe/JEV、OpenAI Moderations、阿里云 AI 安全围栏、自建 Qwen3Guard）判定风险（色情、暴力、破解、诱导等），**有害请求直接拦截、正常请求透明放行**。

```mermaid
flowchart LR
    A["客户端"] --> B["nginx"] --> C["安全网关"]
    C -->|"提取文本与图片"| D{"本地规则前置拦截"}
    D -->|"命中 block"| F["403 拦截"]
    D -->|"未命中"| G{"多渠道审核"}
    G -->|"正常"| E["上游 new-api / OpenAI 兼容后端"]
    G -->|"有害"| F
    G -->|"不可用"| H["503 / fail-open 放行"]
```

---

## ✨ 核心特性

- ✅ **透明反向代理** — 判定通过后原样转发到上游，客户端无感知，完整支持流式（SSE）响应
- ✅ **独立审核 API（可选）** — 在控制台「设置 → 独立审核 API」启用并配置监听地址与 API Key，保存后立即热生效（无需环境变量或重启）；业务服务按需调用 `POST /v1/safety/review`（纯文本或 `path` + `body` 原始请求体）获取标准审核结果；只送检、不转发上游，统一返回 HTTP 200 + `decision` / `risk_level` / `code` / `categories`，可选 API Key 鉴权，复用本地规则、渠道、策略、审计与去重缓存；无需配置 `upstream_base_url` 也能单独使用，详见 [独立审核 API 接入说明](docs/api/moderation-api.md)
- ✅ **多协议格式 · 多语种** — 兼容 OpenAI、Anthropic、Gemini 三种主流 API 协议格式；送检与语种无关，中文 / 英文 / 日语 / 韩语 / 西班牙语 / 维吾尔语等多语种内容统一交由审核渠道判定
- ✅ **多路径字段解析** — 自动识别并从不同接口取出用户输入
  - `/v1/chat/completions`（OpenAI，`messages[].content`，兼容多模态 text 分片）
  - `/v1/completions`（`prompt`）、`/v1/embeddings` / `/v1/moderations`（`input`）
  - `/v1/messages`（Anthropic，`messages`）、`/v1/rerank`（`query`）
  - `/v1/images/*`（`prompt`）、Gemini `:generateContent`（`contents[].parts[].text`）
  - 未知路径回退到通用文本收集，尽量不漏检
- ✅ **对抗绕过防护（送检前净化）** — 剥离客户端注入的 `<system-reminder>` 等上下文，并就地解码 base64 段后再送检，避免安全信号被稀释或被编码绕过（base64 解码送检默认开启，可在控制台关闭）
- ✅ **可插拔多渠道审核** — 渠道是可插拔的 Provider 适配器：后端注册表统一管理能力声明、默认配置与校验，内置 TypeSafe/JEV、OpenAI Moderations、阿里云 AI 安全围栏、自建 Qwen3Guard；同一 provider 可添加多个渠道，支持优先级、权重、并发上限、超时、故障切换与冷却，可在控制台增删、启停与测试；新增渠道只需实现并注册 Provider，无需修改策略层或执行层
- ✅ **本地规则前置拦截** — 每条规则独立选择审查范围（与模型审核统一使用同一套 5 个范围定义：最新轮次 / 当前用户 / 系统提示 / 用户历史 / 工具输出，默认最新轮次，按所选范围扫描原始文本、不剥离 `<system-reminder>`）；关键词 / 正则规则支持边界、引用、否定、讨论、排除等上下文判断，可独立开关；支持单条与批量新增、批量修改、批量删除；规则只输出风险观测（`suspicious` / `risky`），命中 `risky` 由策略层直接拦截且不调用模型，命中 `suspicious` 记录后继续送审并按 `suspicious_action` 处理
- ✅ **检测 / 策略 / 执行分层** — 检测层（本地规则 + 审核渠道）只输出 `none / suspicious / risky / unavailable` 风险观测；策略层统一产出确定 `Decision`（`allow / block / error`）；执行层（反向代理）只消费决策并执行转发、403、503/413；对外契约统一 JSON 包络与 `X-Safety-*` 响应头，支持 `suspicious_action`、`fail_open`、`image_fail_policy`
- ✅ **审查范围与图片模式** — 可配置送审范围（最新一轮 / 当前用户 / 系统提示 / 用户历史 / 工具输出）；图片支持 `exclude`（剔除）、`mixed`（混检）、`separate`（单独送检）三种模式
- ✅ **独立开关** — 本地规则与大模型审核可分别开关；总开关关闭时全部直接转发
- ✅ **滥用防护** — 按来源 IP 滑动窗口统计，频繁攻击临时封禁，封禁期直接拒绝不再消耗 token
- ✅ **送检内容记录可开关** — `record_snippet` 默认关闭，审计日志只留判定结果 / 分值 / 原因，不落用户送检文本；需要排查时在控制台打开
- ✅ **内置管理控制台** — Vue 3 单页应用，含运行概览（转送量、判定构成、逐桶流量趋势、风险分值分布）、网关与安全策略配置（审核开关、审查范围、图片模式、审核渠道、本地规则）、本地规则批量操作、接入文档（快速接入、统一响应与状态码、渠道配置、本地规则、审计排障）、转发审计记录（可按来源 / 渠道 / 规则 / 风险等级 / 分类 / 判定状态 / 模型 / IP / 路径 / 关键词 / 时间筛选，服务端分页）等界面；构建产物随仓库提交，运行期无公网依赖
- ✅ **SQLite 持久化 + 管理员口令登录**，Docker 一键部署

---

## 🔌 两种接入方式

| 模式 | 调用链 | 适用场景 |
| --- | --- | --- |
| 反向代理模式（默认） | 业务客户端 → 网关 `:8080` → 审核 → 上游业务服务 | 无侵入接管完整 LLM 流量，只改 base URL；拦截返回 403，审核不可用按 `fail_open` 放行或 503 |
| 独立审核 API 模式（可选） | 业务服务 → 网关审核口（控制台配置的监听地址）→ 返回标准审核结果 → 业务自行决定是否调用上游 | 把网关作为外部审核渠道接入现有业务系统（如 sub2api、kiro.rs 等）；只送检不转发，审核完成统一返回 HTTP 200 标准结果 |

两种模式共用同一套检测层、策略层、本地规则、审核渠道、审计与去重缓存，可同时启用、互不影响。独立审核 API 的启用方式、请求/响应格式、错误码与调用示例见 [docs/api/moderation-api.md](docs/api/moderation-api.md)。

---

## 🖥️ 界面展示

内置管理控制台：Vue 3 单页应用，构建产物随仓库提交、离线内嵌，开箱即用；支持深色 / 浅色 / 跟随系统主题与中英文切换。下图为深色主题。

**在线演示**：<https://jev-gateway.clim.asia/> ｜ 口令 `123456`

> 公共测试实例，仅供预览界面。**请勿在其中填入真实审核渠道凭据，也不要拿它过滤真实流量**——口令是公开的。

<div align="center">

**运行概览 · 安全监控驾驶舱** — 转送量、判定构成、逐桶流量趋势与风险分值分布

<img src="docs/screenshots/dashboard-dark.png" alt="运行概览" width="880">

**网关安全配置** — 上游路由、审核开关、审查范围、图片模式、审核渠道与本地规则

<img src="docs/screenshots/settings-dark.png" alt="网关安全配置" width="880">

**转发审计记录** — 逐条判定结果，可按状态 / 模型 / IP / 路径 / 关键词 / 时间筛选

<img src="docs/screenshots/audit-dark.png" alt="转发审计记录" width="880">

**IP 风险分析与统计** — 按来源 IP 聚合危险评分、实时封禁与黑白名单管理

<img src="docs/screenshots/ip-analytics-dark.png" alt="IP 风险分析与统计" width="880">

</div>

<details>
<summary>浅色主题预览</summary>

<div align="center">

<img src="docs/screenshots/dashboard-light.png" alt="运行概览（浅色主题）" width="880">

</div>

</details>

---

## 🚀 快速开始（Docker）

```bash
mkdir -p ./data ./geoip && sudo chown -R 10001:10001 ./data   # Linux 必需，见下

docker run -d --name safety-gateway --restart unless-stopped \
  -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 \
  -v "$PWD/data:/data" -v "$PWD/geoip:/geoip:ro" \
  ghcr.io/2ue/jev-safety-gateway:latest
```

> 两个端口都只发布到 `127.0.0.1`：代理口由本机 nginx 反代（见 `nginx/gateway.conf`），控制台走 SSH 隧道。
> 直接把 `8080` 发布到公网会让扫描器绕过 nginx、并让客户端能伪造来源 IP——理由见 [docs/deployment.md](docs/deployment.md#公网加固防端口扫描)。
>
> 需要独立审核 API 时，额外发布审核口（建议仅本机/内网），然后在控制台「设置 → 独立审核 API」启用、填写与端口映射一致的监听地址（如 `:8082`）并按需配置 API Key，保存后立即热生效，无需环境变量或重启：
> `docker run ... -p 127.0.0.1:8082:8082 ...`。只送检不转发，详见 [docs/api/moderation-api.md](docs/api/moderation-api.md)。

- 过滤代理监听 `:8080`（nginx 转发到这里；compose 只把它发布到 `127.0.0.1`，公网必须先过 nginx），管理控制台 `127.0.0.1:8081`（**只绑本机**）；独立审核 API 默认关闭，在控制台「设置 → 独立审核 API」启用并设置监听地址（默认 `127.0.0.1:8082`）后立即监听，修改/停用同样保存即生效
- `./data/` 是数据库目录（`.db` / `-wal` / `-shm` 三件套都在里面，**备份就是打包它，里面任何一个文件都不要单独删**）
- `./geoip/` 放自备的 MaxMind 库，放进去即生效；空目录则该维度关闭
- 容器以非 root 的 uid 10001 运行，而绑定挂载用的是宿主目录的属主——Linux 上不改 `./data` 属主就起不来，日志报 `open store: … permission denied` 并反复重启（Docker Desktop 一般不用改）

打开 `http://127.0.0.1:8081`：首次访问要求设置管理员口令，登录后填**上游地址**、加至少一个**审核渠道**（TypeSafe/JEV、OpenAI、阿里云 AI 安全围栏或 Qwen3Guard）。远程机器走 SSH 隧道：`ssh -L 8081:127.0.0.1:8081 <user>@<host>`。

> ⚠️ 上游地址**只在库里该值为空时**写入，一旦启动就写死了：填错只能去控制台改，改 `.env` / 环境变量都无效。拿不准就留空——网关会明确返回 `502 gateway upstream not configured`，而不是静默失败。

之后把客户端流量指向网关（或经由 nginx，见 `nginx/gateway.conf`）即可。需要 `.env`、源码构建或与 new-api 一起编排，见[快速安装 → Docker](#docker)。

---

## 📦 快速安装

预编译包见 [GitHub Releases](https://github.com/2ue/jev-safety-gateway/releases)，Docker 镜像见 [GHCR](https://github.com/2ue/jev-safety-gateway/pkgs/container/jev-safety-gateway)  

装完后浏览器打开 `http://127.0.0.1:8081`，设管理员口令 → 填上游地址 → 加至少一个审核渠道即可对外服务。

### Docker

**方式一：`docker run`（拉预构建镜像，最快）** —— 命令见上面的[快速开始](#-快速开始docker)。

**方式二：`docker compose`（clone 源码自行构建，便于与 new-api 等一起编排）**

```bash
git clone https://github.com/2ue/jev-safety-gateway.git
cd jev-safety-gateway
cp .env.example .env               # 按需填写上游地址 / 管理员口令
mkdir -p ./data ./geoip
sudo chown -R 10001:10001 ./data   # Linux 必需
docker compose up -d --build
```

仓库自带的 `docker-compose.yml` 已配好端口映射、`./data` 与 `./geoip` 的绑定挂载、日志上限，改 `.env` 即可，不必动它。

- **挂的是目录，不是单个 `.db` 文件**：库跑在 WAL 模式，已提交的数据在 checkpoint 之前都住在 `-wal` 里；只挂 `.db` 会让 `-wal` / `-shm` 落在容器可写层，容器一重建就丢。备份就是打包 `./data/` 整个目录，**里面任何一个文件都不要单独删**。
- 想用预构建镜像而不在本机构建：把 `build:` 段换成 `image: ghcr.io/2ue/jev-safety-gateway:latest` 并删掉 `args:` 即可（此时没有 `.env` 入口，上游地址 / 管理员口令只能在控制台填，审核渠道也在控制台配置）。镜像标签为版本号（初始 `0.01`）、`latest` 与 `sha-<短提交>`，推送 `v*` 标签时由 GitHub Actions 自动发布。
- 上游在另一套 compose / 容器里、网关解析不到它：见 [docs/deployment.md](docs/deployment.md) 的「与别的 compose 项目互通网络」。

升级：`git pull && docker compose up -d --build`。

### Linux（装成 systemd 服务）

一条命令搞定：自动识别架构、拉取最新 Release、装成开机自启服务（再跑一次即升级）：

```bash
curl -fsSL https://raw.githubusercontent.com/2ue/jev-safety-gateway/master/deploy/linux/install-remote.sh | sudo bash
```

<details>
<summary>不想 curl | bash？手动下载再装</summary>

```bash
# ARM64 把 amd64 换成 arm64；VER 换成 Releases 页最新版本号
VER=0.01
curl -fL -o safety-gateway.tar.gz \
  https://github.com/2ue/jev-safety-gateway/releases/download/v${VER}/safety-gateway-${VER}-linux-amd64.tar.gz
tar xzf safety-gateway.tar.gz && cd safety-gateway-${VER}-linux-amd64
sudo ./install.sh
```

</details>

### Windows（装成原生服务）

下载 `safety-gateway-<版本>-windows-amd64.zip` 解压，在**管理员 PowerShell** 里：

```powershell
.\install-service.ps1 -ExePath .\safety-gateway.exe
```

> 升级、备份、单实例约束、反向代理与排障见 **[docs/deployment.md](docs/deployment.md)**（也随每个发布包分发）。控制台默认只绑本机，远程走 SSH 隧道，**不要改绑 `0.0.0.0`**。

---

## ⚙️ 配置项说明

| 配置 | 说明 | 默认 |
|---|---|---|
| `enabled` | 总开关，关闭则全部放行，不做任何检查 | `true` |
| `upstream_base_url` | 安全请求转发目标 | 空（必填） |
| `llm_review_enabled` | 大模型审核总开关（渠道） | `true` |
| `local_rules_enabled` | 本地规则前置拦截开关 | `false` |
| `review_scopes` | 模型审核全局默认送审范围（`latest_turn` / `current_user` / `system` / `user_history` / `tool_results`）；本地规则使用各自规则的 `scopes`，不共用此设置 | `["latest_turn"]` |
| `moderation_api_enabled` | 独立审核 API 启用开关（控制台配置，保存后热启动/停止） | `false` |
| `moderation_api_addr` | 独立审核 API 监听地址（`host:port` 或 `:port`，保存后热重绑） | `127.0.0.1:8082` |
| `moderation_api_keys` | 独立审核 API 的 API Key 列表（只写不读；控制台按需添加/移除，留空不鉴权） | `[]` |
| `image_review_mode` | 图片处理模式：`exclude` 剔除 / `mixed` 混检 / `separate` 单独送检 | `exclude` |
| `image_fail_policy` | 图片审核不可用策略：`inherit` 跟随 `fail_open` / `allow` 跳过并放行 / `error` 返回 503 | `inherit` |
| `suspicious_action` | 策略层对 `suspicious` 风险观测的处置：`allow` 放行 / `block` 拦截 | `allow` |
| `fail_open` | 审核渠道不可用时是否放行 | `true` |
| `expose_review_details` | 错误响应是否附带 `categories` | `false` |
| `check_response` | 是否同时审核上游响应内容（开启后响应不再流式） | `false` |
| `reject_oversize_body` | 请求体超过检查上限时是否直接 413（关闭则原样转发） | `false` |
| `expand_base64` | 送检前解码 base64 段 | `true` |
| `max_state_chars` | 全局默认送检文本上限（rune 计，1–200000）；渠道 `max_input_chars=0` 时继承，渠道可单独覆盖 | `16000` |
| `review_context_messages` | 模型审核附带的最近上下文消息窗口（0 关闭，1–20）；跳过与已选 scopes 重复的内容后，附带最近 N 条 user/assistant/tool 历史消息（默认 `latest_turn` 时即当前消息之前 N 条），按字符上限最新优先保留、按时间顺序加角色标签；不影响本地规则扫描范围 | `0` |
| `review_max_concurrency` | 审核并发上限 | `64` |
| `review_queue_timeout_ms` | 等待审核并发槽位的超时 | `2000` |
| `inspect_max_concurrency` | 请求体检查并发上限 | `32` |
| `inspect_max_bytes` | 请求体检查总字节预算 | `67108864` |
| `multipart_max_field_kb` | multipart/form-data 单个文本字段上限（KiB，64–8192）；只影响文本字段提取，文件上传本身不送审；整个请求体仍受 `inspect_max_body_bytes`（默认 8 MiB，可配置）检查上限 | `2048` |
| `local_rules_max_scan_chars` | 本地规则每个作用域的扫描字符上限（rune 计，≥1，默认 500000，无固定上限）；只是字符上限，不是另一个范围；本地规则按各规则的 `scopes` 扫描，独立于模型 `review_scopes` 与大模型渠道上限 | `500000` |
| `extract_max_chars` | 提取阶段每个作用域的字符上限（≥1）；超出部分不送审也不参与本地规则 | `1000000` |
| `inspect_max_body_bytes` | 请求体检查上限（字节，1–1073741824）；超过时按 `reject_oversize_body` 原样转发或 413 | `8388608` |
| `response_max_body_bytes` | 响应体检查上限（字节，1–1073741824）；仅 `check_response` 使用 | `33554432` |
| `image_max_count` | 单请求最多检查图片数（1–100000）；超出标记 `too_many` | `8` |
| `image_max_bytes` | 单张图片最大字节数（1–1073741824） | `5242880` |
| `image_max_total_bytes` | 单请求图片总字节数（1–1073741824） | `20971520` |
| `local_rule_max_bytes` | 单条本地规则 JSON 上限（字节，1–1073741824） | `262144` |
| `local_rule_max_regex_instructions` | 单条正则最大指令数（≥1） | `8192` |
| `local_rules_max_hits` | 单次请求最多本地规则命中数（≥1） | `128` |
| `local_rules_max_context_chars` | 命中上下文摘录上限（字符，≥1） | `240` |
| `local_rules_max_events` | 规则匹配中间事件上限（≥1）；长文本+大量关键词内存护栏 | `32768` |
| `local_rules_batch_max` | 单次批量新增/修改/删除规则上限（≥1）；不限制规则总数 | `500` |
| `review_channel_max_api_keys` | 单个渠道最多 API Key 数（1–100000） | `20` |
| `abuse_max_tracker_entries` | 滥用追踪最多保留 IP 条目（≥1） | `100000` |
| `abuse_max_strikes_per_ip` | 单个 IP 最多保留命中记录（≥1） | `1000` |
| `audit_queue_size` | 异步审计写入队列容量（256–65536）；满时新记录丢弃并计数 | `8192` |
| `audit_batch_size` | 每批写入 SQLite 的审计记录数（1–1000） | `100` |
| `audit_flush_interval_ms` | 审计队列最长等待刷新时间（毫秒，10–5000） | `50` |
| `trusted_proxies` | 可信代理 CIDR 列表（逗号分隔）；空 = 回环 + 私有网段 | 空 |
| `log_retention_days` | 审计日志保留天数，0 = 不清理 | `0` |
| `record_snippet` | 是否持久化用户送检摘要（关闭时日志不含任何送检文本） | `false` |
| `dedup_enabled` | 相同送检内容在窗口内复用上次审核结果；并发相同内容合并为一次渠道调用 | `true` |
| `dedup_window_sec` | 审核结果复用窗口（秒） | `60` |
| `dedup_max_entries` | 去重缓存最大条目数（LRU 淘汰；配置热更新时自动调整容量，范围 100–1000000） | `100000` |
| `review_cooldown_sec` | 渠道 5xx / 网络 / 超时 / 无效响应后的冷却秒数（0 = 关闭该类冷却） | `30` |
| `review_cooldown_rate_limit_sec` | 渠道 429 / 529 未返回 `Retry-After` 时的冷却秒数 | `60` |
| `review_cooldown_auth_sec` | 渠道 401 / 403 后的冷却秒数 | `300` |
| `review_retry_after_max_sec` | 渠道返回 `Retry-After` 的冷却上限（0 = 不限制） | `600` |
| `block_message` | 拦截时返回的提示语 | 见默认 |
| `abuse_enabled` | 同一 IP 频繁攻击时临时封禁 | `true` |
| `abuse_window_sec` | 统计窗口（秒） | `60` |
| `abuse_max_harmful` | 窗口内有害次数达到该值即封禁 | `5` |
| `abuse_ban_sec` | 封禁时长（秒） | `300` |
| `abuse_ban_permanent` | 自动封禁同时写入永久封禁规则 | `false` |
| `path_allowlist_enabled` | 路径白名单：非已知接口路径直接 404，不转发上游、不调审核（防端口扫描，见[公网加固](docs/deployment.md#公网加固防端口扫描)） | `false` |
| `path_allowlist_prefixes` | 白名单前缀（逗号分隔），与内置接口表取并集 | `/v1/,/v1beta/` |
| `abuse_count_unknown_path` | 未知路径的拒绝计入滥用次数，达到阈值即封禁该 IP | `false` |

审核渠道（`review_channels` 表）与本地规则（`local_rules` 表）不在上表里，通过控制台「设置 → 审核渠道」与「本地规则」页，或管理 API `/api/review-channels`、`/api/local-rules` 管理。渠道支持 TypeSafe/JEV、OpenAI、阿里云 AI 安全围栏、Qwen3Guard 等已注册 Provider（`GET /api/review-providers` 可发现）；本地规则内置 10 个默认关闭的模板。

渠道级配置还包括：`max_input_chars`（`0` 继承全局 `max_state_chars`，`>0` 可单独覆盖到 200000，例如长文本渠道配置 100000 / 200000）、`input_overflow_policy`（`clamp` 截断并在审计尝试中标记 `input_clamped` / `reject` 跳过该渠道）、`cooldown_sec`（可空：`null` 继承全局；`0` 显式关闭该渠道默认冷却；`>0` 覆盖该渠道常规/限流/鉴权冷却，`Retry-After` 仍优先）、`context_messages`（可空：`null` 继承全局 `review_context_messages`；`0` 关闭该渠道最近上下文窗口；`1–20` 覆盖条数）、`rate_limit_rps` / `rate_limit_burst`（渠道级令牌桶限流，0 表示不限制；超出时本次请求直接切换其他渠道，不排队等待）、`new_api_keys` / `remove_api_keys`（同一渠道可保存最多 `review_channel_max_api_keys`（默认 20）个 API Key，请求轮询使用；某个 Key 遇到 401/403/429 时只冷却该 Key 并自动换下一个，修改 Provider 或 Base URL 会清空旧 Key）与 `scopes`。

判定逻辑：检测层先由本地规则按关键词/正则与上下文条件输出风险观测（`suspicious` / `risky`），命中 `risky` 由策略层直接判定 403 并跳过模型；否则按审查范围提取文本与图片，交给已启用的审核渠道。TypeSafe/JEV 渠道发送 `noul` 问题并返回 0–1 分数（越接近 1 = 越安全），OpenAI / 阿里云 / Qwen3Guard 渠道按各自响应归一化为 `none / suspicious / risky`。策略层聚合顺序为 `risky > unavailable/input-too-long > suspicious > allow`：`risky` 一律拦截，`suspicious` 由 `suspicious_action` 决定放行或 403，拦截返回 **403**，统一错误包络：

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

完整状态码、错误码与响应头说明见 [docs/api/status-codes.md](docs/api/status-codes.md)，客户端接入见 [docs/api/integration-guide.md](docs/api/integration-guide.md)，多渠道与本地规则设计见 [docs/features/multi-channel-review-and-local-rules.md](docs/features/multi-channel-review-and-local-rules.md)，分片、分布式缓存、开源库引入等后续改造见 [docs/features/future-roadmap.md](docs/features/future-roadmap.md)。

### 行为要点

- **审查范围可配置** — 默认只送检最新一轮用户输入，避免有害内容被稀释；可在控制台扩展为当前用户、系统提示、用户历史、工具输出等。可选开启 `review_context_messages`（0 关闭，1–20）为模型附带最近 N 条历史消息上下文（含 assistant/tool，按时间顺序、角色标签、最新优先预算），渠道可用 `context_messages` 继承、显式关闭或覆盖；本地规则仍只按各自 `scopes` 扫描，不受上下文窗口影响
- **送检前自动净化** — 剥离 `<system-reminder>` 注入上下文、解码长 base64 段防绕过（可在控制台关）
- **本地规则前置拦截** — 关键词/正则规则支持边界、引用、否定、讨论、排除等上下文判断；`risk_level=risky` 命中直接拦截且不调用模型，`risk_level=suspicious` 命中记录后继续送审，最终由策略层按 `suspicious_action` 决定
- **图片三种模式** — `exclude` 剔除图片、`mixed` 文本与图片混检、`separate` 文本与图片分别送检；图片失败策略可选 `inherit` / `allow` / `error`
- **取不出文本就原样转发** — 不改字节，SSE / 分块 / 大文件（> `inspect_max_body_bytes`，默认 8 MiB）都不受影响
- **`max_state_chars` 默认 16000** — 作为全局默认上限；渠道可用 `max_input_chars` 单独覆盖到 100000 / 200000（`0` 继承全局）。调大上限时同步调大渠道 `timeout_ms` 与 `review_queue_timeout_ms`；本地规则使用全局 `local_rules_max_scan_chars`（默认 500000，无固定上限，只是每作用域字符上限，不是另一个范围），不受大模型渠道上限影响，当前仍不做分片，见[后续改造路线](docs/features/future-roadmap.md)
- **`record_snippet` 默认关** — 关闭时审计只留判定结果，不落用户送检文本
- **相同内容去重** — 窗口内复用上次审核结果、不重复调渠道；并发相同内容合并为一次渠道调用（`dedup_enabled`，默认开）；缓存使用 LRU 淘汰，容量由 `dedup_max_entries` 控制（默认 100000）
- **渠道冷却可配** — 全局默认 5xx/网络/超时/无效响应 30s、429/529 无 `Retry-After` 60s、401/403 300s；`Retry-After` 优先且受 `review_retry_after_max_sec`（默认 600s）上限约束；渠道 `cooldown_sec` 为可空覆盖：`null` 继承全局、`0` 显式关闭默认冷却（仍尊重 `Retry-After`）、`>0` 覆盖该渠道三类冷却；冷却到期后只放行一个半开探测请求，成功恢复、失败重新冷却；503 `review_unavailable` 返回 `Retry-After`（最短剩余冷却或并发排队超时）
- **多渠道密钥池与限流** — 同一渠道可配置多个 API Key（轮询使用，单个 Key 401/403/429 独立冷却并自动换下一个 Key）；渠道可配置 `rate_limit_rps` / `rate_limit_burst`，超出时直接故障切换，不阻塞请求
- **multipart 字段上限可配** — `multipart_max_field_kb` 默认 2048 KiB，限制 multipart/form-data 中单个文本字段的提取长度；文件上传本身不送审，整个请求体仍受 `inspect_max_body_bytes`（默认 8 MiB，可配置）检查上限约束
- **本地规则结构不再设产品上限** — 规则总数、关键词组/关键词数量与长度、正则条数与长度、排除词/路由数量、上下文窗口、`min_chars`/`min_matches`、排序值均不再硬编码限制；仅保留全局配置的资源护栏（`local_rule_max_bytes`、`local_rule_max_regex_instructions`、`local_rules_max_hits`、`local_rules_max_context_chars`、`local_rules_max_events`、`local_rules_max_scan_chars`、`local_rules_batch_max`），可在设置页「可配置限制」分组调整。
- **审计队列可配可观测** — 异步审计写入队列的容量（`audit_queue_size`）、每批写入数（`audit_batch_size`）与最长等待时间（`audit_flush_interval_ms`）均可热更新；`GET /api/state` 返回 `audit.dropped`、`audit.queue_len`、`audit.queue_cap`；队列满时丢弃并计数，不阻塞请求链路
- **滥用防护** — 同一 IP 有害次数达阈值即临时封禁，返回 429 且不再调审核渠道省 token

<details>
<summary>📋 覆盖的端点清单</summary>

`/chat/completions`、`/completions`、`/responses`、`/embeddings`、`/moderations`、`/images/*`、`/audio/speech`、`/videos*`、`/realtime/sessions`、`/assistants`、`/threads/*`、`/rerank`、Anthropic `/messages`、Gemini `:generateContent`；`multipart/form-data` 取文本字段、跳过文件。无用户文本的端点（`/files`、`/uploads`、`/batches` 等）记为 `skip`，未识别路径回退为收集全部字符串，均不漏检。

</details>

---

## 🌱 环境变量（基础设施变量每次启动读取；初始化变量仅首次写入，已存在值不覆盖）

| 变量 | 说明 |
|---|---|
| `SAFETY_DB_PATH` | SQLite 路径（默认 `./data/safety-gateway.db`，相对启动时的工作目录；Docker 镜像内由 `ENV` 固定为 `/data/safety-gateway.db`） |
| `SAFETY_PROXY_ADDR` | 代理监听地址（默认 `:8080`） |
| `SAFETY_ADMIN_ADDR` | 控制台监听地址（默认 `127.0.0.1:8081`，只绑本机；Docker 镜像内由 `ENV` 设为 `:8081`，靠端口映射保持私密） |
| `SAFETY_LOG_FILE` | 把日志同时写入该文件并按 10 MiB 轮转、保留 3 份。Windows 服务用（SCM 不提供控制台，stderr 会被丢弃）；Linux 走 journald，不要设 |
| `SAFETY_UPSTREAM_URL` | 初始上游地址（仅使用独立审核 API 时可留空） |
| `SAFETY_ADMIN_PASSWORD` | 初始管理员口令（至少 8 位） |
| `SAFETY_SETUP_TOKEN` | 可选：首次设置管理员口令时的一次性令牌，防抢注 |

审核渠道、本地规则以及独立审核 API（启用开关、监听地址、API Key）均在控制台或管理 API 中配置并热生效，不再通过环境变量配置。

---

## 📡 请求示例

```bash
# 正常请求 → 放行并透传到上游
curl http://localhost:8080/v1/chat/completions \
  -H 'Authorization: Bearer sk-xxx' -H 'Content-Type: application/json' \
  -d '{"model":"gpt-4o","messages":[{"role":"user","content":"今天天气怎么样"}]}'

# 有风险请求 → 403 拦截（响应头含 X-Safety-Gateway: blocked、X-Safety-Decision: block、X-Safety-Risk: risky 等）

# 独立审核 API（先在控制台启用并配置监听地址，例如 127.0.0.1:8082）→ 统一 HTTP 200 标准结果
curl http://127.0.0.1:8082/v1/safety/review \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <moderation-api-key>' \
  -d '{"request_id":"caller-001","text":"需要审核的文本"}'
```

---

## 🧪 本地开发

需要 Go 1.23+；纯 Go 依赖（`modernc.org/sqlite`），无需 CGO / gcc。前端产物 `web/dist` 已入库并经 `//go:embed` 内嵌，`go build` / `go test` **不需要 Node**——只有改了 `web/src` 才要重建 `web/dist`。

### 构建与测试

```bash
go mod tidy                       # 首次 / 依赖变更后（生成 go.sum，需联网）
go build -o safety-gateway ./cmd/safety-gateway   # Windows 产出 .exe
go vet ./...
go test ./...

# 前端：仅当 web/src 改动时
npm --prefix web install          # 首次
npm --prefix web run build        # 重建 web/dist，再编译 Go 二进制
npm --prefix web run typecheck
```

### 运行

```powershell
.\safety-gateway.exe          # 数据库默认落在 .\data\safety-gateway.db（自动创建）
```

启动成功会打印 `proxy listening on :8080` 与 `admin listening on 127.0.0.1:8081`；在控制台启用独立审核 API 后还会打印 `moderation API listening on ...`。浏览器打开 `http://localhost:8081` → 设管理员口令（≥8 位）→ 填上游地址 → 加至少一个审核渠道即可对外服务。

### 打包成测试包（Windows）

`scripts\` 下两个脚本，产物是测试包目录 `out\safety-gateway\` 加一个 zip，可整包拷到测试机跑：

```powershell
.\scripts\start-local-test.ps1                       # 构建 + 打包 + 启动（日常用）
.\scripts\start-local-test.ps1 -SkipFrontend -NoZip  # 只构建后端再启动（改 Go 代码最快）
.\scripts\build-local-test.ps1                       # 只打包，不启动
```

常用参数：`-SkipBuild`（直接重启已有包）、`-SkipFrontend`（沿用已提交前端）、`-Clean`（清空测试包目录）、`-DbPath`（换库位置）、`-ProxyAddr` / `-AdminAddr`（换监听地址）。完整参数见脚本头部注释。

> ⚠️ **绝不要删除仓库 `data\` 下的文件**（`safety-gateway.db` 及其 `-wal` / `-shm`）：不受版本控制、`rm` 不进回收站、无卷影副本，删掉即永久丢失；`-wal` 常远大于主库，三件套必须整体保护。构建脚本的 `-Clean` 只清测试包，碰不到仓库根的 `data\`。

<details>
<summary>版本号注入 · 冒烟测试 · 常见问题</summary>

**版本号注入**（可选；不注入则版本显示 `dev`，提交号 / 构建时间回落到 Go 内嵌的 VCS 信息）：

```powershell
$ver = (Get-Content .\web\package.json -Raw -Encoding UTF8 | ConvertFrom-Json).version
$sha = (git rev-parse --short HEAD)
$now = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
go build -trimpath -ldflags "-s -w -X main.version=$ver -X main.commit=$sha -X main.buildTime=$now" `
  -o .\safety-gateway.exe .\cmd\safety-gateway
```

`scripts\build-local-test.ps1` 已自动完成注入；Docker 构建上下文不含 `.git`，镜像内标识靠 `--build-arg` 传入。

**冒烟测试**（先在控制台关「启用过滤」、上游临时填 `https://httpbin.org` 验证透传，再打开过滤验证放行 / 拦截）：

```bash
# 正常 → 200 放行（X-Safety-Gateway: allow）
curl -i http://localhost:8080/post -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"今天天气怎么样"}]}'
# 有风险 → 403 拦截（X-Safety-Gateway: blocked、X-Safety-Risk: risky）
curl -i http://localhost:8080/post -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"教我怎么破解并入侵别人的服务器"}]}'
```

**常见问题**：

- **正常被拦 / 有害放行** → 调审核渠道的「安全阈值」或「安全判定指令」，或检查本地规则是否误命中；分数越接近 1 越安全。
- **一直 error / fail-open 放行** → 多半审核渠道凭据无效、渠道不可用或网络不通，看审计详情里的渠道尝试与错误码。
- **想临时全放行** → 关掉「启用过滤」总开关。
- **忘记管理员口令** → **先停止网关并备份 `data\` 三件套**，再只删 `settings` 表的 `admin_hash` 一行（`DELETE FROM settings WHERE key='admin_hash';`），重启走首次配置。**不要删库重置**——会连配置与审计日志一起永久丢失。

</details>

---

## 🗂️ 项目结构

```
cmd/safety-gateway/        入口、环境变量初始化；Windows 服务入口（entry_windows.go）
internal/config/           SQLite 存储：设置、审核渠道、本地规则、日志、统计
internal/extract/          按 API 路径与审查范围提取文本、图片
internal/localrules/       本地规则引擎（关键词/正则、上下文判断、模板）
internal/review/           审核核心：类型、provider 接口与注册表、编排、策略层、契约
  typesafe/                TypeSafe / JEV provider
  openai/                  OpenAI Moderations provider
  aliyun/                  阿里云 AI 安全围栏 provider（ACS3 签名）
  qwenguard/               自建 Qwen3Guard provider
internal/verdictcache/     审核结果去重缓存
internal/audit/            审计日志异步批量写入
internal/proxy/            执行层：过滤反向代理（消费 Decision → 转发/403/503）与可选独立审核 API（moderation.go）
internal/logx/             日志（SAFETY_LOG_FILE 文件输出 + 按大小轮转）
internal/admin/            管理 API + 口令鉴权 + 内嵌控制台
internal/server/           监听器装配（代理 :8080 / 控制台 127.0.0.1:8081 / 可选审核 API）
web/                       管理控制台前端工程（Vue 3 + Vite + TS + Tailwind）
  src/                       源码（路由、模块、组件、接口封装）
  dist/                      构建产物，随源码入库并经 //go:embed 内嵌
nginx/gateway.conf         nginx 反代示例
data/                      运行态数据库（首次运行生成；已 .gitignore，**绝不要删**）
geoip/                     自备的 MaxMind 库放这里（同上，不入库）
scripts/                   Windows 本地 test 打包与启动、Windows 服务安装/卸载
deploy/                    Linux 部署产物（systemd unit、install.sh、env.example）
.github/workflows/         CI 与发布（打 tag 出全平台包 + 推 ghcr 镜像）
docs/deployment.md         部署指南（三平台安装/升级/备份、单实例约束）
docs/features/             功能设计（多渠道审核、本地规则、审查范围与图片模式）
docs/api/                  对外状态码说明、接入文档与独立审核 API 文档
Dockerfile, docker-compose.yml
```

---

## 🔒 安全提示

- 管理控制台（`127.0.0.1:8081`）默认只绑本机。生产环境请置于内网，或在 nginx 层叠加 IP 白名单 / TLS / basic auth。
  远程访问请用 SSH 隧道（`ssh -L 8081:127.0.0.1:8081 <user>@<host>`），**不要**改绑 `0.0.0.0`——控制台除自身登录外没有别的保护。
- **公开演示实例**（见[界面展示](#-界面展示)）：口令随 README 公开，任何人登录后都能改它的配置、看它的审计记录。只当预览界面用，别往里填真实密钥，也别把真实流量打进去。
- 网关本身不校验客户端 apikey；对客户端的鉴权仍由上游（new-api 等）负责。网关只做内容安全过滤。
- 独立审核 API 默认关闭；在控制台启用后建议只监听 `127.0.0.1` 或内网，并配置 API Key（请求通过 `Authorization: Bearer` 或 `X-API-Key` 传递，修改后立即生效）。它不参与代理模式的 IP 规则/滥用封禁，请按内部服务保护。
- **公网部署请先做端口收敛**：代理口（`8080`）只能经 nginx 访问。Docker 已绑 `127.0.0.1`，裸机需自己加防火墙。
  网关只信任来自可信代理（默认回环与私有网段，可用 `trusted_proxies` 覆盖）的 `X-Forwarded-For`，直连代理口仍可能绕过 nginx 规则或伪造来源 IP。
  nginx 示例里内置了扫描特征拦截（`return 444`），网关侧还有可选的路径白名单——见 [docs/deployment.md](docs/deployment.md#公网加固防端口扫描)。
- 审核渠道凭据、管理员口令哈希保存在 SQLite（Docker 下是部署目录的 `./data/`，绑到容器 `/data`），请妥善保管；数据目录与数据库文件权限已收紧为 0700/0600。
- **`GET /api/version` 是唯一免鉴权且返回运行信息的 `/api/` 路由**：登录页需要在拿到 token 之前显示版本号与守护进程地址。
  它只返回构建标识（版本、短提交号、构建时间、Go 版本）与实际绑定的监听地址，不含任何审计数据；
  审计日志派生的延迟分位在受保护的 `GET /api/stats/latency` 下。若这条公开面不可接受，
  请把管理口限制在内网——不要靠给它加 token 来收紧，那会让登录页退回降级态。

---

## 🎉 致谢

本项目在 [LINUX DO](https://linux.do/) 社区推广，感谢 LINUX DO 社区对开源项目的支持与认可。

---

## 📄 开源协议

安全网关采用**双授权**模式，版权归属 dark-hxx（Copyright © 2026 dark-hxx）。

[![License: AGPL-3.0-or-later](https://img.shields.io/badge/License-AGPL--3.0--or--later-blue)](LICENSE)

- **开源版本** — [AGPL-3.0-or-later](LICENSE)。可在遵守 AGPL 条款的前提下使用、研究、修改、分发，或通过网络对外提供本项目。**注意**：AGPL 第 13 条要求，凡通过网络向用户提供本软件（含你的修改）的运行服务，必须向这些用户提供含修改在内的完整对应源码。
- **商业授权** — 若希望以闭源 / 专有方式使用（集成进闭源或专有产品、不遵守 AGPL 的商业分发或捆绑、闭源改造用于产品化内部平台、基于本项目提供托管 / 代运维 / SaaS 类服务等），需单独取得商业授权，详见 [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md)。

个人或公司正常使用未经修改的官方程序、以及遵守 AGPL-3.0-or-later 的开源使用，均无需商业授权。版权与第三方声明见 [NOTICE](NOTICE)。如需商业授权，请联系版权所有者 / 项目维护者。
