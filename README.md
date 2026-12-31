# subconverter

轻量、无状态的 **mihomo / Surge 5 & Surge 6** 订阅转换服务。内置单页 Web 转换工具与 Admin 管理后台，编译为单个二进制即可运行。

## 1. 项目定位与核心特性

- **轻量无状态**：不依赖数据库或外部存储，节点解析、过滤与导出均在内存中完成；依赖仅为 Go 标准库与 `gopkg.in/yaml.v3`（Go 1.21+）。
- **Local-First（本地优先）**：支持在浏览器本地拉取订阅内容或本地读取文件后，通过 `POST /api/convert` 把原始文本推送给服务端转换。服务端不接触订阅 URL，订阅链接不经过上游回源，也不写入日志。同时保留 `GET /api/convert?url=...` 托管拉取模式供客户端自动刷新使用。
- **零业务落盘**：不保存订阅内容、转换结果、用户配置或会话文件；磁盘上唯一写入的是 `SUBCONVERTER_LOG_DIR` 下的轮转脱敏运行日志（默认 `./logs/subconverter.log`）。
- **脱敏与可观测**：结构化 JSON 日志（`log/slog`），URL 仅记录脱敏摘要；响应头返回导出 / 跳过 / 降级计数；Admin 后台提供内存指标、近期日志查看与运行时热调参。
- **单二进制内嵌 Web UI 与 Admin 后台**：转换页（`/`）与 Admin 页面（默认 `/admin`）通过 `go:embed` 内嵌进二进制，无需额外静态资源目录。
- **Surge 分档与防静默失效**：按 Surge 5 / Surge 6 能力策略表严格导出；不支持或参数组合不安全的节点直接跳过并计入 `X-Skipped-Nodes` / 降级参数计数，绝不输出目标客户端无法识别或行为错误的配置。

## 2. 快速开始

### Docker 部署（推荐）

镜像采用多阶段静态构建（`alpine:3.21` + `ca-certificates` + `tzdata`），默认以非 root 用户（`10001:10001`）与**只读根文件系统**运行，从容器层保证仅 `/app/logs` 卷允许写入：

```bash
# 1. 准备环境变量文件（按需修改配置项）
cp .env.example .env

# 2. 构建并后台启动（如需修改宿主机端口，可在命令前加 HOST_PORT=18080）
docker compose up -d --build

# 3. 查看启动控制台打印的一次性随机 Admin 密码
docker compose logs subconverter
```

> **提示**：
> - `docker-compose.yml` 通过 `./.env:/app/.env:ro` 只读挂载配置，因此在宿主机修改 `.env` 后可直接在 `/admin` 后台点击「重新加载 .env」热生效（无需重启容器，且运行时密码保持不变）；请先执行 `cp .env.example .env` 确保文件存在。
> - 容器内部固定监听 `:8080` 且日志写入 `/app/logs`（配合 `/healthz` 健康检查），调整外部访问端口请通过 `HOST_PORT` 映射（例如 `HOST_PORT=18080 docker compose up -d`）。
> - 默认使用命名卷 `subconverter_logs` 挂载 `/app/logs`，避免宿主机目录权限问题；如改为宿主机绑定挂载 `./logs:/app/logs`，请先执行 `mkdir -p ./logs && chown -R 10001:10001 ./logs`。
> - 每次重启容器会重新生成新的 24 位随机 Admin 密码并仅打印一次到 `docker compose logs`，绝不写入磁盘日志文件。

### 直接源码构建（Linux）

需要 Go 1.21 或更高版本：

```bash
# Linux 本机构建
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/subconverter ./cmd/subconverter

# 交叉编译 Linux amd64
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/subconverter ./cmd/subconverter
```

### 配置 `.env`（可选）

程序默认按以下顺序读取配置，优先级从低到高：

1. 代码内置默认值
2. `.env` 文件（默认路径 `./.env`，可用 `-env-file` 或环境变量 `SUBCONVERTER_ENV_FILE` 指定）
3. 操作系统环境变量（非空值覆盖 `.env` 同名项）
4. CLI 启动参数（`addr`、`log-dir`、`log-level` 覆盖同名项）

仓库提供了 `.env.example`，可复制为 `.env`：

```bash
cp .env.example .env
```

`.env` 解析支持 `#` 注释、`export ` 前缀、单/双引号包裹的值以及 `VALUE # 注释` 形式的行尾注释；解析 `.env` 不会修改进程 OS 环境变量。若指定的 `.env` 文件不存在，程序照常启动（`env_file_loaded=false`），使用默认值与环境变量。

### 运行参数（CLI Flags）

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-env-file` | `""`（回退到 `SUBCONVERTER_ENV_FILE` 环境变量，再回退到 `.env`） | `.env` 配置文件路径 |
| `-addr` | `""`（回退到 `SUBCONVERTER_ADDR`，默认 `:8080`） | HTTP 监听地址，覆盖 `SUBCONVERTER_ADDR` |
| `-log-dir` | `""`（回退到 `SUBCONVERTER_LOG_DIR`，默认 `./logs`） | 日志目录，覆盖 `SUBCONVERTER_LOG_DIR` |
| `-log-level` | `""`（回退到 `SUBCONVERTER_LOG_LEVEL`，默认 `info`） | 日志级别：`debug` \| `info` \| `warn` \| `error`，覆盖 `SUBCONVERTER_LOG_LEVEL` |

示例：

```bash
./bin/subconverter -addr :8080 -log-level info
```

### `.env` 配置项一览

| 环境变量 | 默认值 | 取值范围 / 说明 | 热重载支持 |
| --- | --- | --- | --- |
| `SUBCONVERTER_ADDR` | `:8080` | HTTP 监听地址 | 否（进程生命周期内固定） |
| `SUBCONVERTER_LOG_DIR` | `./logs` | 磁盘日志目录（程序唯一写盘目录） | 否 |
| `SUBCONVERTER_LOG_LEVEL` | `info` | `debug` / `info` / `warn` / `error` | 是（立即作用于日志器） |
| `SUBCONVERTER_ALLOW_GET_FETCH` | `true` | 是否允许 `GET / HEAD /api/convert` 由服务端拉取 `url=`；设为 `false` 后该路径返回 `403` | 是 |
| `SUBCONVERTER_ALLOW_PRIVATE_FETCH` | `false` | SSRF 防护开关：默认 `false` 拒绝解析到回环/私网/链路本地/CGNAT IP 的上游拉取；仅在受控内网或测试场景按需设为 `true` | 是 |
| `SUBCONVERTER_MAX_BODY_MB` | `20` | POST 请求体大小上限，同时也是单次 GET 累计上游响应体大小上限（MB），整数 `1..100` | 是 |
| `SUBCONVERTER_FETCH_TIMEOUT_SEC` | `15` | 服务端单源拉取超时时间（秒），整数 `1..120`；多源单次请求最多 10 个 `url` 且总超时封顶 60 秒 | 是 |
| `SUBCONVERTER_ADMIN_ENABLED` | `true` | 是否启用 Admin 后台与 `/api/admin/*`；关闭后相关路由不挂载 | 否 |
| `SUBCONVERTER_ADMIN_PATH` | `/admin` | Admin 页面路径，自动补齐前导 `/` 并去掉末尾 `/`；不得与 `/api/convert`、`/api/admin`、`/api/admin/*`、`/healthz`、`/`、`/index.html` 冲突，否则启动报错 | 否 |
| `SUBCONVERTER_ADMIN_USER` | `admin` | Admin 登录用户名 | 是 |
| `SUBCONVERTER_ADMIN_SESSION_TTL` | `12h` | 登录会话有效期（Go duration 格式，如 `30m`、`12h`），范围 `1m` ~ `168h`（7 天） | 是 |

布尔值使用 `strconv.ParseBool` 解析（接受 `true/false`、`1/0` 等）。任何配置值非法（如端口大小越界、日志级别非法、Admin 路径冲突）都会导致启动失败并输出错误到 stderr。

## 3. HTTP API 规范

除 `/api/convert`、`/healthz`、Admin 页面和静态首页外，未匹配路径返回 `404`。所有响应由中间件附带 `X-Request-Id`、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`。Admin 的 POST 状态变更接口额外强制校验同源（`Origin`/`Sec-Fetch-Site`）与 `Content-Type: application/json`，并在 HTTPS / `X-Forwarded-Proto: https` 下自动为会话 Cookie 添加 `Secure` 标志。

健康检查：`GET /healthz`（或 `HEAD /healthz`）返回 `200`，正文为 `ok`。

### 3.1 `POST /api/convert` —— Local-First 推荐路径

请求体为原始订阅内容（纯文本分享链接多行列表、Base64 编码的订阅文本或单条分享链接），直接作为请求 body 发送；`Content-Type` 不做强制要求（Web UI 使用 `text/plain; charset=utf-8`）。

- **服务端行为**：不发起任何出站订阅请求，只解析 body、按 `include`/`exclude` 过滤并导出目标格式。
- **大小限制**：body 超过 `SUBCONVERTER_MAX_BODY_MB`（默认 20MB）返回 `413`。
- **参数说明**：`POST` 模式下 `url`、`interval`、`skip_failed` 参数不生效；支持 `target`、`ver`、`include`、`exclude`（重复参数）。

curl 本地拉取推送示例（`-sSL` 拉取、`--data-binary` 原样推送，也可用 `curl -sSL "$SUB_URL" | curl --data-binary @- ...` 管道）：

```bash
SUB_URL="https://example.com/sub?token=xxxx"

# 转换为 mihomo YAML
curl -sSL "$SUB_URL" | curl -sS -X POST \
  --data-binary @- \
  -H "Content-Type: text/plain; charset=utf-8" \
  "http://localhost:8080/api/convert?target=mihomo" -o mihomo.yaml

# 转换为 Surge 5（多个 include / exclude 重复传参）
curl -sSL "$SUB_URL" | curl -sS -X POST \
  --data-binary @- \
  "http://localhost:8080/api/convert?target=surge&ver=5&include=HK&include=JP&exclude=%E5%89%A9%E4%BD%99" \
  -o surge5.conf
```

### 3.2 `GET / HEAD /api/convert` —— 客户端托管自动刷新备选路径

服务端根据 `url` 参数主动拉取上游订阅并转换，适合把转换后的 URL 直接填进 Surge / mihomo 客户端做定时刷新：

```bash
# Surge：重复 url= 聚合多个订阅源，interval=86400 生成 #!MANAGED-CONFIG 行
curl "http://localhost:8080/api/convert?target=surge&ver=6&url=https%3A%2F%2Fexample.com%2Fa&url=https%3A%2F%2Fexample.com%2Fb&interval=86400"

# mihomo：interval 会换算为 profile-update-interval 响应头（小时，向上取整，最小 1）
curl "http://localhost:8080/api/convert?target=mihomo&url=https%3A%2F%2Fexample.com%2Fa&interval=3600"
```

说明：

- 需至少提供一个非空 `url`，scheme 必须是 `http` 或 `https`；多个 `url` 按顺序拉取并合并节点，若第一个成功返回了 `Subscription-UserInfo` 则透传给响应头。
- `SUBCONVERTER_ALLOW_GET_FETCH=false` 时此路径返回 `403`。
- `interval`（秒）对 `POST` 无效；非负整数。`target=surge` 且 `interval > 0` 时在配置首行写入 `#!MANAGED-CONFIG <完整请求URL> interval=<秒> strict=true`；`target=mihomo` 且 `interval > 0` 时写入 `profile-update-interval: <小时>`（`ceil(interval/3600)`，最小 1）。
- `HEAD` 执行与 `GET` 相同的校验和拉取转换流程，只返回响应头与状态码，不写正文。
- 开启 `skip_failed=true` 时，单个上游拉取失败或解析出 0 个节点会被跳过（记录脱敏 warn 日志），继续处理其余源；若最终仍无可用节点则返回 `400`。上游响应超过大小上限时，即使跳过策略也可能受限制——未跳过且超限返回 `413`。

### 3.3 Query 参数全表

| 参数 | 适用方法 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `target` | GET / HEAD / POST | 按 `User-Agent` 推断（含 `Surge` → `surge`；含 `clash`/`mihomo`/`meta` 或缺省 → `mihomo`） | 导出目标：`mihomo` 或 `surge`；显式传入其他值返回 `400` |
| `ver` | GET / HEAD / POST | `6`（若 UA 含 `Surge/5` 则为 `5`） | Surge 版本：`5` 或 `6`；显式传入其他值（包括 target 非 surge 时传入非法值）返回 `400` |
| `url` | GET / HEAD | 无（必填） | 上游订阅 URL，可重复多次传入；仅支持 `http` / `https`，空值或非法 URL 返回 `400` |
| `include` | GET / HEAD / POST | 无 | 按节点名称包含过滤的正则表达式（Go `regexp`），可重复传入多条（任一匹配即保留）；正则非法返回 `400` |
| `exclude` | GET / HEAD / POST | 无 | 按节点名称排除过滤的正则表达式，可重复传入；优先级高于 `include`；过滤后重名节点自动追加 `-2`、`-3` 后缀去重 |
| `skip_failed` | GET / HEAD | `false` | 布尔值；为 `true` 时跳过拉取失败或 0 节点的上游源，非法布尔值返回 `400` |
| `interval` | GET / HEAD | 未设置（`0`） | 非负整数（秒），用于生成托管刷新配置 / 更新间隔响应头；负数或非整数返回 `400` |

过滤后节点去重保留原顺序，重名自动加后缀；若过滤或导出后没有任何可导出节点，返回 `400`。

### 3.4 响应头

| 响应头 | 说明 |
| --- | --- |
| `Content-Type` | 成功时：`target=mihomo` 为 `text/yaml; charset=utf-8`，`target=surge` 为 `text/plain; charset=utf-8`；错误时为 `application/json; charset=utf-8` |
| `X-Converted-Nodes` | 成功导出的节点数 |
| `X-Skipped-Nodes` | 因目标协议 / 参数不支持而被跳过的节点数 |
| `X-Degraded-Params` | 导出时发生降级处理的参数计数（详见报告统计） |
| `Subscription-UserInfo` | 仅 `GET / HEAD` 且上游返回了该头时透传首个非空值 |
| `profile-update-interval` | 仅 `GET / HEAD`、`target=mihomo` 且 `interval > 0` 时返回（小时） |
| `Cache-Control` | 成功响应固定为 `no-store`（错误 JSON 响应未设置该头） |
| `X-Request-Id` | 每次请求生成的 32 位十六进制随机请求 ID（中间件注入） |
| `Allow` | `405 Method Not Allowed` 时指示允许的方法（`/api/convert` 为 `POST, GET, HEAD`） |

错误响应正文统一为 JSON：`{"error": "<错误说明>"}`（`HEAD` 请求只回状态码与响应头，不写 body）。

### 3.5 错误状态码

| 状态码 | 触发场景 |
| --- | --- |
| `200` | 转换成功（或 `/healthz` 正常） |
| `400` | 参数非法（`target`/`ver`/`url`/`include`/`exclude`/`skip_failed`/`interval` 校验失败）；GET 缺少 `url`；POST body 读取失败；解析与过滤后无有效节点；导出后无可导出节点；上游解析出 0 个有效节点（未开启 `skip_failed`） |
| `403` | `SUBCONVERTER_ALLOW_GET_FETCH=false` 时调用 `GET / HEAD /api/convert` |
| `405` | 使用了非 `POST`/`GET`/`HEAD` 方法访问 `/api/convert`（响应头含 `Allow: POST, GET, HEAD`） |
| `413` | POST 请求体超过 `SUBCONVERTER_MAX_BODY_MB`，或 GET 拉取的上游响应体超过大小限制（`fetch.ErrTooLarge`） |
| `502` | GET 拉取上游失败（网络错误、上游非预期状态码、上游重定向到非法 scheme `upstream redirect used an invalid scheme` 等，且未开启 `skip_failed`） |
| `500` | mihomo 导出失败（`failed to export mihomo configuration`）或服务端内部 panic 被中间件捕获（`internal server error`） |

### 3.6 输出格式与统计说明

- `target=mihomo` 输出完整可加载的 YAML 配置骨架（含 `mixed-port`、`allow-lan`、`mode`、`log-level`、`dns`、`proxies`、`proxy-groups`、`rules` 等），节点写入 `proxies`。
- `target=surge` 输出 Surge 配置文本（含 `[General]`、`[Proxy]`、`[Proxy Group]`、`[Rule]` 等段落）。Surge 不支持而 mihomo 支持或反之的协议差异详见下一节。

## 4. 支持协议与 Surge 5/6 分档摘要

### 4.1 输入分享链接支持范围

订阅原文支持单行链接、换行分隔的多行链接以及整体 Base64 编码的订阅列表（自动检测并解码）。可识别的分享链接 scheme：

| scheme | 协议类型 | mihomo 导出 | Surge 5 | Surge 6 |
| --- | --- | --- | --- | --- |
| `ss://` | Shadowsocks (SS) | 支持 | 支持（受 cipher 白名单约束） | 支持（受 cipher 白名单约束） |
| `vmess://` | VMess | 支持 | tcp / ws；httpupgrade 不支持 | tcp / ws / httpupgrade |
| `vless://` | VLESS | 支持 | **不支持（整协议跳过，`surge5_vless`）** | 支持（tcp/ws/httpupgrade/grpc/xhttp 与 TLS/Reality/Vision 组合规则校验） |
| `trojan://` | Trojan | 支持 | tcp / ws；httpupgrade 不支持 | tcp / ws / httpupgrade |
| `anytls://` | AnyTLS | 支持 | **不支持（`surge5_anytls`）** | 支持 |
| `hysteria2://` / `hy2://` | Hysteria 2 | 支持 | 协议支持，但 **不支持 hy2 obfs（带 obfs 跳过：`surge5_hy2_obfs`）** | 支持（含 obfs） |
| `tuic://` | TUIC | 支持 | 支持 | 支持 |
| `socks://` / `socks5://` / `socks5-tls://` | SOCKS5（含 TLS） | 支持 | 支持 | 支持 |
| `http://` / `https://`（代理链接） | HTTP / HTTPS 代理 | 支持 | 支持 | 支持 |
| `snell://` | Snell | 支持 | v1–v5（v6 跳过 `surge5_snell_v6`）；obfs http 限 v1–v5、obfs tls 限 v1–v3；不支持 mode 参数 | v1–v6；obfs http 限 v1–v5、obfs tls 限 v1–v3；v6 支持 mode（`default` / `unshaped` / `unsafe-raw`） |
| `wireguard://` / `wg://` | WireGuard | 支持 | 支持 | 支持 |
| `ssr://` | ShadowsocksR (SSR) | 支持（由 mihomo 导出器处理） | **不支持（`ssr_not_supported`，跳过）** | **不支持（`ssr_not_supported`，跳过）** |

> 注：mihomo 列中的具体字段以 `internal/emit/mihomo.go` 为准；Surge 额外固定跳过（两版均不支持）：`ssr`（`ssr_not_supported`）、`hysteria` v1（`hysteria_not_supported`）、`masque`（`masque_not_supported`）、`tailscale`（`tailscale_not_supported`）。分享链接解析器不识别未列出的 scheme（如 `hysteria://` v1、`masque://` 等），会在解析阶段记为 `bad_lines`。
>
> Surge 两版共有的 TLS/指纹参数能力：Surge 5 不输出 `alpn`、`cert-verify-name`、`client-fingerprint`、`ech`（对应开关关闭）；Surge 6 输出 `alpn`、`cert-verify-name`、`client-fingerprint`（utls）与 `ech`。Surge 的 SS cipher 白名单包括 `aes-128/192/256-gcm`、`2022-blake3-aes-128/256-gcm`、`chacha20-ietf-poly1305`、`xchacha20-ietf-poly1305`、`aes-128/192/256-cfb`、`aes-128/192/256-ctr`、`rc4-md5`、`chacha20-ietf`、`none`。

### 4.2 Surge 5 与 Surge 6 分档差异速览

| 能力项 | Surge 5（`ver=5`） | Surge 6（`ver=6`，默认） |
| --- | --- | --- |
| VLESS | 整体跳过 | 支持（传输与安全组合严格校验） |
| AnyTLS / TrustTunnel | 跳过 | 支持 |
| Snell | v1–v5；无 `mode` | v1–v6；v6 支持 `mode` |
| HTTP Upgrade 传输（VMess / Trojan） | 跳过（`surge5_httpupgrade`） | 支持 |
| Hysteria2 obfs | 跳过带 obfs 节点（`surge5_hy2_obfs`） | 支持 |
| ALPN / cert-verify-name / client-fingerprint / ECH | 不输出 | 输出 |

VLESS 在 Surge 6（及策略表中传输规则）下的组合约束（不满足则跳过并记原因，不会改写参数硬凑）：

- 传输仅允许 `tcp`、`ws`、`httpupgrade`、`grpc`、`xhttp`；`grpc` 必须启用 TLS 或 Reality（否则 `vless_grpc_requires_tls`）。
- Reality 仅在传输规则允许时导出（tcp / grpc / xhttp 允许 Reality；ws / httpupgrade 的 Reality 组合会被跳过，记 `vless_reality_transport_unsupported`）。
- `flow`（Vision）仅在满足 `(tls 或 reality 且传输允许 Vision-TLS)` 或 `(非空 encryption 且传输允许 Vision-Enc)` 时导出，否则跳过（`vless_vision_unsupported`）。ws / httpupgrade / xhttp 允许非 TLS 加密 Vision 组合；tcp 允许 TLS/Reality Vision。

### 4.3 防静默失效原则

1. **不支持即跳过，不降级伪装**：例如 Surge 5 遇到 VLESS / AnyTLS / TrustTunnel、Surge 6 遇到 SSR，导出器直接丢弃该节点并计入 `SkippedNodes`，绝不会把它改写成别的协议或忽略关键安全参数。
2. **参数组合越界即跳过**：如 VLESS `grpc` 无 TLS、Reality 搭配不支持的传输、Snell v6 用于 Surge 5、hy2 带 obfs 用于 Surge 5 等，均整节点跳过并给出明确的跳过原因分类。
3. **响应头公开账目**：每次转换通过 `X-Converted-Nodes`、`X-Skipped-Nodes`、`X-Degraded-Params` 公开导出数、跳过数与降级参数数，并在结构化日志中记录 `skipped_by_reason`、`degraded_by_reason` 分类计数（只含统计与原因枚举，不含节点敏感配置）。
4. **空结果显式报错**：过滤或目标策略裁剪后没有任何可导出节点时返回 `400`（`no exportable nodes for selected target`），不返回看似成功但空的配置。

## 5. 内嵌 Web UI 与 Admin 管理后台

### 5.1 转换页 `/`（或 `/index.html`）

- 直接用浏览器打开 `http://localhost:8080/`。支持 `GET` / `HEAD`，其他方法返回 `405`；非 `/`、`/index.html` 的未匹配路径返回 `404`。
- 页面支持直接粘贴分享链接 / Base64 订阅文本，或选择本地文件读取内容；可配置目标（mihomo / Surge）、Surge 版本（5 / 6）以及 `include` / `exclude` 正则过滤（每行一条）。
- 页面在浏览器本地发起 `fetch('/api/convert?...', { method: 'POST', body: 原文 })` 完成转换，服务端不接触原始订阅 URL；结果可预览、查看转换统计并下载为文件。

### 5.2 Admin 管理后台 `/admin`

- **开关与路径**：由 `SUBCONVERTER_ADMIN_ENABLED`（默认 `true`）控制是否挂载；页面路径由 `SUBCONVERTER_ADMIN_PATH` 定制（默认 `/admin`，自动规范化前后斜杠，不能为 `/`、`/api/convert` 或 `/healthz`）。修改这两项后需重启进程生效（不支持热重载）。后台页面 HTML 同时支持访问 `<adminPath>` 和 `<adminPath>/`。
- **登录凭证（重点）**：
  - 密码在进程启动时由 `GenerateRandomPassword(24)` 使用 **`crypto/rand`** 从去除易混淆字符的字母数字表中生成 24 位随机串，**仅保存在内存中**（`Manager.adminPassword`），重启即重新生成。
  - 密码**仅在启动时通过 `fmt.Fprintln(os.Stdout, ...)` 打印一次到控制台 stdout**（打印 `Admin URL`、`Username`、`Password` 横幅）。结构化日志走独立的 `slog` writer（写文件 + stderr 的应用日志流），**密码绝不写入 `subconverter.log` 或任何磁盘日志文件**，也不出现在配置 JSON 快照（`Config` 不含密码字段）中。
  - 若终端窗口关闭后找不到密码，只能重启进程获取新密码（重启同时使旧密码失效）。
- **会话与安全**：登录成功后下发名为 `subconverter_admin_session` 的 Cookie（`HttpOnly`、`SameSite=Strict`、`Path=/`，有效期 `SUBCONVERTER_ADMIN_SESSION_TTL`，默认 12h），会话 token 为 32 字节 `crypto/rand` 随机数的 hex，存于内存 map；用户名和密码比较使用 `subtle.ConstantTimeCompare` 防时序侧信道。登录接口有按 IP 限流：5 分钟内失败满 10 次即拒绝登录（返回 `429`）。所有受保护接口未登录返回 `401`（`{"error":"authentication required"}`）。

### 5.3 7 个 Admin API

挂载条件：`SUBCONVERTER_ADMIN_ENABLED=true`。除 login/logout/session 标注外，其余接口均要求已登录会话 Cookie；方法不匹配返回 `405`。

| 方法 | 路径 | 鉴权 | 说明 |
| --- | --- | --- | --- |
| `POST` | `/api/admin/login` | 否（受 IP 限流保护） | 请求体 JSON：`{"username":"...","password":"..."}`（body 上限 64KB）。成功返回 `{"ok":true,"user":"...","expires_at":"..."}` 并 Set-Cookie；失败 `401`；限流 `429`；JSON 非法 `400` |
| `POST` | `/api/admin/logout` | 否 | 注销当前会话 Cookie（清除服务端内存会话并过期 Cookie），返回 `{"ok":true}` |
| `GET` | `/api/admin/session` | 是（Cookie 校验） | 查询当前会话状态，返回 `{"authenticated":true,"user":"...","expires_at":"<RFC3339>"}`；未登录 `401` |
| `GET` | `/api/admin/overview` | 是 | 返回 `{"config": <Config 快照>, "metrics": <运行指标快照>}`。`config` 包含 `env_file`、`env_file_loaded`、`addr`、`log_dir`、`log_level`、`allow_get_fetch`、`max_body_mb`、`fetch_timeout_sec`、`admin_enabled`、`admin_path`、`admin_user`、`admin_session_ttl`（字符串如 `12h0m0s`）等，**不含密码** |
| `POST` | `/api/admin/config` | 是 | 内存热调参，请求体为 `RuntimePatch` JSON（字段均可选，body 上限 256KB），成功返回 `{"ok":true,"config":...}` |
| `POST` | `/api/admin/reload-env` | 是 | 重新读取启动时确定的 `.env` 文件并热更新内存配置，返回 `{"ok":true,"config":...}`；读取/校验失败返回 `400` |
| `GET` | `/api/admin/logs` | 是 | 读取当前活动日志文件尾部（最多回溯 512KB）的已脱敏日志行，Query 参数：`limit`（默认 100，最大 500，非正整数或非法值返回 `400`）、`level`（按级别过滤，如 `WARN`、`ERROR`，传 `all` 或留空表示不过滤）。返回 `{"lines":[...],"count":N}` |

#### 内存热调参（`/api/admin/config`）

可热更新的字段（JSON key）：

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `log_level` | string | `debug` / `info` / `warn` / `error`（大小写不敏感，自动转小写），变更后立即调用日志器 `SetLevel` 生效 |
| `allow_get_fetch` | bool | 开关 `GET / HEAD` 服务端 URL 拉取 |
| `max_body_mb` | int | `1..100` MB |
| `fetch_timeout_sec` | int | `1..120` 秒 |

内存调参只修改当前进程内存，不写回 `.env` 文件；进程重启后失效。

#### 热重载 `.env`（`/api/admin/reload-env`）

重读 `.env`（并叠加 OS 环境变量与启动 CLI overrides 的既有优先级规则）后：

- **可热重载**：`log_level`（同步刷新日志器级别）、`allow_get_fetch`、`max_body_mb`、`fetch_timeout_sec`、`admin_user`（新用户名影响后续登录）、`admin_session_ttl`（影响新登录会话）以及 `env_file_loaded` / `last_reloaded_at` 状态字段。
- **保持启动时绑定、重载不变**：`addr`、`log_dir`、`admin_enabled`、`admin_path`，以及**当前内存中的随机 Admin 密码**。CLI 传入的 `-addr`、`-log-dir`、`-log-level` 覆盖项在重载时仍保持最高优先级。

## 6. 日志与隐私脱敏说明

### 6.1 落盘位置与轮转策略

- **唯一磁盘写入目录**：`SUBCONVERTER_LOG_DIR`（默认 `./logs`，可由 `-log-dir` 覆盖）。程序不写入缓存、数据库、配置副本、订阅快照或临时业务文件；Admin 调参、会话与密码全部只在内存。
- **活动日志文件**：`<SUBCONVERTER_LOG_DIR>/subconverter.log`（默认 `./logs/subconverter.log`）。日志以 JSON Lines 格式（`slog.NewJSONHandler`）写入，同时以相同内容镜像输出到 stderr（`AlsoStderr: true`）。
- **自动轮转限量**（硬编码常量于 `internal/logging/logging.go`）：
  - 单文件最大体积：**20 MB**（`20 * 1024 * 1024` 字节），超过后轮转；
  - 最多保留备份份数：**5 份**（`DefaultMaxBackups = 5`）；
  - 最长保留时间：**14 天**（`DefaultMaxAge = 14 * 24 * time.Hour`）。
- **启动失败策略**：若日志目录或文件无法创建/打开，服务直接报错退出（fail fast），不会退化成无日志裸跑。

### 6.2 URL 脱敏格式

当日志需要记录上游订阅 URL（例如 `skip_failed=true` 跳过失败上游源时的 warn 日志）时，一律经过 `logging.RedactURL(rawURL)` 处理：

- 格式：`<scheme小写>://<host>#<sha256前4字节hex>`，即 **`scheme://host#8位哈希`**（如 `https://example.com#1a2b3c4d`）。
- **被剥离的信息**：URL 中的 path、query（订阅 token / 密钥常藏于此）、userinfo（账号密码）、fragment 全部丢弃，只保留协议和主机端口。
- 若 URL 解析失败或缺少 scheme/host，则输出 `invalid-url#<8位哈希>`。
- 用于区分同源不同订阅链接的短哈希是原完整 URL 的 SHA-256 前 4 字节（8 个十六进制字符）摘要，无法反推出原 URL 参数。

### 6.3 禁止落盘项（设计保证）

以下内容不会写入日志文件：

1. **Admin 随机密码与登录凭证明文**：密码只打印一次到启动控制台 stdout；Admin 登录日志仅记录 `user`（用户名）或失败时的 `remote_ip`，绝不记录密码、Cookie token 或 `Authorization` 信息。
2. **完整订阅 URL、Query Token、URL 内嵌账号密码**：URL 字段仅记录 `RedactURL` 脱敏后的 `scheme://host#hash`；转换完成日志只记录 `/api/convert` 固定路径和计数指标，不记录完整 `RequestURI`。
3. **POST 请求体原文 / 订阅原始内容 / 节点连接配置（密码、UUID、密钥等）**：转换日志仅记录统计量（`input_bytes`、`raw_nodes`、`filtered_nodes`、`exported_nodes`、`skipped_nodes`、`bad_lines`、`degraded_params` 及原因分类计数），不记录节点名称原文、服务器地址列表或节点配置内容。
4. **长字符串 / 控制字符注入**：写入日志的外部字符串（如 `User-Agent`、错误/panic 文本、路径片段）经 `SanitizeLogValue` 去除控制字符与换行并截断（如 UA 限 128 字符）后才写入 JSON 日志。

## 附：常用排查命令

```bash
# 健康检查
curl http://localhost:8080/healthz

# 查看监听端口
ss -tlnp | grep 8080

# 查看脱敏日志尾部
tail -n 50 ./logs/subconverter.log
```
