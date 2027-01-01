# subconverter

轻量、无状态的多格式订阅转换服务：解析原始订阅链接中的各类代理格式，实时转换为目标代理软件专属格式，并生成可直接导入客户端自动刷新的 `/sub` 订阅链接。内置单页 Web 转换工具与 Admin 管理后台，编译为单个二进制即可运行。

## 1. 项目定位与核心特性

- **核心定位——订阅链接进，订阅链接出**：输入一个或多个原始订阅 URL，服务端拉取并解析其中的代理配置（Clash/mihomo YAML、Surge 配置/裸节点列表、SIP008 JSON、`ssd://`、Base64 订阅、分享链接），实时转换为目标代理软件专属格式（mihomo/Clash、Surge 5/6、通用 Base64/Mixed），输出可直接填入 mihomo / Clash、Surge 等客户端实现自动刷新的 `/sub?...` 订阅链接。
- **双模式转换**：`GET / HEAD /sub`（及同构兼容的 `/api/convert`）由服务端托管拉取上游订阅；同时保留 `POST /api/convert`（也支持 `POST /sub`）纯文本转换，将订阅原文直接作为请求 body 提交，服务端不发起任何出站订阅请求。
- **轻量无状态**：不依赖数据库或外部存储，节点解析、过滤与导出均在内存中完成；依赖仅为 Go 标准库与 `gopkg.in/yaml.v3`（Go 1.25+）。
- **零业务落盘**：不保存订阅内容、转换结果或会话文件；程序自身在磁盘写入的是 `SUBCONVERTER_LOG_DIR` 下的轮转脱敏运行日志（默认 `./logs/subconverter.log`），以及按需向 `.env` 写入/更新的 `SUBCONVERTER_ADMIN_PATH` 一项（密码永不写入 `.env`）。
- **脱敏与可观测**：结构化 JSON 日志（`log/slog`），URL 仅记录脱敏摘要；响应头返回导出 / 跳过 / 降级计数，按需透传上游 `Subscription-UserInfo` 流量信息；Admin 后台提供内存指标、近期日志查看与运行时热调参。
- **单二进制内嵌 Web UI 与 Admin 后台**：转换页（`/`）与 Admin 页面（默认随机生成路径，首次登录后固定并写入 `.env`）通过 `go:embed` 内嵌进二进制，无需额外静态资源目录；首页不展示后台入口按钮，只能手动输入后台路径访问。
- **Surge 分档与防静默失效**：按 Surge 5 / Surge 6 能力策略表严格导出；不支持或参数组合不安全的节点直接跳过并计入 `X-Skipped-Nodes` / 降级参数计数，绝不输出目标客户端无法识别或行为错误的配置。

## 2. 快速开始

### Docker 部署（推荐）

镜像采用多阶段静态构建（`alpine:3.21` + `ca-certificates` + `tzdata`），默认以非 root 用户（`10001:10001`）与**只读根文件系统**运行，容器根文件系统不可写，仅 `/app/logs` 卷与按 `:rw` 绑定的 `.env` 文件允许写入：

```bash
# 1. 准备环境变量文件（按需修改配置项）
cp .env.example .env

# 2. 构建并后台启动（如需修改宿主机端口，可在命令前加 HOST_PORT=18080）
docker compose up -d --build

# 3. 查看启动控制台打印的一次性随机 Admin 密码
docker compose logs subconverter
```

> **提示**：
> - `docker-compose.yml` 通过 `./.env:/app/.env:rw` 可写挂载配置（便于首次登录后把随机后台路径写入 `.env` 固定），在宿主机修改 `.env` 后可在后台点击「重新加载 .env」热生效（无需重启容器，且运行时密码保持不变）；请先执行 `cp .env.example .env` 并确保容器运行用户（uid 10001）对 `.env` 可写（如 `chown 10001:10001 .env`）。若写入 `.env` 因权限失败，新路径仍会在当前进程内生效并在日志给出警告，重启后恢复。
> - 容器内部固定监听 `:8080`，日志写入 `/app/logs`，自定义模板目录为 `/app/templates`（通过命名卷或宿主机目录可写挂载，请仅授予运行用户可写权限），调整外部访问端口请通过 `HOST_PORT` 映射（例如 `HOST_PORT=18080 docker compose up -d`）。
> - 默认使用命名卷 `subconverter_logs` 挂载 `/app/logs`，避免宿主机目录权限问题；如改为宿主机绑定挂载 `./logs:/app/logs`，请先执行 `mkdir -p ./logs && chown -R 10001:10001 ./logs`。
> - 每次重启容器会重新生成新的 24 位随机 Admin 密码并仅打印一次到 `docker compose logs`，绝不写入磁盘日志文件。

### 直接源码构建（Linux）

需要 Go 1.25 或更高版本：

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
| `SUBCONVERTER_LOG_DIR` | `./logs` | 磁盘日志目录（应用日志唯一写盘目录；此外仅会向 `.env` 持久化后台路径） | 否 |
| `SUBCONVERTER_LOG_LEVEL` | `info` | `debug` / `info` / `warn` / `error` | 是（立即作用于日志器） |
| `SUBCONVERTER_ALLOW_GET_FETCH` | `true` | 是否允许 `GET / HEAD /sub` 与 `GET / HEAD /api/convert` 由服务端拉取 `url=`；设为 `false` 后这些路径返回 `403` | 是 |
| `SUBCONVERTER_ALLOW_PRIVATE_FETCH` | `false` | SSRF 防护开关：默认 `false` 拒绝解析到回环/私网/链路本地/CGNAT IP 的上游拉取；仅在受控内网或测试场景按需设为 `true` | 是 |
| `SUBCONVERTER_MAX_BODY_MB` | `20` | POST 请求体大小上限，同时也是单次 GET 累计上游响应体大小上限（MB），整数 `1..100` | 是 |
| `SUBCONVERTER_FETCH_TIMEOUT_SEC` | `15` | 服务端单源拉取超时时间（秒），整数 `1..120`；多源单次请求最多 10 个 `url` 且总超时封顶 60 秒 | 是 |
| `SUBCONVERTER_ADMIN_ENABLED` | `true` | 是否启用 Admin 后台与 `/api/admin/*`；关闭后相关路由不挂载 | 否 |
| `SUBCONVERTER_ADMIN_PATH` | 随机路径（形如 `/a-xxxxxxxxxxxx`） | Admin 页面路径，自动补齐前导 `/` 并去掉末尾 `/`；留空时每次启动随机生成，首次登录成功后自动写入 `.env` 固定；也可在后台 UI 中直接修改并立即热生效、写回 `.env`。不得与 `/api/*`、`/sub`、`/healthz`、`/`、`/index.html` 等保留路由冲突，否则启动报错（OS 环境变量优先级高于 `.env`） | 是（后台 UI 修改立即生效并写 `.env`；手动改文件热重载不覆盖当前路径） |
| `SUBCONVERTER_ADMIN_USER` | `admin` | Admin 登录用户名 | 是 |
| `SUBCONVERTER_ADMIN_SESSION_TTL` | `12h` | 登录会话有效期（Go duration 格式，如 `30m`、`12h`），范围 `1m` ~ `168h`（7 天） | 是 |

布尔值使用 `strconv.ParseBool` 解析（接受 `true/false`、`1/0` 等）。任何配置值非法（如端口大小越界、日志级别非法、Admin 路径冲突）都会导致启动失败并输出错误到 stderr。

## 3. HTTP API 规范

转换接口挂载在 **`/sub`** 与 **`/api/convert`** 两个路径上，二者共用同一个处理函数，方法、参数、响应头与错误行为完全同构兼容。除 `/sub`、`/api/convert`、`/healthz`、Admin 页面和静态首页外，未匹配路径返回 `404`。所有响应由中间件附带 `X-Request-Id`、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`。Admin 的 POST 状态变更接口额外强制校验同源（`Origin`/`Sec-Fetch-Site`）与 `Content-Type: application/json`，并在 HTTPS / `X-Forwarded-Proto: https` 下自动为会话 Cookie 添加 `Secure` 标志。

健康检查：`GET /healthz`（或 `HEAD /healthz`）返回 `200`，正文为 `ok`。

### 3.1 `GET / HEAD /sub` —— 主订阅入口（生成客户端自动刷新订阅链接）

服务端根据 `url` 参数主动拉取一个或多个原始订阅，解析并实时转换为目标格式。返回的完整 URL（如 `https://sub.example.com/sub?target=mihomo&url=...`）可直接作为订阅链接导入 mihomo / Clash、Surge 等客户端定时刷新（`GET /api/convert` 为等价别名，可直接替换路径使用）。

**订阅链接调用示例**（实际使用时建议对 `url` 值做 URL 编码）：

```bash
BASE="http://localhost:8080"
SRC_A="https%3A%2F%2Fexample.com%2Fsub%3Ftoken%3Daaaa"
SRC_B="https%3A%2F%2Fexample.org%2Fsub%3Ftoken%3Dbbbb"

# 1. 单源：Clash / mihomo YAML 完整配置
curl "$BASE/sub?target=mihomo&url=$SRC_A"

# 2. 多源聚合：竖线 | 分隔多个上游（也可与重复 url= 混用）
curl "$BASE/sub?target=mihomo&url=$SRC_A%7C$SRC_B"
curl "$BASE/sub?target=mihomo&url=$SRC_A&url=$SRC_B"

# 3. Clash / 原始订阅转 Surge 6（interval=86400 生成 #!MANAGED-CONFIG 自动刷新行）
curl "$BASE/sub?target=surge&ver=6&url=$SRC_A&interval=86400&filename=surge6.conf"

# 4. Surge 配置 / 节点列表转 mihomo YAML
curl "$BASE/sub?target=mihomo&url=https%3A%2F%2Fexample.com%2Fsurge.conf"

# 5. list=true：仅输出节点列表（mihomo 输出仅含 proxies 的 YAML，不含完整骨架）
curl "$BASE/sub?target=mihomo&list=true&url=$SRC_A"
# Surge 仅自包含节点列表行（用于 policy-path，不含 [General]/[Rule] 及附属配置段）
curl "$BASE/sub?target=surge&ver=5&list=true&url=$SRC_A"

# 6. target=mixed：输出通用 Base64 编码的分享链接订阅（v2ray、base64 为等价别名）
curl "$BASE/sub?target=mixed&url=$SRC_A"
# mixed + list=true：输出未编码的换行分隔分享链接纯文本
curl "$BASE/sub?target=mixed&list=true&url=$SRC_A"

# 7. target=auto（或不传 target）：按请求方 User-Agent 自动推断目标格式
curl -A "Surge/6.0" "$BASE/sub?target=auto&url=$SRC_A"
curl -A "clash.meta" "$BASE/sub?url=$SRC_A"

# 8. 仅节点列表 + 过滤 + 失败跳过 + 自定义文件名 + 自定义下载名
curl "$BASE/sub?target=surge&ver=6&url=$SRC_A&list=true&include=HK&include=JP&exclude=%E5%89%A9%E4%BD%99&skip_failed=true&filename=nodes.list"

# 9. 校验托管刷新行的 strict 参数（写入 #!MANAGED-CONFIG ... strict=false）
curl "$BASE/sub?target=surge&ver=6&url=$SRC_A&interval=86400&strict=false"
```

说明：

- **`url` 规则**：仅 `GET` / `HEAD` 必填，支持重复 `url=`、单个参数内 `|` 分隔，或两者混用。每个值经 `|` 拆分并去除首尾空白后不能为空，scheme 必须是 `http` 或 `https`；展开后的上游总数必须为 `1..10` 个，超过 10 个返回 `400`。多个源按顺序拉取并合并节点，首个非空的上游 `Subscription-UserInfo` 会透传到响应头。
- **拉取上游 UA 智能切换**：服务端拉取上游时，若客户端请求的 `User-Agent` 包含 `Surge` / `Shadowrocket`（避免上游机场按旧模板裁掉 VLESS/AnyTLS 节点或省略 `Subscription-UserInfo`），或属于普通浏览器（含 `Mozilla/` 且不含 `clash`、`mihomo`、`meta`、`stash`、`v2ray`、`quantumult`、`loon`、`sing-box`、`subconverter`、`curl`），请求上游会自动改用 `User-Agent: clash.meta`（促使上游返回完整协议与流量头，再由本服务按目标客户端及 Surge 5/6 分档精确导出）；其余自定义客户端 UA 原样透传。
- **`SUBCONVERTER_ALLOW_GET_FETCH=false`** 时 `GET / HEAD /sub` 与 `GET / HEAD /api/convert` 均返回 `403`。
- **自动刷新间隔 `interval`（秒）**：非负整数，对 `POST` 不生效。`target=surge`（或 `surge` 推断结果）、非 `list=true` 且 `interval > 0` 时，在输出首行写入 `#!MANAGED-CONFIG <完整请求URL> interval=<秒> strict=<strict值>`（URL 按 `X-Forwarded-Proto` / TLS 推导 http/https）；`target=mihomo`（含 `clash`/`clashr` 别名，含 `list=true`）且 `interval > 0` 时写入 `profile-update-interval: <小时>` 响应头（`ceil(interval/3600)`，最小 1）；`target=mixed` 不生成额外托管行或刷新头，客户端按自身订阅刷新策略更新即可。
- **`target=auto` 与 UA 推断规则**：显式 `target=auto` 或未传 `target` 时按请求 UA 推断——UA 含 `surge`（不区分大小写）→ `surge`；含 `clash` / `mihomo` / `meta` / `stash`（不区分大小写）→ `mihomo`；含 `shadowrocket` / `v2ray` / `quantumult` / `nekobox`（不区分大小写）→ `mixed`；其余情况默认 `mihomo`。
- **`HEAD` 行为**：执行与 `GET` 相同的参数校验、上游拉取与转换流程，只返回响应头与状态码，不写正文。

### 3.2 `POST /api/convert`（也支持 `POST /sub`）—— 纯文本转换（Local-First）

请求体为订阅原文纯文本（Clash/mihomo YAML、Surge 配置或节点列表、SIP008 JSON、单行/多行分享链接、Base64 订阅文本或单条 `ssd://` 链接），直接作为请求 body 发送；`Content-Type` 不做强制要求（Web UI 使用 `text/plain; charset=utf-8`）。

- **服务端行为**：不发起任何出站订阅请求，只解析 body、按 `include`/`exclude` 过滤并导出目标格式。适合浏览器或脚本在本地取得订阅内容后推送给服务端转换的场景。
- **大小限制**：body 超过 `SUBCONVERTER_MAX_BODY_MB`（默认 20MB）返回 `413`。
- **参数说明**：`POST` 模式下 `url`、`interval`、`skip_failed` 参数不生效；支持 `target`（含 `clash`/`clashr`/`mixed`/`v2ray`/`base64`/`auto`）、`ver`、`include`、`exclude`（重复参数）、`list`（仅节点列表）、`filename`（设置 `Content-Disposition` 下载文件名）；`strict` 虽被解析校验，但仅用于非 POST 的 Surge `#!MANAGED-CONFIG` 行，对 `POST` 输出内容无影响。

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

# POST /sub 同样可用：Clash YAML 转通用 Base64 分享链接订阅
curl -sS -X POST --data-binary @clash.yaml \
  "http://localhost:8080/sub?target=mixed" -o sub.b64
```

### 3.3 Query 参数全表

| 参数 | 适用方法 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `target` | GET / HEAD / POST | 按 `User-Agent` 推断（规则见 3.1） | 导出目标：`mihomo` / `clash` / `clashr`（均映射 mihomo）、`surge`、`mixed` / `v2ray` / `base64`（均映射 Mixed Base64 输出）、`auto`（按 UA 推断）；取值不区分大小写并去除首尾空白；传入其他值返回 `400` |
| `ver` | GET / HEAD / POST | `6`（若 UA 含 `Surge/5` 则为 `5`） | Surge 版本：`5` 或 `6`；显式传入其他值（包括 target 非 surge 时传入非法值）返回 `400` |
| `url` | GET / HEAD | 无（必填） | 上游订阅 URL，支持重复传入和 `|` 分隔混用，展开后最多 10 个；仅支持 `http` / `https`，空值、非法 URL 或超过 10 个均返回 `400` |
| `list` | GET / HEAD / POST | `false` | 布尔值；为 `true` 时仅输出节点列表而非完整配置骨架；`mixed` 下输出未 Base64 编码的换行分享链接列表。非法布尔值返回 `400` |
| `strict` | GET / HEAD / POST | `true` | 布尔值；仅用于非 `list` 的 Surge 托管配置首行 `#!MANAGED-CONFIG ... strict=<值>`（需非 POST 且 `interval > 0`）。非法布尔值返回 `400` |
| `filename` | GET / HEAD / POST | 无 | 自定义下载文件名；自动剔除控制字符及 `/` `\` `"` `'`。净化后非空时返回 `Content-Disposition: attachment; filename="..."; filename*=UTF-8''...` |
| `include` | GET / HEAD / POST | 无 | 按节点名称包含过滤的正则表达式（Go `regexp`），可重复传入多条（任一匹配即保留）；正则非法返回 `400` |
| `exclude` | GET / HEAD / POST | 无 | 按节点名称排除过滤的正则表达式，可重复传入；优先级高于 `include`；过滤后重名节点自动追加 `-2`、`-3` 后缀去重 |
| `skip_failed` | GET / HEAD | `false` | 布尔值；为 `true` 时跳过拉取失败或 0 节点的上游源，非法布尔值返回 `400`（POST 解析但不产生效果） |
| `interval` | GET / HEAD | 未设置（`0`） | 非负整数（秒，上限 `31536000` 即 365 天），用于生成 Surge 托管刷新首行 / mihomo `profile-update-interval` 响应头；负数、越界或非整数返回 `400` |

过滤后节点去重保留原顺序，重名自动加后缀；若过滤或导出后没有任何可导出节点，返回 `400`。

### 3.4 响应头

| 响应头 | 说明 |
| --- | --- |
| `Content-Type` | 成功时：`target=mihomo`（含 `clash`/`clashr`，含 `list=true`）为 `text/yaml; charset=utf-8`；`target=surge` 与 `target=mixed`（含 `list=true`）均为 `text/plain; charset=utf-8`；错误时为 `application/json; charset=utf-8` |
| `Content-Disposition` | 传入 `filename` 且净化后非空时返回：`attachment; filename="<ASCII回退名>"; filename*=UTF-8''<百分号编码UTF-8文件名>`（非 ASCII 与特殊字符在回退名中以 `_` 替代） |
| `X-Converted-Nodes` | 成功导出的节点数 |
| `X-Skipped-Nodes` | 因目标协议 / 参数不支持而被跳过的节点数 |
| `X-Degraded-Params` | 导出时发生降级处理的参数计数（详见报告统计） |
| `X-Bad-Lines` | 仅当输入订阅包含无法解析的坏行 / 条目时返回解析跳过计数 |
| `Subscription-UserInfo` | 仅 `GET / HEAD` 且上游返回了该头时透传首个非空值 |
| `profile-update-interval` | 仅 `GET / HEAD`、`target=mihomo`（含 `clash`/`clashr`）且 `interval > 0` 时返回（小时） |
| `Cache-Control` | 成功响应固定为 `no-store`（错误 JSON 响应未设置该头） |
| `X-Request-Id` | 每次请求生成的 32 位十六进制随机请求 ID（中间件注入） |
| `Allow` | `405 Method Not Allowed` 时指示允许的方法（`/sub` 与 `/api/convert` 均为 `POST, GET, HEAD`） |

错误响应正文统一为 JSON：`{"error": "<错误说明>"}`（`HEAD` 请求只回状态码与响应头，不写 body）。

### 3.5 错误状态码

| 状态码 | 触发场景 |
| --- | --- |
| `200` | 转换成功（或 `/healthz` 正常） |
| `400` | 参数非法（`target`/`ver`/`url`（含超过 10 个或 `|` 分隔后存在空段）/`include`/`exclude`/`skip_failed`/`list`/`strict`/`interval` 校验失败）；GET/HEAD 缺少 `url`；上游 URL 解析到被阻止的私网/本地地址且未开启 `skip_failed`；POST body 读取失败；解析与过滤后无有效节点；导出后无可导出节点；上游解析出 0 个有效节点（未开启 `skip_failed`） |
| `403` | `SUBCONVERTER_ALLOW_GET_FETCH=false` 时调用 `GET / HEAD /sub` 或 `GET / HEAD /api/convert` |
| `405` | 使用了非 `POST`/`GET`/`HEAD` 方法访问 `/sub` 或 `/api/convert`（响应头含 `Allow: POST, GET, HEAD`） |
| `413` | POST 请求体超过 `SUBCONVERTER_MAX_BODY_MB`，或 GET/HEAD 拉取的单次上游响应体超限（未开启 `skip_failed` 跳过）或循环前累计剩余额度已耗尽 |
| `502` | GET 拉取上游失败（网络错误、上游非预期状态码、上游重定向到非法 scheme `upstream redirect used an invalid scheme` 等，且未开启 `skip_failed`） |
| `500` | mihomo 导出失败（`failed to export mihomo configuration`）或服务端内部 panic 被中间件捕获（`internal server error`） |

> `skip_failed=true` 时，单个上游拉取失败（含上游超限 `fetch.ErrTooLarge`）或解析出 0 个节点会被跳过（记录脱敏 warn 日志），继续处理其余源；若循环开始前累计剩余额度已耗尽或最终无可用节点，仍返回 `413` 或 `400`。所有上游均失败跳过时返回 `400`（`no valid nodes after merging and filtering`）。

### 3.6 输出格式说明

- `target=mihomo`（含 `clash` / `clashr`）：
  - 默认输出完整可加载的 YAML 配置骨架（含 `mixed-port`、`allow-lan`、`mode`、`log-level`、`dns`、`proxies`、`proxy-groups`（`Proxy` 选择组与 `Auto` 测速组）、`rules` 等），节点写入 `proxies`。
  - `list=true` 时输出仅含顶层 `proxies:` 列表的 YAML（可直接作为 proxy-provider 或覆写片段使用，视客户端加载方式而定）。
- `target=surge`（`ver=5` 或 `ver=6`）：
  - 默认输出 Surge 配置文本（含 `[General]`、`[Proxy]`、`[Proxy Group]`、`[Rule]` 及按需追加的 `[WireGuard ...]`、`[Keystore]` 段落）。非 `list` 且 `interval > 0` 时在首行附加 `#!MANAGED-CONFIG`。
  - `list=true` 时仅输出适用于 Surge `policy-path` 的自包含节点定义行（不带 `[Proxy]`、`[General]`、`[Proxy Group]`、`[Rule]` 及 `#!MANAGED-CONFIG`）；依赖外部 `[WireGuard ...]` 或 `[Keystore]` 段的节点会被跳过并分别计入 `surge_list_wireguard_unsupported` / `surge_list_keystore_unsupported`。
- `target=mixed`（含 `v2ray` / `base64`）：把节点重新序列化为标准分享链接（`ss://`、`ssr://`、`vmess://`、`vless://`、`trojan://`、`hysteria2://`、`tuic://`、`anytls://`、`socks5://`/`socks5-tls://`、`http://`/`https://`、`snell://`、`wireguard://`）：
  - 默认将换行分隔的分享链接整体做标准 Base64 编码（`Content-Type: text/plain`），适用于 Shadowrocket、V2RayNG 等通用订阅入口。
  - `list=true` 时不做 Base64 编码，直接输出换行分隔的明文分享链接。
  - 无法生成对应分享链接的节点（如 `hysteria` v1、`ssh`、`trusttunnel`、`masque`、`tailscale`，以及多 peer 的 WireGuard）会计入跳过（`X-Skipped-Nodes`）。

## 4. 输入格式、输出目标与协议支持矩阵

### 4.1 输入订阅格式支持矩阵

`parser.ParseSubscription` 按固定优先级自动识别输入内容（无需指定来源格式参数），`POST` 原文与 `GET` 拉取到的上游正文使用完全相同的解析入口：

| 输入格式 | 识别方式与范围 | 备注 |
| --- | --- | --- |
| Clash / mihomo YAML | 文档中出现顶层 `proxies:`（或旧版 `Proxy:`）且解析出非空列表；支持完整配置或仅含 `proxies` 的片段 | 支持解析 ss、ssr、vmess、vless、trojan、snell、http/https、socks5/socks5-tls、hysteria(v1)、hysteria2、tuic、anytls、wireguard、ssh、trusttunnel、masque、tailscale 等条目；解析失败的条目计入 `bad_lines` |
| Surge `.conf` 配置 / 裸节点列表 | 含 `[Proxy]` 段，或存在 `名称 = 类型, 服务器, 端口, ...` 形式的节点行 | 支持 `ss`/`custom`、`vmess`、`vless`、`trojan`、`snell`、`http`/`https`、`socks5`/`socks5-tls`、`hysteria2`、`tuic`/`tuic-v5`、`anytls`、`wireguard`（含 `[WireGuard ...]` 段引用）、`ssh`（含 `[Keystore]` 密钥引用）、`trust-tunnel`；`direct`、`reject` 等内置策略静默忽略 |
| SIP008 JSON | JSON 对象含 `"servers"` 数组且至少解析出一个有效条目（`{"version":1,"servers":[...]}`） | 每个服务器条目转换为 SS 节点，支持 `plugin` / `plugin_opts` |
| `ssd://` 订阅链接 | 输入为**单行**且以 `ssd://`（不区分大小写）开头时，对前缀后的内容做 Base64 解码并解析 JSON | 节点可继承顶层的 `port`、`encryption`、`password`、`plugin`、`plugin_options` 默认值；多行文本中夹带 `ssd://` 不会被此分支识别 |
| Base64 订阅 | 以上格式均未命中时尝试整体 Base64 解码（兼容标准与 URL-safe Raw 编码，自动忽略空白与尾部 `=`） | 解码结果会再次按上述结构化格式解析；若不是结构化格式但含已知分享链接，则按行解析分享链接 |
| 单行 / 多行分享链接 | 单行已知 scheme 链接直接解析；多行文本按行解析（回退路径） | 支持下方 4.2 列出的 scheme；空行及 `#`、`//` 开头的注释行跳过，其余无法识别的行计入 `bad_lines` |

> 若以上格式均无法识别（例如既非 YAML/JSON/Surge/Base64 订阅，又不含可逐行解析的已知分享链接），`POST` 将因解析出 0 个节点返回 `400`；多行纯文本分享链接只要含已知 scheme 行即可在回退按行解析中产出节点。

### 4.2 分享链接 scheme 与输出目标支持矩阵

单行链接、多行分享链接（含 Base64 解码后的分享链接列表）可识别的 scheme 及各目标导出支持情况如下（Clash/mihomo YAML、Surge 配置等结构化输入解析出的协议类型同样按下表规则导出）：

| scheme | 协议类型 | mihomo / clash | Mixed / Base64 | Surge 5 | Surge 6 |
| --- | --- | --- | --- | --- | --- |
| `ss://` | Shadowsocks (SS) | 支持 | 支持 | 支持（受 cipher 白名单约束） | 支持（受 cipher 白名单约束） |
| `vmess://` | VMess | 支持 | 支持 | tcp / ws；httpupgrade 不支持 | tcp / ws / httpupgrade |
| `vless://` | VLESS | 支持 | 支持 | **不支持（整协议跳过，`surge5_vless`）** | 支持（tcp/ws/httpupgrade/grpc/xhttp 与 TLS/Reality/Vision 组合规则校验） |
| `trojan://` | Trojan | 支持 | 支持 | tcp / ws；httpupgrade 不支持 | tcp / ws / httpupgrade |
| `anytls://` | AnyTLS | 支持 | 支持 | **不支持（`surge5_anytls`）** | 支持 |
| `hysteria2://` / `hy2://` | Hysteria 2 | 支持 | 支持 | 协议支持，但 **不支持 hy2 obfs（带 obfs 跳过：`surge5_hy2_obfs`）** | 支持（含 obfs） |
| `tuic://` | TUIC | 支持 | 支持（v4 / v5） | 支持 | 支持 |
| `socks://` / `socks5://` / `socks5-tls://` | SOCKS5（含 TLS） | 支持 | 支持 | 支持 | 支持 |
| `http://` / `https://`（代理链接） | HTTP / HTTPS 代理 | 支持 | 支持 | 支持 | 支持 |
| `snell://` | Snell | 支持 | 支持 | v1–v5（v6 跳过 `surge5_snell_v6`）；obfs http 限 v1–v5、obfs tls 限 v1–v3；不支持 mode 参数 | v1–v6；obfs http 限 v1–v5、obfs tls 限 v1–v3；v6 支持 mode（`default` / `unshaped` / `unsafe-raw`） |
| `wireguard://` / `wg://` | WireGuard | 支持 | 支持（仅单 peer；多 peer 跳过 `wireguard_multi_peer_unsupported`） | 支持 | 支持 |
| `ssr://` | ShadowsocksR (SSR) | 支持（由 mihomo 导出器处理） | 支持 | **不支持（`ssr_not_supported`，跳过）** | **不支持（`ssr_not_supported`，跳过）** |

> 注：mihomo 列中的具体字段以 `internal/emit/mihomo.go` 为准。除上表外，由 Clash YAML 或 Surge 配置解析进入模型的额外协议类型在导出时的规则为：
> - **mihomo**：支持 `ssh`、`trusttunnel`；`masque`、`tailscale` 无对应字段导出支持。
> - **Surge 5 / Surge 6**：两版均支持 `ssh`（SSH 私钥带 passphrase 等不满足约束的会跳过）；`trust-tunnel`（TrustTunnel）在 Surge 5 跳过（`surge5_trusttunnel`）、在 Surge 6 支持；两版均固定跳过 `ssr`（`ssr_not_supported`）、`hysteria` v1（`hysteria_not_supported`）、`masque`（`masque_not_supported`）、`tailscale`（`tailscale_not_supported`）。
> - **Mixed / Base64**：不能导出 `hysteria` v1、`ssh`（`ssh_not_supported`）、`trusttunnel`（`trusttunnel_not_supported`）、`masque`（`masque_not_supported`）、`tailscale`（`tailscale_not_supported`）。
>
> 分享链接解析器只识别上表列出的 scheme，因此 `hysteria://`（v1）、`ssh://`、`trust-tunnel://`、`masque://`、`tailscale://` 等链接出现在纯分享链接文本中会在解析阶段记为 `bad_lines`（但对应节点可经由 Clash YAML 或 Surge `.conf` 输入解析得到）。
>
> Surge 两版共有的 TLS/指纹参数能力：Surge 5 不输出 `alpn`、`cert-verify-name`、`client-fingerprint`、`ech`（对应开关关闭）；Surge 6 输出 `alpn`、`cert-verify-name`、`client-fingerprint`（utls）与 `ech`。Surge 的 SS cipher 白名单包括 `aes-128/192/256-gcm`、`2022-blake3-aes-128/256-gcm`、`chacha20-ietf-poly1305`、`xchacha20-ietf-poly1305`、`aes-128/192/256-cfb`、`aes-128/192/256-ctr`、`rc4-md5`、`chacha20-ietf`、`none`。

### 4.3 Surge 5 与 Surge 6 分档差异速览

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

### 4.4 防静默失效原则

1. **不支持即跳过，不降级伪装**：例如 Surge 5 遇到 VLESS / AnyTLS / TrustTunnel、Surge 6 遇到 SSR，导出器直接丢弃该节点并计入 `SkippedNodes`，绝不会把它改写成别的协议或忽略关键安全参数。
2. **参数组合越界即跳过**：如 VLESS `grpc` 无 TLS、Reality 搭配不支持的传输、Snell v6 用于 Surge 5、hy2 带 obfs 用于 Surge 5 等，均整节点跳过并给出明确的跳过原因分类。
3. **响应头公开账目**：每次转换通过 `X-Converted-Nodes`、`X-Skipped-Nodes`、`X-Degraded-Params` 公开导出数、跳过数与降级参数数，并在结构化日志中记录 `skipped_by_reason`、`degraded_by_reason` 分类计数（只含统计与原因枚举，不含节点敏感配置）。
4. **空结果显式报错**：过滤或目标策略裁剪后没有任何可导出节点时返回 `400`（`no exportable nodes for selected target`），不返回看似成功但空的配置。

## 5. 内嵌 Web UI 与 Admin 管理后台

### 5.1 转换页 `/`（或 `/index.html`）

直接用浏览器打开 `http://localhost:8080/`。支持 `GET` / `HEAD`，其他方法返回 `405`；非 `/`、`/index.html` 的未匹配路径返回 `404`。页面内嵌深浅色主题切换，**不显示管理后台入口按钮**（后台只能手动输入路径访问），提供两个 Tab：

- **「订阅链接转换」（默认模式）**：
  - 输入一个或多个原始订阅 URL（每行一个或用 `|` 分隔），可填写「后端地址」（留空默认使用当前站点 `window.location.origin`，支持配置跨机器的后端域名）。页面根据输入与选项**实时拼出生成的 `<后端地址>/sub?...` 订阅链接**，无需点击提交即可复制使用。
  - 转换选项：目标客户端支持 `mihomo / Clash`、`Surge 6`、`Surge 5`、`Base64 订阅`（`target=mixed`）与 `自动识别`（`target=auto`）；输出模式支持「完整配置」与「仅节点列表 (`list=true`)」；链接模式下还可选自动更新间隔（`86400` 默认、`3600`、`21600`、`43200`、`0` 不设置）、自定义配置名（`filename`）、`include` / `exclude` 正则（每行一条）与 `skip_failed`（多源跳过失败源）。
  - 生成的订阅链接支持：**一键复制**（复制订阅链接）、**一键导入 Clash / mihomo**（跳转 `clash://install-config?url=...`，在目标为 mihomo 或 auto 时可用）、**一键导入 Surge**（跳转 `surge:///install-config?url=...`，在目标为 surge 或 auto 时可用）。
  - **「测试并预览」**：点击按钮或按 `Ctrl / ⌘ + Enter`，页面携带当前参数向**当前站点**发起 `GET /sub?...` 请求进行在线测试，展示节点统计（导出 `X-Converted-Nodes`、跳过 `X-Skipped-Nodes`、降级参数 `X-Degraded-Params`）、从响应头 `Subscription-UserInfo` 解析出的流量信息（已用流量、总流量、到期时间），以及完整结果文本预览，并支持复制配置与下载文件。
- **「原文转换」（辅助 Tab）**：
  - 直接粘贴 Clash YAML、Surge 配置、Base64 订阅或多行分享链接原文（**已移除本地文件上传入口**，也不在浏览器本地拉取订阅 URL）。
  - 点击「开始转换」或按 `Ctrl / ⌘ + Enter`，页面发起 `fetch('/api/convert?...', { method: 'POST', body: 原文 })` 调用纯文本转换，同样展示转换统计、流量信息（POST 模式服务端不透传上游 `Subscription-UserInfo`）、结果预览与下载；选项区共享目标、输出模式与 `include` / `exclude` 过滤（不展示链接模式专属的间隔、`skip_failed` 与订阅链接生成卡片）。


### 5.2 Admin 管理后台（随机入口路径）

- **开关与路径**：由 `SUBCONVERTER_ADMIN_ENABLED`（默认 `true`）控制是否挂载；页面路径由 `SUBCONVERTER_ADMIN_PATH` 定制，未配置时启动时随机生成形如 `/a-xxxxxxxxxxxx` 的路径。**首次登录成功后将当前后台路径写入 `.env` 固定**（重启保持不变），并在登录后的页面顶部**只显示一次**完整后台路径供手动保存（关闭或刷新后不再显示；路径一旦持久化到 `.env`，后续登录及进程重启后都不会再返回该提示）。后台页面 HTML 支持访问 `<adminPath>` 和 `<adminPath>/`。
- **隐藏入口**：首页 `index.html` 不再展示后台按钮或链接，只能通过在浏览器**手动输入完整后台路径**进入后台。
- **路径热修改**：登录后可在「运行配置 → 后台入口与凭证」中直接修改后台路径，提交后新路径立即生效（旧路径立即返回 404），并写回 `.env`；写入失败时仅内存生效并在界面与日志提示。路由分发按当前 `AdminPath` 动态匹配，无需重启进程。
- **登录凭证（重点）**：
  - 密码在进程启动时由 `GenerateRandomPassword(24)` 使用 **`crypto/rand`** 生成 24 位随机串，**仅保存在内存中**（`Manager.adminPassword`），**不写入 `.env`、配置快照或任何磁盘日志文件**。
  - 初始密码**仅在启动时打印一次到控制台 stdout**（`Admin URL`、`Username`、`Password` 横幅）。账号固定默认 `admin`（`SUBCONVERTER_ADMIN_USER` 可改），登录页用户名输入框**不再预填 `admin`**。注意：Docker 默认 `json-file` 日志驱动会把容器 `stdout`（含启动横幅）持久化到宿主机容器日志中，读取初始密码是依赖这一控制台通道的；如宿主机安全策略禁止落盘，可在取到密码后为容器配置非落盘日志驱动，并依靠后台 UI 的“重置密码”换用仅在内存显示一次的新密码。
  - 密码不可回查；登录后可在「后台入口与凭证」点击**重置后台密码**：后端生成新的 24 位随机密码、使旧密码与全部既有会话立即失效，并仅在本次重置响应与页面提示框中**显示这一次**新密码（不落盘、不写日志，后续任何接口都不再返回）。若未保存就关闭页面，需重启进程重新获取控制台随机密码。
  - 若 OS 环境变量显式设置了 `SUBCONVERTER_ADMIN_PATH`，其优先级高于 `.env`，重启后会覆盖 `.env` 中保存的路径。
- **会话与安全**：登录成功后下发名为 `subconverter_admin_session` 的 Cookie（`HttpOnly`、`SameSite=Strict`、`Path=/`，有效期 `SUBCONVERTER_ADMIN_SESSION_TTL`，默认 12h），会话 token 为 32 字节 `crypto/rand` 随机数的 hex，存于内存 map；用户名和密码比较使用 `subtle.ConstantTimeCompare` 防时序侧信道。登录接口有按 IP 限流：5 分钟内失败满 10 次即拒绝登录（返回 `429`）。所有受保护接口未登录返回 `401`（`{"error":"authentication required"}`）。

### 5.3 9 个 Admin API

挂载条件：`SUBCONVERTER_ADMIN_ENABLED=true`。除 login/logout/session 标注外，其余接口均要求已登录会话 Cookie；方法不匹配返回 `405`。

| 方法 | 路径 | 鉴权 | 说明 |
| --- | --- | --- | --- |
| `POST` | `/api/admin/login` | 否（受 IP 限流保护） | 请求体 JSON：`{"username":"...","password":"..."}`（body 上限 64KB）。成功返回 `{"ok":true,"user":"...","expires_at":"..."}` 并 Set-Cookie；进程内首次登录额外返回 `admin_path_once`（后台路径，仅一次）并尽力写回 `.env`；失败 `401`；限流 `429`；JSON 非法 `400` |
| `POST` | `/api/admin/path` | 是 | 修改后台页面路径：请求体 `{"path":"/new-path"}`（body 上限 64KB）。立即生效并写 `.env`；成功返回 `{"ok":true,"admin_path":"...","persisted":true,"config":...}`（写 `.env` 失败时 `persisted=false` 并附 `warning`）；非法/保留路径返回 `400` |
| `POST` | `/api/admin/password-reset` | 是 | 重置后台密码：生成新的 24 位随机密码并使旧密码与全部会话失效，返回 `{"ok":true,"password":"新密码"}`（仅此次返回明文，不落盘、不写日志） |
| `POST` | `/api/admin/logout` | 否 | 注销当前会话 Cookie（清除服务端内存会话并过期 Cookie），返回 `{"ok":true}` |
| `GET` | `/api/admin/session` | 是（Cookie 校验） | 查询当前会话状态，返回 `{"authenticated":true,"user":"...","expires_at":"<RFC3339>"}`；未登录 `401` |
| `GET` | `/api/admin/overview` | 是 | 返回 `{"config": <Config 快照>, "metrics": <运行指标快照>}`。`config` 包含 `env_file`、`env_file_loaded`、`addr`、`log_dir`、`log_level`、`allow_get_fetch`、`allow_private_fetch`、`max_body_mb`、`fetch_timeout_sec`、`admin_enabled`、`admin_path`、`admin_user`、`admin_session_ttl`（字符串如 `12h0m0s`）等，**不含密码**；`metrics` 包含请求方法/状态码计数、节点导出/跳过/降级累计、`skipped_reasons`/`degraded_reasons` 原因分布，以及按成功转换（2xx）目标统计的计数器：`target_mihomo`、`target_mixed`（`mixed`/`v2ray`/`base64` 及 UA 推断为 mixed 的成功次数）、`target_surge5`、`target_surge6` |
| `POST` | `/api/admin/config` | 是 | 内存热调参，请求体为 `RuntimePatch` JSON（字段均可选，body 上限 256KB），成功返回 `{"ok":true,"config":...}` |
| `POST` | `/api/admin/reload-env` | 是 | 重新读取启动时确定的 `.env` 文件并热更新内存配置，返回 `{"ok":true,"config":...}`；读取/校验失败返回 `400` |
| `GET` | `/api/admin/logs` | 是 | 读取当前活动日志文件尾部（最多回溯 512KB）的已脱敏日志行，Query 参数：`limit`（默认 100，最大 500，非正整数或非法值返回 `400`）、`level`（按级别过滤，如 `WARN`、`ERROR`，传 `all` 或留空表示不过滤）。返回 `{"lines":[...],"count":N}` |

> **指标口径说明**：`/sub` 与 `/api/convert` 的每次转换请求（含 GET/HEAD/POST 及参数校验失败等结果）都会计入 `metrics`；目标分布计数 `target_mihomo` / `target_mixed` / `target_surge5` / `target_surge6` 仅在返回 `2xx` 时累加，并同步展示在 Admin 页面的「目标客户端分布」卡片中。

#### 内存热调参（`/api/admin/config`）

可热更新的字段（JSON key）：

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `log_level` | string | `debug` / `info` / `warn` / `error`（大小写不敏感，自动转小写），变更后立即调用日志器 `SetLevel` 生效 |
| `allow_get_fetch` | bool | 开关 `GET / HEAD` 服务端 URL 拉取（同时作用于 `/sub` 与 `/api/convert`） |
| `max_body_mb` | int | `1..100` MB |
| `fetch_timeout_sec` | int | `1..120` 秒 |

内存调参只修改当前进程内存，不写回 `.env` 文件；进程重启后失效。

#### 热重载 `.env`（`/api/admin/reload-env`）

重读 `.env`（并叠加 OS 环境变量与启动 CLI overrides 的既有优先级规则）后：

- **可热重载**：`log_level`（同步刷新日志器级别）、`allow_get_fetch`、`allow_private_fetch`、`max_body_mb`、`fetch_timeout_sec`、`admin_user`（新用户名影响后续登录）、`admin_session_ttl`（影响新登录会话）以及 `env_file_loaded` / `last_reloaded_at` 状态字段。
- **保持当前内存值、重载不变**：`addr`、`log_dir`、`admin_enabled`、`admin_path`（由后台 UI 修改维护）以及**当前内存中的 Admin 密码**（不会被重载重置或写回文件）。CLI 传入的 `-addr`、`-log-dir`、`-log-level` 覆盖项在重载时仍保持最高优先级。

## 6. 日志与隐私脱敏说明

### 6.1 落盘位置与轮转策略

- **磁盘写入范围**：应用日志目录 `SUBCONVERTER_LOG_DIR`（默认 `./logs`，可由 `-log-dir` 覆盖）以及 `.env` 中的 `SUBCONVERTER_ADMIN_PATH` 键（首次登录固定与后台改路径时写入；写 `.env` 采用就地覆盖写入以兼容 Docker 单文件 bind mount）。程序不写入缓存、数据库、配置副本、订阅快照或临时业务文件；Admin 运行调参、会话与密码全部只在内存。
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
2. **完整订阅 URL、Query Token、URL 内嵌账号密码**：URL 字段仅记录 `RedactURL` 脱敏后的 `scheme://host#hash`；转换完成日志只记录路由路径（`r.URL.Path`，即 `/sub` 或 `/api/convert`）和计数指标，不记录完整 `RequestURI`（即不含 query 串）。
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
