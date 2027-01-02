# subconverter

轻量的订阅转换服务：把常见订阅链接转换为 mihomo / Clash、Surge 5/6、Loon、Quantumult X、Shadowrocket、sing-box、Surfboard 及通用 Base64 格式。编译为单个二进制运行，内嵌网页转换页与管理后台，无需外部运行依赖。

## 1. 快速启动

### 本地二进制（推荐）

```bash
# 编译（入口目录为 ./cmd/subconverter）
go build -o subconverter ./cmd/subconverter

# 直接运行，默认监听 :8080
./subconverter
```

启动后访问 `http://localhost:8080/` 使用网页转换工具。控制台会打印一次 **Admin URL、用户名（默认 `admin`）和随机初始密码**，请妥善保存。

常用命令行参数（优先级最高）：

| 参数 | 作用 | 默认值 |
| --- | --- | --- |
| `-addr` | 监听地址，如 `:8080`、`127.0.0.1:9000` | `:8080` |
| `-env-file` | 指定 `.env` 配置文件路径 | `./.env`（不存在则忽略） |
| `-log-dir` | 运行日志目录 | `./logs` |
| `-log-level` | 日志级别：`debug` / `info` / `warn` / `error` | `info` |
| `-template-dir` | 自定义模板目录 | `./templates` |

配置读取顺序：默认值 → `.env` 文件 → 系统环境变量（同名非空覆盖） → 命令行参数。可复制 `.env.example` 为 `.env` 后按需修改。

### Docker Compose

```bash
# 1. 准备配置文件；Linux 下若希望容器能写回后台路径，赋予容器用户写权限
cp .env.example .env
chown 10001:10001 .env

# 2. 构建并启动（默认映射宿主机 8080，可用 HOST_PORT=18080 修改）
docker compose up -d --build

# 3. 在日志中获取启动打印的一次性 Admin 密码和后台地址
docker compose logs subconverter
```

停止服务用 `docker compose down`。容器内监听固定为 `:8080`，修改外部端口请用 `HOST_PORT`，不要直接改容器内部 `SUBCONVERTER_ADDR`。

## 2. 网页转换（`/`）

浏览器打开 `http://localhost:8080/`：

1. 粘贴一个或多个订阅链接（每行一个或用 `|` 分隔）。
2. 选择目标客户端、规则模板（`balanced` / `region` / `whitelist` / `minimal`）和输出选项。
3. 页面实时拼出生成的订阅链接，支持一键复制、一键导入客户端，或点击「测试并预览」在线查看结果与剩余流量。

首页**不显示管理后台按钮**，后台只能通过手动输入后台地址进入。

网页与管理后台使用统一的线性图标（线宽 1.75，`currentColor`），独立 SVG 与交互预览页见 [`assets/icons/line/`](assets/icons/line/README.md)。

## 3. API 常规用法

`/sub` 和 `/api/convert` 功能完全等价。

**最常用（服务端拉取并转换）**：

```bash
# 转成 mihomo YAML（可保存到文件或直接填进客户端订阅地址）
curl -G "http://localhost:8080/sub" \
  --data-urlencode "target=mihomo" \
  --data-urlencode "url=https://example.com/sub?token=xxxx" \
  -o mihomo.yaml

# 合并多个订阅并转成 Surge 6
curl -G "http://localhost:8080/sub" \
  --data-urlencode "target=surge" --data-urlencode "ver=6" \
  --data-urlencode "url=https://example.com/a" \
  --data-urlencode "url=https://example.com/b" \
  -o surge.conf
```

也可直接把拼好的链接交给客户端定时拉取，例如：
`http://localhost:8080/sub?target=mihomo&url=https%3A%2F%2Fexample.com%2Fsub%3Ftoken%3Dxxxx`

常用查询参数：

| 参数 | 说明 |
| --- | --- |
| `url` | GET 时必填。上游订阅 URL（仅 `http`/`https`），可重复传入或用 `|` 分隔，最多 10 个 |
| `target` | 目标客户端：`mihomo`（兼容 `clash` 等别名）、`surge`、`loon`、`quanx`（`qx`）、`shadowrocket`（`sr`）、`singbox`、`surfboard`、`mixed`（通用 Base64 节点列表）、`auto`（按客户端 UA 自动识别） |
| `ver` | 仅 Surge 用：`5` 或 `6`（默认 `6`） |
| `template` | 规则模板名，默认 `balanced`（内置另有 `region`、`whitelist`、`minimal`） |
| `list` | `true` 时只输出节点列表，不输出完整配置骨架 |
| `include` / `exclude` | 按节点名称过滤的正则表达式，可重复传多个；`exclude` 优先 |
| `filename` | 自定义下载文件名（响应头 `Content-Disposition`） |
| `interval` | 自动更新间隔秒数，用于生成 Surge 托管首行和客户端刷新响应头 |
| `skip_failed` | `true` 时多个订阅中有失败或空订阅自动跳过，不整体报错 |
| `emoji` | `true` 自动补全并去重国旗 Emoji；`false` 移除节点名中的国旗 Emoji |
| `scv` / `udp` / `tfo` | 显式 `true`/`false` 统一覆写节点跳过证书验证（不放宽证书钉扎）、UDP 与 TFO |
| `append_type` | `true` 在节点名前追加协议前缀（如 `[SS]`、`[VLESS]`、`[HY2]`） |
| `sort` | `true` 按节点名称自然序排序 |
| `fdn` | 默认 `true`（自动过滤目标不支持的节点并返回 200）；设为 `false` 时禁止静默丢弃，若存在不支持或非法节点直接返回 `400` |
| `expand` | `true` 时拉取模板中的纯文本远程规则集并内联展开（sing-box 二进制 `.srs` 保持远程） |
| `rename` | 正则批量重命名，格式 `匹配正则@替换文本`（可重复传入或用 `` ` `` 分隔，最多 50 条） |

**POST 原文转换（可选）**：不方便暴露订阅 URL 时，也可把订阅原文或节点链接作为纯文本 body 直接 `POST /api/convert?target=mihomo`（此时服务端不拉取 `url` 参数），其余 `target`、`ver`、`include`、`exclude` 参数照常生效。`HEAD` 请求行为同 `GET` 但不返回正文。

其他简单接口：`GET /healthz` 健康检查；`GET /api/templates` 查看各客户端可用模板列表。

## 4. 自定义模板放在哪里？

默认放在运行目录下的 **`./templates`**（由 `SUBCONVERTER_TEMPLATE_DIR` 或 `-template-dir` 修改），按客户端分子目录存放：

```
templates/
├── mihomo/      # 扩展名 .yaml，例如 templates/mihomo/myoffice.yaml
├── singbox/     # 扩展名 .json
├── surge/       # 扩展名 .conf（loon / quanx / surfboard 同样为 .conf）
```

规则很简单：
- 文件名（去掉扩展名）就是模板名，调用时写 `?template=myoffice` 即可。
- 若与内置模板同名（如 `mihomo/balanced.yaml`），会覆盖该客户端的内置版本；换名则是新增模板。
- 模板里可使用 `{{PROXIES}}`、`{{ALL_NODES}}`、`{{AUTO_NODES}}`、`{{AI_NODES}}`、`{{REGION_GROUP_NAMES}}`、`{{REGION_GROUPS}}` 等占位符（内置示例见 `internal/emit/templates/`）。
- 修改或新增文件后，在管理后台「模板管理」里重载模板即可生效，无需重启程序。

Docker Compose 默认挂载的是 Docker 命名卷 `subconverter_templates`（`/app/templates`），**不是**宿主机的 `./templates` 目录——宿主机 `./templates` 下的文件不会自动出现在容器里。若要直接使用宿主机文件夹维护模板，把 `docker-compose.yml` 中注释掉的 `./templates:/app/templates` 挂载行启用（并先执行 `mkdir -p ./templates && chown -R 10001:10001 ./templates`）。

## 5. 专家模式与专属口令空间

- **专属口令空间**：首页切换至「专家模式」可自助领取或输入管理员签发的专属个人口令（`SC-...`，通过 `X-Space-Key` 鉴权，服务端仅存哈希并按目录隔离），管理名下全部专家方案。
- **混合源与可视化代理链**：每个方案支持上游订阅 URL 与静态节点文档（如自建落地节点）混合输入，并可可视化配置代理链（落地节点匹配正则 → 前置节点或策略组），自动按目标客户端原生语法输出（mihomo `dialer-proxy`、sing-box `detour`、Surge/Surfboard `underlying-proxy`、Loon `[Proxy Chain]`；含组介导防环检测）。
- **用自己的完整配置做模板**：支持 mihomo、sing-box、Surge、Surfboard、Loon、Quantumult X 的完整配置，可在「基础设置」上传配置文件，或从已填的订阅来源同步节点后选用识别出的完整配置；内置模板仍可正常选用。导入后节点组、分流规则、DNS 和其他设置都会载入对应编辑页供修改，并与其他来源的节点合并；节点组可用 `{{FILTER:正则}}`、`{{EXCLUDE:正则}}` 按名称动态选节点。原文件不落盘，拆分结果只在服务器内存暂存，TTL 为 30 分钟、每个空间最多保留 3 份（超出按最旧挤出），保存方案或放弃时立即删除，到期或超份也会自动清除；保存后方案只保留生成订阅所需的内容。换客户端输出（`?target=` 或按客户端 UA 自动识别）时不再适用导入的原模板，会改用目标客户端的内置模板，不兼容的 DNS、JSON 规则等也会被替换或丢弃并给出提示。自建节点文档上限为 512 KiB，上传配置带出的节点或自建节点超过该上限时会在导入、预览或保存时给出明确提示，建议改用订阅链接添加节点。
- **分流规则支持远程订阅**：在「分流规则」点「添加远程规则」填写规则集 URL 并选择目标策略，输出时自动写入对应客户端的声明（mihomo `rule-providers`、sing-box `route.rule_set`、Loon `[Remote Rule]`、Quantumult X `[filter_remote]`、Surge/Surfboard `RULE-SET`）。规则集由客户端自行下载，文件格式需与目标客户端匹配；sing-box 仅支持 `.srs` / `.json`。
- **固定短链订阅**：保存后生成只读固定短链 `/p/<sub_token>`（支持 `?target=` / `?ver=` / `?list=` 跨客户端复用），修改方案后客户端下次自动刷新即生效，并支持一键重置作废旧短链。
- **缓存与数据目录**：默认存放在 `./profiles`（`SUBCONVERTER_PROFILE_DIR` / `-profile-dir`）。原生二进制运行且仅使用无状态 `/sub` 时，会在首次创建专家空间时才惰性创建 `./profiles`；Docker 镜像则在构建期预建 `/app/profiles` 并通过 Compose 挂载可写命名卷以适配只读根文件系统。
- **后台独立权限开关**：管理后台「口令空间」分页提供全部治理开关的热生效控制——专家模式总开关、允许普通用户自助领口令、按 IP 限流开关、允许保存静态节点文档、单空间方案上限（默认 5）、总空间上限（默认 200）、僵尸空间自动清理开关与天数（默认 90 天）、缓存模式（`memory`/`disk`/`off`）与缓存 TTL，以及手动签发/吊销口令与清理僵尸空间。
- **总空间额度预留**：用户自助领取的空间最多使用总额度的 90%（预留 `max/10` 给管理员，总额度小于 10 时不预留）；管理员签发的空间可使用全部额度，配额满时均返回相同的配额超限错误。

## 6. 管理后台

- **地址**：默认是启动随机生成的路径（形如 `/a-xxxxxxxxxxxx`，可用 `SUBCONVERTER_ADMIN_PATH` 指定）。首次登录成功后路径会自动写入 `.env` 固定（重启不变），并在页面顶部只提示一次；首页不提供入口，需手动输入 URL。
- **登录与密码**：用户名默认 `admin`（登录框不预填），初始密码在启动时随机生成并只打印一次到控制台（stdout），不写入 `.env` 或应用自身的日志文件（但容器日志驱动会收集 stdout，见下方「Docker 注意」）。登录后可在后台重置密码（新密码只显示一次，旧密码立即失效）或手动修改后台路径。
- **常用功能**：查看运行指标与最近日志、在线调整日志级别 / 超时 / 请求体上限等运行参数、重载模板与重载 `.env`。「重新加载 `.env`」会热更新常规配置，但后台路径、端口与当前密码保持当前内存值。
- **Docker 注意**：`.env` 默认以 `:rw` 挂载到容器 `/app/.env`，需保证宿主机文件对容器用户 `10001` 可写；若权限不足，后台改路径只会本次进程内存生效。另外 Docker 默认日志驱动会把启动时打印密码的控制台横幅收集到宿主机容器日志，介意的话可在记录密码后配置非落盘日志驱动并用后台「重置密码」换用新密码。

## 7. 常用 `.env` 配置项

```dotenv
SUBCONVERTER_ADDR=:8080
SUBCONVERTER_LOG_DIR=./logs
SUBCONVERTER_LOG_LEVEL=info
SUBCONVERTER_TEMPLATE_DIR=./templates
SUBCONVERTER_DEFAULT_TEMPLATE=balanced
SUBCONVERTER_PROFILE_DIR=./profiles
SUBCONVERTER_EXPERT_ENABLED=true
SUBCONVERTER_EXPERT_SELF_REGISTER=true
SUBCONVERTER_EXPERT_IP_RATE_LIMIT=true
SUBCONVERTER_EXPERT_MAX_PROFILES_PER_SPACE=5
SUBCONVERTER_EXPERT_MAX_SPACES=200
SUBCONVERTER_EXPERT_EXPIRE_ENABLED=true
SUBCONVERTER_EXPERT_EXPIRE_DAYS=90
SUBCONVERTER_EXPERT_ALLOW_STATIC_NODES=true
SUBCONVERTER_EXPERT_CACHE_MODE=memory
SUBCONVERTER_EXPERT_CACHE_TTL_SEC=300
SUBCONVERTER_ALLOW_GET_FETCH=true
SUBCONVERTER_ALLOW_PRIVATE_FETCH=false
SUBCONVERTER_MAX_BODY_MB=20
SUBCONVERTER_FETCH_TIMEOUT_SEC=15
SUBCONVERTER_TRUSTED_PROXIES=
SUBCONVERTER_ADMIN_ENABLED=true
SUBCONVERTER_ADMIN_PATH=
SUBCONVERTER_ADMIN_USER=admin
SUBCONVERTER_ADMIN_SESSION_TTL=12h
```

说明：
- `SUBCONVERTER_ALLOW_PRIVATE_FETCH=false` 默认禁止服务端拉取内网/回环地址（防 SSRF），拉取家庭内网订阅时需改为 `true`。
- `SUBCONVERTER_ALLOW_GET_FETCH=false` 除禁止通过 `url` 参数拉取订阅外，也会同时禁用规则展开（rule-provider 规则集/远程规则）的出站请求。
- `SUBCONVERTER_TRUSTED_PROXIES`：逗号分隔的可信反向代理 IP/CIDR，默认空（只按 `RemoteAddr` 识别客户端 IP，不解析 `X-Forwarded-For`）。非空时仅当直接对端属于可信代理才解析 `X-Forwarded-For`（从右往左跳过可信代理，取第一个不可信地址，非法值回退到对端 IP），同时允许可信代理用 `X-Forwarded-Host` 参与后台 Origin 校验；请只填入真正受控的代理网段，否则伪造 `X-Forwarded-For` 会导致后台与专家模式的按 IP 限流失效。
- 转换接口（`/sub`、`/api/convert`、`/p/`、专家预览）有内置上限：全局并发 64，单个客户端 IP 并发 16，排队超过 2 秒返回 `503` 和 `Retry-After`；单次转换超过 50000 个节点或输出超过 64 MiB 返回 `413`。**部署在反向代理后必须配置 `SUBCONVERTER_TRUSTED_PROXIES`**，否则所有用户会被识别为代理 IP，共用同一份 16 并发和限流额度。
- `SUBCONVERTER_ADMIN_SESSION_TTL` 为登录会话有效期；上述 `SUBCONVERTER_EXPERT_*` 开关均可在管理后台热调整生效。

## 8. 开发与测试

```bash
go test ./...                 # 运行全部测试
go build ./...                # 编译全部包
codegraph sync .              # 代码变动后同步 .codegraph 索引
codegraph explore "<关键词>"  # 基于 CodeGraph 查询符号与调用关系
```
