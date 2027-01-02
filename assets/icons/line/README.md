# subconverter 线性图标集

为 subconverter 界面绘制的一套统一线性图标（共 **40 个**），按 Kubai Icons 线性规范绘制：24×24 网格、圆头端点、圆角连接、统一线宽，导出默认线宽 **1.75**（与网页原有 `stroke-width="1.75"` 一致），颜色使用 **`currentColor`**，自动跟随文字颜色和深浅色主题。

![图标总览](preview.png)

## 文件

| 路径 | 说明 |
| --- | --- |
| `svg/*.svg` | 40 个独立静态 SVG，线宽 1.75，描边 `currentColor`，`viewBox="0 0 24 24"`，不依赖脚本或外部样式 |
| `preview.html` | 独立交互预览页（浏览器直接打开）：悬停播放含义动效，点击图标复制当前线宽/变体的 SVG；可切换线宽（1.5–2.5，默认 1.75）、线性/双色/面性变体、颜色、尺寸和深浅色背景 |
| `preview.png` | 40 个图标在四种变体、24px 与 16px 下的总览图 |
| `src/subconverter.mjs` | 图标绘制定义源文件（基于 Kubai 线性引擎 `kit.mjs` / `parts.mjs` 编写） |

## 图标清单

### 订阅与转换（9）

| 文件名 | 中文含义 | 界面场景 |
| --- | --- | --- |
| `convert` | 订阅转换 | 品牌标记、格式转换（上右下左两支箭头） |
| `link` | 订阅链接 | 上游订阅地址、固定短链 |
| `copy` | 复制 | 复制订阅地址、复制口令、复制密码 |
| `check` | 完成 | 复制成功反馈、校验通过 |
| `send` | 导入客户端 | 一键导入 Clash / Surge / sing-box 等客户端 |
| `upload` | 上传 | 上传配置文件、导入本地模板 |
| `download` | 下载 | 下载配置、查看/导出结果 |
| `external-link` | 打开链接 | 外部链接、在新窗口打开地址 |
| `refresh` | 刷新 / 重载 | 刷新指标、同步节点、热重载模板或 `.env` |

### 界面与导航（10）

| 文件名 | 中文含义 | 界面场景 |
| --- | --- | --- |
| `sun` | 浅色主题 | 切换到浅色模式 |
| `moon` | 深色主题 | 切换到深色模式 |
| `chevron-down` | 展开 | 下拉框、更多选项折叠 |
| `chevron-up` | 收起 | 规则上移、收起面板 |
| `chevron-right` | 进入 / 展开 | 附加参数、进入下一级 |
| `arrow-left` | 返回 | 返回工作台 |
| `x` | 关闭 / 移除 | 删除成员、关闭提示 |
| `plus` | 新建 / 添加 | 新建方案、添加节点组、添加规则 |
| `search` | 搜索 | 搜索节点、空间或模板 |
| `log-out` | 退出登录 | 后台退出登录 |

### 节点、规则与分流（9）

| 文件名 | 中文含义 | 界面场景 |
| --- | --- | --- |
| `server` | 节点 / 服务器 | 节点列表、自建落地节点 |
| `layers` | 节点来源 | 多订阅与静态节点混合来源 |
| `proxy-chain` | 代理链 | 前置/落地中继链（对角三节点逐跳连接） |
| `layout-grid` | 节点组 / 策略组 | 策略组、节点分组管理 |
| `filter` | 节点过滤 | include / exclude 过滤条件 |
| `split` | 分流规则 | 分流规则与规则集分发 |
| `globe` | DNS / 网络 | DNS 配置、远程规则集、网络策略 |
| `sliders` | 高级选项 | 输出设置、更多选项、参数微调 |
| `code` | 正则重命名 | 正则表达式批量重命名 |

### 口令空间与安全（6）

| 文件名 | 中文含义 | 界面场景 |
| --- | --- | --- |
| `key` | 专属口令 | `SC-...` 口令、签发/吊销口令 |
| `folder` | 口令空间 | 个人口令空间、专家方案目录 |
| `shield-check` | 权限治理 | 治理开关、权限与安全策略 |
| `lock` | 登录 / 密码 | 管理后台登录、密码保护 |
| `save` | 保存方案 | 保存专家方案、保存配置 |
| `trash` | 删除 / 清理 | 删除方案、删除规则、清理僵尸空间 |

### 配置与运行管理（6）

| 文件名 | 中文含义 | 界面场景 |
| --- | --- | --- |
| `file-text` | 配置模板 | 模板管理、上传的 YAML/JSON/conf 配置 |
| `settings` | 运行配置 | 运行参数设置、常规设置 |
| `terminal` | 运行日志 | 日志查看、终端输出 |
| `chart-bar` | 运行概览 | 运行指标、客户端/跳过原因分布统计 |
| `clock` | 缓存 / 有效期 | 缓存 TTL、会话有效期、更新间隔 |
| `info` | 提示信息 | 提示横幅、注意事项 |

## 使用方式

### 内联使用（推荐）

把 `svg/<名字>.svg` 的内容直接粘贴进 HTML，把根标签上的 `width` / `height` 改成需要的像素值（如 `16` 或 `14`），或放进 `.icon` 容器：

```html
<span class="icon" aria-hidden="true"><svg width="14" height="14" viewBox="0 0 24 24" aria-hidden="true">...</svg></span>
```

改色只需给父元素设置 CSS `color`，描边会自动跟随：

```css
.icon { color: #2563eb; }      /* 单色图标 */
.btn-danger { color: #dc2626; }
```

> 部分带遮挡/切口的图标（如 `copy`、`sliders`）内部含 `<mask>`，同一页面多次内联同一个文件时，请给 `id` 和 `url(#...)` 加不同前缀，避免重复 ID。

### `<img>` 使用

```html
<img src="assets/icons/line/svg/convert.svg" width="16" height="16" alt="">
```

`<img>` 模式下 `currentColor` 默认呈黑色；需要自定义颜色时改用内联方式，或在预览页选好颜色后复制带色值的 SVG。

## 已集成到项目界面

40 个图标中有 39 个已直接用在 `internal/server/web/index.html` 和 `internal/server/web/admin.html` 的界面里（`search` 因界面暂无搜索框，作为通用预留图标保留）：

- `index.html`
  - 品牌标记、深浅色主题切换、错误提示、查看结果、复制订阅地址、更多选项与「正则重命名」下拉箭头；
  - 7 个专家模式分区侧栏标签（基础设置 `sliders`、节点来源 `layers`、代理链 `proxy-chain`、节点组 `layout-grid`、分流规则 `split`、DNS `globe`、其他设置 `info`）；
  - 全部卡片与分区标题（订阅参数 `convert`、输出设置 `send`、节点过滤 `filter`、高级选项 `sliders`、生成结果 `link`、基础设置 `settings`、用自己的配置做模板 `file-text`、节点来源 `server`、代理链 `proxy-chain`、节点组 / 策略组 `layout-grid`、分流规则 `split`、DNS 配置 `globe`、其他设置 `info`）；
  - 操作按钮：7 个「导入客户端」按钮（含专家短链动态生成的按钮）用 `send`；清空/删除用 `trash`；复制用 `copy`；新建/添加用 `plus`；刷新/同步/重置/恢复默认用 `refresh`；上传/改用内置模板用 `upload` / `file-text`；正则重命名与文本编辑用 `code`；口令相关用 `key` / `folder`；知道了用 `check`；固定短链用 `external-link`。
- `admin.html`
  - 顶栏品牌、返回工作台、刷新、深浅色主题、退出登录；
  - 登录卡片标题与登录按钮（`lock`）；
  - 5 个后台分页标签（运行概览 `chart-bar`、运行配置 `settings`、口令空间 `key`、模板管理 `file-text`、运行日志 `terminal`）；
  - 全部卡片标题（目标客户端分布 `chart-bar`、跳过原因分布 `filter`、降级原因分布 `info`、运行策略 `settings`、后台入口路径 `link`、启动配置 `file-text`、危险操作 `trash`、权限与治理开关 `shield-check`、空间治理列表 `folder`、运行日志 `terminal`）；
  - 操作按钮：保存类 `save`、复制类 `copy`、刷新/重载类 `refresh`、口令签发 `key`、清理/删除 `trash`、新建 `plus`、设为默认 `check`、关闭 `x`、重置密码 `lock`、退出/重新登录 `log-out`、修改后台路径 `link`，以及「缓存有效期（秒）」标签的 `clock` 图标与空间列表的「吊销」按钮（`trash`）。
- 所有按钮文字由 JS 动态更新（保存中… / 已复制 / 生成中… 等）时，通过 `.btn-label` 只替换文字节点，图标不会被覆盖；内联 SVG 全部内嵌在 HTML 中，无额外网络请求，保持单二进制 `go:embed` 部署方式不变。

## 自检结果

使用 Kubai 线性自检脚本 `check.mjs`（无头 Chrome）对全部 40 个图标运行：

- **结果：通过，`Findings` 为空（无未处理 findings）。**
- 覆盖范围：线宽 `1.5 / 1.75 / 2 / 2.25 / 2.5` 五档 × 线性（`outline`）与面性（`fill`）变体；测量关键参考线、视觉尺寸、中宫与部件间距、画布边界、墨量权重、统一线宽、常规字重整像素、光学中心、面性镂空细边/残片（sliver）、切开后碎段（stub）、端点穿出（poke/stray）及动效越界/穿出帧检查。
- 状态分类（`states.mjs`）：40 个图标均归类为一次性界面动作/入口（不提供双状态切换外观），检查无告警。
- 按规则用 `allow` 声明并已人工核对截图确认的有意项：
  - `key` `allow.optical`：钥匙柄重杆轻，实心柄在右上导致光学重心略偏（原 Kubai 钥匙图标同样声明）。
  - `globe` `allow.poke`：悬停经线绕球转动时，转到边缘的经线端点与赤道端点短暂重合（原 Kubai 地球图标同样声明；逐帧图 `frames.png` 上该时刻仍有红色文字提示，但属此已声明项）。
  - `chevron-down` / `chevron-up` / `chevron-right` / `arrow-left` / `x` / `plus` / `check` / `proxy-chain` / `search` / `moon` / `split` / `folder` 的 `allow.keyline` 或 `allow.size`：折角、叉号、加号、对勾、斜放箭头等开放或窄长形状外接框与参考框的固有比例差（如折角宽 18 而非 20、叉号外框 18、代理链三节点呈窄带凸包），均已在 24px / 16px 和全档线宽下核对清晰可辨。
- 项目验证：`go build ./...`、`go test ./...` 全部通过；两个 HTML 页面的内联脚本通过 `node --check` 语法检查，页面无重复 `id`；已用无头 Chrome 截图核对桌面侧栏、后台标签（含深色模式）和按钮的实际显示效果。

## 修改与重新导出

`src/subconverter.mjs` 依赖 Kubai 线性引擎（`kit.mjs`、`parts.mjs`、`smooth.mjs`）。修改图标后，在 Kubai `styles/line` 的独立工作副本中放入 `src/subconverter.mjs`，将其 `ALL` 指向本文件的 `SET_ICONS`，然后执行：

```bash
node check.mjs
node export.mjs --only convert,... --stroke 1.75 --variant outline --color currentColor --out 目标目录
```

导出参数对应关系：项目默认使用 `--stroke 1.75 --variant outline --color currentColor`；需要其他粗细（如正文档 2）或线宽随文字字重变化时，可用 `--stroke 2` 等重新导出，也可在 `preview.html` 里切换后逐个复制。

## 许可说明（Kubai Icons License）

- 本套图标使用 Kubai Icons 线性技能绘制；图标版权归 subconverter 项目所有，可自由用于 subconverter 产品（包括商业用途，无需署名）。
- 按 Kubai Icons License 第 3(b) 条，本套图标属于 **subconverter 单一产品的图标集/设计系统**，可以随产品使用与分发。
- **请勿**把本套 SVG 原封不动地作为通用图标包、npm 通用图标库、Figma 社区素材包或素材站商品单独发布或出售；如需这样做，须先取得 Kubai087 的书面许可（LICENSE 第 3 条）。

---

绘制规范基于 Kubai Icons（Copyright © 2026 Kubai087, Kubai Icons License）。
