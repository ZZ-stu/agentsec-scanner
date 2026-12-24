# AgentSec Scanner

> **本地优先（Local-First）的 AI 智能体安全扫描、AI-BOM 资产盘点与可逆修复桌面控制台及无头 CLI**

`v1.0.0` · 规则包 `agentsec.quick.2026.12.1`（137 条内置规则）· 支持 **Windows（含 WSL）/ macOS / Linux** · Vue 3 + Electron + Headless CLI + Node.js Sidecar Worker + Tree-sitter WASM AST + 内置离线 ONNX 语义复核 + Ed25519 签名深度插件

AgentSec Scanner 能够自动发现本机及运行中 Windows WSL 发行版内安装的各类 AI 编程智能体、桌面宿主、CLI 工具、MCP 服务与共享 Skill 仓库，在纯本地离线隔离环境中执行 **27 项分层分析器（23 项默认离线启用 + 4 项可选增强）与 137 条可全局启停的内置规则**：涵盖多语言 Tree-sitter AST 语义精校、JSONC/TOML/YAML 零依赖有界解析、PowerShell/CMD 反混淆、函数作用域与跨文件污点分析、内置离线 ONNX 提示注入复核、Windows 只读 ACL 权限审计、无解压内存归档脚本检查、全量 AI-BOM（子代理 / MCP / Hooks / 指令 / 记忆）资产对账以及 Ed25519 签名深度插件分析；同时提供 **11 项**可预览 Diff 的保格式可逆修复向导、本地隔离区、SHA-256 防篡改指纹信任与漂移确认闭环、**无头 CLI（CI/CD 门禁）** 以及 **HTML / Markdown / OASIS SARIF 2.1.0 / JSON** 四格式脱敏报告导出。

> **隐私与安全承诺**：默认纯离线运行，所有扫描与修复均在本机完成。Renderer 渲染层不持有 Node.js 或文件系统权限（`contextIsolation: true`、`nodeIntegration: false`、`sandbox: true`）；原始密钥绝不落盘，预览与报告自动对国内外云凭据、Webhook 密钥、长 JWT/JWE 与 PEM 私钥块脱敏。Windows 下已支持通过 `icacls.exe` 执行只读 ACL 权限静态审计（仅自动修改 Windows ACL 仍需人工收敛，不误用 POSIX `mode` 替代），其余所有发现、分析、修复、隔离与导出能力均在三平台完整可用。

---

## 目录

- [核心能力一览](#核心能力一览)
  - [1. 多平台智能体发现与全机态势盘](#1-多平台智能体发现与全机态势盘)
  - [2. 27 项分层静态、AST 与离线语义分析引擎](#2-27-项分层静态ast-与离线语义分析引擎)
  - [3. 可逆修复向导、隔离区与 SHA-256 指纹信任](#3-可逆修复向导隔离区与-sha-256-指纹信任)
  - [4. 无边框现代化安全控制台与全功能设置中心](#4-无边框现代化安全控制台与全功能设置中心)
- [可选扫描增强策略](#可选扫描增强策略)
- [系统架构与安全边界](#系统架构与安全边界)
- [快速开始](#快速开始)
- [常见问题与启动排查](#常见问题与启动排查)
- [校验、测试与打包命令](#校验测试与打包命令)
- [项目目录结构](#项目目录结构)
- [开源致谢与设计文档](#开源致谢与设计文档)

---

## 核心能力一览

### 1. 多平台智能体发现与全机态势盘
- **44 类主流智能体一等适配器**：覆盖 OpenClaw、Hermes Agent（`.hermes`）、Claude Code（含伴随配置 `~/.claude.json`）、Claude Desktop、OpenAI Codex、Google Antigravity、Gemini CLI、Cursor、Windsurf、Trae / Trae CN、Qoder / Qoder CN、WorkBuddy（含 `.workbuddy-ai`）、CodeBuddy、GitHub Copilot、VS Code Agent Host、Cline、Roo Code、Kilo Code、Continue、Kiro、OpenCode、Qwen Code、Goose、Aider、Cherry Studio、AnythingLLM、LM Studio、Ollama、Zed、Augment、通义灵码、MarsCode、文心快码、CodeMoss、`.agents` 共享 Skill 仓库、Skills Manager、CC Switch 等；
- **Windows WSL 自动发现与自选目录智能拆解（`asset-discovery` v2）**：在 Windows 下非阻塞探测运行中的 WSL 发行版并自动发现其中的 Linux 智能体目录（支持 `AGENTSEC_WSL_ROOTS` / `AGENTSEC_DISABLE_WSL=1` 控制）；自动识别未列入清单的新兴智能体（含 `hook` / `subagent` 强特征识别），过滤空壳、纯日志残留与普通业务仓库；点击「添加目录」时自动调用 `asset-discovery` v2 有界特征识别引擎（17 类高频宿主 / 12 类核心资产 + AI-BOM 画像）精准定型并安全拆分多实例；
- **全机态势总览与统一 5 组分类（Posture Dashboard）**：首页内置**自适应四态态势横幅**（待扫描 / 安全 / 注意 / 高危）、高危评分封顶提示（并优化 0 风险轻微部分覆盖评分下限）、情景化主操作按钮（CTA）与**可点击 KPI 卡片**；按 `adapterId` 统一归类为 **编程与 IDE / 桌面与通用智能体 / Skill 与 MCP / 项目工作区 / 其他目录** 5 个清晰分组，支持「全部扫描」多核并发与单应用增量重扫。

### 2. 27 项分层静态、AST 与离线语义分析引擎
- **137 条全局可配置内置规则**：全部内置规则统一纳入 `rule-catalog.ts` 管理，用户在设置中心禁用的规则（`disabledRuleIds`）会在所有扫描器路径全局生效；
- **多语言 Tree-sitter WASM AST、YAML 解析与 PowerShell/CMD 反混淆**：
  - 基于 `web-tree-sitter` + `@vscode/tree-sitter-wasm` 实现 **Python / JavaScript / TypeScript / TSX / Bash** 5 语言真实语法树解析，支持注释与 Docstring 屏蔽、常量折叠、反射调用与 JS `new Function(...)` 动态执行还原、标准 API 鉴权识别、AST 级路径与系统命令审计及压缩产物/宿主运行时隔离；
  - 新增零依赖有界 **YAML 解析器（`yaml-lite.ts`）**，覆盖 `.continue`、`.aider.conf.yml` 等 YAML 配置与 MCP 定义；
  - 新增 **PowerShell / CMD 反混淆器（`ps-deobfuscate.ts`）**，还原反引号/脱字符插桩与字符串拼接混淆，并检测 Windows LOLBins（`mshta`、`regsvr32`、`rundll32`、`bitsadmin`）；
- **内置开箱即用的纯离线 ONNX 提示注入语义复核（`onnx-semantic-guard`）**：仓库直接交付经动态 INT8 量化压缩（约 27.6 MB，带 `manifest.json` SHA-256 完整性校验）的 BERT-small 提示注入分类权重，构建阶段同步打包目标平台自包含 `onnxruntime-node` 运行时，克隆或安装后无需联网/Python/外部依赖即可纯离线本地推理（单次 ~2–3 ms），结合中英双语防御性文档上下文分析自动过滤安全指南/测试样例误报；
- **函数作用域污点流与跨文件多跳追踪**：函数级词法作用域隔离 + 哈希/脱敏净化器感知（`sha256` / `redact` / `len`）+ Python / JS / TS 跨文件 `export -> import` 凭据外传多跳追踪；
- **多智能体配置、Hook、国内外云凭据与 Windows 只读 ACL 审计**：原生零依赖解析 JSONC / TOML / YAML 配置（空文件或纯 BOM 自动视为空对象），检测网关暴露、沙箱关闭、`approval_policy = "never"`、`bypassPermissions`、宽泛 `Bash(*)`、Hook 数据外传命令、`.pem`/`.key` 明文私钥以及阿里云 `LTAI...`、腾讯云 `AKID...`、国产 `sk-...`、企业微信/钉钉/飞书/Slack Webhook 密钥；Windows 下通过 `icacls.exe` 执行只读 ACL 审计（并精准收窄敏感路径避免插件普通 JS 文件耗尽检查配额）；
- **全形态 MCP 静态审计、本地源码投毒与运行态对账**：兼容 `mcpServers`、`mcp_servers`、VS Code `servers` 对象/数组、`context_servers` 与 YAML/项目级配置，检测危险启动命令、未锁版本动态包（`npx`/`uvx`/`bunx`）、明文凭据、无 TLS 远程连接、超时缺失、工具投毒与**本地 MCP 启动脚本源码投毒**；支持对比静态声明与宿主观测状态，识别「停用但仍生效」「未声明却加载」等偏差；
- **全量 AI-BOM 资产台账（Inventory）**：解析子代理定义与权限继承链、已扫/未扫扩展包体、MCP 静动态对账，以及 **Hooks / Instructions（CLAUDE.md、AGENTS.md、Cursor/Windsurf/Cline/Copilot 规则等）/ Memories** 资产清册与三层暴露面汇总；
- **SkillSpector 静态增强能力**：
  - **TP1–TP4 Unicode 隐写与视觉欺骗**：检测 Plane 14 Unicode Tag 隐形提示注入（ASCII Smuggling）、Trojan Source 双向控制符、零宽字符拆分混淆与西里尔同形异义字仿冒；
  - **LP1–LP4 最小权限偏差**：比对 `SKILL.md` Frontmatter / `metadata.json` 权限声明与脚本实际联网/子进程/凭据读取行为，区分无限制通配权限（高危）与普通 `Bash` 权限（中危提醒）；
  - **SC8 / SC10 供应链静态检查**：识别扩展目录内无对应源码的 `.pyc`/`.pyo`/`.pyd`/`.wasm` 孤立字节码及未锁定 Commit SHA 的可变 Git 依赖；
- **Snyk `agent-scan` 关联分析与漂移确认闭环**：
  - **Rug-Pull 基线钉扎与持久化漂移确认**：建立本地 SHA-256 指纹基线，未确认的漂移会持续保留旧基线并记录 `pendingDrift`（防止二次扫描丢失告警），支持在界面一键「确认为正常更新」或直接停用高危 MCP；宿主官方内置 Skill 升级与用户授权修复后自动同步刷新基线；
  - **跨组件毒性攻击链（Toxic Flows）**：关联同一智能体上的「外部不可信输入源」与「免人工确认的高权限执行策略」；
- **零落盘归档内存审查与只读记忆库检查**：免解压检测 ZIP/TAR/TGZ 路径穿越、符号链接与解压炸弹，并支持对有界 ZIP 归档内的脚本执行**零落盘内存安全扫描**；只读扫描 `MEMORY.md` 文本记忆（含防御性否定语境降噪）与 SQLite 记忆库（依赖 Node.js 内置 `node:sqlite`）；
- **Phase 2 签名深度静态插件（`agentsec.analyzer.v1`）**：构建期由内存态临时 Ed25519 密钥对自动签名绑定，无需安装 Python，在独立子进程中执行近邻窗口 YARA 行为规则（排除 `127.0.0.1` 回环端口探测误报）、Python/JS/TS 跨文件模块 `export -> import` 多跳污点传播、反射混淆 AST 检查以及 7z/RAR/加密/嵌套归档识别；
- **SQLite 增量缓存、四态基线对比与多格式合规导出**：基于 `node:sqlite` WAL 按文件哈希加速重复扫描，自动与上次基线对比（`新增 / 仍在 / 已解决 / 本次未覆盖`），全量告警映射 **OWASP MCP Top 10** 与 **OWASP SKILL Top 10**，并支持一键导出 **HTML / Markdown / OASIS SARIF 2.1.0 / JSON** 四种脱敏报告。

### 3. 可逆修复向导、隔离区与 SHA-256 指纹信任
所有变更均遵循 **先预览 Diff / 影响说明 → 自动备份或移入隔离区 → 应用变更 → 自动复扫闭环验证 → 随时一键撤回/回滚** 流程：

| 修复能力（Recipe） | 作用说明 | 默认策略 |
| :--- | :--- | :--- |
| `strip-unicode-poisoning` | 清除隐形 Unicode Tag / 双向控制符等隐写投毒字符 | 无感安全修复（默认勾选） |
| `add-mcp-timeout` | 为缺少超时保护的 MCP 配置补全合理超时参数 | 无感安全修复（默认勾选） |
| `tighten-file-permissions` | 收紧敏感配置文件与凭据的 POSIX 权限（Windows 支持只读 ACL 审计并给出人工收敛指引） | 无感安全修复（默认勾选） |
| `harden-json-config` / `harden-toml-config` | 加固高危审批策略与敏感工具放行（保留原缩进与 JSONC/TOML 注释，并对 VS Code 派生配置提示重启覆写风险） | 需用户确认后按需勾选 |
| `harden-subagent-permissions` | 自动收敛 Markdown Frontmatter（`.md`）与 JSON/JSONC 子代理定义的高危权限（保原格式与字节级回滚） | 需用户确认后按需勾选 |
| `redact-mcp-secrets` | 将 `.json`/`.jsonc`/`.toml` 配置中的明文凭据脱敏替换为环境变量引用（含 Codex `experimental_bearer_token` → `env_key`） | 需用户确认后按需勾选 |
| `remove-dangerous-hook` | 移除存在命令注入/越权风险的危险 Hook | 需用户确认后按需勾选 |
| `disable-mcp-server` | 安全停用高危或投毒 MCP 服务（自动适配 `disabled: true` / OpenCode & TOML `enabled: false`） | 需用户确认后按需勾选 |
| `quarantine-skill` / `quarantine-file` | 将高危技能目录或可疑文件移入本地隔离区（不永久删除，支持多配置根） | 需用户确认后按需勾选 |

- **本地隔离区**：记录完整原路径、文件数与 SHA-256 清单，支持「还原并加入信任」「仅还原」以及带二次确认防误触的「彻底删除」；
- **SHA-256 指纹信任区**：支持按「单条规则 / 文件 / 整个技能目录」建立内容指纹白名单；一旦文件或技能被上游静默修改，信任自动失效并立刻恢复告警；
- **授权修复基线联动**：经用户确认执行的脱敏、加固或停用操作完成后，自动更新对应配置的 Rug-Pull 指纹基线，复扫闭环不再触发误报；
- **历史扫描归档（最近 40 份）**：历史报告自动进入只读快照模式，防止基于过期报告误改当前配置。

### 4. 无边框现代化安全控制台与全功能设置中心
- **无边框一体化桌面窗口与三态主题**：采用无边框原生标题栏融合设计，支持「浅色 / 跟随系统 / 深色」三态无缝切换，内嵌离线可变字体（Plus Jakarta Sans + Noto Sans SC + JetBrains Mono）与 15+ 主流智能体品牌矢量图标；
- **全功能设置中心（5 大分区，唯一入口收敛）**：左下角保留唯一「设置」入口（顶栏与侧栏状态卡为纯只读展示），支持快速/标准/深度三档扫描预设、单文件体积上限、目录/路径排除项白名单、137 条内置规则全局开关目录、HTML/Markdown/SARIF/JSON 四格式脱敏报告导出、本机 Ollama 连通检测、增量扫描缓存清理、本地隐私安全承诺与实时引擎自检；
- **智能混合单视图研判台（Master-Detail）**：
  - 按 `高风险 / 中风险 / 低风险` 吸顶分区，**单条命中直接平铺直达、同规则多条命中自动归并折叠**，全列严格左对齐且隐藏多余英文规则 ID 噪音，并将低敏感提醒统一标注为「能力提示」；
  - 列表直接标识「可修复」与「新」角标，右侧选中告警即自动内联展示**脱敏原文上下文与红线命中高亮**（自动打码国内外云凭据、Webhook 密钥、长 JWT/JWE 与 PEM 私钥块）、操作优先的修复引导条与 Rug-Pull「确认为正常更新」按钮，支持一键复制路径/规则 ID 及在系统文件夹中定位；
  - **OWASP Top 10 交互下钻**：点击任意 OWASP 分布条形即可跳回研判台并自动过滤对应告警；
  - **全量 AI-BOM 资产台账与 27 项引擎透视**：台账卡片化展示「三层暴露面汇总 / 子代理 / MCP 对账 / Hooks / 指令文件 / 记忆库 / 扩展与 Skill / 未扫区域」；分析引擎明细支持按「全部 / 有检出 / 降级或跳过」快速筛选。

**常用快捷键：**

| 快捷键 | 功能 |
| :--- | :--- |
| `Ctrl + K`（Windows/Linux）/ `⌘ + K`（macOS） | 聚焦顶部全局搜索框（支持按智能体、规则 ID、OWASP 标签、路径等筛选） |
| `↑` / `↓` 或 `J` / `K` | 在「风险处置台」中快速上下切换告警项 |
| `Esc` | 关闭当前打开的修复预览、批量向导、策略弹窗或下拉菜单 |

---

## 可选扫描增强策略

核心静态与深度插件分析默认**纯离线全开**；以下 5 项增强能力默认关闭，可在左侧底部 **「设置」→「扫描引擎与策略」** 中按需开启：

| 增强开关 | 配置项 | 说明 |
| :--- | :--- | :--- |
| OSV.dev 依赖漏洞（CVE）查询 | `enableOsvSupplyChain` | 联网批量核对 lockfile / requirements 第三方包漏洞（带 24h 本地缓存） |
| 本机 Ollama 离线语义复核 | `enableOllamaReview` | 仅连接 `127.0.0.1:11434` 回环地址，对疑似提示注入做脱敏二次研判 |
| 近期会话上下文抽样审查 | `includeSessionContext` | 按需抽样扫描 sessions / conversations / history（最多 200 文件，输出脱敏） |
| MCP 宿主只读运行态核验 | `probeLiveMcpState` | 仅调用受控宿主只读 `mcp list` 命令核对实际加载服务，绝不启动 MCP 进程 |
| 已安装插件包体深度代码扫描 | `includeInstalledExtensions` | 按需抽样扫描宿主 `extensions/` 目录源码（最多 300 文件），检测凭据窃取与命令执行 |

---

## 系统架构与安全边界

> 交互式可视化执行流程图（离线自包含 HTML，双击浏览器即可查看）：[docs/execution-flow.html](docs/execution-flow.html)

```text
Vue 3 Renderer（无 Node.js / 文件系统权限 · 无边框三态主题工作台）
  <-> Typed Preload Bridge（contextBridge 最小白名单 IPC）
  <-> Electron Main（无边框窗口管理、来源校验、四格式脱敏报告保存、Worker 生命周期）
  <-> JSON Lines over stdio（agentsec.worker.v1 + Zod Schema 严格校验）
  <-> Node.js Quick Scan & Remediation Worker（27 项分析器：Tree-sitter WASM AST + 自包含离线 ONNX + Windows 只读 ACL + SQLite 增量缓存 + 保格式可逆修复 + 隔离/信任存储）
        └─> Ed25519 验签深度静态分析插件（agentsec.analyzer.v1：近邻 YARA + 跨文件多跳 AST + 深层归档）
```

---

## 快速开始

### 环境要求
- **Node.js**：`>= 22.12.0`（项目依赖内置 `node:sqlite` 与现代 Web/Crypto API）
- **npm**：随 Node.js 安装（项目使用 `package-lock.json` 锁定依赖）

### 安装依赖并启动桌面客户端

**Windows（PowerShell）：**

```powershell
# 1. （国内网络强烈建议）配置 Electron 二进制下载镜像
$env:ELECTRON_MIRROR="https://npmmirror.com/mirrors/electron/"

# 2. 按锁文件安装依赖（仓库已内置 27.6 MB INT8 离线 ONNX 权重，无需额外下载）
npm ci

# 3. 构建 Worker + 临时密钥签名深度插件 + 校验 ONNX 完整性，并启动 Electron 桌面客户端
npm run start
```

**macOS / Linux（bash / zsh）：**

```bash
# 1. （可选，国内网络建议配置镜像）
export ELECTRON_MIRROR="https://npmmirror.com/mirrors/electron/"

# 2. 安装依赖（仓库已内置 27.6 MB INT8 离线 ONNX 权重，clone 后开箱即用）
npm ci

# 3. 构建并启动桌面客户端
npm run start
```

### 无头命令行扫描（Headless CLI / CI 门禁）
除了桌面客户端，构建后还可直接运行纯离线无头 CLI（`dist-worker/cli.cjs`），用于本机批量脚本或 CI/CD 安全门禁：

```powershell
# 先构建 Worker 与 CLI 产物（已执行过 npm run start 或 npm run build:worker 可跳过）
npm run build:worker

# 自动发现并扫描本机（含运行中 WSL）所有智能体，检出高危风险时返回退出码 1
npm run cli -- --discover --format text --fail-on high

# 扫描指定目录并导出脱敏 SARIF 2.1.0 报告（退出码：0 通过 / 1 触发门禁 / 2 参数或目录错误）
npm run cli -- --target C:\path\to\agent-dir --format sarif --out report.sarif.json --redact
```

### 仅在浏览器预览前端界面（演示模式）
如果无需读取本机文件，只想体验前端界面与交互流程，可在安装依赖后运行（自动回退至内置演示数据 `demo-bridge.ts`）：

```powershell
npm run dev:web
```

更多可选环境变量（自定义扫描根目录 `AGENTSEC_SCAN_ROOT`、数据目录 `AGENTSEC_DATA_DIR`、签名规则包覆盖 `AGENTSEC_RULE_PACK_MANIFEST`、自定义深度插件清单与镜像地址等）参见 [.env.example](.env.example)。

---

## 常见问题与启动排查

1. **运行 `npm run start` 提示找不到 `vite` 或 `electron-forge`**
   - 原因：尚未安装依赖（目录缺少 `node_modules`）。
   - 解决：先设置 `$env:ELECTRON_MIRROR`（如在国内网络环境），再执行 `npm ci`。
2. **Electron 二进制下载失败或启动报 `Electron failed to install correctly`**
   - 原因：安装阶段从 GitHub Releases 下载 Electron 二进制中断或超时。
   - 解决：配置镜像后单独重装 Electron 二进制：
     ```powershell
     $env:ELECTRON_MIRROR="https://npmmirror.com/mirrors/electron/"
     node .\node_modules\electron\install.js
     ```
3. **启动时提示 `Port 5173 is already in use`**
   - 原因：[vite.renderer.config.mts](vite.renderer.config.mts) 启用了 `port: 5173` 且 `strictPort: true`（以匹配 CSP 中的本地开发连接策略）。
   - 解决：关闭占用 `5173` 端口的其他进程后重试。
4. **Node.js 版本过低导致 `node:sqlite` 相关报错**
   - 解决：升级 Node.js 至 `22.12.0` 或更高版本（可通过 `node -v` 检查）。
5. **在 Electron 系 IDE 集成终端中运行 `npm run start` 无窗口弹出，或构建提示 `.dll` 文件被占用**
   - 原因：部分 Electron 系 IDE 的集成终端可能残留 `ELECTRON_RUN_AS_NODE=1`（导致 Electron 以普通 Node 进程启动而非 GUI 窗口），或后台残留旧的 `electron.exe` 进程锁定了 `dist-worker/node_modules/onnxruntime-node` 中的原生动态库。
   - 解决：先清理该环境变量并关闭旧 Electron 进程后再启动：
     ```powershell
     Remove-Item Env:ELECTRON_RUN_AS_NODE -ErrorAction SilentlyContinue
     npm run start
     ```

---

## 校验、测试与打包命令

| 命令 | 说明 |
| :--- | :--- |
| `npm run start` | 构建 Worker、CLI 与签名深度插件，并以 Electron Forge 启动本地桌面客户端 |
| `npm run cli` | 运行无头离线命令行扫描器（`node dist-worker/cli.cjs`，传入 `-- --help` 查看全部参数） |
| `npm run dev:web` | 仅启动 Vite 前端开发服务（使用演示数据在浏览器预览 UI） |
| `npm run typecheck` | 执行 `vue-tsc --noEmit` 全量 TypeScript / Vue 模板类型检查 |
| `npm run test` | 运行 Vitest 单元测试、语义回归与开源规则集成测试套件（当前 34 个测试文件、197 项通过） |
| `npm run test:traversal` | 独立运行 `asset-discovery` v2 有界目录遍历与 AI-BOM 暴露面画像 CLI（支持输出 JSONL 与 Markdown 清册） |
| `npm run benchmark:quality` | 运行 33 组正/负标注样例检测质量基准（当前基线：Precision 100% / Recall 100% / FPR 0%） |
| `npm run download:model` | 校验内置 INT8 ONNX 模型完整性；传入 `-- --fp32` 可按需下载完整 FP32 权重（自动支持国内镜像回退与 SHA-256 校验） |
| `npm run audit:security` | 运行 Electron 安全基线静态审计脚本 |
| `npm run build:worker` | 单独构建 `dist-worker/worker.cjs`、`dist-worker/cli.cjs`、打包自包含 `onnxruntime-node` 并生成 Ed25519 签名深度插件 |
| `npm run build:renderer` | 单独构建 Vue 3 渲染层静态资源 |
| `npm run verify` | 完整 CI 校验：`typecheck` + `test` + `audit:security` + `build:worker` + `build:renderer` |
| `npm run package` | 生成当前系统的未签名免安装应用目录（输出至 `out/`） |
| `npm run make:win` | 打包 Windows x64 安装器（输出至 `out/make/squirrel.windows/x64/*Setup.exe`） |
| `npm run make:mac` | 打包 macOS 分发压缩包（输出至 `out/make/zip/darwin/`） |

---

## 项目目录结构

```text
agentsec-scanner/
├── models/
│   └── prompt-injection-onnx/# 内置 27.6 MB INT8 离线 ONNX 提示注入模型、分词器与 SHA-256 manifest.json
├── src/
│   ├── cli/                  # 无头命令行扫描入口（scan-cli.ts，构建为 dist-worker/cli.cjs）
│   ├── main/                 # Electron 主进程（无边框窗口、来源白名单校验、多格式报告保存、Worker 管理）
│   ├── preload/              # contextBridge 最小权限 IPC 桥接
│   ├── shared/               # 跨进程 TypeScript 契约、统一版本源（version.ts）与 Zod Schema 校验
│   ├── worker/               # Sidecar Worker 核心引擎
│   │   ├── discovery.ts      # 44 类智能体一等适配器、Windows WSL 自动发现、启发式发现与多实例注册
│   │   ├── asset-discovery/  # v2 有界目录遍历、17 类宿主 / 12 类资产识别与 AI-BOM 画像（asset-profile.ts）
│   │   ├── ast-engine.ts     # 多语言 Tree-sitter WASM AST 引擎（反混淆/鉴权识别/作用域污点/跨文件摘要）
│   │   ├── yaml-lite.ts      # 零依赖有界 YAML 解析器
│   │   ├── ps-deobfuscate.ts # PowerShell / CMD 反混淆与 LOLBins 预处理引擎
│   │   ├── onnx-semantic-guard.ts # 内置纯离线 ONNX 提示注入语义分类与双语防御语境复核
│   │   ├── scanner.ts        # 27 项分层分析器调度、Hook/私钥/内存 ZIP/记忆库与关联扫描
│   │   ├── windows-acl.ts    # Windows 只读 ACL 静态权限审计（icacls.exe）
│   │   ├── scan-cache.ts     # 基于 node:sqlite WAL 的文件哈希增量扫描缓存
│   │   ├── finding-inspector.ts # 只读证据预览与国内外云凭据/Webhook/JWT/PEM 脱敏
│   │   ├── mcp-reconcile.ts  # MCP 静态声明 vs 宿主运行态对账
│   │   ├── asset-inventory.ts# 全量 AI-BOM 资产盘点（子代理/Hooks/指令/记忆/扩展与三层暴露面汇总）
│   │   ├── remediation*.ts   # 11 项可逆修复配方、Diff 生成、事务备份回滚与 Rug-Pull 基线联动
│   │   ├── jsonc-patch.ts    # 保缩进、保注释的 JSON / JSONC 原地补丁器
│   │   ├── target-paths.ts   # 多配置根防越界路径解析与宿主核心文件保护
│   │   ├── quarantine.ts     # 本地隔离区管理（还原/信任/彻底清理）
│   │   ├── trust-store.ts    # SHA-256 防篡改指纹信任库
│   │   ├── rule-catalog.ts   # 137 条内置安全规则目录与全局启停控制
│   │   ├── osv-scanner.ts    # 可选 OSV.dev 供应链 CVE 批量查询（24h 缓存）
│   │   ├── ollama-judge.ts   # 可选本机 127.0.0.1 Ollama 脱敏语义复核
│   │   └── report-exporter.ts / sarif.ts # HTML / Markdown / OASIS SARIF 2.1.0 / JSON 四格式脱敏导出
│   ├── deep-analyzer/        # Phase 2 Ed25519 签名深度静态插件（YARA + 跨文件 AST + 7z/RAR）
│   └── renderer/             # Vue 3 无边框三态主题桌面控制台
│       ├── components/       # TopBar、StatusRail、AgentDiscoveryView、AgentAvatar、ScanProgressView、
│       │                     # ResultsView、BatchRemediationModal、HistoryView、SettingsView
│       ├── composables/      # use-scanner.ts 状态编排、多核批量队列与 IPC 桥接
│       ├── utils/            # agent-taxonomy.ts 统一分类、安全评分、品牌图标与覆盖缺口评估
│       └── styles.css        # 浅色/跟随系统/深色三态设计系统与响应式样式
├── scripts/                  # Worker/自包含 ONNX 运行时/临时 Ed25519 签名构建、模型校验与安全审计脚本
├── tests/                    # 单元测试、质量基准、语义回归与集成测试套件
├── fixtures/                 # 安全/高危测试夹具与语义一致性基线样例
├── specs/                    # 产品规格、需求、设计与任务文档
├── docs/                     # 静态资产扫描蓝图、架构决策记录（ADR）与交互式执行流程图
└── CHANGELOG.md              # 版本变更记录
```

---

## 开源致谢与设计文档

- 更新日志：[CHANGELOG.md](CHANGELOG.md)
- 静态扫描资产蓝图：[docs/static-scan-asset-blueprint.md](docs/static-scan-asset-blueprint.md)
- 交互式执行流程图：[docs/execution-flow.html](docs/execution-flow.html)
- Worker 运行时架构决策：[docs/adr/0001-worker-runtime.md](docs/adr/0001-worker-runtime.md)
- 第三方开源规则与架构致谢：[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
- 安全扫描产品化设计：[specs/security-scan-productization/design.md](specs/security-scan-productization/design.md)
- 智能体发现入口设计：[specs/agent-discovery-entry/design.md](specs/agent-discovery-entry/design.md)
- 深度扫描与恢复设计：[specs/quick-deep-scan-restoration/design.md](specs/quick-deep-scan-restoration/design.md)
