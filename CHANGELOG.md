# Changelog

All notable changes to **AgentSec Scanner** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) and [Semantic Versioning](https://semver.org/lang/zh-CN/).

## [1.0.0] - 2026-12-24

### Added
- **137 条内置规则完整纳管、YAML / PowerShell 解析与国内云/Windows 规则增强（PR #10）**：
  - 修复 `src/worker/rule-catalog.ts` 中 3 处规则 ID 失配并将规则目录补齐至全部 **137 条**内置规则，设置页「禁用规则」（`disabledRuleIds`）在所有扫描路径全局生效。
  - 新增零依赖有界 YAML 解析器（`src/worker/yaml-lite.ts`）与 PowerShell / CMD 反混淆器（`src/worker/ps-deobfuscate.ts`），补齐 YAML 宿主/MCP 配置与 Windows 脚本反混淆检查。
  - 扩展 `quick-rule-pack.ts` 与 `finding-inspector.ts`：新增阿里云 `LTAI...`、腾讯云 `AKID...`、国产 `sk-...`、企业微信/钉钉/飞书/Slack Webhook 密钥及 Windows LOLBins（`mshta`、`regsvr32`、`rundll32`、`bitsadmin`）检出与预览脱敏。
- **子代理权限收紧、基线漂移确认与跨格式凭据脱敏闭环（PR #10）**：
  - 新增第 11 项可逆修复配方 `harden-subagent-permissions`，支持对 Markdown Frontmatter（`.md`）与 JSON/JSONC 子代理定义自动收紧权限并保留原始格式与字节级回滚。
  - 完善 Rug-Pull 基线漂移闭环：未确认漂移保留旧基线并记录 `pendingDrift`，新增 `agentsec:confirm-baseline-drift` IPC 与前端「确认为正常更新」操作，并将 `MCP-RUG-PULL-DETECTED` 接入停用修复。
  - 扩展 `redact-mcp-secrets` 支持 `.toml` / `.json` / `.jsonc` 配置文件明文凭据脱敏替换（含 Codex `[model_providers.*]` 的 `experimental_bearer_token` → `env_key` 迁移），并为 VS Code 派生配置 `agent-host-config.json` 补充重启覆写提示。
- **全量 AI-BOM 可视化、Windows WSL 自动发现与 Headless CLI（PR #10）**：
  - `src/worker/asset-inventory.ts` 补齐 Hooks / Instructions / Memories 资产盘点与三层暴露面汇总，并在前端「资产与权限」Tab 完整呈现。
  - `src/worker/discovery.ts` 新增非阻塞 Windows WSL 运行中发行版自动发现（支持 `AGENTSEC_WSL_ROOTS` / `AGENTSEC_DISABLE_WSL` / `AGENTSEC_WSL_PROBE_ALL`），新增原生 `Hermes Agent`（`.hermes`）适配器并扩展 `WorkBuddy` 识别 `.workbuddy-ai`（排除 `binaries`），适配器总数达 **44 类**。
  - 新增纯离线无头命令行入口 `src/cli/scan-cli.ts`（`npm run cli` / `dist-worker/cli.cjs`），支持 `--discover` / `--target`、`text/json/sarif/markdown` 报告导出、`--redact` 路径脱敏及 `--fail-on` CI/CD 门禁退出码。
- **资产发现引擎 v2 与 AI-BOM 暴露面画像（PR #5）**：
  - 升级 `src/worker/asset-discovery/` 覆盖 17 类高频宿主与 12 类静态核心资产（新增 `hook` / `subagent` / `plugin` 识别），新增 `asset-profile.ts` 自动生成 AI-BOM 暴露面摘要与扫描策略建议。
  - 新增 `.gitattributes` 统一跨平台文本换行符规范与 `docs/static-scan-asset-blueprint.md` 静态扫描资产蓝图。
- **Windows 只读 ACL 权限静态审计与预览脱敏加固（PR #6）**：
  - 新增 `src/worker/windows-acl.ts`，通过 `icacls.exe` 静态检测 Windows 环境下敏感配置文件被 `Everyone` / `Users` / `Authenticated Users` 宽泛写入或完全控制的风险（`filesystem-permissions` 在 Windows 下实现只读完成态）。
  - 加固 `src/worker/finding-inspector.ts` 原文预览脱敏逻辑，自动识别并打码长 JWT/JWE 令牌与多行 PEM 私钥块。
- **评测驱动的静态检测、修复闭环与打包自包含交付（PR #9）**：
  - 构建脚本 `scripts/build-worker-and-plugin.mjs` 自动将目标平台 `onnxruntime-node` 与 `onnxruntime-common` 打包进 `dist-worker/node_modules/`，消除独立分发包在干净目标机上缺少本地 ONNX 运行时的环境依赖。
  - 新增 Hook 数据外传命令检测、`MEMORY.md` 持久化记忆投毒规则（内置防御性否定语境降噪）、`.pem`/`.key` 明文私钥文件扫描、JavaScript `new Function(...)` AST 动态执行识别、本地 MCP 启动脚本源码投毒扫描、零落盘有界内存 ZIP 内部脚本审查，以及跨文件 Python 凭据外传关联追踪。
  - 用户授权执行可逆修复后自动刷新对应文件的 Rug-Pull 信任基线，避免合法修复触发二次基线漂移误报；自动化测试套件扩充至 **34 个测试文件 / 197 项用例通过**。

### Changed
- **前端导航收敛、统一 5 组分类与 0 风险评分体验优化（PR #10）**：
  - 收敛顶栏与左侧防护卡片重复跳转设置页的按钮，保留左下角唯一「设置」入口；
  - 新增统一前端分类真相源 `src/renderer/utils/agent-taxonomy.ts`，按 `adapterId` 将全部适配器显式归类至 5 个清晰分组，防止普通目录误归类至「Skill 与 MCP」；
  - 精准收窄 `isSensitivePermissionPath` 避免插件普通 JS 文件耗尽 Windows ACL 60 文件上限，将空/纯 BOM 配置文件视为空对象 `{}`，并优化 0 风险轻微部分覆盖的评分封顶逻辑。
- **主界面、研判台与历史页视觉交互全面精修（PR #8）**：
  - `AgentDiscoveryView.vue` 升级为自适应四态态势横幅、高危评分封顶提示、情景化主按钮（CTA）与可点击 KPI 卡片；
  - `ResultsView.vue` 强化操作优先修复引导条与高对比度语义色，同步优化 `HistoryView.vue`、`StatusRail.vue` 与 `styles.css` 层次细节。
- **隐私承诺卡片重构与强特征实例识别**：
  - 将设置页「关于与引擎自检」中的开源致谢卡片替换为「隐私与本地安全承诺」三支柱说明，精简引擎自检专业术语；在 `discovery.ts` 中纳入 `hook` / `subagent` 信号提升自定义智能体识别准确度。
- **宿主内置更新与插件二进制降噪（PR #7）**：
  - 宿主官方内置 Skill 升级静默刷新 Rug-Pull 基线，宿主插件目录内的本机可执行文件降级为不扣分的「能力提示」提醒，并将界面筛选标签「联网提示」更名为「能力提示」。

### Fixed
- 修复 Windows 下 Electron 开发态加载 `localhost:5173` 偶发 `ERR_ABORTED (-3)` 导致白屏或窗口不弹出的问题（优先使用 `127.0.0.1` 并兼容 `did-finish-load` 显窗兜底，PR #10）。
- 修复 OpenClaw 部分合法配置及脚本场景下的误报问题，持续保持 33 项检测基准 **100.0% Precision / 100.0% Recall / 0.0% FPR**。

## [0.5.0] - 2026-12-16

### Added
- **内置开箱即用的离线 ONNX 模型权重与 SHA-256 交付门禁**：
  - 将 `testsavantai/prompt-injection-defender-small-v0-onnx` 离线动态量化为 INT8（QUInt8，**27.64 MiB**，压缩约 75%），直接随 Git 仓库交付，克隆即开箱启用，单次推理延迟降低约 36%，在 33 项标注检测基准上保持 **100.0% Precision / 100.0% Recall / 0.0% FPR**。
  - 新增 `models/prompt-injection-onnx/manifest.json` 完整性清单，在运行时加载器与 `build:worker` 打包流程中强制执行 SHA-256 校验；升级 `npm run download:model` 支持 SHA-256 校验、多源国内镜像自动回退及可选 `--fp32` 切换。
- **全平台跨宿主可逆修复增强（PR #4）**：
  - 新增保缩进、保注释的 JSON / JSONC 语法树原地补丁器（`src/worker/jsonc-patch.ts`），完整保留 Tab/空格缩进、行内/块注释与尾逗号。
  - 新增统一多配置根防越界路径解析器（`src/worker/target-paths.ts`），打通主目录、伴随配置（如 `~/.claude.json`）及 IDE 扩展配置根（`[user-config]/...`）的修复、隔离与指纹信任，并硬性保护核心宿主配置文件。
  - 新增 `redact-mcp-secrets` 修复配方，自动将 MCP 明文凭据替换为 `${env:VAR}` / `${VAR}` 环境变量引用，并在 Diff 预览中对旧密钥自动打码。
  - 扩充 `YARA_*` / `DEEP_*` / `DATAFLOW_*` / `SKILL-RUG-PULL-DETECTED` 等高危规则隔离覆盖，支持抗系统副产物（`__pycache__`、`.DS_Store`、`Thumbs.db`）干扰的目录级指纹信任。
- **无边框安全控制台与全功能设置中心**：
  - 全新无边框一体化原生窗口（Windows `titleBarOverlay` / macOS `hiddenInset`），支持「浅色 / 跟随系统 / 深色」三态主题同步与离线可变字体（Plus Jakarta Sans、Noto Sans SC、JetBrains Mono）。
  - 新增 5 分区设置中心：常规与外观、扫描预设（快速/标准/深度）与单文件体积上限、排除项白名单与规则目录管理、HTML / Markdown / SARIF / JSON 四格式脱敏报告导出、本机 Ollama 连通检测、缓存清理与引擎自检。
- **多核并行与增量扫描提速**：
  - 引入基于 Node 原生 `node:sqlite` WAL 的按文件哈希增量扫描缓存（`src/worker/scan-cache.ts`）与批量扫描多核自适应并发调度。
- **资产发现引擎正式接入「添加目录」流程（PR #2 生产集成）**：
  - 将 `src/worker/asset-discovery/` 有界目录遍历与特征识别引擎正式接入 Electron 主进程与 Worker（`register-directory` / `registerDirectoryTargets` / `registerManualSingleTarget`），支持自定义/便携目录自动定型与父目录多智能体实例批量发现，同时过滤示例、依赖包与缓存噪音并保护普通代码仓库不被误拆。
- **统一版本源管理**：
  - 新增 `src/shared/version.ts`，从 `package.json` 单点导出 `APP_VERSION`，覆盖设置中心、SARIF / HTML / JSON 报告导出与签名深度插件清单，消除多处硬编码。

### Changed
- 全面润色用户端界面文案，去除耗时、内部规则技术术语与底部冗余状态栏信息，提升消费级安全工具可读性。
- 修正彻底清理隔离后的事务状态为 `purged`（已彻底清理），实时同步左侧隔离角标，并拦截弹窗打开时的上下方向键穿透。

## [0.2.1] - 2026-12-15

### Added
- 引入多语言 Tree-sitter WASM AST 语义精校引擎（Python / JavaScript / TypeScript / TSX / Bash）与函数作用域污点分析，显著降低合法 API 客户端技能误报。
- 引入本地离线 ONNX 提示注入语义复核与中英双语防御性语境识别。
- 升级智能混合单视图研判台（Master-Detail）、批量可逆修复向导、本地隔离区与 SHA-256 防篡改指纹信任库（PR #3）。
- 内置 33 项正/负标注样例检测质量回归基准与 Electron 10 项安全基线静态审计。
