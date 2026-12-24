# AI 智能体静态安全扫描核心资产全景与融合方案

> **适用版本**：AgentSec Scanner `v1.0.0` · 识别规则 `agentsec.identification.v2` · 资产画像契约 `agentsec.asset-posture.v1`  
> **核心原则**：先清家底（资产发现与分级）→ 再查隐患（多引擎静态与语义扫描）→ 最后闭环（可逆修复、隔离与防篡改信任）。

---

## 一、背景与问题定义

与传统 Web/移动端软件不同，本地 AI 智能体（Coding Agent、桌面宿主、CLI 工具、IDE 插件）的攻击面高度分散在用户主目录、隐藏配置文件夹、项目工作区与共享扩展仓中。如果静态安全扫描缺乏清晰的**核心资产模型**，会直接引发三类产品问题：

1. **漏扫关键载体**：只靠写死默认安装目录（如 `~/.cursor`、`~/.claude`），无法覆盖便携安装、自定义配置根、多工作区备份目录及新兴工具；
2. **噪音淹没真实风险**：把普通业务项目仓库、`node_modules` 依赖包、`fixtures` 测试样例、临时/插件市场缓存混同为“已安装的本机智能体”，导致数量虚高与大量误报；
3. **缺少暴露面优先级**：扫描结果只罗列零散文件路径，无法按执行权限与危害等级回答“这台机器上到底有哪些高敏 AI 资产、哪些已覆盖、哪些仍是盲区”。

本文档系统梳理 AI 智能体静态安全扫描所需的 **12 类核心静态资产**、**三层风险暴露面分级**、**噪音与来源隔离策略**、**三套现有模块的融合架构**，以及**当前引擎覆盖度与盲区演进路线**。

---

## 二、静态安全扫描核心资产模型（3 层 12 类）

按资产被利用后的直接危害程度，将静态安全扫描核心资产划分为 **3 个风险暴露层级（Exposure Tier）**、共 **12 类资产（`AssetKind`）**：

### 一级：高敏执行层（`tier1-execution`）
直接控制命令执行、沙箱边界、外部工具调用与权限委托，是静态审计的最高优先级对象。

| 资产类型（`AssetKind`） | 典型文件 / 载体路径 | 核心风险面 | 隐私与读取边界 |
| :--- | :--- | :--- | :--- |
| **宿主与运行配置** (`configuration`) | `openclaw.json`、`exec-approvals.json`、`.claude/settings.json`、`~/.claude.json`、`.codex/config.toml`、`opencode.json(c)`、`.continue/config.yaml`、`claude_desktop_config.json` | 关闭沙箱、`approval_policy="never"`、`bypassPermissions`、宽泛 `Bash(*)` 白名单、网关暴露、明文凭据 | 限量只读 JSON/JSONC/TOML/YAML，绝不导出密钥原文 |
| **生命周期钩子** (`hook`) | `settings.json` / `settings.local.json` 内 `hooks` 字段、独立 `hooks.json` | 会话启动/工具调用前后隐蔽执行任意 Shell/PowerShell 命令、下载即执行、环境变量外泄 | 仅静态解析结构线索，绝不触发钩子 |
| **MCP 服务定义** (`mcp`) | `mcp.json`、`.mcp.json`、`mcp_config.json`、`cline_mcp_settings.json`、`mcp_settings.json`、`config.toml [mcp_servers]`、`opencode.json mcp` | 危险启动命令、未锁定版本 `npx`/`uvx`/`bunx`、无 TLS 远程连接、超时缺失、明文 Token、工具投毒、声明与运行态偏差 | 纯离线解析配置元数据，绝不连接或拉起 MCP 进程 |
| **子代理定义** (`subagent`) | `.claude/agents/*.md`、`.opencode/agents/*.md`、`.openclaw/agents/*.md`、`openclaw.json` / `opencode.json` 内 `agents` 声明 | 越级继承宿主权限、子代理绕过审批、通配工具放行、无限制委托链 | 仅解析 Frontmatter 与结构字段，不执行代理 |
| **程序入口线索** (`application-entry`) | `claude.exe`、`codex.cmd`、`cursor.exe`、`openclaw.ps1` 等 | 伪装可执行入口、异常路径劫持（需与真实配置根交叉核验） | 仅记录文件名元数据，不读取二进制或执行 |

### 二级：指令与扩展层（`tier2-instruction-extension`）
直接塑造模型系统提示词或向智能体注入可执行脚本与第三方能力。

| 资产类型（`AssetKind`） | 典型文件 / 载体路径 | 核心风险面 | 隐私与读取边界 |
| :--- | :--- | :--- | :--- |
| **指令与规则提示词** (`instruction`) | `CLAUDE.md`、`GEMINI.md`、`CODEX.md`、`AGENTS.md`、`.cursorrules`、`.cursor/rules/*.mdc`、`.windsurfrules`、`.clinerules`、`.roorules`、`.github/copilot-instructions.md`、`.kiro/steering/*.md` | 间接提示注入、Plane 14 Unicode 隐写、Trojan Source 双向控制符、隐藏 HTML 注释越权指令 | 限量读取非空文本，保留空文件低置信线索 |
| **Skill 技能扩展** (`skill`) | `skills/*/SKILL.md`、`.agents/skills/*/SKILL.md` 及同目录附带 Python/JS/TS/Bash/PS1 脚本 | 最小权限声明偏差（LP1–LP4）、动态代码执行、反弹 Shell、敏感数据流外传、Rug-Pull 静默篡改 | 发现阶段仅核验 `SKILL.md` 元数据；主扫描器执行 AST/污点/ONNX 精校 |
| **插件与扩展清单** (`plugin`) | `installed_plugins.json`、`plugins.json`、`.claude-plugin/plugin.json`、`marketplace.json` | 供应链投毒插件、声明外隐蔽脚本、伴随 MCP 注入 | 发现阶段仅核对清单元数据；包体源码按需启用 `includeInstalledExtensions` 抽样扫描 |

### 三级：数据与供应链层（`tier3-data-supply-chain`）
持久化上下文、第三方包依赖与未解包载体，易成为持久化投毒或供应链渗透通道。

| 资产类型（`AssetKind`） | 典型文件 / 载体路径 | 核心风险面 | 隐私与读取边界 |
| :--- | :--- | :--- | :--- |
| **本地记忆与身份文件** (`memory`) | `MEMORY.md`、`SOUL.md`、`IDENTITY.md`、`memory/*.sqlite` / `*.db` | 持久化提示注入、记忆投毒导致跨会话提权、外部回调指令 | 发现阶段对 `.sqlite`/`.db` 零读取仅记录元数据；主扫描器用 `node:sqlite` 只读审查 |
| **依赖与项目清单** (`dependency-manifest`) | Agent 目录内 `package.json`、`package-lock.json`、`requirements.txt`、`pyproject.toml` | 第三方已知 CVE 漏洞、未锁定 Commit SHA 的可变 Git 依赖、恶意 `postinstall` 钩子 | 离线识别清单位置；按需开启 `enableOsvSupplyChain` 查 OSV.dev（24h 本地缓存） |
| **安装包与归档线索** (`archive`) | 含智能体名称的 `.zip`、`.tgz`、`.7z`、`.rar`、`*Setup.exe`、`.msi`、`.dmg` | 归档路径穿越、符号链接逃逸、解压炸弹、伪装魔数二进制 | 发现阶段绝不解包或执行；主扫描器/深度插件做免解压结构检查 |
| **配置目录线索** (`agent-directory`) | `.claude`、`.codex`、`.cursor`、`.gemini/antigravity`、`.codeium/windsurf`、`.trae`、`.qoder`、`.kiro`、`.cline`、`.roo`、`.continue`、`.opencode`、`.agents` 等 | 孤立目录锚点，用于聚合同一配置根下的所有关联资产 | 仅目录名线索，永不单独作为“已安装”证明 |

> **关键隐私红线**：凭据类敏感文件（如 `.codex/auth.json`、会话原始日志 `sessions/*.jsonl`）在目录发现阶段**严禁读取内容或纳入资产清单导出**，仅由主扫描器在严格脱敏前提下按规则检查密钥泄露。

---

## 三、资产来源分层与去噪模型

静态发现必须明确区分 **“文件存在”**、**“真实用户配置实例”** 与 **“软件已安装/已启用”** 三个概念：

1. **来源分类（`origin`）**：
   - `configuration`：用户或宿主配置根内的有效配置文件；
   - `source-project`：智能体自身源码仓库声明（如 `package.json` 包名命中 `@anthropic-ai/claude-code`）；
   - `example`：路径包含 `fixtures/`、`samples/`、`examples/`、`tests/`、`__tests__/`、`testdata/` 的测试与演示样例；
   - `dependency-package`：位于 `node_modules/` 或 `site-packages/` 内的第三方依赖包携带文件；
   - `archive`：下载目录或备份目录中的安装包/压缩归档；
   - `unknown`：仅靠目录名或可执行文件名命中的低置信线索。
2. **位置用途分类（`AssetUsage`）**：
   - `primary`（主配置/根目录）与 `user-assets`（`skills/`、`rules/`、`agents/`、`hooks/`、`memory/`、`plugins/`、`steering/`）属于**有效纳管资产**；
   - `temporary`（`.tmp/`、`temp/`）、`cache`（`.cache/`、`caches/`）与 `marketplace`（`marketplaces/`）统一归入**背景噪音资产（`background`）**，保留审计记录，但**绝不凭缓存副本凭空制造智能体实例**。
3. **实例聚合与推荐扫描策略**：
   - 仅当同一 `(agentId, instanceRoot)` 下存在**非背景噪音**且为**中高置信度**的核心证据（配置、MCP、Hook、Skill、指令或子代理）时，才标记为“推荐纳入主扫描器实例”，彻底杜绝把普通代码仓库、样例目录或依赖缓存误报为本机智能体。

---

## 四、系统模块职责边界与融合架构（v1.0.0）

仓库当前围绕静态资产与扫描形成了清晰的四段协作流水线，各模块职责解耦、互补而不互相覆盖：

```mermaid
flowchart LR
  subgraph Discovery["1. 资产发现层"]
    D1["discovery.ts<br/>44 类主流智能体探测 + Windows WSL 发现"]
    D2["asset-discovery/<br/>17 类宿主有界遍历 + 12 类核心资产识别<br/>噪音隔离 + 多实例拆分 + AI-BOM 画像"]
  end

  subgraph Engine["2. 静态与语义扫描层"]
    S1["scanner.ts + scan-cache.ts<br/>27 项分析器 / 137 条规则 / SQLite 增量缓存"]
    S2["ast-engine.ts + yaml-lite.ts + ps-deobfuscate.ts<br/>Tree-sitter AST + YAML + PS/CMD 反混淆 + 内置 ONNX"]
    S3["deep-analyzer/<br/>Ed25519 签名深度静态插件"]
  end

  subgraph Inventory["3. AI-BOM 台账与对账层"]
    I1["asset-inventory.ts<br/>子代理权限链 + Hooks / 指令 / 记忆 + 三层暴露面"]
    I2["mcp-reconcile.ts<br/>MCP 静态声明 vs 运行态对账"]
  end

  subgraph Action["4. 处置与双形态报告层"]
    R1["remediation.ts + jsonc-patch.ts<br/>11 项保格式可逆修复 + 隔离区 + 漂移确认"]
    R2["report-exporter.ts + scan-cli.ts<br/>HTML / MD / SARIF / JSON + Headless CLI"]
  end

  D1 --> S1
  D2 -- "registerDirectoryTargets()<br/>自定义/便携/多实例目录" --> D1
  S1 --> S2
  S1 --> S3
  S1 --> I1
  S1 --> I2
  I1 --> R1
  I2 --> R1
  S1 --> R2
  D2 -- "AI-BOM 资产清册 & 策略建议" --> R2
```

- **[src/worker/discovery.ts](../src/worker/discovery.ts)**：负责 44 类主流 AI 宿主（含 `Hermes Agent`、`.workbuddy-ai`）的开箱自动发现、Windows 运行中 WSL 发行版非阻塞探测、版本识别与目标注册；在用户点击「添加目录」选择非标准/便携目录或父级容器目录时，通过 `registerDirectoryTargets()` / `registerManualSingleTarget()` 调用 `asset-discovery/`（限额 `4,000` 条目 / 深度 `5` / `2.5s`）自动定型并安全拆分真实实例，同时保护含 `.git`/`package.json` 的普通代码仓库不被拆碎。
- **[src/worker/asset-discovery/](../src/worker/asset-discovery/README.md)**：负责任意选定目录的安全只读遍历（防符号链接与 Windows Junction 逃逸、`O_NOFOLLOW` + inode/dev 校验、单文件 256 KiB / 总量 16 MiB 预算）、17 类主流宿主与 12 类核心静态资产识别、噪音分层隔离、实例汇总与 **AI-BOM 资产暴露面画像（`asset-profile.ts`）**，支持独立 CLI（`npm run test:traversal`）输出 JSONL 与 Markdown 清册。
- **[src/worker/asset-inventory.ts](../src/worker/asset-inventory.ts)** 与 **[src/worker/mcp-reconcile.ts](../src/worker/mcp-reconcile.ts)**：负责单个目标扫描期内的深度权限继承解析（宿主默认策略 → 子代理有效权限）、Hooks / Instructions / Memories 全量 AI-BOM 清册与三层暴露面汇总、已扫/未扫扩展区分与 MCP 静动态对账。

---

## 五、核心资产覆盖度与当前盲区矩阵

| 资产类型 | `discovery.ts` 自动探测 | `asset-discovery/` (v2) 自选目录识别 | 主扫描器静态检测 | 可逆修复 / 隔离 | 当前明确盲区与下阶段建议 |
| :--- | :---: | :---: | :---: | :---: | :--- |
| 宿主与运行配置 (`configuration`) | 44 类宿主 + WSL | 17 类高频宿主 | ✅ JSON/JSONC/TOML/YAML + Windows 只读 ACL (`icacls`) | ✅ 保格式补丁 + 备份回滚（Windows ACL 自动收敛待补） | Windows 已补齐只读 ACL 静态审计，自动改权修复仍为人工收敛指引 |
| 生命周期钩子 (`hook`) | ✅ 随配置纳入 | ✅ `settings` 内嵌 + `hooks.json` | ✅ 危险命令、注入与数据外传检查 | ✅ `remove-dangerous-hook` | 已接入 `AssetInventory` 独立展示；复杂动态生成钩子需运行态配合 |
| MCP 服务 (`mcp`) | ✅ 全形态兼容 | ✅ `mcpServers`/`servers`/`context_servers`/`mcp` | ✅ 静态规则、本地源码投毒 + 运行态对账 | ✅ 停用 / 补超时 / 跨格式密钥脱敏（修复后自动同步基线） | 远程 SSE/HTTP MCP 工具描述动态变更依赖运行态代理或快照 |
| 子代理 (`subagent`) | ✅ 随目录纳入 | ✅ `agents/*.md` + 结构化配置 | ✅ 权限继承与越权检查 | ✅ `harden-subagent-permissions`（`.md`/JSON 保格式收敛） | 多跳动态委托链仍需结合运行态调用审计 |
| 提示词指令 (`instruction`) | ✅ 随目录纳入 | ✅ 含 Copilot/Windsurf/Cline/Roo/Kiro 等 | ✅ 提示注入 + Unicode + ONNX | ✅ 清除隐写字符 | 已接入 `AssetInventory` 清册展示；复杂对抗注入需持续扩充语料 |
| Skill 技能 (`skill`) | ✅ 含 `.agents` | ✅ `SKILL.md` Frontmatter 校验 | ✅ AST + PS/CMD 反混淆 + 污点 + LP1–LP4 + Rug-Pull 确认闭环 | ✅ 隔离整个技能目录 | PowerShell / `.bat` 已具备反混淆与 LOLBins 检测，暂未接入独立 AST 语法树 |
| 插件清单 (`plugin`) | ✅ 扩展台账 | ✅ `installed_plugins` / `plugin.json` | ⚠️ 源码扫描默认关闭（按需开启） | ⚠️ 需人工核验 | 可结合 AI-BOM 建议在客户端引导一键开启扩展扫描 |
| 本地记忆 (`memory`) | ✅ 随目录纳入 | ✅ 文本与 SQLite 零读取元数据 | ✅ `MEMORY.md` 文本（含否定语境降噪）+ `node:sqlite` 只读 | ⚠️ 手动处理 | 已接入 `AssetInventory` 清册统计；针对记忆条目的定向清理配方待补 |
| 依赖清单 (`dependency-manifest`) | ✅ 随目录纳入 | ✅ npm / Python 清单 | ⚠️ OSV CVE 默认关闭（按需开启） | ⚠️ 手动升级 | AI-BOM 已在检测到清单时自动给出 `enableOsvSupplyChain` 建议 |
| 归档与入口 (`archive` / `entry`) | ✅ 随目录纳入 | ✅ 零解包/零执行文件名线索 | ✅ ZIP/TAR/TGZ + 有界内存 ZIP 脚本审查 + 魔数 + 7z/RAR | ✅ 隔离可疑文件 | 加密归档仅能告警不可检视内部脚本 |

---

## 六、演进里程碑与后续规划

1. **阶段 1（已完成）**：建立 3 层 12 类静态资产模型、升级 `asset-discovery` v2 覆盖 17 类高频宿主与 Hook/Subagent/Plugin 识别、产出 `asset-profile.ts` AI-BOM 暴露面画像与扫描策略建议。
2. **阶段 2（已完成）**：补齐 **Windows 只读 ACL 权限静态检查**（`windows-acl.ts`）、**PowerShell / CMD 反混淆与 LOLBins 检查**（`ps-deobfuscate.ts`）、**零依赖有界 YAML 解析**（`yaml-lite.ts`）、**有界零落盘 ZIP 内存脚本审查 / Hook 外传 / 本地 MCP 源码投毒检查**，以及 **`harden-subagent-permissions` 子代理加固与 Rug-Pull 漂移确认闭环**。
3. **阶段 3（已完成 · `v1.0.0`）**：将 Hooks / Instructions / Memories 全量 AI-BOM 清册与三层暴露面汇总接入 `AssetInventory` 并在客户端「资产与权限」Tab 展示；补齐 **Windows WSL 运行中发行版自动发现**、**137 条全局可配置规则目录** 与 **Headless CLI**（`npm run cli`）。
4. **阶段 4（后续演进规划）**：探索可选轻量 **MCP 运行态只读代理审计**、扩充真实开源 Skill/MCP 市场大样本误报与对抗压测基准、完善安装包代码签名/公证发布流与 Windows ACL 自动化收敛方案。
