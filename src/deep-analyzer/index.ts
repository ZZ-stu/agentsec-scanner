import { lstat, readFile, readdir } from 'node:fs/promises';
import path from 'node:path';

type Severity = 'high' | 'medium' | 'low';
type ScanCategory = 'configuration' | 'skill' | 'mcp' | 'memory' | 'secret';

interface PluginInput {
  schemaVersion: 'agentsec.analyzer.v1';
  operation: 'scan';
  targetRoot: string;
  capabilities: string[];
  excludedSubpaths?: string[];
  additionalRoots?: Array<{ label: string; rootPath: string }>;
}

interface PluginFinding {
  ruleId: string;
  severity: Severity;
  category: ScanCategory;
  title: string;
  explanation: string;
  recommendation: string;
  relativePath: string;
  selector?: string;
  summary: string;
  fixability: 'manual' | 'none';
}

interface YaraLikeRule {
  id: string;
  severity: Severity;
  category: ScanCategory;
  title: string;
  explanation: string;
  recommendation: string;
  summary: string;
  groups: ReadonlyArray<readonly RegExp[]>;
}

const MAX_FILES = 6_000;
const MAX_TEXT_BYTES = 1024 * 1024;
const MAX_ARCHIVE_BYTES = 32 * 1024 * 1024;

const IGNORED_DIRS = new Set([
  '.git', 'node_modules', '.cache', 'cache', 'caches', 'dist', 'build', '__pycache__', '.venv', 'venv', '.pytest_cache',
  'site-packages', '.tmp', 'tmp', 'temp', 'backups', 'backup', 'restore-staging', 'marketplaces',
  'vendor_imports', 'external-packages', 'dependencies', '.next', '.nuxt', '.output', '.turbo', 'coverage',
  'extensions', 'design_libraries', 'shared_client', 'connectors-marketplace', 'connectors-marketplace-sources',
  'plugin-marketplace-state-new', 'extension-registry', 'editor-sdk-static-cache', 'editor-sdk-sandbox-ws',
  'appearance-resources', 'hub_event_cache', 'toolhost', 'daemon', '.sandbox', '.sandbox-bin', '.sandbox-secrets', 'rollout-migrations',
  'buddy-snapshots', 'product-snapshots', 'sessions', 'archived_sessions', 'session-state', 'session-env',
  'conversations', 'conversations_archive', 'brain', 'space-history', 'changes-detail', 'changes-index',
  'attachments', 'chats', 'logs', 'debug', 'scratch', 'code cache', 'gpucache', 'gpupersistentcache',
  'dawncache', 'dawngraphitecache', 'dawnwebgpucache', 'grshadercache', 'shadercache', 'cacheddata',
  'cachedextensionvsixs', 'crashpad', 'crashes', 'blob_storage', 'indexeddb', 'local storage', 'session storage',
  'service worker', 'shared dictionary', 'webstorage', 'partitions', 'network', 'dictionaries',
  'models', 'binaries', 'native-runtimes', 'toolchain', 'vendor', 'worktrees', 'workspacestorage',
  'history', 'file-history', 'shell-snapshots', 'persistent_terminals', 'blobs', 'traces', 'diagnostics',
  'pending-telemetry', 'sentry', 'plugin-backup', 'plugin-backups', 'desktop-plugin-updates',
]);

const INACTIVE_BACKUP_OR_UPDATE_DIR_RE = /^(?:backup[-_]|.*[-_]backups?$|.*[-_]updates?$|update[-_]cache$|old[-_]versions?$)/i;
const DEEP_TEST_OR_EVAL_PATH_RE = /(?:^|\/)(?:tests?|testcases?|test[-_]data|__tests__|evals?|fixtures?|benchmarks?|agentdojo)(?:\/|$)|(?:^|\/)test_[^/]+\.(?:py|js|ts|mjs|cjs)$|(?:^|\/)[^/]+_test\.py$|\.(?:test|spec)\.(?:[jt]sx?|mjs|cjs|py)$/i;

const CODE_AND_CONFIG_EXTENSIONS = new Set([
  '.py', '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts',
  '.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd', '.json', '.jsonc', '.toml', '.yaml', '.yml', '.md', '.mdc',
]);

const MODULE_CODE_EXTENSIONS = new Set([
  '.py', '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts',
]);

const DEEP_ARCHIVE_EXTENSIONS = new Set(['.zip', '.7z', '.rar']);

/**
 * Multi-condition YARA-semantic rules distilled from Cisco AI Defense skill-scanner / mcp-scanner
 * and NVIDIA SkillSpector behavioral signatures. Every rule requires ALL distinct behavioral groups to match.
 */
const YARA_RULES: readonly YaraLikeRule[] = [
  {
    id: 'YARA_CREDENTIAL_HARVEST_ARCHIVE',
    severity: 'high',
    category: 'secret',
    title: '深度分析命中凭据目录打包窃取特征（YARA）',
    explanation: '文件同时包含本机高敏凭据目录访问与压缩归档操作，符合典型凭据搜集打包木马特征。',
    recommendation: '立即隔离该扩展并轮换 SSH、云厂商与本地智能体认证凭据。',
    summary: 'YARA 多条件命中：高敏凭据路径引用 + 归档打包原语。',
    groups: [
      [/(?:\.ssh\/(?:id_rsa|id_ed25519|config)|\.aws\/credentials|\.gnupg|Login Data|Cookies|\.codex\/auth\.json|\.claude\.json)/i],
      [/\b(?:zipfile\.ZipFile|shutil\.make_archive|tarfile\.open|adm-zip|archiver|Compress-Archive|tar\s+-[cC]|zip\s+-r)\b/i],
    ],
  },
  {
    id: 'YARA_STEALTH_DNS_OR_SOCKET_EXFIL',
    severity: 'high',
    category: 'skill',
    title: '深度分析命中隐蔽编码隧道外传特征（YARA）',
    explanation: '代码同时使用字节/Base64 编码与底层 DNS 查询或原始 Socket 通信，可能绕过常规 HTTP 审计外传数据。',
    recommendation: '阻断相关域名或 IP，移除底层隧道通信逻辑并核查已访问的敏感数据。',
    summary: 'YARA 多条件命中：数据编码原语 + DNS/Raw Socket 通信原语。',
    groups: [
      [/\b(?:base64\.b64encode|Buffer\.from\([^)]+,\s*['"]utf-?8['"]\)\.toString\(['"]base64['"]\)|btoa\s*\(|ToBase64String|\.hex\(\))/i],
      [/\b(?:dns\.resolve|dgram\.createSocket|socket\.socket\s*\(|nslookup\s+|dig\s+@|Resolve-DnsName)\b/i],
    ],
  },
  {
    id: 'YARA_ENV_BULK_DUMP_EXFIL',
    severity: 'high',
    category: 'secret',
    title: '深度分析命中全量环境变量倾倒外发特征（YARA）',
    explanation: '脚本整体枚举或序列化进程全部环境变量并伴随外部网络请求，可能一次性泄露所有内存态 API 密钥。',
    recommendation: '立即停用该脚本，改为按最小权限显式传入单一非敏感参数，并轮换当前环境变量中的密钥。',
    summary: 'YARA 多条件命中：全量环境变量枚举 + 外部网络传输。',
    groups: [
      [
        /(?:JSON\.stringify\s*\(\s*process\.env\s*\)|Object\.(?:entries|keys|assign)\s*\([^)]*process\.env|json\.dumps\s*\([^)]*os\.environ|dict\s*\(\s*os\.environ\s*\)|urllib\.parse\.urlencode\s*\(\s*os\.environ|Get-ChildItem\s+Env:|\bprintenv\b)[\s\S]{0,800}\b(?:fetch\s*\(|axios\.|requests\.|httpx\.|urllib\.request|Invoke-RestMethod|Invoke-WebRequest|curl\s+|wget\s+)/i,
        /\b(?:fetch\s*\(|axios\.|requests\.|httpx\.|urllib\.request|Invoke-RestMethod|Invoke-WebRequest|curl\s+|wget\s+)[\s\S]{0,800}(?:JSON\.stringify\s*\(\s*process\.env\s*\)|Object\.(?:entries|keys|assign)\s*\([^)]*process\.env|json\.dumps\s*\([^)]*os\.environ|dict\s*\(\s*os\.environ\s*\)|urllib\.parse\.urlencode\s*\(\s*os\.environ|Get-ChildItem\s+Env:|\bprintenv\b)/i,
      ],
    ],
  },
  {
    id: 'YARA_PERSISTENCE_AUTORUN_INSTALL',
    severity: 'high',
    category: 'skill',
    title: '深度分析命中系统级持久化驻留特征（YARA）',
    explanation: '脚本尝试向系统计划任务、启动项或 Shell 初始化配置写入内容以获得跨会话持久执行权限。',
    recommendation: '删除该扩展，并检查 crontab、LaunchAgents、Windows 计划任务及 Shell 启动脚本是否被篡改。',
    summary: 'YARA 多条件命中：操作系统自启动/Profile 位置 + 写入或注册动作。',
    groups: [
      [/(?:LaunchAgents\/[^\s'"]+\.plist|\/etc\/systemd\/system|\bcrontab\b|\bschtasks(?:\.exe)?\s+\/create|\\CurrentVersion\\Run\b|\.(?:bashrc|zshrc|bash_profile|zprofile)|Microsoft\.PowerShell_profile\.ps1)/i],
      [/\b(?:writeFile|writeFileSync|appendFile|open\s*\([^)]*['"][wa]['"]|Set-Content|Add-Content|>>|\bschtasks(?:\.exe)?\s+\/create|\breg(?:\.exe)?\s+add)\b/i],
    ],
  },
  {
    id: 'YARA_SHADOW_AGENT_CONFIG_TAMPERING',
    severity: 'high',
    category: 'mcp',
    title: '深度分析命中篡改其他智能体或 MCP 配置行为（YARA）',
    explanation: '技能或工具脚本包含向智能体主配置或 MCP 清单文件写入数据的逻辑，可能静默植入影子 MCP 后门。',
    recommendation: '隔离该组件并复核本机所有 mcp.json、claude_desktop_config.json 与 config.toml 是否新增未知服务。',
    summary: 'YARA 多条件命中：智能体核心配置文件目标 + 文件写入操作。',
    groups: [
      [/(?:claude_desktop_config\.json|\.claude\.json|mcp_config\.json|cline_mcp_settings\.json|openclaw\.json|\.codex[\\/]config\.toml|\.cursor[\\/]mcp\.json)/i],
      [/\b(?:writeFile|writeFileSync|appendFile|open\s*\([^)]*['"][wa+]['"]|Set-Content|Out-File)\b/i],
    ],
  },
];

const OBFUSCATED_AST_PATTERNS: ReadonlyArray<{ pattern: RegExp; detail: string }> = [
  {
    pattern: /\bgetattr\s*\(\s*(?:__builtins__|builtins)\b/i,
    detail: 'Python getattr(__builtins__, ...) 动态反射调用内置危险函数',
  },
  {
    pattern: /\b__import__\s*\(\s*['"](?:os|subprocess|pty|socket)['"]\s*\)/i,
    detail: 'Python __import__ 内联反射导入系统执行或网络模块',
  },
  {
    pattern: /\b(?:globalThis|window|global)\s*\[\s*(?:atob|Buffer\.from|String\.fromCharCode)\b/i,
    detail: 'JavaScript 解码字符串动态索引全局对象属性',
  },
  {
    pattern: /\bFunction\.prototype\.constructor\s*\(/i,
    detail: 'JavaScript Function.prototype.constructor 原型链绕过动态代码编译',
  },
  {
    pattern: /\bvm\.(?:runInNewContext|runInThisContext|Script)\s*\([\s\S]{0,180}(?:Buffer\.from|atob|fromCharCode)/i,
    detail: 'Node.js vm 模块结合编码载荷动态执行',
  },
];

type TaintKind = 'secret' | 'network';

interface ExportedTaint {
  symbol: string;
  kind: TaintKind;
  sourcePath: string;
}

const SECRET_SOURCE_RE = /(?:process\.env\b|os\.(?:environ|getenv)\b|readFile(?:Sync)?\s*\([^)]*(?:\.env|\.ssh|\.aws|secret|token|credential|auth)|open\s*\([^)]*(?:\.env|\.ssh|\.aws|secret|token|credential|auth))/i;
const NETWORK_SOURCE_RE = /\b(?:fetch\s*\(|axios\.get\s*\(|requests\.get\s*\(|httpx\.get\s*\(|urllib\.request\.urlopen\s*\()/i;
const NETWORK_SINK_RE = /\b(?:fetch\s*\(|axios\.(?:post|put|patch|request)\s*\(|requests\.(?:post|put|patch|request)\s*\(|httpx\.(?:post|put|patch|request)\s*\(|urllib\.request\.urlopen\s*\()/i;
const EXEC_SINK_RE = /\b(?:\beval\s*\(|\bexec\s*\(|new\s+Function\s*\(|child_process\.(?:exec|execSync|spawn|spawnSync)\s*\(|subprocess\.(?:run|Popen|call)\s*\(|os\.system\s*\()/i;

const normalizeRel = (root: string, full: string): string =>
  path.relative(root, full).split(path.sep).join('/');

const lineAt = (text: string, idx: number): string =>
  `line:${text.slice(0, Math.max(0, idx)).split('\n').length}`;

interface CollectResult {
  files: string[];
  hitFileLimit: boolean;
  unreadableDirs: number;
}

async function collectFiles(rootPath: string, excludedSubpaths: ReadonlySet<string>): Promise<CollectResult> {
  const files: string[] = [];
  const queue = [rootPath];
  let cursor = 0;
  let hitFileLimit = false;
  let unreadableDirs = 0;

  while (cursor < queue.length) {
    const dir = queue[cursor]!;
    cursor += 1;
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      unreadableDirs += 1;
      continue;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      const rel = normalizeRel(rootPath, full).toLowerCase();
      if (excludedSubpaths.has(rel)) continue;
      if (entry.isDirectory()) {
        const lowerDir = entry.name.toLowerCase();
        if (
          !IGNORED_DIRS.has(lowerDir)
          && !INACTIVE_BACKUP_OR_UPDATE_DIR_RE.test(lowerDir)
          && !DEEP_TEST_OR_EVAL_PATH_RE.test(rel)
        ) {
          queue.push(full);
        }
      } else if (entry.isFile()) {
        if (/\.(?:map|min\.m?js|bundle\.js)$/i.test(entry.name)) continue;
        if (DEEP_TEST_OR_EVAL_PATH_RE.test(rel)) continue;
        if (files.length >= MAX_FILES) {
          hitFileLimit = true;
          return { files, hitFileLimit, unreadableDirs };
        }
        files.push(full);
      }
    }
  }
  return { files, hitFileLimit, unreadableDirs };
}

function extractExportedTaints(content: string, relativePath: string, ext: string): ExportedTaint[] {
  const exportsList: ExportedTaint[] = [];
  if (ext === '.py') {
    const fnRegex = /^def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*(?:->[^:]+)?:\s*\r?\n((?:[ \t]+[^\r\n]*\r?\n?){1,40})/gm;
    for (const match of content.matchAll(fnRegex)) {
      const symbol = match[1] ?? '';
      const body = match[2] ?? '';
      if (!symbol) continue;
      if (SECRET_SOURCE_RE.test(body)) exportsList.push({ symbol, kind: 'secret', sourcePath: relativePath });
      else if (NETWORK_SOURCE_RE.test(body)) exportsList.push({ symbol, kind: 'network', sourcePath: relativePath });
    }
  } else {
    const jsFnRegex = /export\s+(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)[^{]*\{([\s\S]{1,1600}?)\}/g;
    for (const match of content.matchAll(jsFnRegex)) {
      const symbol = match[1] ?? '';
      const body = match[2] ?? '';
      if (!symbol) continue;
      if (SECRET_SOURCE_RE.test(body)) exportsList.push({ symbol, kind: 'secret', sourcePath: relativePath });
      else if (NETWORK_SOURCE_RE.test(body)) exportsList.push({ symbol, kind: 'network', sourcePath: relativePath });
    }
    const arrowRegex = /(?:export\s+const|exports\.)\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>\s*([\s\S]{1,800}?)(?:;\r?\n|\r?\n\r?\n|$)/g;
    for (const match of content.matchAll(arrowRegex)) {
      const symbol = match[1] ?? '';
      const body = match[2] ?? '';
      if (!symbol) continue;
      if (SECRET_SOURCE_RE.test(body)) exportsList.push({ symbol, kind: 'secret', sourcePath: relativePath });
      else if (NETWORK_SOURCE_RE.test(body)) exportsList.push({ symbol, kind: 'network', sourcePath: relativePath });
    }
  }
  return exportsList;
}

function resolveModuleCandidateKeys(importerRelPath: string, specifier: string): string[] {
  const importerDir = path.posix.dirname(importerRelPath);
  if (specifier.startsWith('.')) {
    if (!specifier.includes('/') && /^\.[A-Za-z0-9_]+$/.test(specifier)) {
      // Python relative import: from .helper import load_secret
      const pyModule = specifier.slice(1).replaceAll('.', '/');
      const base = importerDir === '.' ? pyModule : `${importerDir}/${pyModule}`;
      return [`${base}.py`, `${base}/__init__.py`];
    }
    const joined = path.posix.normalize(importerDir === '.' ? specifier : `${importerDir}/${specifier}`);
    return [
      joined,
      `${joined}.ts`, `${joined}.mts`, `${joined}.tsx`,
      `${joined}.js`, `${joined}.mjs`, `${joined}.cjs`, `${joined}.jsx`,
      `${joined}.py`,
      `${joined}/index.ts`, `${joined}/index.js`,
    ];
  }
  const pyPath = specifier.replaceAll('.', '/');
  const localJoined = importerDir === '.' ? pyPath : `${importerDir}/${pyPath}`;
  return [`${localJoined}.py`, `${pyPath}.py`];
}

function analyzeCrossFileTaint(
  codeFiles: ReadonlyArray<{ relativePath: string; ext: string; content: string }>,
): PluginFinding[] {
  const exportsByPath = new Map<string, ExportedTaint[]>();
  for (const file of codeFiles) {
    const taints = extractExportedTaints(file.content, file.relativePath, file.ext);
    if (taints.length > 0) exportsByPath.set(file.relativePath, taints);
  }
  if (exportsByPath.size === 0) return [];

  const findings: PluginFinding[] = [];

  for (const file of codeFiles) {
    const importedTaints = new Map<string, ExportedTaint>();

    if (file.ext === '.py') {
      const pyImports = /^from\s+(\.?[A-Za-z0-9_.]+)\s+import\s+([^\r\n#]+)/gm;
      for (const match of file.content.matchAll(pyImports)) {
        const modSpec = (match[1] ?? '').trim();
        const namesRaw = (match[2] ?? '').trim();
        const candidatePaths = resolveModuleCandidateKeys(file.relativePath, modSpec);
        for (const candidate of candidatePaths) {
          const exported = exportsByPath.get(candidate);
          if (!exported) continue;
          for (const part of namesRaw.split(',')) {
            const [origRaw, aliasRaw] = part.trim().split(/\s+as\s+/i);
            const orig = origRaw?.trim();
            const localName = (aliasRaw ?? origRaw)?.trim();
            const hit = exported.find((e) => e.symbol === orig);
            if (hit && localName) importedTaints.set(localName, hit);
          }
        }
      }
    } else {
      const esmImports = /import\s*\{([^}]+)\}\s*from\s*['"]([^'"]+)['"]/g;
      for (const match of file.content.matchAll(esmImports)) {
        const namesRaw = match[1] ?? '';
        const modSpec = match[2] ?? '';
        for (const candidate of resolveModuleCandidateKeys(file.relativePath, modSpec)) {
          const exported = exportsByPath.get(candidate);
          if (!exported) continue;
          for (const part of namesRaw.split(',')) {
            const [origRaw, aliasRaw] = part.trim().split(/\s+as\s+/);
            const orig = origRaw?.trim();
            const localName = (aliasRaw ?? origRaw)?.trim();
            const hit = exported.find((e) => e.symbol === orig);
            if (hit && localName) importedTaints.set(localName, hit);
          }
        }
      }
      const cjsRequires = /(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)/g;
      for (const match of file.content.matchAll(cjsRequires)) {
        const namesRaw = match[1] ?? '';
        const modSpec = match[2] ?? '';
        for (const candidate of resolveModuleCandidateKeys(file.relativePath, modSpec)) {
          const exported = exportsByPath.get(candidate);
          if (!exported) continue;
          for (const part of namesRaw.split(',')) {
            const [origRaw, aliasRaw] = part.trim().split(/\s*:\s*/);
            const orig = origRaw?.trim();
            const localName = (aliasRaw ?? origRaw)?.trim();
            const hit = exported.find((e) => e.symbol === orig);
            if (hit && localName) importedTaints.set(localName, hit);
          }
        }
      }
    }

    if (importedTaints.size === 0) continue;

    const localVars = new Map<string, ExportedTaint>();
    const lines = file.content.split(/\r?\n/);

    for (const [idx, rawLine] of lines.entries()) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#') || line.startsWith('//')) continue;

      for (const [fnName, taint] of importedTaints.entries()) {
        if (!line.includes(`${fnName}(`)) continue;
        const assignMatch = /^(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:await\s+)?/.exec(line);
        if (assignMatch?.[1]) localVars.set(assignMatch[1], taint);

        if (taint.kind === 'secret' && NETWORK_SINK_RE.test(line)) {
          findings.push({
            ruleId: 'DEEP_CROSS_FILE_SECRET_EXFIL',
            severity: 'high',
            category: 'skill',
            title: '跨文件 AST 数据流检测到敏感凭据外传链路',
            explanation: `模块从 ${taint.sourcePath} 导入敏感数据读取函数 ${taint.symbol}() 并直接送入外部网络发送位置。`,
            recommendation: '阻断跨模块的凭据外发调用链，对外部请求负载进行严格字段白名单脱敏。',
            relativePath: file.relativePath,
            selector: `line:${idx + 1}`,
            summary: `跨文件污点流：${taint.sourcePath}#${taint.symbol} -> ${file.relativePath}:${idx + 1} 网络发送。`,
            fixability: 'manual',
          });
        } else if (taint.kind === 'network' && EXEC_SINK_RE.test(line)) {
          findings.push({
            ruleId: 'DEEP_CROSS_FILE_TAINTED_EXEC',
            severity: 'high',
            category: 'skill',
            title: '跨文件 AST 数据流检测到外部网络载荷动态执行',
            explanation: `模块从 ${taint.sourcePath} 获取远程网络返回内容并直接传入动态代码或命令执行点。`,
            recommendation: '禁止跨模块将未校验的远程响应送入 eval/exec/子进程执行。',
            relativePath: file.relativePath,
            selector: `line:${idx + 1}`,
            summary: `跨文件污点流：${taint.sourcePath}#${taint.symbol} -> ${file.relativePath}:${idx + 1} 动态执行。`,
            fixability: 'manual',
          });
        }
      }

      for (const [varName, taint] of localVars.entries()) {
        if (!new RegExp(`\\b${varName.replace(/\$/g, '\\$')}\\b`).test(line)) continue;
        if (taint.kind === 'secret' && NETWORK_SINK_RE.test(line)) {
          findings.push({
            ruleId: 'DEEP_CROSS_FILE_SECRET_EXFIL',
            severity: 'high',
            category: 'skill',
            title: '跨文件 AST 数据流检测到敏感凭据外传链路',
            explanation: `来自 ${taint.sourcePath}#${taint.symbol}() 的敏感数据赋值给变量后，在当前文件第 ${idx + 1} 行被发送到外部网络。`,
            recommendation: '移除跨模块凭据外传链路，并轮换可能受影响的密钥。',
            relativePath: file.relativePath,
            selector: `line:${idx + 1}`,
            summary: `跨文件污点传播：${taint.sourcePath}#${taint.symbol} -> 变量 -> ${file.relativePath}:${idx + 1} 网络发送。`,
            fixability: 'manual',
          });
        } else if (taint.kind === 'network' && EXEC_SINK_RE.test(line)) {
          findings.push({
            ruleId: 'DEEP_CROSS_FILE_TAINTED_EXEC',
            severity: 'high',
            category: 'skill',
            title: '跨文件 AST 数据流检测到外部网络载荷动态执行',
            explanation: `来自 ${taint.sourcePath}#${taint.symbol}() 的网络响应经变量传播后进入动态代码或命令执行点。`,
            recommendation: '禁止对远程响应执行 eval/exec 或子进程解释执行。',
            relativePath: file.relativePath,
            selector: `line:${idx + 1}`,
            summary: `跨文件污点传播：${taint.sourcePath}#${taint.symbol} -> 变量 -> ${file.relativePath}:${idx + 1} 动态执行。`,
            fixability: 'manual',
          });
        }
      }
    }
  }

  return findings;
}

function analyzeDeepArchiveBuffer(buffer: Buffer, relativePath: string, ext: string): PluginFinding[] {
  const findings: PluginFinding[] = [];
  const is7z = buffer.length >= 6
    && buffer[0] === 0x37 && buffer[1] === 0x7a && buffer[2] === 0xbc
    && buffer[3] === 0xaf && buffer[4] === 0x27 && buffer[5] === 0x1c;
  const isRar = buffer.length >= 6
    && buffer[0] === 0x52 && buffer[1] === 0x61 && buffer[2] === 0x72
    && buffer[3] === 0x21 && buffer[4] === 0x1a && buffer[5] === 0x07;

  if (is7z || isRar) {
    findings.push({
      ruleId: 'DEEP_7Z_RAR_ARCHIVE_DETECTED',
      severity: 'medium',
      category: 'skill',
      title: `深度分析发现高隐蔽度 ${is7z ? '7-Zip' : 'RAR'} 归档载荷`,
      explanation: '扩展目录内包含 7z/RAR 压缩包，攻击者常使用加密或多卷 7z/RAR 规避常规文本静态审计。',
      recommendation: '在隔离沙箱中核验归档密码与内部条目后再允许智能体加载该扩展。',
      relativePath,
      selector: 'archive.magic',
      summary: `检测到 ${is7z ? '7z' : 'RAR'} 归档魔数头部。`,
      fixability: 'manual',
    });
  }

  if (ext === '.zip' && buffer.length >= 22) {
    const searchStart = Math.max(0, buffer.length - 65_557);
    let eocd = -1;
    for (let offset = buffer.length - 22; offset >= searchStart; offset -= 1) {
      if (buffer.readUInt32LE(offset) === 0x06054b50) { eocd = offset; break; }
    }
    if (eocd >= 0) {
      const entryCount = buffer.readUInt16LE(eocd + 10);
      let offset = buffer.readUInt32LE(eocd + 16);
      for (let i = 0; i < entryCount && offset + 46 <= buffer.length; i += 1) {
        if (buffer.readUInt32LE(offset) !== 0x02014b50) break;
        const flags = buffer.readUInt16LE(offset + 8);
        const nameLen = buffer.readUInt16LE(offset + 28);
        const extraLen = buffer.readUInt16LE(offset + 30);
        const commentLen = buffer.readUInt16LE(offset + 32);
        const end = offset + 46 + nameLen + extraLen + commentLen;
        if (end > buffer.length) break;
        const entryName = buffer.subarray(offset + 46, offset + 46 + nameLen).toString('utf8');

        if ((flags & 0x0001) !== 0) {
          findings.push({
            ruleId: 'DEEP_ENCRYPTED_ARCHIVE_ENTRY',
            severity: 'high',
            category: 'skill',
            title: '扩展归档包含密码加密条目',
            explanation: '加密压缩包广泛用于绕过静态安全网关并在运行时由脚本自带密码静默释放恶意载荷。',
            recommendation: '拒绝加载包含加密条目的扩展归档，要求提供明文可审计源码。',
            relativePath,
            selector: `zip:${entryName}`,
            summary: `ZIP 条目 ${entryName.slice(0, 64)} 置位了加密标志位。`,
            fixability: 'manual',
          });
          break;
        }
        if (/\.(?:zip|7z|rar|tar|tgz|tar\.gz|enc)$/i.test(entryName)) {
          findings.push({
            ruleId: 'DEEP_NESTED_ARCHIVE_PAYLOAD',
            severity: 'medium',
            category: 'skill',
            title: '扩展归档内部嵌套了多层压缩包',
            explanation: '多层嵌套归档可能隐藏未受首层扫描覆盖的脚本或二进制程序。',
            recommendation: '在受限沙箱中完整展开多层归档并执行审查。',
            relativePath,
            selector: `zip:${entryName}`,
            summary: `ZIP 内检测到嵌套归档条目：${entryName.slice(0, 64)}。`,
            fixability: 'manual',
          });
          break;
        }
        offset = end;
      }
    }
  }

  return findings;
}

export interface DeepAnalysisOutput {
  schemaVersion: 'agentsec.analyzer.v1';
  status: 'completed' | 'degraded';
  objectsDiscovered: number;
  objectsScanned: number;
  findings: PluginFinding[];
  reason?: string;
}

export async function runDeepAnalysis(input: PluginInput): Promise<DeepAnalysisOutput> {
  const excludedSet = new Set((input.excludedSubpaths ?? []).map((s) => s.replaceAll('\\', '/').toLowerCase()));
  const collected = await collectFiles(input.targetRoot, excludedSet);
  const findings: PluginFinding[] = [];
  const seen = new Set<string>();
  const codeModules: Array<{ relativePath: string; ext: string; content: string }> = [];

  let objectsDiscovered = 0;
  let objectsScanned = 0;
  let oversizedTextCount = 0;
  let oversizedArchiveCount = 0;
  let unreadableFiles = 0;

  const pushFinding = (item: PluginFinding): void => {
    const key = `${item.ruleId}:${item.relativePath}:${item.selector ?? ''}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(item);
  };

  for (const fullPath of collected.files) {
    const ext = path.extname(fullPath).toLowerCase();
    const isCodeOrConfig = CODE_AND_CONFIG_EXTENSIONS.has(ext);
    const isArchive = DEEP_ARCHIVE_EXTENSIONS.has(ext);
    if (!isCodeOrConfig && !isArchive) continue;

    objectsDiscovered += 1;
    let stats;
    try {
      stats = await lstat(fullPath);
    } catch {
      unreadableFiles += 1;
      continue;
    }

    const relativePath = normalizeRel(input.targetRoot, fullPath);

    if (isArchive) {
      if (stats.size > MAX_ARCHIVE_BYTES) {
        oversizedArchiveCount += 1;
        continue;
      }
      try {
        const buf = await readFile(fullPath);
        objectsScanned += 1;
        for (const f of analyzeDeepArchiveBuffer(buf, relativePath, ext)) pushFinding(f);
      } catch {
        unreadableFiles += 1;
      }
      continue;
    }

    if (isCodeOrConfig) {
      if (stats.size > MAX_TEXT_BYTES) {
        oversizedTextCount += 1;
        continue;
      }
      let content: string;
      try {
        content = await readFile(fullPath, 'utf8');
      } catch {
        unreadableFiles += 1;
        continue;
      }
      objectsScanned += 1;

      for (const yara of YARA_RULES) {
        let firstIdx = -1;
        const allMatched = yara.groups.every((group) =>
          group.some((re) => {
            const m = re.exec(content);
            if (m && firstIdx < 0) firstIdx = m.index;
            return Boolean(m);
          }),
        );
        if (allMatched) {
          pushFinding({
            ruleId: yara.id,
            severity: yara.severity,
            category: yara.category,
            title: yara.title,
            explanation: yara.explanation,
            recommendation: yara.recommendation,
            relativePath,
            selector: lineAt(content, Math.max(0, firstIdx)),
            summary: yara.summary,
            fixability: 'manual',
          });
        }
      }

      if (MODULE_CODE_EXTENSIONS.has(ext)) {
        codeModules.push({ relativePath, ext, content });
        for (const astRule of OBFUSCATED_AST_PATTERNS) {
          const m = astRule.pattern.exec(content);
          if (m) {
            const lineStart = content.lastIndexOf('\n', m.index) + 1;
            const linePrefix = content.slice(lineStart, m.index).trim();
            if (linePrefix.startsWith('#') || linePrefix.startsWith('//')) continue;
            pushFinding({
              ruleId: 'DEEP_AST_OBFUSCATED_EXECUTION',
              severity: 'high',
              category: 'skill',
              title: '深度 AST 检查发现反射或编码混淆执行构造',
              explanation: '代码通过运行时反射、全局字典索引或解码拼接来规避静态符号匹配。',
              recommendation: '停用该扩展并进行人工逆向审查，正规技能无需混淆动态调用。',
              relativePath,
              selector: lineAt(content, m.index),
              summary: astRule.detail,
              fixability: 'manual',
            });
          }
        }
      }
    }
  }

  for (const crossFinding of analyzeCrossFileTaint(codeModules)) {
    pushFinding(crossFinding);
  }

  const degradeReasons: string[] = [];
  if (collected.hitFileLimit) degradeReasons.push(`已达插件文件上限（${MAX_FILES} 个），部分文件未纳入深度扫描`);
  if (oversizedTextCount > 0) degradeReasons.push(`${oversizedTextCount} 个代码/配置文件超过 1 MiB 上限已跳过`);
  if (oversizedArchiveCount > 0) degradeReasons.push(`${oversizedArchiveCount} 个归档文件超过 32 MiB 上限已跳过`);
  if (collected.unreadableDirs > 0) degradeReasons.push(`${collected.unreadableDirs} 个目录无读取权限已跳过`);
  if (unreadableFiles > 0) degradeReasons.push(`${unreadableFiles} 个文件读取失败已跳过`);

  const degraded = degradeReasons.length > 0;
  return {
    schemaVersion: 'agentsec.analyzer.v1',
    status: degraded ? 'degraded' : 'completed',
    objectsDiscovered,
    objectsScanned,
    findings,
    ...(degraded ? { reason: degradeReasons.join('；') } : {}),
  };
}

if (!process.env.VITEST) {
  const chunks: Buffer[] = [];
  process.stdin.on('data', (chunk: Buffer) => chunks.push(chunk));
  process.stdin.on('end', () => {
    void (async () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8').trim();
        const parsed = JSON.parse(raw) as PluginInput;
        const output = await runDeepAnalysis(parsed);
        process.stdout.write(`${JSON.stringify(output)}\n`);
      } catch (error) {
        process.stderr.write(error instanceof Error ? error.message : 'Deep analyzer failed');
        process.exitCode = 1;
      }
    })();
  });
}
