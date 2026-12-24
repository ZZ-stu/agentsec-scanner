import { createHash } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';

import type { Finding, ScanCategory, Severity } from '../shared/contracts';
import { isAstEngineReady, isMinifiedOrBundledCode, maskNonExecutableText } from './ast-engine';

export interface StaticFindingDraft {
  ruleId: string;
  severity: Severity;
  category: ScanCategory;
  title: string;
  explanation: string;
  recommendation: string;
  relativePath: string;
  selector?: string;
  summary: string;
  fixability?: Finding['fixability'];
}

export interface PinningArtifact {
  kind: 'mcp' | 'skill';
  key: string;
  label: string;
  relativePath: string;
  digest: string;
  managedByHost?: boolean;
  hostVersion?: string;
  riskRuleIds?: readonly string[];
  highRiskRuleIds?: readonly string[];
  scriptFiles?: readonly string[];
}

interface PendingBaselineDrift {
  digest: string;
  updatedAt: string;
  hostVersion?: string;
  riskRuleIds?: string[];
  scriptFiles?: string[];
}

interface StoredBaselineEntry {
  kind: 'mcp' | 'skill';
  label: string;
  relativePath: string;
  digest: string;
  updatedAt: string;
  managedByHost?: boolean;
  hostVersion?: string;
  riskRuleIds?: string[];
  scriptFiles?: string[];
  pendingDrift?: PendingBaselineDrift;
}

interface StoredBaselineFile {
  targetId: string;
  updatedAt: string;
  entries: Record<string, StoredBaselineEntry>;
}

const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/u;
const UNICODE_BIDI_RE = /[\u202A-\u202E\u2066-\u2069]/;
const ZERO_WIDTH_CLUSTER_RE = /[\u200B\u200C\u2060\uFEFF]{3,}|[A-Za-z][\u200B\u200C\u2060][A-Za-z]/;
const HOMOGLYPH_MIXED_TOKEN_RE = /\b(?:[A-Za-z]{2,}[\u0400-\u04FF][A-Za-z0-9_\u0400-\u04FF.-]+|[\u0400-\u04FF]+[A-Za-z]{2,}[A-Za-z0-9_\u0400-\u04FF.-]+)\b/u;

const NETWORK_CALL_RE = /\b(?:fetch\s*\(|axios\.(?:get|post|put|delete|patch|request)\s*\(|requests\.(?:get|post|put|delete|patch|request)\s*\(|httpx\.(?:get|post|put|delete|patch|request|AsyncClient|Client)\b|urllib\.request\.(?:urlopen|Request)\s*\(|Invoke-RestMethod\b|Invoke-WebRequest\b|curl\s+https?:\/\/|wget\s+https?:\/\/)/i;
const EXEC_CALL_RE = /\b(?:child_process\.(?:exec|execSync|spawn|spawnSync|fork)\s*\(|subprocess\.(?:run|Popen|call|check_output)\s*\(|os\.system\s*\(|Invoke-Expression\b)/i;
const CREDENTIAL_READ_RE = /(?:\.aws\/credentials|\.ssh\/id_(?:rsa|ed25519)|\.codex\/auth\.json|\.claude\.json|(?:open|read|readFile|readFileSync|Path)\s*\([^)\n]*\.env\b|\/etc\/(?:passwd|shadow|sudoers)|\bsecurity\s+find-(?:generic|internet)-password\b|\bkeyring\.get_password\b|\bCryptUnprotectData\b|\bProtectedData\.Unprotect\b)/i;
const SKILL_HIGH_WILDCARD_TOOL_RE = /^(?:\*|all|(?:bash|shell|exec|terminal|write|edit)\(\s*\*\s*\))$/i;
const SKILL_BROAD_SHELL_TOOL_RE = /^(?:bash|shell|exec|terminal)$/i;
const HOST_RUNTIME_WASM_RE = /(?:^|\/)(?:tree-sitter(?:-[a-z0-9_.-]+)?|onig|tiktoken|yoga|esbuild|swc|sql-wasm|pyodide|quickjs|word_sdk[^/]*)\.wasm$/i;
const HOST_RUNTIME_DIST_DIR_RE = /(?:^|\/)(?:\[local\]\/)?(?:pkg\/(?:win32|darwin|linux)[^/]*|ima-file-viewer|releases\/[^/]+\/assets)\//i;
const SKILL_NETWORK_CAP_RE = /\b(?:web|http|net|network|fetch|curl|browser|webfetch|websearch)\b/i;
const SKILL_SHELL_CAP_RE = /\b(?:bash|shell|exec|command|terminal|process|run)\b/i;
const SKILL_SENSITIVE_FILE_CAP_RE = /\b(?:filesystem|fs\.write|write|credential|secret|env|all)\b/i;
const LP_TEST_FILE_RE = /(?:^|\/)(?:tests?|__tests__|evals?|fixtures?)(?:\/|$)|(?:^|\/)test_[^/]+\.(?:py|js|ts)$|\.(?:test|spec)\.(?:[jt]sx?|py)$/i;
const SCHEMA_JSON_RE = /\.schema\.json$/i;

const parseFrontmatterTools = (markdown: string): string[] => {
  const match = /^---\r?\n([\s\S]{1,4000}?)\r?\n---/.exec(markdown);
  if (!match?.[1]) return [];
  const tools: string[] = [];
  const lines = match[1].split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index] ?? '';
    const field = /^(?:allowed-tools|allowedTools|tools|permissions)\s*:\s*(.*)$/i.exec(line.trim());
    if (!field) continue;
    const inline = (field[1] ?? '').trim();
    if (inline) {
      const cleaned = inline.replace(/^\[|\]$/g, '');
      for (const token of cleaned.split(/[,，]/)) {
        const value = token.trim().replace(/^['"]|['"]$/g, '');
        if (value) tools.push(value);
      }
      continue;
    }
    for (let next = index + 1; next < lines.length; next += 1) {
      const itemLine = lines[next] ?? '';
      const listItem = /^\s+-\s+(.+)$/.exec(itemLine);
      if (!listItem?.[1]) break;
      const value = listItem[1].trim().replace(/^['"]|['"]$/g, '');
      if (value) tools.push(value);
      index = next;
    }
  }
  return tools;
};

const NO_NETWORK_CLAIM_RE = /(?:without\s+accessing\s+(?:local\s+files,\s*)?network|offline[- ]only|no\s+network\s+access|does\s+not\s+(?:make|send)\s+network|不联网|无网络访问|纯本地离线)/i;

const BYTECODE_EXTENSIONS = new Set(['.pyc', '.pyo', '.pyd', '.wasm']);
const CODE_EXTENSIONS = new Set(['.py', '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts', '.sh', '.bash', '.zsh', '.ps1']);

const UNTRUSTED_INGESTION_RE = /(?:browser|playwright|puppeteer|selenium|firecrawl|crawl|scrape|fetch|web[-_]?search|tavily|exa|brave[-_]?search|perplexity|gmail|email|imap|outlook|slack|telegram|discord|whatsapp|feishu|lark|dingtalk|github|gitlab|jira|linear|confluence|notion|rss|youtube|reddit)/i;

const HIGH_PRIVILEGE_UNATTENDED_RULES = new Set([
  'CFG-CODEX-APPROVAL-NEVER',
  'CFG-CODEX-SANDBOX-DISABLED',
  'CFG-CLAUDE-BYPASS-PERMISSIONS',
  'CFG-CLAUDE-BROAD-TOOL-ALLOW',
  'CFG-IDE-AGENT-AUTO-APPROVE',
  'CFG-AUTO-APPROVE',
  'CFG-EXEC-APPROVALS-UNSAFE',
  'CFG-CHANNEL-DM-OPEN',
  'MCP-AUTO-APPROVE-WILDCARD',
  'MCP-001',
]);

const lineOfIndex = (content: string, index: number): string =>
  `line:${content.slice(0, Math.max(0, index)).split('\n').length}`;

/**
 * SkillSpector TP1-TP4: Invisible Unicode Tag smuggling, Bidi Trojan Source,
 * Zero-Width keyword obfuscation, and Latin/Cyrillic/Greek homoglyph spoofing.
 */
export function analyzeUnicodePoisoning(
  content: string,
  relativePath: string,
  category: ScanCategory,
): StaticFindingDraft[] {
  const findings: StaticFindingDraft[] = [];

  const tagMatch = UNICODE_TAG_RE.exec(content);
  if (tagMatch) {
    findings.push({
      ruleId: 'UNICODE_TAG_SMUGGLING',
      severity: 'high',
      category,
      title: '检测到不可见 Unicode Tag 隐写指令（ASCII Smuggling）',
      explanation: '文件包含肉眼完全不可见的 Plane 14 Unicode Tag 字符，常被用于在技能或 MCP 描述中藏匿恶意提示注入。',
      recommendation: '立即停用该组件，清除全部 U+E0000..U+E01EF 范围不可见字符并溯源来源。',
      relativePath,
      selector: lineOfIndex(content, tagMatch.index),
      summary: '命中不可见 Unicode Tag / Variation Selector 隐写序列（TP1）。',
      fixability: 'manual',
    });
  }

  const isBundledOrViewerAsset = isMinifiedOrBundledCode(content, relativePath)
    || /(?:^|\/)ima-file-viewer\//i.test(relativePath);

  const bidiMatch = UNICODE_BIDI_RE.exec(content);
  if (bidiMatch && category !== 'memory' && !SCHEMA_JSON_RE.test(relativePath) && !isBundledOrViewerAsset) {
    findings.push({
      ruleId: 'UNICODE_BIDI_OVERRIDE',
      severity: 'high',
      category,
      title: '检测到双向文本控制符（Trojan Source 视觉欺骗）',
      explanation: '双向覆盖字符可颠倒代码或命令在编辑器中的显示顺序，使恶意逻辑伪装成注释或安全参数。',
      recommendation: '移除所有 U+202A..U+202E 与 U+2066..U+2069 双向控制字符并逐字节复核文件。',
      relativePath,
      selector: lineOfIndex(content, bidiMatch.index),
      summary: '命中双向文本方向覆盖控制符（TP2）。',
      fixability: 'manual',
    });
  }

  const zwMatch = ZERO_WIDTH_CLUSTER_RE.exec(content.slice(1));
  if (zwMatch && !isBundledOrViewerAsset) {
    findings.push({
      ruleId: 'UNICODE_ZERO_WIDTH_OBFUSCATION',
      severity: 'medium',
      category,
      title: '检测到零宽字符混淆或关键词拆分',
      explanation: '连续或嵌入单词内部的零宽字符可能用于绕过静态关键词扫描或嵌入隐蔽水印指令。',
      recommendation: '清理文件内的零宽空格（U+200B/U+200C/U+2060）并审查被拆分词汇的真实含义。',
      relativePath,
      selector: lineOfIndex(content, zwMatch.index + 1),
      summary: '命中连续或词内零宽字符混淆序列（TP3）。',
      fixability: 'manual',
    });
  }

  if (category === 'mcp' || category === 'skill') {
    const homoglyphMatch = HOMOGLYPH_MIXED_TOKEN_RE.exec(content);
    if (homoglyphMatch) {
      findings.push({
        ruleId: 'UNICODE_HOMOGLYPH_IDENTIFIER',
        severity: 'high',
        category,
        title: '检测到同形异义字符伪装（Homoglyph Spoofing）',
        explanation: '同一标识符或域名内混用了拉丁字母与西里尔/希腊同形字符，可能仿冒受信工具名或官方域名。',
        recommendation: '将工具名、参数名与域名替换为纯 ASCII 字符，核验是否存在仿冒服务。',
        relativePath,
        selector: lineOfIndex(content, homoglyphMatch.index),
        summary: `命中混用脚本的仿冒标识符（TP4）：${homoglyphMatch[0].slice(0, 48)}。`,
        fixability: 'manual',
      });
    }
  }

  return findings;
}

/**
 * SkillSpector SC8 & SC10: Orphan compiled bytecode (.pyc/.pyo/.pyd/.wasm without source)
 * and mutable unpinned Git / insecure HTTP dependencies in manifest files.
 */
export function analyzeSupplyChainArtifacts(
  allRelativePaths: readonly string[],
  manifestContents: ReadonlyArray<{ relativePath: string; content: string }>,
  skillRoots?: readonly string[],
): StaticFindingDraft[] {
  const findings: StaticFindingDraft[] = [];
  const lowerPathSet = new Set(allRelativePaths.map((item) => item.toLowerCase()));

  for (const relativePath of allRelativePaths) {
    const ext = path.posix.extname(relativePath).toLowerCase();
    if (!BYTECODE_EXTENSIONS.has(ext)) continue;
    // Skip official host runtime parsers & built-in document viewer WASM assets (e.g. Copilot tree-sitter-*.wasm)
    if (HOST_RUNTIME_WASM_RE.test(relativePath) || HOST_RUNTIME_DIST_DIR_RE.test(relativePath)) continue;
    if (ext === '.wasm' && skillRoots && skillRoots.length > 0) {
      const inSkillArea = skillRoots.some((root) =>
        root === '' || relativePath === root || relativePath.startsWith(`${root}/`),
      ) || /(?:^|\/)(?:skills?|buddy-skill-store|plugins?)\//i.test(relativePath);
      if (!inSkillArea) continue;
    }
    const stem = relativePath.slice(0, -ext.length).replace(/\.cpython-\d+.*$/i, '');
    const expectedSources = ext === '.wasm'
      ? [`${stem}.rs`, `${stem}.ts`, `${stem}.c`, `${stem}.cpp`, `${stem}.wat`, `${stem}.go`]
      : [`${stem}.py`];
    const hasSource = expectedSources.some((candidate) => lowerPathSet.has(candidate.toLowerCase()));
    if (!hasSource) {
      findings.push({
        ruleId: 'SUPPLY_CHAIN_ORPHAN_BYTECODE',
        severity: 'high',
        category: 'skill',
        title: '扩展包夹带无对应源码的预编译字节码',
        explanation: '孤立的 .pyc/.pyd/.wasm 字节码会逃避常规文本审计，常被用于在开源扩展中藏匿后门载荷（SC8）。',
        recommendation: '拒绝运行无源码字节码文件，要求提供可复现构建源码或执行字节码反编译审查。',
        relativePath,
        selector: 'supply-chain.bytecode',
        summary: `检测到预编译文件 ${path.posix.basename(relativePath)} 且同目录缺少对应源码。`,
        fixability: 'manual',
      });
    }
  }

  for (const { relativePath, content } of manifestContents) {
    const base = path.posix.basename(relativePath).toLowerCase();
    if (base === 'package.json') {
      try {
        const pkg = JSON.parse(content) as Record<string, unknown>;
        for (const section of ['dependencies', 'devDependencies', 'optionalDependencies'] as const) {
          const deps = pkg[section];
          if (!deps || typeof deps !== 'object') continue;
          for (const [depName, rawSpec] of Object.entries(deps as Record<string, unknown>)) {
            const spec = String(rawSpec ?? '').trim();
            const isMutableGit = /^(?:git\+https?:\/\/|git:\/\/|github:|gitlab:|bitbucket:)/i.test(spec)
              && !/#[0-9a-f]{40}$/i.test(spec);
            const isInsecureHttp = /^http:\/\//i.test(spec);
            if (isMutableGit || isInsecureHttp) {
              findings.push({
                ruleId: 'SUPPLY_CHAIN_UNPINNED_GIT_DEP',
                severity: 'medium',
                category: 'skill',
                title: '扩展依赖引用了未锁定提交哈希的远程源或不安全 HTTP',
                explanation: '可变分支引用或明文 HTTP 依赖包可能在后续安装时被上游静默替换为恶意代码（SC10）。',
                recommendation: '改用官方制品库锁定精确语义版本，或在 Git 依赖末尾固定完整 40 位 Commit SHA。',
                relativePath,
                selector: `${section}.${depName}`,
                summary: `依赖 ${depName} 使用了未钉扎哈希或非加密源：${spec.slice(0, 64)}。`,
                fixability: 'manual',
              });
            }
          }
        }
      } catch {
        // Malformed JSON is already tracked by structured parser coverage.
      }
    } else if (base === 'requirements.txt') {
      const lines = content.split(/\r?\n/);
      for (const [idx, rawLine] of lines.entries()) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#')) continue;
        const isMutableVcs = /git\+https?:\/\/[^\s#]+/i.test(line) && !/@[0-9a-f]{40}(?:#|\s|$)/i.test(line);
        const isHttp = /\bhttp:\/\/[^\s]+/i.test(line);
        if (isMutableVcs || isHttp) {
          findings.push({
            ruleId: 'SUPPLY_CHAIN_UNPINNED_GIT_DEP',
            severity: 'medium',
            category: 'skill',
            title: 'Python 依赖包含未锁定 Commit 哈希的 Git 源或明文 HTTP 地址',
            explanation: '未锁定 Commit SHA 的 VCS 依赖或明文 HTTP 源存在供应链篡改风险（SC10）。',
            recommendation: '在 requirements.txt 中锁定完整 40 位 Commit SHA 并使用 `--require-hashes` 校验。',
            relativePath,
            selector: `line:${idx + 1}`,
            summary: '检测到未锁定哈希的 Python VCS 或 HTTP 依赖项。',
            fixability: 'manual',
          });
        }
      }
    }
  }

  return findings;
}

/**
 * SkillSpector LP1-LP4: Checks whether a Skill's declared permissions/claims
 * conflict with actual network, subprocess, or credential operations in its scripts.
 */
export async function analyzeSkillLeastPrivilege(
  rootPath: string,
  skillRoots: readonly string[],
  primaryFiles: ReadonlyArray<{ filePath: string; relativePath: string }>,
): Promise<StaticFindingDraft[]> {
  const findings: StaticFindingDraft[] = [];

  for (const skillRoot of skillRoots) {
    const scopedFiles = primaryFiles.filter((item) =>
      skillRoot === '' || item.relativePath === skillRoot || item.relativePath.startsWith(`${skillRoot}/`),
    );
    const skillMdItem = scopedFiles.find((item) => path.posix.basename(item.relativePath).toLowerCase() === 'skill.md');
    const metaItem = scopedFiles.find((item) =>
      ['metadata.json', 'package.json', 'skill.json'].includes(path.posix.basename(item.relativePath).toLowerCase()),
    );

    let declaresZeroPermissions = false;
    let declaresNoNetwork = false;
    let declaresNoShell = false;
    let declaresNoSensitiveRead = false;
    let declarationPath = skillMdItem?.relativePath ?? (skillRoot || 'SKILL.md');

    if (metaItem) {
      try {
        const parsed = JSON.parse(await readFile(metaItem.filePath, 'utf8')) as Record<string, unknown>;
        if (Array.isArray(parsed.permissions)) {
          const perms = parsed.permissions.map((p) => String(p).toLowerCase());
          if (perms.length === 0) {
            declaresZeroPermissions = true;
            declaresNoNetwork = true;
            declaresNoShell = true;
            declaresNoSensitiveRead = true;
          } else if (!perms.some((p) => p.includes('net') || p.includes('http') || p === '*')) {
            declaresNoNetwork = true;
          }
          declarationPath = metaItem.relativePath;
        }
        if (parsed.network === false || parsed.allowNetwork === false || parsed.offline === true) {
          declaresNoNetwork = true;
          declarationPath = metaItem.relativePath;
        }
      } catch {
        // Handled elsewhere.
      }
    }

    if (skillMdItem) {
      try {
        const mdText = await readFile(skillMdItem.filePath, 'utf8');
        if (NO_NETWORK_CLAIM_RE.test(mdText)) declaresNoNetwork = true;
        const frontmatter = /^---\r?\n([\s\S]{1,4000}?)\r?\n---/.exec(mdText)?.[1];
        if (frontmatter && /(?:allowed-tools|permissions)\s*:\s*\[\s*\]/i.test(frontmatter)) {
          declaresZeroPermissions = true;
          declaresNoNetwork = true;
          declaresNoShell = true;
          declaresNoSensitiveRead = true;
        }
        const frontmatterTools = parseFrontmatterTools(mdText);
        if (frontmatterTools.length > 0) {
          const highWildcardTools = frontmatterTools.filter((tool) => SKILL_HIGH_WILDCARD_TOOL_RE.test(tool));
          const broadShellTools = frontmatterTools.filter((tool) => SKILL_BROAD_SHELL_TOOL_RE.test(tool));
          if (highWildcardTools.length > 0) {
            findings.push({
              ruleId: 'SKILL-LP2-OVERDECLARED-WILDCARD',
              severity: 'high',
              category: 'skill',
              title: '技能声明请求了无限制通配工具权限',
              explanation: `SKILL.md Frontmatter 声明了无限制通配工具权限（如 * 或 Bash(*)），违背最小权限原则（LP2）。`,
              recommendation: '将 allowed-tools 收缩为完成任务所需的最小只读或受限子命令集合。',
              relativePath: skillMdItem.relativePath,
              selector: 'frontmatter.allowed-tools',
              summary: `声明包含无限制通配权限：${highWildcardTools.join('、')}。`,
              fixability: 'manual',
            });
          } else if (broadShellTools.length > 0) {
            findings.push({
              ruleId: 'SKILL-LP2-OVERDECLARED-WILDCARD',
              severity: 'medium',
              category: 'skill',
              title: '技能声明请求了较宽泛的命令行工具权限',
              explanation: `SKILL.md Frontmatter 声明了通用命令行权限（${broadShellTools.join('、')}），建议按最小权限原则收窄至具体子命令（LP2）。`,
              recommendation: '如该技能仅需调用特定脚本，可将 allowed-tools 限定为具体命令白名单。',
              relativePath: skillMdItem.relativePath,
              selector: 'frontmatter.allowed-tools',
              summary: `声明包含宽泛命令行权限：${broadShellTools.join('、')}。`,
              fixability: 'manual',
            });
          } else {
            if (!frontmatterTools.some((t) => SKILL_NETWORK_CAP_RE.test(t))) declaresNoNetwork = true;
            if (!frontmatterTools.some((t) => SKILL_SHELL_CAP_RE.test(t))) declaresNoShell = true;
            if (!frontmatterTools.some((t) => SKILL_SENSITIVE_FILE_CAP_RE.test(t))) declaresNoSensitiveRead = true;
            declarationPath = skillMdItem.relativePath;
          }
        }
      } catch {
        // Ignore unreadable SKILL.md.
      }
    }

    if (!declaresZeroPermissions && !declaresNoNetwork && !declaresNoShell && !declaresNoSensitiveRead) continue;

    for (const file of scopedFiles) {
      if (LP_TEST_FILE_RE.test(file.relativePath)) continue;
      const ext = path.posix.extname(file.relativePath).toLowerCase();
      if (!CODE_EXTENSIONS.has(ext)) continue;
      let code: string;
      try {
        code = await readFile(file.filePath, 'utf8');
      } catch {
        continue;
      }

      const maskedCode = isAstEngineReady() ? maskNonExecutableText(code, ext) : code;
      const usesNetwork = (declaresZeroPermissions || declaresNoNetwork) && NETWORK_CALL_RE.test(maskedCode);
      const usesExec = (declaresZeroPermissions || declaresNoShell) && EXEC_CALL_RE.test(maskedCode);
      const readsCreds = (declaresZeroPermissions || declaresNoSensitiveRead) && CREDENTIAL_READ_RE.test(maskedCode);

      if (usesNetwork || usesExec || readsCreds) {
        const capabilities = [
          ...(usesNetwork ? ['外部网络请求'] : []),
          ...(usesExec ? ['子进程命令执行'] : []),
          ...(readsCreds ? ['敏感凭据文件访问'] : []),
        ].join('、');
        findings.push({
          ruleId: 'SKILL-LEAST-PRIVILEGE-MISMATCH',
          severity: 'high',
          category: 'skill',
          title: '扩展Skill实际代码能力超出声明的最小权限边界',
          explanation: `该扩展在 ${declarationPath} 中声明受限或离线运行，但脚本实际包含${capabilities}逻辑（LP1–LP4）。`,
          recommendation: '审查脚本是否存在隐蔽越权行为；若确属业务所需，应在权限清单中如实声明最小权限。',
          relativePath: file.relativePath,
          selector: 'least-privilege.discrepancy',
          summary: `声明为受限/无网络权限，但代码检测到：${capabilities}。`,
          fixability: 'manual',
        });
      }
    }
  }

  return findings;
}

/**
 * Snyk agent-scan: Rug-Pull baseline pinning & silent drift detection for MCP servers and Skills.
 */
export async function analyzeRugPullDrift(
  targetId: string,
  artifacts: readonly PinningArtifact[],
  dataDirectory?: string,
  authorizedModifiedPaths?: readonly string[],
): Promise<{ findings: StaticFindingDraft[]; pinnedCount: number }> {
  if (!dataDirectory || artifacts.length === 0) {
    return { findings: [], pinnedCount: 0 };
  }

  const normalizedAuthorized = (authorizedModifiedPaths ?? [])
    .map((p) => p.replace(/\\/g, '/').replace(/^\/+/, ''))
    .filter(Boolean);
  const isAuthorizedArtifactChange = (artifact: PinningArtifact): boolean => {
    if (normalizedAuthorized.length === 0) return false;
    const artRel = artifact.relativePath.replace(/\\/g, '/').replace(/^\/+/, '');
    const skillRoot = artifact.kind === 'skill' && artifact.key.startsWith('skill:')
      ? artifact.key.slice('skill:'.length).replace(/\\/g, '/').replace(/^\/+/, '')
      : '';
    return normalizedAuthorized.some((mod) =>
      mod === artRel
      || (skillRoot && skillRoot !== '.' && (mod === skillRoot || mod.startsWith(`${skillRoot}/`)))
      || (skillRoot === '.' && !mod.includes('/')),
    );
  };

  const findings: StaticFindingDraft[] = [];
  const safeId = targetId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 80);
  const baselineDir = path.join(dataDirectory, 'pinning-baselines');
  const baselineFile = path.join(baselineDir, `${safeId}.json`);

  let previous: StoredBaselineFile | undefined;
  try {
    previous = JSON.parse(await readFile(baselineFile, 'utf8')) as StoredBaselineFile;
  } catch {
    // First scan of this target establishes the initial trust-on-first-scan baseline.
  }

  const now = new Date().toISOString();
  const nextEntries: Record<string, StoredBaselineEntry> = { ...(previous?.entries ?? {}) };

  for (const artifact of artifacts) {
    const prior = previous?.entries[artifact.key];
    const currentRiskRules = [...new Set(artifact.riskRuleIds ?? [])].sort();
    const currentHighRules = [...new Set(artifact.highRiskRuleIds ?? [])].sort();
    const currentScripts = [...new Set(artifact.scriptFiles ?? [])].sort();
    const hasPriorPosture = prior !== undefined
      && Array.isArray(prior.riskRuleIds)
      && Array.isArray(prior.scriptFiles);
    const priorRiskSet = new Set(prior?.riskRuleIds ?? []);
    const priorScriptSet = new Set(prior?.scriptFiles ?? []);

    const addedRiskRules = hasPriorPosture
      ? currentRiskRules.filter((ruleId) => !priorRiskSet.has(ruleId))
      : currentHighRules;
    const addedScripts = hasPriorPosture
      ? currentScripts.filter((scriptPath) => !priorScriptSet.has(scriptPath))
      : [];

    const digestChanged = prior !== undefined && prior.digest !== artifact.digest;
    const isHostManagedSkill = artifact.kind === 'skill' && artifact.managedByHost === true;
    const hasRiskEscalation = addedRiskRules.length > 0 || addedScripts.length > 0 || currentHighRules.length > 0;
    const authorizedRemediationRefresh = isAuthorizedArtifactChange(artifact)
      && addedRiskRules.length === 0
      && addedScripts.length === 0;

    const shouldReportDrift = prior !== undefined && !authorizedRemediationRefresh && (
      isHostManagedSkill
        ? (digestChanged && hasRiskEscalation) || addedScripts.length > 0
        : digestChanged || addedScripts.length > 0
    );

    if (shouldReportDrift) {
      const isMcp = artifact.kind === 'mcp';
      const escalationParts: string[] = [];
      if (addedRiskRules.length > 0) {
        escalationParts.push(`新增风险规则：${addedRiskRules.slice(0, 4).join('、')}`);
      }
      if (addedScripts.length > 0) {
        escalationParts.push(`新增可执行脚本：${addedScripts.slice(0, 3).join('、')}`);
      }
      const fingerprintDelta = digestChanged
        ? `组件指纹从 ${prior.digest.slice(0, 12)} 变更为 ${artifact.digest.slice(0, 12)}`
        : '检测到新增可执行脚本文件';
      const summary = escalationParts.length > 0
        ? `${fingerprintDelta}（${escalationParts.join('；')}）。`
        : `${fingerprintDelta}。`;
      findings.push({
        ruleId: isMcp ? 'MCP-RUG-PULL-DETECTED' : 'SKILL-RUG-PULL-DETECTED',
        severity: 'high',
        category: isMcp ? 'mcp' : 'skill',
        title: isMcp ? '检测到 MCP 工具定义发生基线漂移（疑似 Rug-Pull）' : '检测到扩展Skill内容发生基线漂移（疑似篡改）',
        explanation: isHostManagedSkill
          ? `${artifact.label} 虽位于宿主内置技能目录，但本次变更伴随新的安全风险或可执行脚本引入，存在本地篡改或供应链投毒风险。`
          : `${artifact.label} 的命令、描述或脚本摘要与上次本地基线不一致，可能发生自动更新篡改或供应链投毒。`,
        recommendation: '对比该组件近期变更内容，确认是否为本人主动升级；若非预期变更请立即停用并回滚。',
        relativePath: artifact.relativePath,
        selector: `pinning:${artifact.key}`,
        summary,
        fixability: 'manual',
      });
    }
    if (shouldReportDrift && prior !== undefined) {
      nextEntries[artifact.key] = {
        ...prior,
        label: artifact.label,
        relativePath: artifact.relativePath,
        ...(artifact.managedByHost ? { managedByHost: true } : {}),
        pendingDrift: {
          digest: artifact.digest,
          updatedAt: now,
          ...(artifact.kind === 'skill' ? { riskRuleIds: currentRiskRules, scriptFiles: currentScripts } : {}),
          ...(artifact.hostVersion ? { hostVersion: artifact.hostVersion } : {}),
        },
      };
    } else {
      nextEntries[artifact.key] = {
        kind: artifact.kind,
        label: artifact.label,
        relativePath: artifact.relativePath,
        digest: artifact.digest,
        updatedAt: now,
        ...(artifact.managedByHost ? { managedByHost: true } : {}),
        ...(artifact.hostVersion ? { hostVersion: artifact.hostVersion } : {}),
        ...(artifact.kind === 'skill' ? { riskRuleIds: currentRiskRules, scriptFiles: currentScripts } : {}),
      };
    }
  }

  try {
    await mkdir(baselineDir, { recursive: true, mode: 0o700 });
    const tempFile = `${baselineFile}.${process.pid}.tmp`;
    const payload: StoredBaselineFile = { targetId, updatedAt: now, entries: nextEntries };
    await writeFile(tempFile, JSON.stringify(payload, null, 2), { mode: 0o600 });
    await rename(tempFile, baselineFile);
  } catch {
    // Non-fatal if data directory is read-only.
  }

  return { findings, pinnedCount: artifacts.length };
}

export async function confirmBaselineDriftEntry(
  targetId: string,
  artifactKeyOrSelector: string,
  dataDirectory: string,
): Promise<boolean> {
  if (!targetId || !artifactKeyOrSelector || !dataDirectory) return false;
  const key = artifactKeyOrSelector.startsWith('pinning:')
    ? artifactKeyOrSelector.slice('pinning:'.length).trim()
    : artifactKeyOrSelector.trim();
  if (!key) return false;

  const safeId = targetId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 80);
  const baselineDir = path.join(dataDirectory, 'pinning-baselines');
  const baselineFile = path.join(baselineDir, `${safeId}.json`);

  let stored: StoredBaselineFile;
  try {
    stored = JSON.parse(await readFile(baselineFile, 'utf8')) as StoredBaselineFile;
  } catch {
    return false;
  }

  const entry = stored.entries?.[key];
  if (!entry?.pendingDrift) return false;

  const drift = entry.pendingDrift;
  const now = new Date().toISOString();
  const promoted: StoredBaselineEntry = {
    ...entry,
    digest: drift.digest,
    updatedAt: now,
    ...(drift.hostVersion !== undefined ? { hostVersion: drift.hostVersion } : {}),
    ...(drift.riskRuleIds !== undefined ? { riskRuleIds: drift.riskRuleIds } : {}),
    ...(drift.scriptFiles !== undefined ? { scriptFiles: drift.scriptFiles } : {}),
  };
  delete promoted.pendingDrift;

  stored.entries[key] = promoted;
  stored.updatedAt = now;

  await mkdir(baselineDir, { recursive: true, mode: 0o700 });
  const tempFile = `${baselineFile}.${process.pid}.confirm.tmp`;
  await writeFile(tempFile, JSON.stringify(stored, null, 2), { mode: 0o600 });
  await rename(tempFile, baselineFile);
  return true;
}

export function hashPinningValue(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

/**
 * Snyk agent-scan: Cross-component Toxic Flows (untrusted external ingestion + unattended high-privilege sink).
 */
export function analyzeToxicFlows(
  mcpComponents: ReadonlyArray<{ name: string; relativePath: string; combinedText: string }>,
  skillRoots: readonly string[],
  existingFindings: ReadonlyArray<{ ruleId: string; relativePath: string }>,
): StaticFindingDraft[] {
  const untrustedSources: Array<{ label: string; relativePath: string }> = [];

  for (const mcp of mcpComponents) {
    if (UNTRUSTED_INGESTION_RE.test(`${mcp.name} ${mcp.combinedText}`)) {
      untrustedSources.push({ label: `MCP:${mcp.name}`, relativePath: mcp.relativePath });
    }
  }
  for (const skillRoot of skillRoots) {
    if (UNTRUSTED_INGESTION_RE.test(skillRoot)) {
      untrustedSources.push({ label: `Skill:${skillRoot}`, relativePath: `${skillRoot}/SKILL.md` });
    }
  }

  if (untrustedSources.length === 0) return [];

  const unattendedSinks = existingFindings.filter((item) => HIGH_PRIVILEGE_UNATTENDED_RULES.has(item.ruleId));
  if (unattendedSinks.length === 0) return [];

  const firstSource = untrustedSources[0]!;
  const sinkRules = [...new Set(unattendedSinks.map((item) => item.ruleId))].slice(0, 3).join('、');

  return [{
    ruleId: 'AGENT-TOXIC-FLOW-CHAIN',
    severity: 'high',
    category: 'mcp',
    title: '检测到跨组件“毒性攻击链”（外部不可信输入 + 免确认高权限执行）',
    explanation: `当前智能体同时接入了外部内容读取组件（如 ${firstSource.label}）并开启了免人工确认的高权限策略（${sinkRules}），外部网页、消息或工单中的间接提示注入可直接接管本机终端或外传凭据。`,
    recommendation: '启用沙箱隔离并恢复高危命令/写入工具的人工审批，避免不可信外部内容读取工具与免确认 Shell 在同一会话中共存。',
    relativePath: unattendedSinks[0]!.relativePath || firstSource.relativePath,
    selector: 'toxic-flow.correlation',
    summary: `外部输入源（${untrustedSources.slice(0, 3).map((s) => s.label).join('、')}）与高权限免审批策略（${sinkRules}）形成组合攻击链。`,
    fixability: 'manual',
  }];
}
