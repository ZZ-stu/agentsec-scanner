import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, realpath } from 'node:fs/promises';
import path from 'node:path';
import type { TraversalEntry } from './traversal';
import type { AssetKind, IdentifiedAsset, IdentificationIssueReason, IdentificationOptions, IdentificationSummary, SupportedAgentId } from './identification-types';

export const IDENTIFICATION_LIMITS = Object.freeze({ maxFileBytes: 256 * 1024, maxTotalBytes: 16 * 1024 * 1024, maxAssets: 10_000 });
export const SUPPORTED_AGENT_IDS: readonly SupportedAgentId[] = ['openclaw', 'claude-code', 'claude-desktop', 'cursor', 'codex', 'gemini-cli'];
const names = new Map<SupportedAgentId, string>([
  ['openclaw', 'OpenClaw'], ['claude-code', 'Claude Code'], ['claude-desktop', 'Claude Desktop'],
  ['cursor', 'Cursor'], ['codex', 'Codex'], ['gemini-cli', 'Gemini CLI'],
]);
const markers: Record<string, SupportedAgentId> = { '.openclaw': 'openclaw', '.claude': 'claude-code', '.cursor': 'cursor', '.codex': 'codex', '.gemini': 'gemini-cli' };
const packageAgents: Record<string, SupportedAgentId> = { openclaw: 'openclaw', '@anthropic-ai/claude-code': 'claude-code', '@openai/codex': 'codex', '@google/gemini-cli': 'gemini-cli' };
const instructions: Record<string, SupportedAgentId | null> = { 'claude.md': 'claude-code', 'gemini.md': 'gemini-cli', 'codex.md': 'codex', 'agents.md': null, '.cursorrules': 'cursor' };
const lookup = <T>(table: Record<string, T>, name: string): T | undefined => Object.prototype.hasOwnProperty.call(table, name) ? table[name] : undefined;
const normalize = (value: string): string => value.split(path.sep).join('/');
const within = (root: string, file: string): boolean => {
  const relative = path.relative(root, file);
  return relative === '' || relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative);
};
const key = (value: string): string => process.platform === 'win32' ? value.toLowerCase() : value;
const record = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === 'object' && !Array.isArray(value);
const hasObject = (data: Record<string, unknown>, names: string[]): boolean => names.some((name) => record(data[name]));
// Strip JSONC comments and trailing commas without altering quoted URLs or strings.
const parseJsonObject = (text: string, allowComments: boolean): unknown => {
  if (!allowComments) return JSON.parse(text);
  let stripped = '';
  let quoted = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const current = text[i]!;
    if (quoted) {
      stripped += current;
      if (escaped) escaped = false;
      else if (current === '\\') escaped = true;
      else if (current === '"') quoted = false;
    } else if (current === '"') { quoted = true; stripped += current; }
    else if (current === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') { stripped += ' '; i++; }
      stripped += '\n';
    } else if (current === '/' && text[i + 1] === '*') {
      stripped += '  '; i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) { stripped += /\s/.test(text[i]!) ? text[i] : ' '; i++; }
      if (i >= text.length) throw new Error('Unterminated comment');
      stripped += '  '; i++;
    } else stripped += current;
  }
  let cleaned = '';
  quoted = false; escaped = false;
  for (let i = 0; i < stripped.length; i++) {
    const current = stripped[i]!;
    if (quoted) {
      cleaned += current;
      if (escaped) escaped = false;
      else if (current === '\\') escaped = true;
      else if (current === '"') quoted = false;
    } else if (current === '"') { quoted = true; cleaned += current; }
    else if (current === ',') {
      let following = i + 1;
      while (following < stripped.length && /\s/.test(stripped[following]!)) following++;
      if (stripped[following] !== '}' && stripped[following] !== ']') cleaned += current;
    } else cleaned += current;
  }
  return JSON.parse(cleaned);
};
const archivePattern = /(?:openclaw|claude|cursor|codex|gemini).*(?:\.zip|\.tgz|\.tar\.gz|\.7z|\.rar|setup\.exe|installer\.exe|\.msi|\.dmg)$/i;

export class AssetRecognizer {
  private readonly assets = new Map<string, IdentifiedAsset>();
  private readonly summary: IdentificationSummary = {
    ruleVersion: 'agentsec.identification.v1', status: 'completed', supportedAgents: [...SUPPORTED_AGENT_IDS], assets: [],
    filesRead: 0, bytesRead: 0, issues: 0, issueCounts: {}, issueExamples: [], issueExamplesOmitted: 0,
  };
  public constructor(private readonly root: string, private readonly options: IdentificationOptions = {}) {}
  private relative(file: string): string { return normalize(path.relative(this.root, file)) || '.'; }
  private context(file: string): { agentId: SupportedAgentId; root: string } | undefined {
    let current = path.dirname(file);
    while (within(this.root, current)) {
      const agentId = lookup(markers, path.basename(current).toLowerCase());
      if (agentId) return { agentId, root: current };
      const normal = normalize(current).toLowerCase();
      if (/\/(?:roaming|application support|\.config)\/claude$/.test(normal)) return { agentId: 'claude-desktop', root: current };
      if (/\/cursor\/user$/.test(normal)) return { agentId: 'cursor', root: current };
      if (key(current) === key(this.root)) break;
      const parent = path.dirname(current);
      if (parent === current) break;
      current = parent;
    }
    return undefined;
  }
  private origin(file: string, fallback: IdentifiedAsset['origin']): IdentifiedAsset['origin'] {
    // Evaluate the asset's full path so selecting the sample directory itself still preserves its provenance.
    const segments = normalize(file).toLowerCase().split('/');
    if (segments.some((item) => ['fixtures', 'fixture', 'samples', 'sample', 'examples', 'example', 'tests', '__tests__', 'testdata'].includes(item))) return 'example';
    if (segments.includes('node_modules') || segments.includes('site-packages')) return 'dependency-package';
    return fallback;
  }
  private async issue(file: string, reason: IdentificationIssueReason): Promise<void> {
    const issue = { relativePath: this.relative(file), reason };
    this.summary.status = 'partial';
    this.summary.issues++;
    this.summary.issueCounts[reason] = (this.summary.issueCounts[reason] ?? 0) + 1;
    if (this.summary.issueExamples.length < 20) this.summary.issueExamples.push(issue);
    else this.summary.issueExamplesOmitted++;
    await this.options.onIdentificationIssue?.(issue);
  }
  private async add(file: string, agentId: SupportedAgentId | null, kind: AssetKind, confidence: IdentifiedAsset['confidence'],
    evidence: string[], origin: IdentifiedAsset['origin'] = 'configuration', instanceRoot?: string): Promise<void> {
    const id = 'asset_' + createHash('sha256').update(key(file) + '|' + kind + '|' + (agentId ?? 'shared')).digest('hex').slice(0, 20);
    const existing = this.assets.get(id);
    if (existing) return;
    if (this.assets.size >= IDENTIFICATION_LIMITS.maxAssets) { await this.issue(file, 'asset-limit'); return; }
    const asset: IdentifiedAsset = {
      id, agentId, agentName: agentId ? names.get(agentId) ?? agentId : '共享 / 未确定归属',
      kind, confidence, identity: confidence === 'low' ? 'suspected' : 'matched',
      origin: this.origin(file, origin), path: file, relativePath: this.relative(file), evidence,
      ...(instanceRoot ? { instanceRoot } : {}),
    };
    this.assets.set(id, asset);
    await this.options.onAsset?.(asset);
  }
  private async read(file: string): Promise<string | undefined> {
    if (this.options.signal?.aborted) return undefined;
    if (this.summary.bytesRead >= IDENTIFICATION_LIMITS.maxTotalBytes) { await this.issue(file, 'read-budget'); return undefined; }
    let handle;
    let failure: IdentificationIssueReason | undefined;
    let text: string | undefined;
    try {
      const info = await lstat(file);
      if (info.isSymbolicLink()) failure = 'link';
      else if (!info.isFile()) failure = 'invalid-format';
      else if (!within(this.root, await realpath(file))) failure = 'outside-root';
      else {
        handle = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
        const opened = await handle.stat();
        if (!opened.isFile() || opened.ino !== info.ino || opened.dev !== info.dev) failure = 'invalid-format';
        else if (opened.size > IDENTIFICATION_LIMITS.maxFileBytes) failure = 'too-large';
        else {
          const remaining = IDENTIFICATION_LIMITS.maxTotalBytes - this.summary.bytesRead;
          if (opened.size > remaining) failure = 'read-budget';
          else {
            const buffer = Buffer.alloc(Math.min(IDENTIFICATION_LIMITS.maxFileBytes + 1, remaining));
            const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
            this.summary.filesRead++;
            this.summary.bytesRead += bytesRead;
            if (bytesRead > IDENTIFICATION_LIMITS.maxFileBytes) failure = 'too-large';
            else text = buffer.subarray(0, bytesRead).toString('utf8').replace(/^\uFEFF/, '');
          }
        }
      }
    } catch { failure = 'unreadable'; }
    finally { await handle?.close(); }
    if (failure) await this.issue(file, failure);
    return text;
  }
  public async observe(entry: TraversalEntry): Promise<void> {
    const file = path.resolve(entry.path);
    if (!within(this.root, file)) { await this.issue(file, 'outside-root'); return; }
    if (this.options.signal?.aborted) return;
    const base = path.basename(file).toLowerCase();
    if (entry.type === 'directory') {
      // Directory names are only hints, never proof of installation.
      const own = lookup(markers, base) ?? this.context(path.join(file, '_'))?.agentId;
      const context = this.context(path.join(file, '_'));
      if (own && (lookup(markers, base) || context?.root === file)) await this.add(file, own, 'agent-directory', 'low', ['命中已知配置目录布局；仅目录名不能证明安装'], 'unknown', file);
      return;
    }
    const context = this.context(file);
    const agent = context?.agentId ?? null;
    const instance = context?.root;
    if (archivePattern.test(base)) { await this.add(file, null, 'archive', 'low', ['文件名包含受支持 Agent 名称及安装包/归档后缀；未打开或执行'], 'archive'); return; }
    if (/^(?:codex|claude|cursor|gemini|openclaw)(?:\.exe|\.cmd|\.ps1)$/.test(base)) {
      const command = base.split('.')[0]!;
      const id: SupportedAgentId = command === 'claude' ? 'claude-code' : command === 'gemini' ? 'gemini-cli' : command as SupportedAgentId;
      await this.add(file, id, 'application-entry', 'low', ['命中命令入口文件名，未读取二进制或执行，尚未确认安装'], 'unknown'); return;
    }
    const instruction = Object.prototype.hasOwnProperty.call(instructions, base)
      || context?.agentId === 'cursor' && base.endsWith('.mdc') && normalize(file).toLowerCase().includes('/rules/');
    const configuration = base === 'openclaw.json' || base === 'claude_desktop_config.json' || base === '.claude.json'
      || ['.mcp.json', 'mcp.json', 'mcp_config.json'].includes(base)
      || base === 'config.toml'
      || ['settings.json', 'settings.local.json'].includes(base) && !!context;
    const memory = (/^(?:memory|soul|identity)\.md$/.test(base) || /\/(?:memory|memories)\//i.test(normalize(file)) && /\.(?:md|txt|sqlite|sqlite3|db)$/.test(base)) && !!context;
    if (memory && /\.(?:sqlite|sqlite3|db)$/.test(base)) {
      await this.add(file, agent, 'memory', 'low', ['Agent 配置范围的记忆目录中发现数据库后缀；未读取数据库，内容待后续分析器确认'], 'configuration', instance);
      return;
    }
    const skill = base === 'skill.md';
    const manifest = base === 'package.json' || !!context && ['package-lock.json', 'requirements.txt', 'pyproject.toml'].includes(base);
    if (!instruction && !configuration && !memory && !skill && !manifest) return;
    const text = await this.read(file);
    if (text === undefined) {
      if (configuration && context) await this.add(file, agent, 'configuration', 'low', ['已知配置文件位置，但未能读取或超过识别预算'], 'configuration', instance);
      return;
    }
    if (instruction || memory || skill) {
      if (text.includes('\u0000')) { await this.issue(file, 'invalid-format'); return; }
      if (!text.trim()) {
        if (instruction) {
          const owner = Object.prototype.hasOwnProperty.call(instructions, base) ? instructions[base]! : 'cursor';
          await this.add(file, owner ?? agent, 'instruction', 'low', ['命中指令文件名，内容为空；保留位置线索，不代表存在有效指令'], 'configuration', instance);
        }
        return;
      }
      if (skill) {
        const header = text.match(/^---\s*\r?\n([\s\S]*?)\r?\n---(?:\s|$)/)?.[1] ?? '';
        const structured = /^name\s*:\s*\S+/m.test(header) && /^description\s*:\s*\S+/m.test(header);
        await this.add(file, agent, 'skill', structured ? 'medium' : 'low',
          [structured ? 'SKILL.md 含 name/description 元数据及描述正文；未执行技能' : '命中 SKILL.md，但未确认完整技能元数据'], 'configuration', instance);
      } else if (memory) await this.add(file, agent, 'memory', 'medium', ['已知 Agent 配置目录中的记忆/身份文件；仅用于归类，不判断内容安全'], 'configuration', instance);
      else {
        const owner = Object.prototype.hasOwnProperty.call(instructions, base) ? instructions[base]! : 'cursor';
        await this.add(file, owner ?? agent, 'instruction', 'medium', [base === 'agents.md' ? '通用 AGENTS.md 指令文件，不能仅凭文件名归属 Codex' : '命中受支持的 Agent 指令文件且正文非空'], 'configuration', instance);
      }
      return;
    }
    if (base === 'config.toml') {
      const keys = ['model', 'model_provider', 'approval_policy', 'sandbox_mode'].filter((name) => new RegExp('^\\s*' + name + '\\s*=\\s*[^#\\s]', 'm').test(text));
      const mcp = /^\s*\[mcp_servers(?:\.[^\]]+)?\]/m.test(text);
      const strong = keys.length >= 2 && (keys.includes('approval_policy') || keys.includes('sandbox_mode')) || mcp;
      if (agent === 'codex' || strong) {
        await this.add(file, 'codex', 'configuration', strong ? 'high' : 'low', [strong ? '命中 Codex TOML 特征键/表；仅特征匹配，不是完整 TOML 校验' : 'Codex 目录中的 config.toml，缺少足够的配置特征'], 'configuration', instance ?? path.dirname(file));
        if (mcp) await this.add(file, 'codex', 'mcp', 'medium', ['Codex 配置含 mcp_servers 表；未连接任何服务'], 'configuration', instance ?? path.dirname(file));
      }
      return;
    }
    if (['requirements.txt', 'pyproject.toml'].includes(base)) {
      if (text.trim()) await this.add(file, agent, 'dependency-manifest', 'medium', ['Agent 配置范围中的依赖清单；尚未执行依赖漏洞查询'], 'configuration', instance);
      return;
    }
    let data: unknown;
    try { data = parseJsonObject(text, ['settings.json', 'settings.local.json', 'mcp.json', '.mcp.json', 'mcp_config.json'].includes(base)); }
    catch {
      await this.issue(file, 'invalid-format');
      if (configuration) await this.add(file, agent, 'configuration', 'low', ['命中特征文件名，但配置格式未能解析'], 'configuration', instance);
      return;
    }
    if (!record(data)) { await this.issue(file, 'invalid-format'); return; }
    if (base === 'package.json') {
      const packageAgent = typeof data.name === 'string' ? lookup(packageAgents, data.name) : undefined;
      if (packageAgent) await this.add(file, packageAgent, 'dependency-manifest', 'high', ['package.json 的包名与受支持 Agent 精确匹配；仅确认包声明，不证明已安装或来源可信'], 'source-project', path.dirname(file));
      else if (context) await this.add(file, agent, 'dependency-manifest', 'medium', ['已知 Agent 目录内的 package.json 依赖清单'], 'configuration', instance);
      return;
    }
    if (base === 'package-lock.json') { await this.add(file, agent, 'dependency-manifest', 'medium', ['已知 Agent 目录内的依赖锁定文件'], 'configuration', instance); return; }
    if (base === 'openclaw.json') {
      const matched = hasObject(data, ['gateway', 'agents', 'skills', 'tools', 'channels']);
      await this.add(file, 'openclaw', 'configuration', matched ? 'high' : 'low', [matched ? 'openclaw.json 含 OpenClaw 特征配置结构' : '命中 openclaw.json 文件名，但缺少特征配置结构'], 'configuration', instance ?? path.dirname(file));
    } else if (base === 'claude_desktop_config.json') {
      await this.add(file, 'claude-desktop', 'configuration', record(data.mcpServers) ? 'high' : 'low', [record(data.mcpServers) ? 'Claude Desktop 配置文件名及 mcpServers 结构匹配' : 'Claude Desktop 配置文件名匹配，结构证据不足'], 'configuration', instance ?? path.dirname(file));
    } else if (base === '.claude.json') {
      const matched = ['projects', 'mcpServers', 'numStartups', 'hasCompletedOnboarding'].some((name) => Object.prototype.hasOwnProperty.call(data, name));
      await this.add(file, 'claude-code', 'configuration', matched ? 'high' : 'low', [matched ? '.claude.json 含 Claude Code 特征字段' : '.claude.json 文件名匹配，但结构证据不足'], 'configuration', instance ?? path.dirname(file));
    } else if (['settings.json', 'settings.local.json'].includes(base) && agent && ['claude-code', 'cursor', 'gemini-cli'].includes(agent)) {
      await this.add(file, agent, 'configuration', 'medium', ['已知 Agent 配置目录及 settings 文件结构匹配；不代表程序已安装'], 'configuration', instance);
    }
    if (hasObject(data, ['mcpServers', 'servers'])) {
      const owner = base === 'claude_desktop_config.json' ? 'claude-desktop' : base === '.claude.json' ? 'claude-code' : agent;
      await this.add(file, owner, 'mcp', owner ? 'high' : 'medium', ['配置含 mcpServers/servers 对象；仅建立本地配置记录，不连接服务'], 'configuration', instance);
    }
  }
  public result(): IdentificationSummary {
    this.summary.assets = [...this.assets.values()];
    return { ...this.summary, assets: [...this.summary.assets], issueCounts: { ...this.summary.issueCounts }, issueExamples: [...this.summary.issueExamples] };
  }
}
