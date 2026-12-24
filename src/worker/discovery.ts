import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { access, lstat, readFile, readdir, realpath } from 'node:fs/promises';
import { homedir, platform } from 'node:os';
import path from 'node:path';

import type { TargetSummary } from '../shared/contracts';
import {
  discoverDirectoryAssets,
  isBackgroundAsset,
  summarizeAgentInstances,
  type AgentInstanceSummary,
  type IdentifiedAsset,
} from './asset-discovery';

export interface AdditionalScanRoot {
  label: string;
  rootPath: string;
}

export interface InternalTarget {
  summary: TargetSummary;
  rootPath: string;
  companionFiles?: readonly string[];
  additionalRoots?: readonly AdditionalScanRoot[];
  excludedSubpaths?: readonly string[];
}

interface CandidateLocation {
  rootPath: string;
  requireMarkers?: readonly string[];
  requireNonEmpty?: boolean;
  companionFiles?: readonly string[];
  additionalRoots?: readonly AdditionalScanRoot[];
  excludedSubpaths?: readonly string[];
}

interface AgentAdapter {
  id: string;
  name: string;
  kind: string;
  matches: (rootPath: string) => boolean;
  detectVersion?: (rootPath: string) => Promise<string | undefined>;
  candidates?: (context: DiscoveryContext) => CandidateLocation[];
}

interface DiscoveryContext {
  userHome: string;
  os: NodeJS.Platform;
  appData: string | undefined;
  localAppData: string | undefined;
  xdgConfig: string;
  xdgData: string;
  macAppSupport: string;
}

const VERSION_STRING_RE = /^v?\d+\.\d+(?:\.\d+)?(?:[-+._][0-9A-Za-z.-]+)?$/;

const sanitizeVersion = (value: unknown): string | undefined => {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 80) return undefined;
  return trimmed;
};

const readJsonRecord = async (filePath: string): Promise<Record<string, unknown> | undefined> => {
  try {
    const stats = await lstat(filePath);
    if (!stats.isFile() || stats.size > 512 * 1024) return undefined;
    const value = JSON.parse(await readFile(filePath, 'utf8')) as unknown;
    return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
  } catch {
    return undefined;
  }
};

const readPlainVersionFile = async (filePath: string): Promise<string | undefined> => {
  try {
    const stats = await lstat(filePath);
    if (!stats.isFile() || stats.size > 4096) return undefined;
    const firstLine = (await readFile(filePath, 'utf8')).split(/\r?\n/)[0]?.trim();
    return firstLine && VERSION_STRING_RE.test(firstLine) ? firstLine.slice(0, 80) : undefined;
  } catch {
    return undefined;
  }
};

const detectCommonVersion = async (
  rootPath: string,
  extraJsonFiles: readonly string[] = [],
): Promise<string | undefined> => {
  const jsonCandidates = [
    ...extraJsonFiles,
    'openclaw.json',
    'last-launch.json',
    'startup-seed-version.json',
    'version.json',
    'package.json',
    'app.json',
    'config.json',
  ];
  const versionKeys = ['version', 'appVersion', 'openclawVersion', 'cliVersion', 'clientVersion', 'latest_version'];

  for (const relativeFile of jsonCandidates) {
    const record = await readJsonRecord(path.join(rootPath, relativeFile));
    if (!record) continue;
    for (const key of versionKeys) {
      const candidate = sanitizeVersion(record[key]);
      if (candidate && (VERSION_STRING_RE.test(candidate) || relativeFile === 'openclaw.json' || relativeFile === 'package.json')) {
        return candidate;
      }
    }
  }

  for (const plainFile of ['default.version', 'VERSION', '.version']) {
    const plain = await readPlainVersionFile(path.join(rootPath, plainFile));
    if (plain) return plain;
  }
  return undefined;
};

const pathExists = async (candidate: string): Promise<boolean> => {
  try {
    await access(candidate);
    return true;
  } catch {
    return false;
  }
};

const isDirectory = async (candidate: string): Promise<boolean> => {
  try {
    const stats = await lstat(candidate);
    return stats.isDirectory() && !stats.isSymbolicLink();
  } catch {
    return false;
  }
};

const isRegularFile = async (candidate: string): Promise<boolean> => {
  try {
    const stats = await lstat(candidate);
    return stats.isFile() && !stats.isSymbolicLink();
  } catch {
    return false;
  }
};

const directoryEntries = async (dirPath: string): Promise<string[]> => {
  try {
    return await readdir(dirPath);
  } catch {
    return [];
  }
};

const normSegments = (rootPath: string): string[] =>
  rootPath.replaceAll('\\', '/').toLowerCase().split('/').filter(Boolean);

const baseLower = (rootPath: string): string => path.basename(rootPath).toLowerCase();
const parentLower = (rootPath: string): string => path.basename(path.dirname(rootPath)).toLowerCase();
const grandParentLower = (rootPath: string): string => path.basename(path.dirname(path.dirname(rootPath))).toLowerCase();

const ideUserRoots = (ctx: DiscoveryContext, appFolderNames: readonly string[]): string[] => {
  const roots: string[] = [];
  for (const name of appFolderNames) {
    if (ctx.os === 'win32' && ctx.appData) roots.push(path.join(ctx.appData, name, 'User'));
    if (ctx.os === 'darwin') roots.push(path.join(ctx.macAppSupport, name, 'User'));
    if (ctx.os === 'linux') roots.push(path.join(ctx.xdgConfig, name, 'User'));
  }
  return roots;
};

const vscodeGlobalStorageExtensionRoots = (ctx: DiscoveryContext, extensionFolder: string): CandidateLocation[] => {
  const hostFolders = ['Code', 'Code - Insiders', 'VSCodium'];
  const locations: CandidateLocation[] = [];
  for (const host of hostFolders) {
    for (const userRoot of ideUserRoots(ctx, [host])) {
      locations.push({
        rootPath: path.join(userRoot, 'globalStorage', extensionFolder),
        requireNonEmpty: true,
      });
    }
  }
  return locations;
};

const IDE_HEAVY_EXCLUDES = ['workspaceStorage', 'History', 'CachedData', 'logs'] as const;

const adapters: readonly AgentAdapter[] = [
  {
    id: 'openclaw',
    name: 'OpenClaw',
    kind: 'OpenClaw Agent',
    matches: (rootPath) => baseLower(rootPath) === '.openclaw' || baseLower(rootPath) === 'openclaw',
    detectVersion: (rootPath) => detectCommonVersion(rootPath, ['openclaw.json']),
    candidates: (ctx) => [{ rootPath: path.join(ctx.userHome, '.openclaw') }],
  },
  {
    id: 'hermes',
    name: 'Hermes Agent',
    kind: '自主智能体',
    matches: (rootPath) =>
      baseLower(rootPath) === '.hermes'
      || (baseLower(rootPath) === 'hermes' && ['.config', 'roaming', 'application support'].includes(parentLower(rootPath))),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      { rootPath: path.join(ctx.userHome, '.hermes'), requireNonEmpty: true },
      { rootPath: path.join(ctx.xdgConfig, 'hermes'), requireNonEmpty: true },
    ],
  },
  {
    id: 'claude-desktop',
    name: 'Claude Desktop',
    kind: '桌面智能体',
    matches: (rootPath) =>
      baseLower(rootPath) === 'claude'
      && ['application support', 'roaming', '.config', 'anthropicclaude'].includes(parentLower(rootPath)),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => {
      const list: CandidateLocation[] = [];
      if (ctx.os === 'darwin') list.push({ rootPath: path.join(ctx.macAppSupport, 'Claude') });
      if (ctx.os === 'win32' && ctx.appData) list.push({ rootPath: path.join(ctx.appData, 'Claude') });
      if (ctx.os === 'linux') list.push({ rootPath: path.join(ctx.xdgConfig, 'Claude') });
      return list;
    },
  },
  {
    id: 'claude-code',
    name: 'Claude Code',
    kind: '编程智能体',
    matches: (rootPath) => baseLower(rootPath) === '.claude',
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [{
      rootPath: path.join(ctx.userHome, '.claude'),
      companionFiles: [path.join(ctx.userHome, '.claude.json')],
    }],
  },
  {
    id: 'codex',
    name: 'OpenAI Codex',
    kind: '编程智能体',
    matches: (rootPath) => baseLower(rootPath) === '.codex' || baseLower(rootPath) === 'codex',
    detectVersion: (rootPath) => detectCommonVersion(rootPath, ['version.json']),
    candidates: (ctx) => [{ rootPath: path.join(ctx.userHome, '.codex') }],
  },
  {
    id: 'antigravity',
    name: 'Google Antigravity',
    kind: '编程智能体',
    matches: (rootPath) =>
      (baseLower(rootPath) === 'antigravity' && parentLower(rootPath) === '.gemini')
      || (baseLower(rootPath) === 'user' && parentLower(rootPath) === 'antigravity')
      || baseLower(rootPath) === '.antigravity',
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      {
        rootPath: path.join(ctx.userHome, '.gemini', 'antigravity'),
        additionalRoots: ideUserRoots(ctx, ['Antigravity']).map((userRoot) => ({ label: 'user-config', rootPath: userRoot })),
      },
      ...ideUserRoots(ctx, ['Antigravity']).map((rootPath) => ({ rootPath, excludedSubpaths: IDE_HEAVY_EXCLUDES })),
    ],
  },
  {
    id: 'gemini-cli',
    name: 'Gemini CLI',
    kind: '命令行智能体',
    matches: (rootPath) => baseLower(rootPath) === '.gemini',
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [{
      rootPath: path.join(ctx.userHome, '.gemini'),
      excludedSubpaths: ['antigravity'],
      requireMarkers: ['config', 'skills', 'settings.json', 'GEMINI.md', 'sandbox'],
    }],
  },
  {
    id: 'cursor',
    name: 'Cursor',
    kind: '编程智能体',
    matches: (rootPath) =>
      baseLower(rootPath) === '.cursor'
      || (baseLower(rootPath) === 'user' && parentLower(rootPath) === 'cursor'),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      {
        rootPath: path.join(ctx.userHome, '.cursor'),
        additionalRoots: ideUserRoots(ctx, ['Cursor']).map((userRoot) => ({ label: 'user-config', rootPath: userRoot })),
      },
      ...ideUserRoots(ctx, ['Cursor']).map((rootPath) => ({ rootPath, excludedSubpaths: IDE_HEAVY_EXCLUDES })),
    ],
  },
  {
    id: 'windsurf',
    name: 'Windsurf',
    kind: '编程智能体',
    matches: (rootPath) =>
      baseLower(rootPath) === '.windsurf'
      || (baseLower(rootPath) === 'windsurf' && parentLower(rootPath) === '.codeium')
      || baseLower(rootPath) === '.codeium'
      || (baseLower(rootPath) === 'user' && parentLower(rootPath) === 'windsurf'),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      { rootPath: path.join(ctx.userHome, '.codeium', 'windsurf') },
      { rootPath: path.join(ctx.userHome, '.windsurf') },
      { rootPath: path.join(ctx.userHome, '.codeium') },
      ...ideUserRoots(ctx, ['Windsurf']).map((rootPath) => ({ rootPath, excludedSubpaths: IDE_HEAVY_EXCLUDES })),
    ],
  },
  {
    id: 'trae',
    name: 'Trae',
    kind: '编程智能体',
    matches: (rootPath) =>
      ['.trae', '.trae-cn'].includes(baseLower(rootPath))
      || (baseLower(rootPath) === 'user' && ['trae', 'trae cn', 'trae solo', 'trae solo cn'].includes(parentLower(rootPath))),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => {
      const extraUserRoots = ideUserRoots(ctx, ['Trae', 'Trae CN', 'TRAE SOLO', 'TRAE SOLO CN'])
        .map((userRoot) => ({ label: 'ide-user', rootPath: userRoot }));
      return [
        { rootPath: path.join(ctx.userHome, '.trae-cn'), additionalRoots: extraUserRoots, excludedSubpaths: ['builtin'] },
        { rootPath: path.join(ctx.userHome, '.trae'), additionalRoots: extraUserRoots, excludedSubpaths: ['builtin'] },
        ...extraUserRoots.map(({ rootPath }) => ({ rootPath, excludedSubpaths: IDE_HEAVY_EXCLUDES })),
      ];
    },
  },
  {
    id: 'qoder',
    name: 'Qoder',
    kind: '编程智能体',
    matches: (rootPath) =>
      ['.qoder', '.qoder-cn'].includes(baseLower(rootPath))
      || (baseLower(rootPath) === 'user' && ['qoder', 'qodercn'].includes(parentLower(rootPath))),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => {
      const extraUserRoots = ideUserRoots(ctx, ['Qoder', 'QoderCN'])
        .map((userRoot) => ({ label: 'ide-user', rootPath: userRoot }));
      return [
        { rootPath: path.join(ctx.userHome, '.qoder-cn'), additionalRoots: extraUserRoots, excludedSubpaths: ['app'] },
        { rootPath: path.join(ctx.userHome, '.qoder'), additionalRoots: extraUserRoots, excludedSubpaths: ['app'] },
        ...extraUserRoots.map(({ rootPath }) => ({ rootPath, excludedSubpaths: IDE_HEAVY_EXCLUDES })),
      ];
    },
  },
  {
    id: 'workbuddy',
    name: 'WorkBuddy',
    kind: '桌面智能体',
    matches: (rootPath) => ['.workbuddy', '.workbuddy-ai', 'workbuddy', 'workbuddy-ai'].includes(baseLower(rootPath)),
    detectVersion: (rootPath) => detectCommonVersion(rootPath, ['last-launch.json', 'startup-seed-version.json']),
    candidates: (ctx) => [
      { rootPath: path.join(ctx.userHome, '.workbuddy-ai'), excludedSubpaths: ['workspace', 'projects', 'app', 'binaries'] },
      { rootPath: path.join(ctx.userHome, '.workbuddy'), excludedSubpaths: ['workspace', 'projects', 'app', 'binaries'] },
    ],
  },
  {
    id: 'codebuddy',
    name: 'CodeBuddy',
    kind: '编程智能体',
    matches: (rootPath) => ['.codebuddy', 'codebuddyextension', 'tencent-cloud.coding-copilot'].includes(baseLower(rootPath)),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      {
        rootPath: path.join(ctx.userHome, '.codebuddy'),
        ...(ctx.localAppData ? { additionalRoots: [{ label: 'extension', rootPath: path.join(ctx.localAppData, 'CodeBuddyExtension') }] } : {}),
      },
      ...(ctx.localAppData ? [{ rootPath: path.join(ctx.localAppData, 'CodeBuddyExtension'), requireNonEmpty: true }] : []),
      ...vscodeGlobalStorageExtensionRoots(ctx, 'tencent-cloud.coding-copilot'),
    ],
  },
  {
    id: 'github-copilot',
    name: 'GitHub Copilot',
    kind: '编程智能体',
    matches: (rootPath) =>
      ['.copilot', 'github-copilot', 'github.copilot-chat'].includes(baseLower(rootPath))
      || (baseLower(rootPath) === 'copilot' && Boolean(ctxMatchesAppData(rootPath))),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      {
        rootPath: path.join(ctx.userHome, '.copilot'),
        ...(ctx.localAppData ? { additionalRoots: [{ label: 'local', rootPath: path.join(ctx.localAppData, 'copilot') }] } : {}),
      },
      { rootPath: path.join(ctx.xdgConfig, 'github-copilot'), requireNonEmpty: true },
      ...(ctx.localAppData ? [{ rootPath: path.join(ctx.localAppData, 'copilot'), requireNonEmpty: true }] : []),
    ],
  },
  {
    id: 'kiro',
    name: 'Kiro',
    kind: '编程智能体',
    matches: (rootPath) =>
      baseLower(rootPath) === '.kiro'
      || (baseLower(rootPath) === 'user' && parentLower(rootPath) === 'kiro'),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      { rootPath: path.join(ctx.userHome, '.kiro') },
      ...ideUserRoots(ctx, ['Kiro']).map((rootPath) => ({ rootPath, excludedSubpaths: IDE_HEAVY_EXCLUDES })),
    ],
  },
  {
    id: 'vscode-agent-host',
    name: 'VS Code Agent Host',
    kind: 'IDE 智能体宿主',
    matches: (rootPath) =>
      baseLower(rootPath) === 'user' && ['code', 'code - insiders', 'vscodium'].includes(parentLower(rootPath)),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => ideUserRoots(ctx, ['Code', 'Code - Insiders']).map((rootPath) => ({
      rootPath,
      excludedSubpaths: IDE_HEAVY_EXCLUDES,
      requireMarkers: [
        'mcp.json',
        'chatLanguageModels.json',
        'agent-sessions.code-workspace',
        path.join('globalStorage', 'agent-host-config.json'),
        path.join('globalStorage', 'github.copilot-chat'),
        path.join('globalStorage', 'anthropic.claude-code'),
        path.join('globalStorage', 'openai.chatgpt'),
      ],
    })),
  },
  {
    id: 'cline',
    name: 'Cline',
    kind: '编程智能体',
    matches: (rootPath) => ['.cline', 'saoudrizwan.claude-dev'].includes(baseLower(rootPath)),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      { rootPath: path.join(ctx.userHome, '.cline'), requireNonEmpty: true },
      ...vscodeGlobalStorageExtensionRoots(ctx, 'saoudrizwan.claude-dev'),
    ],
  },
  {
    id: 'roo-code',
    name: 'Roo Code',
    kind: '编程智能体',
    matches: (rootPath) => ['.roo', 'rooveterinaryinc.roo-cline'].includes(baseLower(rootPath)),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      { rootPath: path.join(ctx.userHome, '.roo'), requireNonEmpty: true },
      ...vscodeGlobalStorageExtensionRoots(ctx, 'rooveterinaryinc.roo-cline'),
    ],
  },
  {
    id: 'kilo-code',
    name: 'Kilo Code',
    kind: '编程智能体',
    matches: (rootPath) => ['.kilocode', 'kilocode.kilo-code'].includes(baseLower(rootPath)),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      { rootPath: path.join(ctx.userHome, '.kilocode'), requireNonEmpty: true },
      ...vscodeGlobalStorageExtensionRoots(ctx, 'kilocode.kilo-code'),
    ],
  },
  {
    id: 'continue',
    name: 'Continue',
    kind: '编程智能体',
    matches: (rootPath) => baseLower(rootPath) === '.continue' || baseLower(rootPath) === 'continue.continue',
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      { rootPath: path.join(ctx.userHome, '.continue'), requireNonEmpty: true },
      ...vscodeGlobalStorageExtensionRoots(ctx, 'continue.continue'),
    ],
  },
  {
    id: 'opencode',
    name: 'OpenCode',
    kind: '命令行智能体',
    matches: (rootPath) => ['.opencode', 'opencode'].includes(baseLower(rootPath)),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      { rootPath: path.join(ctx.userHome, '.opencode'), requireNonEmpty: true },
      { rootPath: path.join(ctx.xdgConfig, 'opencode'), requireNonEmpty: true },
      { rootPath: path.join(ctx.xdgData, 'opencode'), requireNonEmpty: true },
    ],
  },
  {
    id: 'qwen-code',
    name: 'Qwen Code',
    kind: '命令行智能体',
    matches: (rootPath) => baseLower(rootPath) === '.qwen',
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [{ rootPath: path.join(ctx.userHome, '.qwen'), requireNonEmpty: true }],
  },
  {
    id: 'goose',
    name: 'Goose',
    kind: '命令行与桌面智能体',
    matches: (rootPath) => baseLower(rootPath) === 'goose' || baseLower(rootPath) === '.goose',
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      { rootPath: path.join(ctx.userHome, '.goose'), requireNonEmpty: true },
      { rootPath: path.join(ctx.xdgConfig, 'goose'), requireNonEmpty: true },
      ...(ctx.appData ? [{ rootPath: path.join(ctx.appData, 'Block', 'goose'), requireNonEmpty: true }] : []),
    ],
  },
  {
    id: 'aider',
    name: 'Aider',
    kind: '命令行智能体',
    matches: (rootPath) => baseLower(rootPath) === '.aider',
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [{ rootPath: path.join(ctx.userHome, '.aider'), requireNonEmpty: true }],
  },
  {
    id: 'cherry-studio',
    name: 'Cherry Studio',
    kind: '桌面智能体与 MCP 客户端',
    matches: (rootPath) =>
      baseLower(rootPath) === '.cherrystudio'
      || baseLower(rootPath) === 'cherrystudio'
      || (baseLower(rootPath) === 'data' && parentLower(rootPath) === 'cherrystudio'),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => {
      const cliDir = path.join(ctx.userHome, '.cherrystudio');
      const dataDirs: string[] = [];
      if (ctx.os === 'win32' && ctx.appData) dataDirs.push(path.join(ctx.appData, 'CherryStudio', 'Data'));
      if (ctx.os === 'darwin') dataDirs.push(path.join(ctx.macAppSupport, 'CherryStudio', 'Data'));
      if (ctx.os === 'linux') dataDirs.push(path.join(ctx.xdgConfig, 'CherryStudio', 'Data'));
      return [
        ...dataDirs.map((dataDir) => ({
          rootPath: dataDir,
          additionalRoots: [{ label: 'cli-config', rootPath: cliDir }],
        })),
        { rootPath: cliDir, requireNonEmpty: true },
      ];
    },
  },
  {
    id: 'anythingllm',
    name: 'AnythingLLM',
    kind: '桌面智能体',
    matches: (rootPath) =>
      baseLower(rootPath) === 'anythingllm-desktop'
      || (baseLower(rootPath) === 'storage' && parentLower(rootPath) === 'anythingllm-desktop'),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => {
      const list: CandidateLocation[] = [];
      if (ctx.os === 'win32' && ctx.appData) list.push({ rootPath: path.join(ctx.appData, 'anythingllm-desktop', 'storage'), requireNonEmpty: true });
      if (ctx.os === 'darwin') list.push({ rootPath: path.join(ctx.macAppSupport, 'anythingllm-desktop', 'storage'), requireNonEmpty: true });
      if (ctx.os === 'linux') list.push({ rootPath: path.join(ctx.xdgConfig, 'anythingllm-desktop', 'storage'), requireNonEmpty: true });
      return list;
    },
  },
  {
    id: 'lm-studio',
    name: 'LM Studio',
    kind: '本地模型与工具宿主',
    matches: (rootPath) => ['.lmstudio', 'lm-studio'].includes(baseLower(rootPath)),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      { rootPath: path.join(ctx.userHome, '.lmstudio'), requireNonEmpty: true, excludedSubpaths: ['models'] },
      { rootPath: path.join(ctx.userHome, '.cache', 'lm-studio'), requireNonEmpty: true, excludedSubpaths: ['models'] },
    ],
  },
  {
    id: 'ollama',
    name: 'Ollama',
    kind: '本地模型与 Skill 运行时',
    matches: (rootPath) => baseLower(rootPath) === '.ollama',
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [{
      rootPath: path.join(ctx.userHome, '.ollama'),
      requireMarkers: ['config.json', 'skills', 'id_ed25519'],
      excludedSubpaths: ['models'],
    }],
  },
  {
    id: 'zed-agent',
    name: 'Zed',
    kind: 'IDE 智能体宿主',
    matches: (rootPath) => baseLower(rootPath) === 'zed' && ['.config', 'roaming', 'application support'].includes(parentLower(rootPath)),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      ...(ctx.os === 'win32' && ctx.appData ? [{ rootPath: path.join(ctx.appData, 'Zed'), requireNonEmpty: true }] : []),
      { rootPath: path.join(ctx.xdgConfig, 'zed'), requireNonEmpty: true },
    ],
  },
  {
    id: 'augment',
    name: 'Augment Code',
    kind: '编程智能体',
    matches: (rootPath) => ['.augment', 'augment.vscode-augment'].includes(baseLower(rootPath)),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      { rootPath: path.join(ctx.userHome, '.augment'), requireNonEmpty: true },
      ...vscodeGlobalStorageExtensionRoots(ctx, 'augment.vscode-augment'),
    ],
  },
  {
    id: 'lingma',
    name: '通义灵码',
    kind: '编程智能体',
    matches: (rootPath) => ['.lingma', '.tongyi-lingma', 'alibaba-cloud.tongyi-lingma'].includes(baseLower(rootPath)),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      { rootPath: path.join(ctx.userHome, '.lingma'), requireNonEmpty: true },
      { rootPath: path.join(ctx.userHome, '.tongyi-lingma'), requireNonEmpty: true },
      ...vscodeGlobalStorageExtensionRoots(ctx, 'alibaba-cloud.tongyi-lingma'),
    ],
  },
  {
    id: 'marscode',
    name: 'MarsCode',
    kind: '编程智能体',
    matches: (rootPath) => ['.marscode', 'marscode.marscode-extension'].includes(baseLower(rootPath)),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      { rootPath: path.join(ctx.userHome, '.marscode'), requireNonEmpty: true },
      ...vscodeGlobalStorageExtensionRoots(ctx, 'MarsCode.marscode-extension'),
    ],
  },
  {
    id: 'comate',
    name: '文心快码',
    kind: '编程智能体',
    matches: (rootPath) => ['.comate', 'baiducomate.comate'].includes(baseLower(rootPath)),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [
      { rootPath: path.join(ctx.userHome, '.comate'), requireNonEmpty: true },
      ...vscodeGlobalStorageExtensionRoots(ctx, 'BaiduComate.comate'),
    ],
  },
  {
    id: 'codemoss',
    name: 'CodeMoss',
    kind: '编程智能体',
    matches: (rootPath) => baseLower(rootPath) === '.codemoss' || baseLower(rootPath) === 'codemoss',
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [{ rootPath: path.join(ctx.userHome, '.codemoss'), requireNonEmpty: true }],
  },
  {
    id: 'agent-skills-hub',
    name: 'Agent Skills (.agents)',
    kind: '共享 Skill 仓库',
    matches: (rootPath) => baseLower(rootPath) === '.agents',
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [{ rootPath: path.join(ctx.userHome, '.agents'), requireNonEmpty: true }],
  },
  {
    id: 'skills-manager',
    name: 'Skills Manager',
    kind: 'Skill 与生态管理器',
    matches: (rootPath) => ['.skills-manager', 'com.agentskills.desktop'].includes(baseLower(rootPath)),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [{ rootPath: path.join(ctx.userHome, '.skills-manager'), requireNonEmpty: true }],
  },
  {
    id: 'cc-switch',
    name: 'CC Switch',
    kind: '智能体配置与 MCP 管理',
    matches: (rootPath) => baseLower(rootPath) === '.cc-switch',
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [{ rootPath: path.join(ctx.userHome, '.cc-switch'), requireNonEmpty: true }],
  },
  {
    id: 'cloudbase-mcp',
    name: 'CloudBase MCP',
    kind: 'MCP 工具服务',
    matches: (rootPath) => baseLower(rootPath) === '.cloudbase-mcp',
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [{ rootPath: path.join(ctx.userHome, '.cloudbase-mcp'), requireNonEmpty: true }],
  },
  {
    id: 'agent-browser',
    name: 'Agent Browser',
    kind: '浏览器自动化智能体',
    matches: (rootPath) => baseLower(rootPath) === '.agent-browser',
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [{ rootPath: path.join(ctx.userHome, '.agent-browser'), requireNonEmpty: true }],
  },
  {
    id: 'apifox-agent',
    name: 'Apifox AI Agent',
    kind: 'API 调试智能体',
    matches: (rootPath) => baseLower(rootPath) === '.apifox-ai-agent-debugger',
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [{ rootPath: path.join(ctx.userHome, '.apifox-ai-agent-debugger'), requireNonEmpty: true }],
  },
  {
    id: 'sheetagent',
    name: 'SheetAgent',
    kind: '表格智能体',
    matches: (rootPath) => baseLower(rootPath) === '.sheetagent',
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [{ rootPath: path.join(ctx.userHome, '.sheetagent'), requireNonEmpty: true }],
  },
  {
    id: 'cagent',
    name: 'cagent',
    kind: '命令行智能体',
    matches: (rootPath) => baseLower(rootPath) === 'cagent' && ['.config', 'roaming'].includes(parentLower(rootPath)),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [{ rootPath: path.join(ctx.xdgConfig, 'cagent'), requireNonEmpty: true }],
  },
  {
    id: 'pi-agent',
    name: 'Pi Agent',
    kind: '本地智能体',
    matches: (rootPath) => baseLower(rootPath) === 'agent' && parentLower(rootPath) === '.pi' || (baseLower(rootPath) === '.pi' && grandParentLower(rootPath) !== ''),
    detectVersion: (rootPath) => detectCommonVersion(rootPath),
    candidates: (ctx) => [{ rootPath: path.join(ctx.userHome, '.pi', 'agent'), requireNonEmpty: true }],
  },
];

function ctxMatchesAppData(rootPath: string): boolean {
  const segments = normSegments(rootPath);
  return segments.includes('appdata') || segments.includes('.config') || segments.includes('application support');
}

const genericAdapter: AgentAdapter = {
  id: 'generic',
  name: 'Local Agent',
  kind: 'Local Agent',
  matches: () => true,
  detectVersion: (rootPath) => detectCommonVersion(rootPath),
};

const NON_AGENT_DIRECTORIES = new Set([
  '.git', '.github', '.gitlab', '.svn', '.hg',
  '.ssh', '.gnupg', '.pki', '.aws', '.azure', '.config', '.local', '.cache',
  '.kube', '.docker', '.vagrant', '.terraform.d',
  '.npm', '.npx', '.nvm', '.fnm', '.volta', '.pnpm-store', '.yarn', '.bun', '.deno',
  '.cargo', '.rustup', '.go', '.conda', '.mamba', '.venv', 'venv', '.pyenv', '.uv', '.poetry', '.pdm', '.pytest_cache', '.mypy_cache', '.ruff_cache',
  '.vscode', '.vscode-insiders', '.vscode-server', '.vscode-shared', '.cursor-server', '.idea', '.eclipse',
  '.android', '.gradle', '.m2', '.ivy2', '.sbt', '.nuget', '.dotnet', '.templateengine', '.cocoapods',
  '.matplotlib', '.streamlit', '.jupyter', '.ipython', '.keras', '.torch', '.huggingface', '.hf-cli', '.swanlab',
  '.volcengine', '.lark-cli', '.aliyun', '.tccli',
  '.tobii', '.quarkclouddrive', '.tmeet', '.mumunx', '.mumuvmm', '.mediary', '.openscience', '.promptfoo',
  '.dsh', '.dws', '.trash', 'agentsec scanner', '.agentsec-data',
]);

const HEURISTIC_MARKER_FILES = [
  'openclaw.json',
  'mcp.json',
  '.mcp.json',
  'mcp_config.json',
  'mcp_settings.json',
  'cline_mcp_settings.json',
  'mcp-approvals.json',
  'claude_desktop_config.json',
  'agent-host-config.json',
  'AGENTS.md',
  'CLAUDE.md',
  'GEMINI.md',
  'SOUL.md',
  'SKILL.md',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
] as const;

const HEURISTIC_MARKER_DIRS = [
  'skills',
  'mcps',
  'memories',
  'memories_v2',
  'buddy-skill-store',
  'skill-src',
] as const;

const HEURISTIC_AGENT_NAME_RE = /(?:^|[._-])(?:agent|agents|mcp|claw|skills)(?:$|[._-])/i;

const formatGenericDisplayName = (rawBase: string): string => {
  const cleaned = rawBase.replace(/^\.+/, '').trim();
  return cleaned || rawBase;
};

const identifyAdapter = (rootPath: string): AgentAdapter =>
  adapters.find((adapter) => adapter.matches(rootPath)) ?? genericAdapter;

const findAdapterById = (adapterId: string | undefined): AgentAdapter | undefined =>
  adapterId ? adapters.find((adapter) => adapter.id === adapterId) : undefined;

const targetId = (rootPath: string): string =>
  `target_${createHash('sha256').update(rootPath).digest('hex').slice(0, 16)}`;

const buildDiscoveryContext = (): DiscoveryContext => {
  const userHome = homedir();
  const os = platform();
  return {
    userHome,
    os,
    appData: process.env.APPDATA || (os === 'win32' ? path.join(userHome, 'AppData', 'Roaming') : undefined),
    localAppData: process.env.LOCALAPPDATA || (os === 'win32' ? path.join(userHome, 'AppData', 'Local') : undefined),
    xdgConfig: process.env.XDG_CONFIG_HOME || path.join(userHome, '.config'),
    xdgData: process.env.XDG_DATA_HOME || path.join(userHome, '.local', 'share'),
    macAppSupport: path.join(userHome, 'Library', 'Application Support'),
  };
};

const RUNTIME_NOISE_DIRS = new Set([
  'logs', 'log', 'cache', 'caches', '.cache', 'diagnostics', 'crashes', 'crashpad',
  'tmp', '.tmp', 'temp', 'code cache', 'gpucache', 'cacheddata', 'workspacestorage', 'history',
]);

const RUNTIME_NOISE_FILE_RE = /\.(?:pid|port|stream|lock|log)$/i;

const hasScannableAgentContent = async (
  rootPath: string,
  excludedSubpaths: readonly string[] = [],
  companionFiles: readonly string[] = [],
  additionalRoots: readonly AdditionalScanRoot[] = [],
): Promise<boolean> => {
  for (const file of companionFiles) {
    if (await isRegularFile(file)) return true;
  }

  const excludedSet = new Set(excludedSubpaths.map((s) => s.replaceAll('\\', '/').toLowerCase()));
  const probeRoot = async (baseRoot: string, applyExcludes: boolean): Promise<boolean> => {
    const queue: Array<{ dir: string; depth: number }> = [{ dir: baseRoot, depth: 0 }];
    let inspectedDirs = 0;
    while (queue.length > 0 && inspectedDirs < 24) {
      const current = queue.shift()!;
      inspectedDirs += 1;
      let entries;
      try {
        entries = await readdir(current.dir, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const entry of entries) {
        if (entry.isSymbolicLink()) continue;
        const full = path.join(current.dir, entry.name);
        const rel = path.relative(baseRoot, full).replaceAll('\\', '/').toLowerCase();
        if (applyExcludes && excludedSet.has(rel)) continue;
        if (entry.isFile()) {
          if (!RUNTIME_NOISE_FILE_RE.test(entry.name)) return true;
        } else if (entry.isDirectory() && current.depth < 2) {
          if (!RUNTIME_NOISE_DIRS.has(entry.name.toLowerCase())) {
            queue.push({ dir: full, depth: current.depth + 1 });
          }
        }
      }
    }
    return false;
  };

  if (await probeRoot(rootPath, true)) return true;
  for (const extra of additionalRoots) {
    if (await probeRoot(extra.rootPath, false)) return true;
  }
  return false;
};

const satisfiesCandidateRequirements = async (candidate: CandidateLocation): Promise<boolean> => {
  if (!(await isDirectory(candidate.rootPath))) return false;
  if (candidate.requireNonEmpty) {
    const entries = await directoryEntries(candidate.rootPath);
    if (entries.length === 0) return false;
  }
  if (candidate.requireMarkers && candidate.requireMarkers.length > 0) {
    let matched = false;
    for (const marker of candidate.requireMarkers) {
      if (await pathExists(path.join(candidate.rootPath, marker))) {
        matched = true;
        break;
      }
    }
    if (!matched) return false;
  }
  return hasScannableAgentContent(
    candidate.rootPath,
    candidate.excludedSubpaths,
    candidate.companionFiles,
    candidate.additionalRoots,
  );
};

const hasHeuristicAgentFingerprint = async (dirPath: string, dirName: string): Promise<boolean> => {
  const entries = await directoryEntries(dirPath);
  if (entries.length === 0) return false;
  const lowerSet = new Set(entries.map((entry) => entry.toLowerCase()));

  for (const markerFile of HEURISTIC_MARKER_FILES) {
    if (lowerSet.has(markerFile.toLowerCase())) return true;
  }
  for (const markerDir of HEURISTIC_MARKER_DIRS) {
    if (lowerSet.has(markerDir.toLowerCase())) {
      const subEntries = await directoryEntries(path.join(dirPath, markerDir));
      if (subEntries.length > 0) return true;
    }
  }
  if (HEURISTIC_AGENT_NAME_RE.test(dirName)) {
    return entries.length > 0;
  }
  return false;
};

const discoverHeuristicRoots = async (
  ctx: DiscoveryContext,
  knownCanonicalRoots: ReadonlySet<string>,
): Promise<string[]> => {
  const parents = [
    { dir: ctx.userHome, dotOnly: true },
    { dir: ctx.xdgConfig, dotOnly: false },
  ];
  const results: string[] = [];

  for (const { dir, dotOnly } of parents) {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (!entry.isDirectory() || entry.isSymbolicLink()) continue;
      if (dotOnly && !entry.name.startsWith('.')) continue;
      if (NON_AGENT_DIRECTORIES.has(entry.name.toLowerCase())) continue;
      const candidatePath = path.join(dir, entry.name);
      let canonical: string;
      try {
        canonical = await realpath(candidatePath);
      } catch {
        continue;
      }
      if (knownCanonicalRoots.has(canonical.toLowerCase())) continue;
      if (identifyAdapter(canonical).id !== 'generic' && !(await hasHeuristicAgentFingerprint(canonical, entry.name))) {
        continue;
      }
      if (await hasHeuristicAgentFingerprint(canonical, entry.name) && await hasScannableAgentContent(canonical)) {
        results.push(canonical);
      }
    }
  }
  return results;
};

const MAX_DISCOVERED_PROJECT_WORKSPACES = 24;

const PROJECT_AGENT_MARKERS: readonly string[] = [
  '.github/copilot-instructions.md',
  '.github/instructions',
  '.cursor/rules',
  '.cursor/mcp.json',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
  '.claude/agents',
  '.claude/rules',
  '.claude/settings.json',
  'CLAUDE.md',
  'AGENTS.md',
  'GEMINI.md',
  'opencode.json',
  '.mcp.json',
  '.vscode/mcp.json',
];

const hasProjectAgentConfig = async (dirPath: string): Promise<boolean> => {
  for (const rel of PROJECT_AGENT_MARKERS) {
    const full = path.join(dirPath, rel);
    try {
      const stats = await lstat(full);
      if (stats.isFile() || stats.isDirectory()) return true;
    } catch {
      // marker absent
    }
  }
  return false;
};

const extractCodexProjectPaths = async (codexConfigPath: string): Promise<string[]> => {
  try {
    const stats = await lstat(codexConfigPath);
    if (!stats.isFile() || stats.size > 512 * 1024) return [];
    const content = await readFile(codexConfigPath, 'utf8');
    const matches = content.matchAll(/^\s*\[projects\.["']([^"']+)["']\]/gm);
    const paths: string[] = [];
    for (const match of matches) {
      const raw = match[1]?.trim();
      if (raw) paths.push(raw.replace(/\\\\/g, '\\'));
    }
    return paths;
  } catch {
    return [];
  }
};

const discoverProjectWorkspaces = async (
  ctx: DiscoveryContext,
  knownCanonicalRoots: ReadonlySet<string>,
): Promise<string[]> => {
  const candidates: string[] = [];

  const envRoots = process.env.AGENTSEC_PROJECT_ROOTS?.split(path.delimiter).filter(Boolean) ?? [];
  candidates.push(...envRoots);

  // Only inspect recent project paths from Claude/Codex history when explicitly opted in;
  // ordinary user business project folders (e.g. a local app repo) must not pollute the AI agent inventory by default.
  if (process.env.AGENTSEC_DISCOVER_RECENT_PROJECTS === '1') {
    const claudeJson = await readJsonRecord(path.join(ctx.userHome, '.claude.json'));
    if (claudeJson && typeof claudeJson.projects === 'object' && claudeJson.projects !== null && !Array.isArray(claudeJson.projects)) {
      for (const key of Object.keys(claudeJson.projects as Record<string, unknown>)) {
        if (key.trim()) candidates.push(key.trim());
      }
    }

    const codexProjects = await extractCodexProjectPaths(path.join(ctx.userHome, '.codex', 'config.toml'));
    candidates.push(...codexProjects);
  }

  if (candidates.length === 0) return [];

  const results: string[] = [];
  const seen = new Set<string>(knownCanonicalRoots);
  const homeKey = ctx.userHome.toLowerCase();

  for (const rawCandidate of candidates) {
    if (results.length >= MAX_DISCOVERED_PROJECT_WORKSPACES) break;
    if (!(await isDirectory(rawCandidate))) continue;
    let canonical: string;
    try {
      canonical = await realpath(rawCandidate);
    } catch {
      continue;
    }
    const key = canonical.toLowerCase();
    if (key === homeKey || seen.has(key)) continue;
    if (!(await hasProjectAgentConfig(canonical))) continue;
    seen.add(key);
    results.push(canonical);
  }

  return results;
};

const resolveCanonicalPath = async (candidate: string): Promise<string> => {
  const resolved = path.resolve(candidate);
  try {
    return await realpath(resolved);
  } catch (error) {
    if (resolved.startsWith('\\\\') && await pathExists(resolved)) {
      return resolved;
    }
    throw error;
  }
};

export async function registerTarget(
  candidate: string,
  options: {
    companionFiles?: readonly string[];
    additionalRoots?: readonly AdditionalScanRoot[];
    excludedSubpaths?: readonly string[];
    isProjectWorkspace?: boolean;
    adapterOverride?: string;
    displaySuffix?: string;
  } = {},
): Promise<InternalTarget> {
  const rootPath = await resolveCanonicalPath(candidate);
  await access(rootPath);
  const pathAdapter = identifyAdapter(rootPath);
  const overrideAdapter = pathAdapter.id === 'generic' ? findAdapterById(options.adapterOverride) : undefined;
  const adapter = overrideAdapter ?? pathAdapter;
  const detectedVersion = await adapter.detectVersion?.(rootPath);
  const base = path.basename(rootPath);
  const treatAsProjectWorkspace = adapter.id === 'generic'
    && (options.isProjectWorkspace === true || await hasProjectAgentConfig(rootPath));

  const validCompanionFiles: string[] = [];
  for (const file of options.companionFiles ?? []) {
    if (await isRegularFile(file)) {
      try {
        validCompanionFiles.push(await resolveCanonicalPath(file));
      } catch {
        // Ignore inaccessible optional companion files.
      }
    }
  }

  const validAdditionalRoots: AdditionalScanRoot[] = [];
  for (const extra of options.additionalRoots ?? []) {
    if (await isDirectory(extra.rootPath)) {
      try {
        const resolved = await resolveCanonicalPath(extra.rootPath);
        if (resolved.toLowerCase() !== rootPath.toLowerCase()) {
          validAdditionalRoots.push({ label: extra.label, rootPath: resolved });
        }
      } catch {
        // Ignore inaccessible optional companion roots.
      }
    }
  }

  const suffix = options.displaySuffix?.trim();
  const baseDisplayName = treatAsProjectWorkspace
    ? `项目 · ${formatGenericDisplayName(base) || base}`
    : (adapter.id === 'generic' ? formatGenericDisplayName(base) || adapter.name : adapter.name);
  const displayName = !treatAsProjectWorkspace && suffix && (adapter.id !== 'generic' || suffix.startsWith('WSL ·'))
    ? `${baseDisplayName} (${suffix})`
    : baseDisplayName;

  return {
    rootPath,
    ...(validCompanionFiles.length > 0 ? { companionFiles: validCompanionFiles } : {}),
    ...(validAdditionalRoots.length > 0 ? { additionalRoots: validAdditionalRoots } : {}),
    ...(options.excludedSubpaths && options.excludedSubpaths.length > 0 ? { excludedSubpaths: options.excludedSubpaths } : {}),
    summary: {
      id: targetId(rootPath),
      name: displayName,
      kind: treatAsProjectWorkspace ? 'Project Workspace' : adapter.kind,
      adapterId: treatAsProjectWorkspace ? 'project-workspace' : adapter.id,
      ...(detectedVersion ? { detectedVersion } : {}),
      status: 'ready',
    },
  };
}

const MANUAL_ASSET_DISCOVERY_LIMITS = Object.freeze({
  maxEntries: 4_000,
  maxDepth: 5,
  maxDurationMs: 2_500,
});
const MAX_MANUAL_SUB_INSTANCES = 16;

const SOURCE_PROJECT_ROOT_MARKERS: readonly string[] = [
  '.git',
  'package.json',
  'pyproject.toml',
  'Cargo.toml',
  'go.mod',
  'pom.xml',
];

const isSourceProjectRoot = async (dirPath: string): Promise<boolean> => {
  for (const marker of SOURCE_PROJECT_ROOT_MARKERS) {
    try {
      await lstat(path.join(dirPath, marker));
      return true;
    } catch {
      // marker absent
    }
  }
  return false;
};

const isStrongRecognizedInstance = (
  instance: AgentInstanceSummary,
  assetById: ReadonlyMap<string, IdentifiedAsset>,
): boolean => {
  for (const assetId of instance.assetIds) {
    const asset = assetById.get(assetId);
    if (!asset || isBackgroundAsset(asset)) continue;
    if (
      (asset.confidence === 'high' || asset.confidence === 'medium')
      && (
        asset.kind === 'configuration'
        || asset.kind === 'mcp'
        || asset.kind === 'hook'
        || asset.kind === 'subagent'
        || asset.kind === 'skill'
        || asset.kind === 'instruction'
      )
    ) {
      return true;
    }
  }
  return false;
};

const isCanonicalSubpathOf = (parentDir: string, childDir: string): boolean => {
  const rel = path.relative(parentDir, childDir);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
};

const formatInstanceSuffix = (
  selectedRoot: string,
  instanceRoot: string,
  recognizedAgentId: string,
): string | undefined => {
  const rel = path.relative(selectedRoot, instanceRoot).split(path.sep).filter(Boolean);
  if (rel.length === 0) {
    const cleaned = formatGenericDisplayName(path.basename(instanceRoot));
    return cleaned || undefined;
  }
  const leaf = rel[rel.length - 1] ?? '';
  if (leaf.startsWith('.')) {
    if (rel.length >= 2) return rel[rel.length - 2];
    if (identifyAdapter(instanceRoot).id === recognizedAgentId) return undefined;
  }
  return formatGenericDisplayName(leaf) || leaf;
};

/**
 * Registers a single manually persisted directory, enriching non-standard directory names
 * (e.g. a portable Codex or OpenClaw folder) using the bounded `asset-discovery` recognizer.
 */
export async function registerManualSingleTarget(candidate: string): Promise<InternalTarget> {
  const rootPath = await realpath(path.resolve(candidate));
  await access(rootPath);
  if (identifyAdapter(rootPath).id !== 'generic') {
    return registerTarget(rootPath);
  }
  try {
    const { identification } = await discoverDirectoryAssets(rootPath, {
      maxEntries: 500,
      maxDepth: 2,
      maxDurationMs: 1_000,
    });
    const assetById = new Map(identification.assets.map((asset) => [asset.id, asset]));
    const instances = summarizeAgentInstances(identification.assets)
      .filter((inst) => isStrongRecognizedInstance(inst, assetById));
    const exactRootMatch = instances.find((inst) =>
      path.resolve(inst.rootPath).toLowerCase() === rootPath.toLowerCase(),
    );
    if (exactRootMatch) {
      const suffix = formatInstanceSuffix(rootPath, rootPath, exactRootMatch.agentId);
      return registerTarget(rootPath, {
        adapterOverride: exactRootMatch.agentId,
        ...(suffix ? { displaySuffix: suffix } : {}),
      });
    }
  } catch {
    // Fall back cleanly to standard generic/project registration.
  }
  return registerTarget(rootPath);
}

/**
 * Registers a user-selected directory via "添加目录", integrating the bounded `asset-discovery`
 * traversal & recognition engine to:
 * 1. Accurately identify non-standard/portable single agent roots (e.g. custom-named Codex/OpenClaw dirs);
 * 2. Discover and register multiple real agent configuration roots inside a container/backup folder
 *    while filtering out fixtures, node_modules, caches, and avoiding splitting ordinary source projects.
 */
export async function registerDirectoryTargets(candidate: string): Promise<InternalTarget[]> {
  const rootPath = await realpath(path.resolve(candidate));
  await access(rootPath);

  if (identifyAdapter(rootPath).id !== 'generic') {
    return [await registerTarget(rootPath)];
  }

  if (await isSourceProjectRoot(rootPath)) {
    return [await registerTarget(rootPath)];
  }

  try {
    const { identification } = await discoverDirectoryAssets(rootPath, MANUAL_ASSET_DISCOVERY_LIMITS);
    const assetById = new Map(identification.assets.map((asset) => [asset.id, asset]));
    const strongInstances = summarizeAgentInstances(identification.assets)
      .filter((inst) => isStrongRecognizedInstance(inst, assetById));

    if (strongInstances.length > 0) {
      const exactRootMatch = strongInstances.find((inst) =>
        path.resolve(inst.rootPath).toLowerCase() === rootPath.toLowerCase(),
      );
      if (exactRootMatch && strongInstances.length === 1) {
        const suffix = formatInstanceSuffix(rootPath, rootPath, exactRootMatch.agentId);
        return [await registerTarget(rootPath, {
          adapterOverride: exactRootMatch.agentId,
          ...(suffix ? { displaySuffix: suffix } : {}),
        })];
      }

      const registered: InternalTarget[] = [];
      const seenRoots = new Set<string>();
      for (const inst of strongInstances) {
        if (registered.length >= MAX_MANUAL_SUB_INSTANCES) break;
        try {
          const canonicalInstRoot = await realpath(path.resolve(inst.rootPath));
          if (!isCanonicalSubpathOf(rootPath, canonicalInstRoot)) continue;
          const normKey = canonicalInstRoot.toLowerCase();
          if (seenRoots.has(normKey)) continue;
          seenRoots.add(normKey);

          const suffix = formatInstanceSuffix(rootPath, canonicalInstRoot, inst.agentId);
          const target = await registerTarget(canonicalInstRoot, {
            adapterOverride: inst.agentId,
            ...(suffix ? { displaySuffix: suffix } : {}),
          });
          registered.push(target);
        } catch {
          // Skip inaccessible discovered sub-root.
        }
      }

      if (registered.length > 0) {
        return registered;
      }
    }
  } catch {
    // Graceful fallback if directory traversal cannot run (e.g. symlink root or permission error).
  }

  return [await registerTarget(rootPath)];
}

const IGNORED_WSL_DISTROS = new Set([
  'docker-desktop',
  'docker-desktop-data',
]);

const VALID_WSL_DISTRO_NAME_RE = /^[A-Za-z0-9._-]+$/;
const WSL_EXEC_TIMEOUT_MS = 1_200;
const MAX_WSL_DISTROS = 8;
const MAX_WSL_USERS_PER_DISTRO = 16;

interface WslUserHomeRoot {
  distro: string;
  userHome: string;
  userLabel?: string;
}

const isIgnoredWslDistro = (distro: string): boolean =>
  IGNORED_WSL_DISTROS.has(distro.trim().toLowerCase());

export const parseWslDistroListOutput = (raw: Buffer | string): string[] => {
  let decoded: string;
  if (typeof raw === 'string') {
    decoded = raw;
  } else if (raw.length >= 2 && raw[0] === 0xff && raw[1] === 0xfe) {
    const body = raw.subarray(2);
    decoded = (body.length % 2 === 0 ? body : body.subarray(0, body.length - 1)).toString('utf16le');
  } else if (raw.includes(0)) {
    decoded = (raw.length % 2 === 0 ? raw : raw.subarray(0, raw.length - 1)).toString('utf16le');
  } else {
    decoded = raw.toString('utf8');
  }

  const cleaned = decoded.replace(/\0/g, '').replace(/^\uFEFF/, '');
  const seen = new Set<string>();
  const distros: string[] = [];
  for (const rawLine of cleaned.split(/\r?\n/)) {
    const name = rawLine.trim();
    if (!name || name.length > 64) continue;
    if (!VALID_WSL_DISTRO_NAME_RE.test(name)) continue;
    if (isIgnoredWslDistro(name)) continue;
    const key = name.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    distros.push(name);
  }
  return distros;
};

const listRunningWslDistros = (): Promise<string[]> =>
  new Promise((resolve) => {
    const probeAll = process.env.AGENTSEC_WSL_PROBE_ALL === '1';
    const args = probeAll ? ['-l', '-q'] : ['-l', '--running', '-q'];
    execFile(
      'wsl.exe',
      args,
      {
        encoding: 'buffer',
        timeout: WSL_EXEC_TIMEOUT_MS,
        windowsHide: true,
        maxBuffer: 256 * 1024,
      },
      (error, stdout) => {
        if (error || !stdout) {
          resolve([]);
          return;
        }
        resolve(parseWslDistroListOutput(stdout).slice(0, MAX_WSL_DISTROS));
      },
    );
  });

const enumerateWslDistroHomes = async (distro: string, distroRoot: string): Promise<WslUserHomeRoot[]> => {
  const homes: WslUserHomeRoot[] = [];
  const homeParent = path.join(distroRoot, 'home');
  try {
    const entries = await readdir(homeParent, { withFileTypes: true });
    for (const entry of entries) {
      if (homes.length >= MAX_WSL_USERS_PER_DISTRO) break;
      if (!entry.isDirectory() || entry.isSymbolicLink()) continue;
      if (entry.name.startsWith('.')) continue;
      homes.push({
        distro,
        userHome: path.join(homeParent, entry.name),
        userLabel: entry.name,
      });
    }
  } catch {
    // /home may be absent or unreadable in minimal containers.
  }

  const rootHome = path.join(distroRoot, 'root');
  if (await isDirectory(rootHome)) {
    homes.push({
      distro,
      userHome: rootHome,
      userLabel: 'root',
    });
  }
  return homes;
};

const parseConfiguredWslRoots = async (rawEnv: string): Promise<WslUserHomeRoot[]> => {
  const entries = rawEnv.split(path.delimiter).map((item) => item.trim()).filter(Boolean);
  const homes: WslUserHomeRoot[] = [];

  for (const entry of entries) {
    const eqIdx = entry.indexOf('=');
    if (eqIdx > 0 && !/[\\/:]/.test(entry.slice(0, eqIdx))) {
      const distro = entry.slice(0, eqIdx).trim();
      const rawHome = entry.slice(eqIdx + 1).trim();
      if (!distro || !rawHome || isIgnoredWslDistro(distro)) continue;
      if (await isDirectory(rawHome)) {
        homes.push({ distro, userHome: rawHome });
      }
      continue;
    }

    const normalizedUnc = entry.replaceAll('\\', '/');
    const uncMatch = /^\/\/(?:wsl\.localhost|wsl\$)\/([^/]+)(?:\/(.*))?$/i.exec(normalizedUnc);
    if (uncMatch?.[1]) {
      const distro = uncMatch[1].trim();
      if (!distro || isIgnoredWslDistro(distro)) continue;
      const rest = (uncMatch[2] ?? '').replace(/^\/+|\/+$/g, '');
      if (!rest) {
        homes.push(...await enumerateWslDistroHomes(distro, entry));
      } else if (await isDirectory(entry)) {
        const leaf = path.posix.basename(rest);
        homes.push({
          distro,
          userHome: entry,
          ...(leaf ? { userLabel: leaf } : {}),
        });
      }
      continue;
    }

    const fallbackDistro = path.basename(entry).trim() || 'WSL';
    if (isIgnoredWslDistro(fallbackDistro)) continue;
    if (await isDirectory(entry)) {
      homes.push({ distro: fallbackDistro, userHome: entry });
    }
  }

  return homes;
};

const resolveWslUserHomes = async (
  ctx: DiscoveryContext,
  hasConfiguredScanRoot: boolean,
): Promise<WslUserHomeRoot[]> => {
  if (process.env.AGENTSEC_DISABLE_WSL === '1') return [];

  const rawOverride = process.env.AGENTSEC_WSL_ROOTS;
  if (rawOverride !== undefined) {
    if (!rawOverride.trim()) return [];
    return parseConfiguredWslRoots(rawOverride);
  }

  if (hasConfiguredScanRoot || ctx.os !== 'win32') return [];

  const runningDistros = await listRunningWslDistros();
  const homes: WslUserHomeRoot[] = [];
  for (const distro of runningDistros) {
    const distroRoot = `\\\\wsl.localhost\\${distro}`;
    homes.push(...await enumerateWslDistroHomes(distro, distroRoot));
  }
  return homes;
};

const discoverWslTargets = async (
  ctx: DiscoveryContext,
  seenCanonicalRoots: Set<string>,
  hasConfiguredScanRoot: boolean,
): Promise<InternalTarget[]> => {
  const wslHomes = await resolveWslUserHomes(ctx, hasConfiguredScanRoot);
  if (wslHomes.length === 0) return [];

  const discovered: InternalTarget[] = [];
  const seenWslHomes = new Set<string>();
  const seenAdapterPerDistro = new Set<string>();

  for (const homeEntry of wslHomes) {
    let canonicalHome: string;
    try {
      canonicalHome = await resolveCanonicalPath(homeEntry.userHome);
      if (!(await isDirectory(canonicalHome))) continue;
    } catch {
      continue;
    }

    const homeKey = canonicalHome.toLowerCase();
    if (seenWslHomes.has(homeKey)) continue;
    seenWslHomes.add(homeKey);

    const wslCtx: DiscoveryContext = {
      userHome: canonicalHome,
      os: 'linux',
      appData: undefined,
      localAppData: undefined,
      xdgConfig: path.join(canonicalHome, '.config'),
      xdgData: path.join(canonicalHome, '.local', 'share'),
      macAppSupport: path.join(canonicalHome, 'Library', 'Application Support'),
    };

    for (const adapter of adapters) {
      const locations = adapter.candidates?.(wslCtx) ?? [];
      for (const location of locations) {
        if (!(await satisfiesCandidateRequirements(location))) continue;
        try {
          const distroAdapterKey = `${homeEntry.distro.toLowerCase()}::${adapter.id}`;
          const suffix = seenAdapterPerDistro.has(distroAdapterKey) && homeEntry.userLabel
            ? `WSL · ${homeEntry.distro} · ${homeEntry.userLabel}`
            : `WSL · ${homeEntry.distro}`;
          const target = await registerTarget(location.rootPath, {
            ...(location.companionFiles ? { companionFiles: location.companionFiles } : {}),
            ...(location.additionalRoots ? { additionalRoots: location.additionalRoots } : {}),
            ...(location.excludedSubpaths ? { excludedSubpaths: location.excludedSubpaths } : {}),
            displaySuffix: suffix,
          });
          const canonicalKey = target.rootPath.toLowerCase();
          if (seenCanonicalRoots.has(canonicalKey)) break;
          seenCanonicalRoots.add(canonicalKey);
          seenAdapterPerDistro.add(distroAdapterKey);
          for (const extra of target.additionalRoots ?? []) {
            seenCanonicalRoots.add(extra.rootPath.toLowerCase());
          }
          discovered.push(target);
          break;
        } catch {
          // Ignore broken WSL candidate paths and try next fallback location for this adapter.
        }
      }
    }

    const heuristicRoots = await discoverHeuristicRoots(wslCtx, seenCanonicalRoots);
    for (const heuristicRoot of heuristicRoots) {
      const key = heuristicRoot.toLowerCase();
      if (seenCanonicalRoots.has(key)) continue;
      try {
        const target = await registerTarget(heuristicRoot, {
          displaySuffix: `WSL · ${homeEntry.distro}`,
        });
        seenCanonicalRoots.add(key);
        discovered.push(target);
      } catch {
        // Ignore transient filesystem errors during WSL heuristic scan.
      }
    }
  }

  return discovered;
};

export async function discoverTargets(): Promise<InternalTarget[]> {
  const configured = process.env.AGENTSEC_SCAN_ROOT?.split(path.delimiter).filter(Boolean) ?? [];
  if (configured.length > 0) {
    const unique = [...new Set(configured.map((candidate) => path.resolve(candidate)))];
    const discovered: InternalTarget[] = [];
    const seen = new Set<string>();
    for (const rootPath of unique) {
      try {
        await access(rootPath);
        const target = await registerTarget(rootPath);
        seen.add(target.rootPath.toLowerCase());
        discovered.push(target);
      } catch {
        // An absent known installation is normal and should not become a fake target.
      }
    }
    if (process.env.AGENTSEC_PROJECT_ROOTS) {
      const ctx = buildDiscoveryContext();
      const projectRoots = await discoverProjectWorkspaces(ctx, seen);
      for (const projectRoot of projectRoots) {
        try {
          const target = await registerTarget(projectRoot, { isProjectWorkspace: true });
          seen.add(target.rootPath.toLowerCase());
          discovered.push(target);
        } catch {
          // Ignore inaccessible project workspace.
        }
      }
    }
    if (process.env.AGENTSEC_WSL_ROOTS) {
      const ctx = buildDiscoveryContext();
      const wslTargets = await discoverWslTargets(ctx, seen, true);
      discovered.push(...wslTargets);
    }
    return discovered;
  }

  const ctx = buildDiscoveryContext();
  const discovered: InternalTarget[] = [];
  const seenCanonicalRoots = new Set<string>();

  for (const adapter of adapters) {
    const locations = adapter.candidates?.(ctx) ?? [];
    for (const location of locations) {
      if (!(await satisfiesCandidateRequirements(location))) continue;
      try {
        const target = await registerTarget(location.rootPath, {
          ...(location.companionFiles ? { companionFiles: location.companionFiles } : {}),
          ...(location.additionalRoots ? { additionalRoots: location.additionalRoots } : {}),
          ...(location.excludedSubpaths ? { excludedSubpaths: location.excludedSubpaths } : {}),
        });
        const canonicalKey = target.rootPath.toLowerCase();
        if (seenCanonicalRoots.has(canonicalKey)) break;
        seenCanonicalRoots.add(canonicalKey);
        for (const extra of target.additionalRoots ?? []) {
          seenCanonicalRoots.add(extra.rootPath.toLowerCase());
        }
        discovered.push(target);
        break;
      } catch {
        // Ignore broken candidate paths and try next fallback location for this adapter.
      }
    }
  }

  const heuristicRoots = await discoverHeuristicRoots(ctx, seenCanonicalRoots);
  for (const heuristicRoot of heuristicRoots) {
    const key = heuristicRoot.toLowerCase();
    if (seenCanonicalRoots.has(key)) continue;
    try {
      const target = await registerTarget(heuristicRoot);
      seenCanonicalRoots.add(key);
      discovered.push(target);
    } catch {
      // Ignore transient filesystem errors during heuristic scan.
    }
  }

  const wslTargets = await discoverWslTargets(ctx, seenCanonicalRoots, false);
  discovered.push(...wslTargets);

  // Project workspaces are only included when explicitly configured via AGENTSEC_PROJECT_ROOTS
  // or AGENTSEC_DISCOVER_RECENT_PROJECTS=1 (or manually added via "添加目录").
  if (process.env.AGENTSEC_PROJECT_ROOTS || process.env.AGENTSEC_DISCOVER_RECENT_PROJECTS === '1') {
    const projectRoots = await discoverProjectWorkspaces(ctx, seenCanonicalRoots);
    for (const projectRoot of projectRoots) {
      const key = projectRoot.toLowerCase();
      if (seenCanonicalRoots.has(key)) continue;
      try {
        const target = await registerTarget(projectRoot, { isProjectWorkspace: true });
        seenCanonicalRoots.add(key);
        discovered.push(target);
      } catch {
        // Ignore transient filesystem errors during project workspace discovery.
      }
    }
  }

  return discovered;
}

export const agentAdapterIds = (): string[] => [...adapters.map((adapter) => adapter.id), 'project-workspace', genericAdapter.id];
