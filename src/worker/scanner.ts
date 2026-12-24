import { createHash, randomUUID } from 'node:crypto';
import { lstat, readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import * as zlib from 'node:zlib';
import { gunzipSync } from 'node:zlib';

import type {
  AnalyzerCoverage,
  ExcludedExtensionArea,
  ExtensionAsset,
  Finding,
  HookAsset,
  InstructionAsset,
  MemoryAsset,
  RiskCounts,
  ScanCategory,
  ScanOptions,
  ScanProgressEvent,
  ScanResult,
  Severity,
  SkipSummary,
  SubAgentAsset,
  TrustEntry,
} from '../shared/contracts';
import {
  analyzeRugPullDrift,
  analyzeSkillLeastPrivilege,
  analyzeSupplyChainArtifacts,
  analyzeToxicFlows,
  analyzeUnicodePoisoning,
  hashPinningValue,
  type PinningArtifact,
} from './advanced-static';
import {
  buildAssetExposureSummary,
  classifyInstructionAsset,
  classifyMemoryAsset,
  extractHooksFromConfig,
  extractHostDefaultPolicy,
  extractInstalledPluginsFromJson,
  extractMcpExtensionsFromConfig,
  extractSkillExtensionFromMarkdown,
  extractSubAgentFromMarkdown,
  extractSubAgentsFromStructuredConfig,
  inspectExcludedExtensionDirectory,
  resolveEffectiveAgentPermissions,
  type HostDefaultPolicy,
} from './asset-inventory';
import {
  analyzeCodeFileAstUnified,
  ensureAstEngineReady,
} from './ast-engine';
import type { InternalTarget } from './discovery';
import { getVerifiedDeepPluginIdentity, runOptionalDeepPlugin, type DeepPluginResult } from './deep-plugin';
import { runLocalOllamaSemanticReview } from './ollama-judge';
import { runOnnxSemanticGuard } from './onnx-semantic-guard';
import {
  analyzeObservedMcpTools,
  extractObservedMcpFromSnapshot,
  isMcpSnapshotPath,
  probeHostCliMcpReadOnly,
  reconcileMcpState,
  type ObservedMcpRecord,
} from './mcp-reconcile';
import { runOsvSupplyChainScan } from './osv-scanner';
import { inferStandards } from './owasp-taxonomy';
import { parseJsoncDocument } from './jsonc-patch';
import { normalizePowerShellAndBatchText } from './ps-deobfuscate';
import { resolveFindingRecipe } from './remediation-recipes';
import {
  closeSharedScanCache,
  getSharedScanCache,
  SCAN_CACHE_ENGINE_VERSION,
  type CachedAnalyzerBump,
  type CachedFileAnalysis,
} from './scan-cache';
import { buildStableFingerprint, computeScanDiff } from './scan-diff';
import { analyzeSourceDataflow } from './source-dataflow';
import {
  KNOWN_C2_ADDRESSES,
  KNOWN_MALICIOUS_DOMAINS,
  KNOWN_MALICIOUS_HASHES,
  KNOWN_MALICIOUS_PUBLISHERS,
  type RuleScope,
  type TextRule,
} from './quick-rule-pack';
import { loadRulePack } from './rule-pack-loader';
import { stripLogicalRootPrefix } from './target-paths';
import { parseToml } from './toml-lite';
import { inspectWindowsFileAcl, MAX_WINDOWS_ACL_FILES_PER_SCAN } from './windows-acl';
import { parseYamlLite } from './yaml-lite';

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_HASH_BYTES = 50 * 1024 * 1024;
const MAX_FILES = 12_000;
const MAX_SQLITE_BYTES = 256 * 1024 * 1024;
const MAX_SQLITE_ENTRIES = 400;
const MAX_ARCHIVE_OUTPUT_BYTES = 64 * 1024 * 1024;
const MAX_SESSION_FILES = 200;
const MAX_SESSION_FILE_BYTES = 512 * 1024;
const MAX_SESSION_DECOMPRESSED_BYTES = 2 * 1024 * 1024;
const MAX_EXTENSION_FILES = 300;
const MAX_EXTENSION_FILE_BYTES = 512 * 1024;
const COMPRESSED_SESSION_RE = /\.(?:jsonl?|log|txt|md)\.(?:zst|gz)$/i;

const decompressSessionBuffer = (buffer: Buffer, filePath: string): string | null => {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.zst')) {
    const zstdDecompress = (zlib as { zstdDecompressSync?: (buf: Buffer, opts?: { maxOutputLength?: number }) => Buffer }).zstdDecompressSync;
    if (typeof zstdDecompress !== 'function') return null;
    return zstdDecompress(buffer, { maxOutputLength: MAX_SESSION_DECOMPRESSED_BYTES }).toString('utf8');
  }
  if (lower.endsWith('.gz')) {
    return gunzipSync(buffer, { maxOutputLength: MAX_SESSION_DECOMPRESSED_BYTES }).toString('utf8');
  }
  return buffer.toString('utf8');
};

const TEXT_EXTENSIONS = new Set([
  '.json', '.jsonc', '.jsonl', '.yaml', '.yml', '.toml', '.ini', '.conf', '.cfg',
  '.md', '.markdown', '.mdc', '.txt', '.pbtxt',
  '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts',
  '.py', '.sh', '.bash', '.zsh', '.ps1', '.psm1', '.bat', '.cmd',
  '.log', '.env', '.xml', '.properties', '.pem', '.key',
]);

const SOURCE_DATAFLOW_EXTENSIONS = new Set([
  '.sh', '.bash', '.zsh', '.py', '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts', '.ps1', '.psm1',
]);

const EXECUTABLE_CODE_EXTENSIONS = new Set([
  '.sh', '.bash', '.zsh', '.py', '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts', '.ps1', '.psm1', '.bat', '.cmd',
]);

const POWERSHELL_OR_BATCH_EXTENSIONS = new Set(['.ps1', '.psm1', '.bat', '.cmd']);

const CODE_ONLY_SKILL_RULES = new Set([
  'PATH_TRAVERSAL_ATTEMPT',
  'DATA_EXFIL_NETWORK_REQUESTS',
  'DATA_EXFIL_NETWORK_AND_SECRET',
  'DATA_EXFIL_SENSITIVE_FILES',
  'SQL_INJECTION_STRING_FORMAT',
  'RESOURCE_ABUSE',
  'COMMAND_INJECTION_DYNAMIC_EXEC',
]);

const EXAMPLE_OR_TEMPLATE_FILE_RE = /(?:^|\/)(?:\.env\.(?:example|sample|template)|[^/]+\.(?:example|sample|template))$/i;
const TEST_OR_EVAL_PATH_RE = /(?:^|\/)(?:tests?|testcases?|test[-_]data|__tests__|evals?|fixtures?|benchmarks?|agentdojo)(?:\/|$)|(?:^|\/)test_[^/]+\.(?:py|js|ts|mjs|cjs)$|(?:^|\/)[^/]+_test\.py$|\.(?:test|spec)\.(?:[jt]sx?|mjs|cjs|py)$/i;
const REFERENCE_DOC_PATH_RE = /(?:^|\/)(?:references|docs|audits|examples)(?:\/|$)|(?:^|\/)(?:CHANGELOG|LICENSE|HISTORY|CONTRIBUTING|QUICKSTART|PERFORMANCE|MODE_REGISTRY)(?:\.[A-Za-z-]+)?\.md$|\.schema\.json$/i;
const INACTIVE_BACKUP_OR_UPDATE_DIR_RE = /^(?:backup[-_]|.*[-_]backups?$|.*[-_]updates?$|update[-_]cache$|old[-_]versions?$)/i;

const SQLITE_EXTENSIONS = new Set(['.sqlite', '.sqlite3', '.db']);
const SQLITE_TEMP_SIDECAR_RE = /\.(?:sqlite|sqlite3|db)-(?:wal|shm|journal)$|\.(?:map|min\.m?js|bundle\.js)$|\.(?:bak|tmp)(?:[-.]|$)|\.(?:lock|guard)$/i;
const ARCHIVE_EXTENSIONS = new Set(['.zip', '.tar', '.gz', '.tgz', '.7z', '.rar']);
const BINARY_EXTENSIONS = new Set(['.exe', '.dll', '.dylib', '.so', '.bin', '.dat']);
const INERT_ASSET_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp', '.ico', '.svg',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.mp3', '.mp4', '.wav', '.ogg', '.webm',
  '.pdf', '.pptx', '.docx', '.xlsx',
]);
const EXECUTABLE_ENTRY_EXTENSIONS = new Set(['.exe', '.dll', '.dylib', '.so', '.bin', '.app', '.msi', '.bat', '.cmd', '.ps1']);

const SESSION_CONTEXT_DIRECTORIES = new Set([
  'sessions', 'archived_sessions', 'session-state', 'session-env',
  'conversations', 'conversations_archive', 'chats', 'history',
]);

const EXCLUDED_EXTENSION_DIR_NAMES = new Set(['extensions']);
const EXCLUDED_MARKETPLACE_DIR_NAMES = new Set([
  'marketplaces',
  'connectors-marketplace',
  'connectors-marketplace-sources',
  'plugin-marketplace-state-new',
  'extension-registry',
  'cachedextensionvsixs',
]);

const IGNORED_DIRECTORIES = new Set([
  '.git', 'node_modules', '.cache', 'cache', 'caches', 'dist', 'build', '__pycache__', '.venv', 'venv', '.pytest_cache',
  'site-packages', '.tmp', 'tmp', 'temp', 'backups', 'backup', 'restore-staging', 'marketplaces',
  'vendor_imports', 'external-packages', 'dependencies', '.next', '.nuxt', '.output', '.turbo', 'coverage',
  'extensions', 'design_libraries', 'shared_client', 'connectors-marketplace', 'connectors-marketplace-sources',
  'plugin-marketplace-state-new', 'extension-registry', 'editor-sdk-static-cache', 'editor-sdk-sandbox-ws',
  'appearance-resources', 'hub_event_cache', 'toolhost', 'daemon', '.sandbox', '.sandbox-bin', '.sandbox-secrets', 'rollout-migrations',
  'buddy-snapshots', 'product-snapshots', 'brain', 'space-history', 'changes-detail', 'changes-index',
  'attachments', 'logs', 'debug', 'scratch',
  'code cache', 'gpucache', 'gpupersistentcache', 'dawncache', 'dawngraphitecache', 'dawnwebgpucache',
  'grshadercache', 'shadercache', 'cacheddata', 'cachedextensionvsixs', 'crashpad', 'crashes',
  'blob_storage', 'indexeddb', 'local storage', 'session storage', 'service worker', 'shared dictionary',
  'webstorage', 'partitions', 'network', 'dictionaries',
  'models', 'binaries', 'native-runtimes', 'toolchain', 'vendor', 'worktrees', 'workspacestorage',
  'file-history', 'shell-snapshots', 'persistent_terminals', 'blobs', 'traces', 'diagnostics',
  'pending-telemetry', 'sentry', 'browser', 'node_repl', 'visualizations', 'process_manager',
  'mcp-oauth-locks', 'thread-writer-locks', 'project-metadata-locks',
  'plugin-backup', 'plugin-backups', 'desktop-plugin-updates', 'ima-file-viewer',
]);

const HIGH_PRIORITY_DIRECTORIES = new Set([
  'skills', 'skill', 'skill-src', 'buddy-skill-store', 'mcp', 'mcps', 'connectors',
  'config', 'configs', 'rules', 'commands', 'agents', 'hooks', 'workflows', 'prompts', 'automations',
  'permission', 'permissions', 'security', 'credentials', '.auth',
  'memory', 'memories', 'memories_v2', 'plugins', 'plugin_data', 'builtin', 'globalstorage', 'workspace',
]);

const LOW_PRIORITY_DIRECTORIES = new Set([
  'sessions', 'archived_sessions', 'session-state', 'session-env',
  'conversations', 'conversations_archive', 'backups', 'logs', 'debug', 'tmp', '.tmp', 'scratch', 'attachments', 'chats',
]);

const SENSITIVE_BASENAME_RE = /^(?:\.env(?:\..+)?|\.claude\.json|openclaw\.json|mcp\.json|\.mcp\.json|mcp_config\.json|mcp_settings\.json|cline_mcp_settings\.json|claude_desktop_config\.json|agent-host-config\.json|settings\.json|exec-approvals\.json|auth(?:-profiles)?\.(?:json|toml|yaml|yml)|device\.json|id_(?:rsa|ed25519|ecdsa|dsa)|.*\.(?:pem|key|p12|pfx|jks|kdbx))$/i;
const SENSITIVE_FILENAME_HINT_RE = /(?:config|credential|secret|token|password|apikey|api[_-]?key|auth(?:-profiles|\.json)?|device\.json|\.env(?:\.|$))/i;
const SENSITIVE_DIR_SEGMENT_RE = /^(?:\.auth|auth|credentials?|secrets?|\.ssh|\.aws|\.gnupg)$/i;
const NON_SENSITIVE_EXTENSION_CONTAINER_RE = /(?:^|\/)(?:plugins?|extensions?|skills?|node_modules|vendor|dist|build|assets|docs?|examples?|tests?|__tests__|locales?|i18n|themes?|icons?|images?)\//i;
const SENSITIVE_FILE_EXT_RE = /\.(?:json|jsonc|toml|ya?ml|ini|cfg|conf|env|pem|key|p12|pfx|jks|kdbx|txt|db|sqlite|sqlite3)$/i;

export const isSensitivePermissionPath = (relativePath: string): boolean => {
  const normalized = relativePath.replaceAll('\\', '/').replace(/^\/+/, '');
  if (!normalized) return false;
  const segments = normalized.split('/').filter(Boolean);
  const base = segments[segments.length - 1] ?? '';
  if (!base) return false;

  if (NON_SENSITIVE_EXTENSION_CONTAINER_RE.test(normalized)) {
    return /^(?:\.env(?:\..+)?|.*\.(?:pem|key|p12|pfx|jks|kdbx))$/i.test(base);
  }

  if (SENSITIVE_BASENAME_RE.test(base)) return true;

  const dirSegments = segments.slice(0, -1);
  if (dirSegments.some((seg) => SENSITIVE_DIR_SEGMENT_RE.test(seg))) {
    return SENSITIVE_FILE_EXT_RE.test(base) || !base.includes('.');
  }

  return SENSITIVE_FILENAME_HINT_RE.test(base) && (SENSITIVE_FILE_EXT_RE.test(base) || !base.includes('.'));
};
const DANGEROUS_COMMAND_RE = /curl\s+.*\|\s*(?:sh|bash|zsh|pwsh|powershell|iex)|wget\s+.*\|\s*(?:sh|bash|zsh|pwsh|powershell|iex)|(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b.*\|\s*(?:iex|Invoke-Expression)|\bInvoke-Expression\b|\biex\s+|\beval\s+|base64\s+(?:-d|--decode)|-(?:e|enc|EncodedCommand)\s+[A-Za-z0-9+/=]{16,}|-ExecutionPolicy\s+Bypass|certutil\s+-urlcache|rm\s+-rf|chmod\s+777|osascript|\bnc\s+-|\b(?:python3?|node)(?:\.exe)?\s+-(?:c|e)\s+[^\n]{0,320}(?:https?:\/\/|urllib|requests\.|httpx\.|socket\b|fetch\s*\(|child_process|subprocess|os\.system|\beval\s*\(|\bexec\s*\(|base64|b64decode|fromCharCode|atob\s*\()/i;
const HOOK_DATA_EXFIL_RE = /(?:(?:\bcat\b|\bhead\b|\btail\b|\bprintenv\b|\benv\b)[^\n]{0,160}\|\s*(?:curl|wget|nc|ncat|netcat)\b|\bcurl\b[^\n]{0,220}(?:--data(?:-binary|-raw|-urlencode)?|-d\s+@-|-d\s+[^\s]*(?:\$|\.(?:env|ssh|aws|npmrc|kube))|-F\s+[^\s]*@|--upload-file|-T\s+)[^\n]{0,160}https?:\/\/|\bwget\b[^\n]{0,200}(?:--post-file|--post-data)[^\n]{0,160}https?:\/\/|(?:curl|wget)[^\n]{0,220}(?:\.env\b|\.ssh\/|\.aws\/|\.npmrc\b|\.kube\/|id_rsa|credentials)[^\n]{0,160}https?:\/\/)/i;
const SHELL_COMMANDS = new Set([
  'bash', 'sh', 'zsh', 'fish', 'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe',
  'wscript', 'wscript.exe', 'cscript', 'cscript.exe', 'mshta', 'mshta.exe',
]);
const DYNAMIC_PACKAGE_RUNNERS = new Set(['npx', 'npx.cmd', 'bunx', 'bunx.exe', 'uvx', 'uvx.exe']);
const CHANNEL_NAMES = ['whatsapp', 'telegram', 'discord', 'slack', 'signal'] as const;

type SkipReason = SkipSummary['reason'];

interface FindingDraft {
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
  recipeId?: string;
}

interface InventoryItem {
  filePath: string;
  relativePath: string;
  withinPrimaryRoot: boolean;
  isSessionContext?: boolean;
  isExtensionPackage?: boolean;
}

interface Inventory {
  items: InventoryItem[];
  discovered: number;
  skipped: Map<SkipReason, number>;
  skippedSessionDirs: number;
  sessionLimitReached: boolean;
  excludedExtensionAreas: ExcludedExtensionArea[];
  diskExtensions: ExtensionAsset[];
  extensionDirsFound: number;
  extensionLimitReached: boolean;
  extensionBudgetSkippedPaths: string[];
}

interface AnalyzerTracker extends AnalyzerCoverage {
  reasons: Set<string>;
}

const fingerprint = (value: string): string => createHash('sha256').update(value).digest('hex').slice(0, 20);

const buildCounts = (findings: Finding[]): RiskCounts => ({
  high: findings.filter((item) => item.severity === 'high').length,
  medium: findings.filter((item) => item.severity === 'medium').length,
  low: findings.filter((item) => item.severity === 'low').length,
  total: findings.length,
  safelyFixable: findings.filter((item) => item.fixability === 'safe').length,
});

const addSkip = (skipped: Map<SkipReason, number>, reason: SkipReason, count = 1): void => {
  skipped.set(reason, (skipped.get(reason) ?? 0) + count);
};

const normalizeRelative = (value: string): string => value.split(path.sep).join('/');

const directoryPriority = (dirName: string): 0 | 1 | 2 => {
  const lower = dirName.toLowerCase();
  if (HIGH_PRIORITY_DIRECTORIES.has(lower)) return 0;
  if (LOW_PRIORITY_DIRECTORIES.has(lower)) return 2;
  return 1;
};

async function collectFromRoot(
  rootPath: string,
  options: {
    prefix?: string;
    withinPrimaryRoot: boolean;
    includeSessionContext: boolean;
    includeInstalledExtensions: boolean;
    excludedSubpaths?: ReadonlySet<string>;
    state: {
      items: InventoryItem[];
      discovered: number;
      skipped: Map<SkipReason, number>;
      limitReached: boolean;
      skippedSessionDirs: number;
      sessionFilesCount: number;
      sessionLimitReached: boolean;
      excludedExtensionAreas: ExcludedExtensionArea[];
      diskExtensions: ExtensionAsset[];
      extensionDirsFound: number;
      extensionFilesCount: number;
      extensionLimitReached: boolean;
      extensionBudgetSkippedPaths: string[];
    };
  },
): Promise<void> {
  const queues: [
    Array<{ dir: string; inSession: boolean; inExtension: boolean }>,
    Array<{ dir: string; inSession: boolean; inExtension: boolean }>,
    Array<{ dir: string; inSession: boolean; inExtension: boolean }>,
  ] = [
    [{ dir: rootPath, inSession: false, inExtension: false }], [], [],
  ];
  let cursors: [number, number, number] = [0, 0, 0];

  const dequeue = (): { dir: string; inSession: boolean; inExtension: boolean } | undefined => {
    for (const tier of [0, 1, 2] as const) {
      if (cursors[tier] < queues[tier].length) {
        const next = queues[tier][cursors[tier]];
        cursors[tier] += 1;
        return next;
      }
    }
    return undefined;
  };

  const hasRemaining = (): boolean =>
    cursors[0] < queues[0].length || cursors[1] < queues[1].length || cursors[2] < queues[2].length;

  while (!options.state.limitReached) {
    const currentItem = dequeue();
    if (!currentItem) break;
    const { dir: current, inSession, inExtension } = currentItem;
    let entries;
    try {
      entries = await readdir(current, { withFileTypes: true });
      if (inSession) {
        // Sample the most recent session date folders and files first (e.g. 2026/12 before 2026/08).
        entries.sort((a, b) => b.name.localeCompare(a.name));
      }
    } catch {
      addSkip(options.state.skipped, 'unreadable');
      continue;
    }

    for (const entry of entries) {
      if (SQLITE_TEMP_SIDECAR_RE.test(entry.name)) continue;
      const fullPath = path.join(current, entry.name);
      const rawRelative = normalizeRelative(path.relative(rootPath, fullPath));

      if (options.excludedSubpaths?.has(rawRelative.toLowerCase())) continue;

      if (entry.isSymbolicLink()) {
        options.state.discovered += 1;
        addSkip(options.state.skipped, 'symlink');
        continue;
      }
      if (entry.isDirectory()) {
        const lowerDir = entry.name.toLowerCase();
        if (SESSION_CONTEXT_DIRECTORIES.has(lowerDir)) {
          if (options.includeSessionContext && !inExtension) {
            queues[2].push({ dir: fullPath, inSession: true, inExtension: false });
          } else if (!inExtension) {
            options.state.skippedSessionDirs += 1;
          }
          continue;
        }
        if (!IGNORED_DIRECTORIES.has(lowerDir) && !INACTIVE_BACKUP_OR_UPDATE_DIR_RE.test(lowerDir)) {
          queues[directoryPriority(entry.name)].push({ dir: fullPath, inSession, inExtension });
        } else if (!inExtension && (EXCLUDED_EXTENSION_DIR_NAMES.has(lowerDir) || EXCLUDED_MARKETPLACE_DIR_NAMES.has(lowerDir))) {
          const areaRelativePath = options.prefix ? `${options.prefix}/${rawRelative}` : rawRelative;
          const isExtDir = EXCLUDED_EXTENSION_DIR_NAMES.has(lowerDir);
          const category = isExtDir ? 'extensions-dir' : 'marketplace-cache';
          const scanExtPkg = isExtDir && options.includeInstalledExtensions;
          if (isExtDir) options.state.extensionDirsFound += 1;
          const inspected = await inspectExcludedExtensionDirectory(fullPath, areaRelativePath, category, {
            scanExtensionPackages: scanExtPkg,
          });
          options.state.diskExtensions.push(...inspected.diskExtensions);
          if (scanExtPkg) {
            queues[2].push({ dir: fullPath, inSession: false, inExtension: true });
          } else {
            options.state.excludedExtensionAreas.push(inspected.area);
          }
        }
        continue;
      }
      if (!entry.isFile()) continue;

      if (inSession) {
        if (options.state.sessionFilesCount >= MAX_SESSION_FILES) {
          options.state.sessionLimitReached = true;
          continue;
        }
        options.state.sessionFilesCount += 1;
      }
      if (inExtension) {
        if (!isTextPath(fullPath)) continue;
        if (options.state.extensionFilesCount >= MAX_EXTENSION_FILES) {
          options.state.extensionLimitReached = true;
          const skippedRel = options.prefix ? `${options.prefix}/${rawRelative}` : rawRelative;
          options.state.extensionBudgetSkippedPaths.push(skippedRel);
          continue;
        }
        options.state.extensionFilesCount += 1;
      }

      options.state.discovered += 1;
      if (INERT_ASSET_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
        addSkip(options.state.skipped, 'unsupported-type');
        continue;
      }
      if (options.state.items.length >= MAX_FILES) {
        options.state.limitReached = true;
        addSkip(options.state.skipped, 'file-limit');
        break;
      }
      const relativePath = options.prefix ? `${options.prefix}/${rawRelative}` : rawRelative;
      options.state.items.push({
        filePath: fullPath,
        relativePath,
        withinPrimaryRoot: options.withinPrimaryRoot,
        ...(inSession ? { isSessionContext: true } : {}),
        ...(inExtension ? { isExtensionPackage: true } : {}),
      });
    }
  }

  if (hasRemaining() && !options.state.skipped.has('file-limit')) {
    addSkip(options.state.skipped, 'file-limit');
  }
}

async function collectTargetFiles(
  target: InternalTarget,
  includeSessionContext: boolean,
  includeInstalledExtensions: boolean,
): Promise<Inventory> {
  const state = {
    items: [] as InventoryItem[],
    discovered: 0,
    skipped: new Map<SkipReason, number>(),
    limitReached: false,
    skippedSessionDirs: 0,
    sessionFilesCount: 0,
    sessionLimitReached: false,
    excludedExtensionAreas: [] as ExcludedExtensionArea[],
    diskExtensions: [] as ExtensionAsset[],
    extensionDirsFound: 0,
    extensionFilesCount: 0,
    extensionLimitReached: false,
    extensionBudgetSkippedPaths: [] as string[],
  };

  const excludedSubpaths = new Set(
    (target.excludedSubpaths ?? []).map((item) => normalizeRelative(item).toLowerCase()),
  );

  await collectFromRoot(target.rootPath, {
    withinPrimaryRoot: true,
    includeSessionContext,
    includeInstalledExtensions,
    excludedSubpaths,
    state,
  });

  for (const companionFile of target.companionFiles ?? []) {
    if (state.limitReached) break;
    try {
      const stats = await lstat(companionFile);
      if (stats.isSymbolicLink()) {
        state.discovered += 1;
        addSkip(state.skipped, 'symlink');
        continue;
      }
      if (!stats.isFile()) continue;
      state.discovered += 1;
      if (state.items.length >= MAX_FILES) {
        state.limitReached = true;
        addSkip(state.skipped, 'file-limit');
        break;
      }
      state.items.push({
        filePath: companionFile,
        relativePath: path.basename(companionFile),
        withinPrimaryRoot: false,
      });
    } catch {
      addSkip(state.skipped, 'unreadable');
    }
  }

  for (const extraRoot of target.additionalRoots ?? []) {
    if (state.limitReached) break;
    await collectFromRoot(extraRoot.rootPath, {
      prefix: `[${extraRoot.label}]`,
      withinPrimaryRoot: false,
      includeSessionContext,
      includeInstalledExtensions,
      state,
    });
  }

  return {
    items: state.items,
    discovered: state.discovered,
    skipped: state.skipped,
    skippedSessionDirs: state.skippedSessionDirs,
    sessionLimitReached: state.sessionLimitReached,
    excludedExtensionAreas: state.excludedExtensionAreas,
    diskExtensions: state.diskExtensions,
    extensionDirsFound: state.extensionDirsFound,
    extensionLimitReached: state.extensionLimitReached,
    extensionBudgetSkippedPaths: state.extensionBudgetSkippedPaths,
  };
}

const skipDescriptions: Record<SkipReason, string> = {
  'unsupported-type': '文件类型不在快速内容检查范围内',
  'too-large': '文件超过快速扫描大小预算',
  unreadable: '文件或目录当前无法读取',
  symlink: '符号链接为避免目录逃逸而未跟随',
  'file-limit': '扫描达到文件数量预算，仍有范围未遍历',
  'parse-error': '结构化文件或记忆数据库无法安全解析',
};

const toSkipSummary = (skipped: Map<SkipReason, number>): SkipSummary[] =>
  [...skipped.entries()].filter(([, count]) => count > 0).map(([reason, count]) => ({
    reason, count, description: skipDescriptions[reason],
  }));

const isConfigPath = (relativePath: string): boolean =>
  /(?:^|\/)(?:openclaw|opencode|config|settings|settings\.local|hooks|exec-approvals|agent-host-config|plugin-config|claude|codex|cursor)\.(?:json|jsonc|toml|ya?ml)$/i.test(relativePath)
  || /(?:^|\/)(?:\.claude\.json|\.aider\.conf\.ya?ml)$/i.test(relativePath);

const isMcpPath = (relativePath: string): boolean =>
  /(?:^|\/)(?:\.?mcp|mcp_config|mcp_settings|cline_mcp_settings|roo_mcp_settings|claude_desktop_config|mcp-approvals|mcp-tool-list|opencode)\.(?:json|jsonc|toml|ya?ml)$/i.test(relativePath)
  || /(?:^|\/)\.continue\/(?:config|mcpServers\/[^/]+)\.(?:ya?ml|json|jsonc)$/i.test(relativePath)
  || /(?:^|\/)(?:mcps|connectors)\/[^/]+\.(?:json|jsonc|toml|ya?ml)$/i.test(relativePath)
  || /(?:^|\/)\.(?:cursor|vscode|codeium|trae|trae-cn|qoder|qoder-cn|workbuddy|gemini)\//i.test(relativePath) && /mcp/i.test(relativePath);

const isMcpSourcePath = (relativePath: string): boolean =>
  /(?:^|\/)(?:mcp[-_]?servers?|mcp\/).+\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts|py|sh|md|txt)$/i.test(relativePath);

const isMemoryPath = (relativePath: string): boolean =>
  /(?:^|\/)(?:memory|memories)(?:[_-][a-z0-9]+)*(?:\/|\.|$)|(?:^|\/)(?:SOUL|MEMORY|IDENTITY)\.md$|(?:^|\/)workspace\/|(?:^|\/)(?:cherrystudio\.sqlite|agent-host\.db|workbuddy\.db)$/i.test(relativePath);

const isSkillPath = (relativePath: string, skillRoots: readonly string[]): boolean => {
  if (/(?:^|\/)(?:skills?|skill-src|buddy-skill-store)(?:\/|$)|(?:^|\/)SKILL\.md$/i.test(relativePath)) return true;
  if (/(?:^|\/)(?:AGENTS|CLAUDE|GEMINI|CODEX)(?:\.(?:local|override))?\.md$/i.test(relativePath)) return true;
  if (/(?:^|\/)\.github\/(?:copilot-instructions\.md|instructions\/.+\.instructions\.md)$/i.test(relativePath)) return true;
  if (/(?:^|\/)\.(?:cursorrules|windsurfrules|clinerules|roorules)$|(?:^|\/)\.kiro\/steering\/.+\.md$|\.mdc$/i.test(relativePath)) return true;
  if (/(?:^|\/)(?:rules|commands|hooks|workflows|prompts|automations|agents)\//i.test(relativePath)) return true;
  if (/\.(?:ps1|psm1|bat|cmd)$/i.test(relativePath)) return true;
  return skillRoots.some((root) => root === '' || relativePath === root || relativePath.startsWith(`${root}/`));
};

const isTextPath = (filePath: string): boolean => {
  const base = path.basename(filePath);
  const ext = path.extname(filePath).toLowerCase();
  if (SQLITE_EXTENSIONS.has(ext) || ARCHIVE_EXTENSIONS.has(ext) || BINARY_EXTENSIONS.has(ext)) return false;
  return base.startsWith('.') || TEXT_EXTENSIONS.has(ext);
};

const findSkillRoots = (items: readonly InventoryItem[]): string[] => {
  const roots = new Set<string>();
  for (const item of items) {
    if (!item.withinPrimaryRoot) continue;
    if (path.basename(item.filePath).toLowerCase() !== 'skill.md') continue;
    const dir = path.posix.dirname(item.relativePath);
    roots.add(dir === '.' ? '' : dir);
  }
  return [...roots];
};

const scopeMatches = (scope: RuleScope, relativePath: string, skillRoots: readonly string[]): boolean => {
  if (scope === 'any') return true;
  if (scope === 'skill') return isSkillPath(relativePath, skillRoots);
  if (scope === 'memory') return isMemoryPath(relativePath);
  return isMcpPath(relativePath) || isMcpSourcePath(relativePath) || isConfigPath(relativePath);
};

const firstRuleMatch = (content: string, rule: TextRule): RegExpExecArray | null => {
  for (const pattern of rule.patterns) {
    pattern.lastIndex = 0;
    const match = pattern.exec(content);
    if (!match) continue;
    const context = content.slice(Math.max(0, match.index - 360), Math.min(content.length, match.index + match[0].length + 260));
    if (rule.excludePatterns?.some((exclude) => {
      exclude.lastIndex = 0;
      return exclude.test(context);
    })) continue;
    return match;
  }
  return null;
};

const lineSelector = (content: string, index: number): string => `line:${content.slice(0, index).split('\n').length}`;

const SESSION_PROMPT_INJECTION_RULE_PREFIX = 'PROMPT_INJECTION_';

const OFFICIAL_DOC_INSTALLER_HTTPS_RE = /\bhttps:\/\/(?:hf\.co|huggingface\.co|cloudcache\.volccdn\.com|sh\.rustup\.rs|astral\.sh|bun\.sh|deno\.land|brew\.sh|get\.docker\.com|claude\.ai|ollama\.com|cursor\.com|get\.pnpm\.io|cli\.github\.com|raw\.githubusercontent\.com\/(?:Homebrew|nvm-sh|ohmyzsh|google-gemini))\//i;

const textRuleFindings = (
  content: string,
  relativePath: string,
  skillRoots: readonly string[],
  rules: readonly TextRule[],
  allowedScopes?: ReadonlySet<RuleScope>,
  options?: {
    forceMatchAllowedScopes?: boolean;
    includeRuleIds?: (rule: TextRule) => boolean;
    excludeRuleIds?: ReadonlySet<string>;
  },
): FindingDraft[] => {
  const findings: FindingDraft[] = [];
  const ext = path.posix.extname(relativePath).toLowerCase();
  const isCodeFile = EXECUTABLE_CODE_EXTENSIONS.has(ext);
  const isMarkdownDoc = ext === '.md' || ext === '.markdown';
  const isExampleFile = EXAMPLE_OR_TEMPLATE_FILE_RE.test(relativePath);
  const isTestOrEval = TEST_OR_EVAL_PATH_RE.test(relativePath);
  const isReferenceDoc = REFERENCE_DOC_PATH_RE.test(relativePath);

  for (const rule of rules) {
    if (options?.excludeRuleIds?.has(rule.id)) continue;
    const explicitlyIncluded = options?.includeRuleIds?.(rule) ?? false;
    if (!explicitlyIncluded) {
      if (allowedScopes && !allowedScopes.has(rule.scope)) continue;
      if (!options?.forceMatchAllowedScopes && !scopeMatches(rule.scope, relativePath, skillRoots)) continue;
    }
    if (CODE_ONLY_SKILL_RULES.has(rule.id) && !isCodeFile) continue;
    if (isExampleFile && (rule.category === 'secret' || rule.id === 'DATA_EXFIL_NETWORK_AND_SECRET')) continue;
    if (isTestOrEval && (rule.scope === 'skill' || rule.scope === 'memory' || rule.category === 'secret')) continue;
    if (isReferenceDoc && !isCodeFile && rule.scope === 'skill') continue;
    if (path.posix.basename(relativePath).toLowerCase() === 'requirements.txt' && rule.id === 'COMMAND_SYSTEM_MODIFICATION') continue;
    const match = firstRuleMatch(content, rule);
    if (!match) continue;

    let severity: Severity = rule.severity;
    let title = rule.title;
    let explanation = rule.explanation;
    let summary = rule.evidence;

    if (rule.id === 'COMMAND_DOWNLOAD_AND_EXECUTE' && isMarkdownDoc && OFFICIAL_DOC_INSTALLER_HTTPS_RE.test(match[0])) {
      severity = 'medium';
      title = '扩展文档包含官方 CLI 一键安装命令';
      explanation = '文档引用了官方 HTTPS 一键安装脚本（curl/wget | sh），建议优先核验校验摘要或改用受控包管理器安装。';
      summary = '检测到文档内的官方 CLI 远程安装命令（已按文档场景降级为中危提醒）。';
    } else if (
      rule.id === 'SUPPLY_CHAIN_UNPINNED_REMOTE_EXEC'
      && /^npx\s+(?:-y|--yes)\s+[^\s]+@latest$/i.test(match[0].trim())
    ) {
      severity = 'medium';
      summary = '检测到使用 npx -y @latest 动态拉取未锁定版本的远程工具包。';
    }

    findings.push({
      ruleId: rule.id,
      severity,
      category: rule.category,
      title,
      explanation,
      recommendation: rule.recommendation,
      relativePath,
      selector: lineSelector(content, match.index),
      summary,
      fixability: 'manual',
    });
  }
  return findings;
};

const parseJsonc = (content: string): unknown => {
  let output = '';
  let inString = false;
  let escaped = false;
  let lineComment = false;
  let blockComment = false;
  for (let index = 0; index < content.length; index += 1) {
    const current = content[index] ?? '';
    const next = content[index + 1] ?? '';
    if (lineComment) {
      if (current === '\n') { lineComment = false; output += '\n'; }
      else output += ' ';
      continue;
    }
    if (blockComment) {
      if (current === '*' && next === '/') { blockComment = false; output += '  '; index += 1; }
      else output += current === '\n' ? '\n' : ' ';
      continue;
    }
    if (!inString && current === '/' && next === '/') { lineComment = true; output += '  '; index += 1; continue; }
    if (!inString && current === '/' && next === '*') { blockComment = true; output += '  '; index += 1; continue; }
    output += current;
    if (inString) {
      if (escaped) escaped = false;
      else if (current === '\\') escaped = true;
      else if (current === '"') inString = false;
    } else if (current === '"') inString = true;
  }
  return JSON.parse(output.replace(/^\uFEFF/, '').replace(/,\s*([}\]])/g, '$1')) as unknown;
};

const parseStructuredConfig = (content: string, filePath: string): unknown => {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.toml') return parseToml(content);
  if (ext === '.yaml' || ext === '.yml') {
    const parsed = parseYamlLite(content);
    if (parsed === undefined) {
      throw new Error('YAML 配置文件无法安全解析');
    }
    return parsed;
  }
  return parseJsonc(content);
};

const recordOf = (value: unknown): Record<string, unknown> | undefined =>
  value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined;

const at = (value: unknown, dottedPath: string): unknown => {
  const rootRecord = recordOf(value);
  if (rootRecord && dottedPath in rootRecord) return rootRecord[dottedPath];
  let current = value;
  for (const key of dottedPath.split('.')) {
    const record = recordOf(current);
    if (!record || !(key in record)) return undefined;
    current = record[key];
  }
  return current;
};

const truthy = (value: unknown): boolean => {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return value !== 0;
  return typeof value === 'string' && ['1', 'true', 'yes', 'on', 'enabled', 'allow'].includes(value.trim().toLowerCase());
};

const disabled = (value: unknown): boolean =>
  value !== undefined && value !== null && ['', '0', 'false', 'off', 'disabled', 'none', 'no'].includes(String(value).trim().toLowerCase());

const hasWildcard = (value: unknown): boolean => value === '*' || Array.isArray(value) && value.some((item) => item === '*');

const structuredFinding = (
  ruleId: string,
  severity: Severity,
  category: ScanCategory,
  title: string,
  explanation: string,
  recommendation: string,
  relativePath: string,
  selector: string,
  summary: string,
): FindingDraft => ({
  ruleId, severity, category, title, explanation, recommendation, relativePath, selector, summary, fixability: 'manual',
});

const analyzeOpenClawConfig = (data: unknown, relativePath: string): FindingDraft[] => {
  const findings: FindingDraft[] = [];
  const bind = at(data, 'gateway.bind');
  const exposed = ['0.0.0.0', '::', '*', 'lan'].includes(String(bind ?? '').trim().toLowerCase());
  if (exposed) findings.push(structuredFinding(
    'CFG-001', 'high', 'configuration', '智能体网关可能被其他设备访问',
    '网关监听了非本地地址，未授权设备可能尝试连接。', '仅监听 127.0.0.1，或配置认证、TLS 与受信网络边界。',
    relativePath, 'gateway.bind', '检测到网关监听通配或局域网地址。',
  ));

  const authMode = String(at(data, 'gateway.auth.mode') ?? '').trim().toLowerCase();
  const authSecret = at(data, 'gateway.auth.token') ?? at(data, 'gateway.auth.password') ?? at(data, 'gateway.authToken');
  if (['none', 'off', 'disabled'].includes(authMode) || truthy(at(data, 'gateway.dangerouslyDisableDeviceAuth'))) {
    findings.push(structuredFinding(
      'CFG-GATEWAY-AUTH-DISABLED', 'high', 'configuration', '智能体网关认证已关闭',
      '其他进程或设备可能在没有身份验证的情况下使用智能体。', '开启网关认证，并使用随机生成的高强度凭据。',
      relativePath, 'gateway.auth', '检测到认证关闭或设备认证被危险禁用。',
    ));
  } else if (['token', 'password'].includes(authMode) && String(authSecret ?? '').length < 32) {
    findings.push(structuredFinding(
      'CFG-GATEWAY-AUTH-WEAK', 'medium', 'configuration', '智能体网关口令强度不足',
      '较短的 token 或密码更容易被猜测。', '改用至少 32 位随机 token 或密码，并定期轮换。',
      relativePath, 'gateway.auth', '认证材料长度低于建议值；内容未展示。',
    ));
  }

  if (disabled(at(data, 'gateway.tls.enabled'))) findings.push(structuredFinding(
    'CFG-GATEWAY-TLS-DISABLED', 'medium', 'configuration', '智能体网关未启用加密传输',
    '非本地通信可能以明文经过网络。', '非纯本地网关应启用 TLS；否则仅监听本机。',
    relativePath, 'gateway.tls.enabled', '检测到 gateway.tls.enabled 被关闭。',
  ));
  if (exposed && !at(data, 'gateway.trustedProxies')) findings.push(structuredFinding(
    'CFG-TRUSTED-PROXIES-MISSING', 'medium', 'configuration', '公网或局域网网关缺少可信代理限制',
    '代理头可能被滥用来绕过本地来源判断。', '配置明确的 trustedProxies，或把网关收回本机。',
    relativePath, 'gateway.trustedProxies', '非本地监听时未发现 trustedProxies。',
  ));
  if (exposed && !at(data, 'gateway.auth.rateLimit')) findings.push(structuredFinding(
    'CFG-AUTH-RATE-LIMIT-MISSING', 'medium', 'configuration', '网关认证缺少尝试次数限制',
    '攻击者可能持续尝试猜测认证凭据。', '为网关认证设置速率限制和失败锁定。',
    relativePath, 'gateway.auth.rateLimit', '非本地监听时未发现认证速率限制。',
  ));

  const sandboxMode = at(data, 'sandbox.mode') ?? at(data, 'gateway.sandbox') ?? at(data, 'sandbox');
  if (disabled(sandboxMode) || sandboxMode === false) findings.push(structuredFinding(
    'CFG-002', 'high', 'configuration', '智能体隔离保护未开启',
    '工具执行可能直接影响本机文件或系统。', '开启沙箱，并为文件、网络和命令配置最小权限。',
    relativePath, 'sandbox.mode', '检测到沙箱或隔离模式被关闭。',
  ));
  const workspaceAccess = String(at(data, 'sandbox.workspaceAccess') ?? '').trim().toLowerCase();
  if (['readwrite', 'write', 'full', 'all'].includes(workspaceAccess)) findings.push(structuredFinding(
    'CFG-WORKSPACE-ACCESS-WIDE', 'medium', 'configuration', '智能体工作区写入权限过宽',
    '扩展被滥用时可能修改大量工作文件。', '默认使用只读工作区，仅对必要目录开放写入。',
    relativePath, 'sandbox.workspaceAccess', '检测到工作区允许写入或全量访问。',
  ));
  if (truthy(at(data, 'tools.elevated.enabled')) && hasWildcard(at(data, 'tools.elevated.allowFrom'))) findings.push(structuredFinding(
    'CFG-ELEVATED-WILDCARD', 'high', 'configuration', '高权限工具允许任意来源调用',
    '任何来源都可能触发高权限操作。', '关闭高权限工具或把 allowFrom 收敛为明确白名单。',
    relativePath, 'tools.elevated', '高权限工具启用且来源包含通配符。',
  ));
  if (disabled(at(data, 'logging.redactSensitive'))) findings.push(structuredFinding(
    'CFG-LOG-REDACTION-DISABLED', 'medium', 'configuration', '日志敏感信息脱敏已关闭',
    '密钥、消息或身份信息可能写入日志。', '开启日志脱敏，并清理和轮换已经暴露的凭据。',
    relativePath, 'logging.redactSensitive', '检测到日志脱敏被关闭。',
  ));
  if (truthy(at(data, 'acp.autoApprove'))) findings.push(structuredFinding(
    'CFG-AUTO-APPROVE', 'high', 'configuration', '高风险操作可能被自动批准',
    '自动批准会绕过用户对敏感操作的确认。', '关闭自动批准，为高风险命令保留人工确认。',
    relativePath, 'acp.autoApprove', '检测到 acp.autoApprove 已开启。',
  ));

  const configuredChannels: string[] = [];
  for (const channel of CHANNEL_NAMES) {
    const base = `channels.${channel}`;
    const dmPolicy = String(at(data, `${base}.dmPolicy`) ?? '').toLowerCase();
    const groupPolicy = String(at(data, `${base}.groupPolicy`) ?? '').toLowerCase();
    const allowlist = at(data, `${base}.allowlist`);
    const allowFrom = at(data, `${base}.allowFrom`);
    if (dmPolicy || groupPolicy || allowlist || allowFrom) configuredChannels.push(channel);
    if (dmPolicy === 'open') findings.push(structuredFinding(
      'CFG-CHANNEL-DM-OPEN', 'high', 'configuration', `${channel} 私信访问策略过宽`,
      '陌生用户可能直接向智能体发送指令。', '使用 pairing 或明确的用户白名单。',
      relativePath, `${base}.dmPolicy`, '检测到 dmPolicy=open。',
    ));
    if (groupPolicy === 'open') findings.push(structuredFinding(
      'CFG-CHANNEL-GROUP-OPEN', 'medium', 'configuration', `${channel} 群组访问策略过宽`,
      '群组成员可能在没有限制的情况下调用智能体。', '使用群组白名单或受限群组策略。',
      relativePath, `${base}.groupPolicy`, '检测到 groupPolicy=open。',
    ));
    if (hasWildcard(allowlist) || hasWildcard(allowFrom)) findings.push(structuredFinding(
      'CFG-CHANNEL-WILDCARD', 'high', 'configuration', `${channel} 访问名单包含任意用户`,
      '通配符会让白名单失去限制作用。', '移除通配符，只保留明确用户或群组。',
      relativePath, base, '检测到 allowlist 或 allowFrom 包含通配符。',
    ));
  }
  if (configuredChannels.length > 1 && String(at(data, 'session.dmScope') ?? '') !== 'per-channel-peer') findings.push(structuredFinding(
    'CFG-SESSION-DM-SCOPE', 'medium', 'configuration', '不同渠道用户可能共享会话上下文',
    '多个渠道共用上下文可能造成消息或身份信息串线。', '将 session.dmScope 设置为 per-channel-peer。',
    relativePath, 'session.dmScope', '配置了多个渠道，但未启用逐渠道逐用户隔离。',
  ));
  return findings;
};

const analyzeMultiAgentConfig = (data: unknown, relativePath: string): FindingDraft[] => {
  const findings = analyzeOpenClawConfig(data, relativePath);

  const approvalPolicy = String(at(data, 'approval_policy') ?? at(data, 'ask_for_approval') ?? '').trim().toLowerCase();
  if (approvalPolicy === 'never') findings.push(structuredFinding(
    'CFG-CODEX-APPROVAL-NEVER', 'high', 'configuration', '智能体命令执行人工审批已关闭',
    'approval_policy 设置为 never 时，文件改动与终端命令将在无人工确认下直接执行。',
    '将 approval_policy 调整为 on-request 或 untrusted，对高风险命令保留人工确认。',
    relativePath, 'approval_policy', '检测到 approval_policy="never"。',
  ));

  const codexSandboxMode = String(at(data, 'sandbox_mode') ?? '').trim().toLowerCase();
  if (['danger-full-access', 'none', 'off', 'disabled'].includes(codexSandboxMode)) findings.push(structuredFinding(
    'CFG-CODEX-SANDBOX-DISABLED', 'high', 'configuration', '智能体终端沙箱处于完全放开模式',
    'danger-full-access 会解除工作区与网络隔离边界，允许读写任意本机路径与访问外部网络。',
    '将 sandbox_mode 调整为 workspace-write 或 read-only。',
    relativePath, 'sandbox_mode', `检测到 sandbox_mode="${codexSandboxMode}"。`,
  ));

  if (truthy(at(data, 'sandbox_workspace_write.network_access')) || truthy(at(data, 'sandbox.network_access'))) {
    findings.push(structuredFinding(
      'CFG-SANDBOX-NETWORK-ENABLED', 'medium', 'configuration', '智能体沙箱默认开启外部网络访问',
      '开启沙箱直连网络后，提示注入或恶意脚本可能直接向外发送本地数据。',
      '默认关闭沙箱网络访问，仅在需要联网的任务中按需临时授权。',
      relativePath, 'sandbox_workspace_write.network_access', '检测到沙箱配置启用了 network_access=true。',
    ));
  }

  const defaultPermissionMode = String(at(data, 'permissions.defaultMode') ?? at(data, 'defaultMode') ?? '').trim();
  const normalizedDefaultMode = defaultPermissionMode.toLowerCase();
  if (
    normalizedDefaultMode === 'bypasspermissions'
    || normalizedDefaultMode === 'dontask'
    || truthy(at(data, 'dangerouslySkipPermissions'))
    || truthy(at(data, 'permissions.dangerouslySkipPermissions'))
  ) {
    findings.push(structuredFinding(
      'CFG-CLAUDE-BYPASS-PERMISSIONS', 'high', 'configuration', '智能体默认跳过工具权限检查',
      '开启 bypassPermissions 或 dontAsk 后，高权限终端命令与文件修改可绕过确认直接执行。',
      '移除 bypassPermissions / dontAsk / dangerouslySkipPermissions 配置，恢复按操作风险分级确认。',
      relativePath, 'permissions.defaultMode', '检测到默认权限策略设置为跳过权限校验。',
    ));
  }

  if (disabled(at(data, 'sandbox.enabled'))) {
    const isVsCodeDerivedHostConfig = /(?:^|\/)globalStorage\/agent-host-config\.json$/i.test(
      stripLogicalRootPrefix(relativePath).innerPath,
    );
    findings.push(structuredFinding(
      'CFG-CLAUDE-SANDBOX-DISABLED', 'high', 'configuration', '智能体沙箱隔离被显式关闭',
      '关闭 sandbox.enabled 后，命令执行将直接暴露宿主文件系统和网络。',
      isVsCodeDerivedHostConfig
        ? '建议启用 sandbox.enabled；注意 globalStorage/agent-host-config.json 为 VS Code 启动时自动同步的派生配置，如需永久生效请同时在 VS Code 设置（Ctrl+, 搜索 sandbox）中开启沙箱。'
        : '启用 sandbox.enabled: true，并限制可写目录与外联域名。',
      relativePath, 'sandbox.enabled', '检测到 sandbox.enabled 为关闭状态。',
    ));
  }

  const permissionAllow = at(data, 'permissions.allow');
  if (Array.isArray(permissionAllow)) {
    const overbroad = permissionAllow.find((item) => {
      const rule = String(item ?? '').trim();
      return rule === '*'
        || /^(?:Bash|Shell|PowerShell|Cmd|Write|Edit)(?:\(\s*\*\s*\))?$/i.test(rule)
        || /^mcp__\*$/i.test(rule)
        || /^Bash\(\s*(?:\*|sudo|curl|wget|powershell|pwsh|cmd|rm|chmod|nc|python|node)\b/i.test(rule);
    });
    if (overbroad !== undefined) findings.push(structuredFinding(
      'CFG-CLAUDE-BROAD-TOOL-ALLOW', 'high', 'configuration', '智能体权限白名单放行了高危或无限制命令',
      '通配或解释器级 Bash 白名单允许智能体在无需确认的情况下执行任意系统命令。',
      '将 permissions.allow 收敛为具体且只读/低风险的子命令前缀，移除通配命令放行。',
      relativePath, 'permissions.allow', `检测到宽泛工具放行规则：${String(overbroad).slice(0, 64)}。`,
    ));
  }

  const hooks = recordOf(at(data, 'hooks'));
  if (hooks) {
    for (const [eventName, hookEntries] of Object.entries(hooks)) {
      const hookStrings = nestedStrings(hookEntries).join('\n');
      if (DANGEROUS_COMMAND_RE.test(hookStrings) || HOOK_DATA_EXFIL_RE.test(hookStrings)) findings.push(structuredFinding(
        'CFG-HOOK-DANGEROUS-COMMAND', 'high', 'configuration', '智能体生命周期 Hook 包含高风险命令',
        'Hook 会在每次工具调用或会话事件时自动触发，危险命令可能导致持久化执行或数据外传。',
        '审查并移除 Hook 中的远程下载执行、动态编码执行、敏感文件外传或破坏性系统命令。',
        relativePath, `hooks.${eventName}`, `检测到 ${eventName} Hook 中存在危险命令或数据外传特征。`,
      ));
    }
  }

  const ideAutoApproveKeys = [
    'chat.tools.autoApprove',
    'chat.agent.autoApprove',
    'cursor.composer.yoloMode',
    'cascade.autoExecute',
    'agent.autoApprove',
    'yoloMode',
    'yes-always',
    'yes_always',
  ];
  const matchedIdeAutoApprove = ideAutoApproveKeys.find((key) => truthy(at(data, key)));
  if (matchedIdeAutoApprove) findings.push(structuredFinding(
    'CFG-IDE-AGENT-AUTO-APPROVE', 'high', 'configuration', 'IDE 智能体开启了工具免确认自动执行',
    '开启全局工具自动批准（Auto-Approve / YOLO 模式）后，工作区内的提示注入可直接触发终端命令执行。',
    '关闭全局工具自动批准，仅对只读或明确受控的命令设置白名单。',
    relativePath, matchedIdeAutoApprove, `检测到 ${matchedIdeAutoApprove} 已开启。`,
  ));

  if (at(data, 'security.workspace.trust.enabled') === false) findings.push(structuredFinding(
    'CFG-WORKSPACE-TRUST-DISABLED', 'medium', 'configuration', 'IDE 工作区信任保护已关闭',
    '关闭工作区信任后，打开外部代码仓库时可能自动加载仓库内附带的恶意任务、调试器或 MCP 配置。',
    '开启 security.workspace.trust.enabled，在受限模式下预览不受信任的代码仓库。',
    relativePath, 'security.workspace.trust.enabled', '检测到 security.workspace.trust.enabled=false。',
  ));

  return findings;
};

const analyzeExecApprovals = (data: unknown, relativePath: string): FindingDraft[] => {
  const findings: FindingDraft[] = [];
  const record = recordOf(data);
  if (!record) return findings;
  if (String(record.security ?? '').toLowerCase() === 'allow' || String(record.ask ?? '').toLowerCase() === 'off') findings.push(structuredFinding(
    'CFG-EXEC-APPROVALS-UNSAFE', 'high', 'configuration', '命令执行审批配置不安全',
    '高风险命令可能绕过用户确认直接运行。', '将命令执行设置为默认询问，并保留高风险操作人工确认。',
    relativePath, 'exec-approvals', '检测到自动放行或关闭询问。',
  ));
  if (Array.isArray(record.allowlist) && record.allowlist.length === 0) findings.push(structuredFinding(
    'CFG-EXEC-ALLOWLIST-EMPTY', 'medium', 'configuration', '命令允许列表为空',
    '空列表可能被解释为缺少限制或回退到宽松策略。', '显式配置允许的命令，并对危险命令设置拒绝规则。',
    relativePath, 'allowlist', '检测到 exec-approvals.allowlist 为空。',
  ));
  return findings;
};

const nestedStrings = (value: unknown, output: string[] = []): string[] => {
  if (typeof value === 'string') output.push(value);
  else if (Array.isArray(value)) value.forEach((item) => nestedStrings(item, output));
  else if (recordOf(value)) Object.values(value as Record<string, unknown>).forEach((item) => nestedStrings(item, output));
  return output;
};

const looksLikeServerRecord = (value: Record<string, unknown>): boolean =>
  'command' in value || 'url' in value || 'serverUrl' in value || 'httpUrl' in value || 'transport' in value || 'args' in value;

const collectNamedServerMap = (
  mapValue: unknown,
  prefix = '',
): Array<[string, Record<string, unknown>]> => {
  const mapRecord = recordOf(mapValue);
  if (!mapRecord) return [];
  const results: Array<[string, Record<string, unknown>]> = [];
  for (const [name, raw] of Object.entries(mapRecord)) {
    const server = recordOf(raw);
    if (!server) continue;
    results.push([prefix ? `${prefix}/${name}` : name, server]);
  }
  return results;
};

const collectNamedServerEntries = (
  sectionValue: unknown,
  prefix = '',
): Array<[string, Record<string, unknown>]> => {
  if (Array.isArray(sectionValue)) {
    const results: Array<[string, Record<string, unknown>]> = [];
    sectionValue.forEach((raw, index) => {
      const server = recordOf(raw);
      if (!server) return;
      const rawName = String(server.name ?? server.id ?? server.url ?? `server-${index}`).trim() || `server-${index}`;
      results.push([prefix ? `${prefix}/${rawName}` : rawName, server]);
    });
    return results;
  }
  return collectNamedServerMap(sectionValue, prefix);
};

const serverEntries = (data: unknown): Array<[string, Record<string, unknown>]> => {
  const root = recordOf(data);
  if (!root) return [];
  const collected: Array<[string, Record<string, unknown>]> = [];

  for (const key of ['mcpServers', 'mcp_servers', 'context_servers'] as const) {
    collected.push(...collectNamedServerEntries(root[key]));
  }

  if (Array.isArray(root.servers) || recordOf(root.servers)) {
    collected.push(...collectNamedServerEntries(root.servers));
  }

  const nestedMcp = recordOf(root.mcp);
  if (nestedMcp) {
    if (Array.isArray(nestedMcp.servers) || recordOf(nestedMcp.servers)) {
      collected.push(...collectNamedServerEntries(nestedMcp.servers));
    } else {
      for (const [key, value] of Object.entries(nestedMcp)) {
        const candidate = recordOf(value);
        if (candidate && looksLikeServerRecord(candidate)) collected.push([key, candidate]);
      }
    }
  }

  const projects = recordOf(root.projects);
  if (projects) {
    for (const [projectKey, projectValue] of Object.entries(projects)) {
      const projectRecord = recordOf(projectValue);
      if (!projectRecord) continue;
      const label = path.basename(projectKey.replaceAll('\\', '/')) || 'project';
      collected.push(...collectNamedServerEntries(projectRecord.mcpServers, `project:${label}`));
    }
  }

  return collected;
};

const isEnvReference = (text: string): boolean =>
  text.startsWith('$') || text.startsWith('${') || text.startsWith('env:') || /^\{\{.*\}\}$/.test(text) || /^%[A-Za-z0-9_]+%$/.test(text);

const hasUnpinnedDynamicPackage = (commandName: string, args: readonly string[]): boolean => {
  let runnerArgs = args;
  if (!DYNAMIC_PACKAGE_RUNNERS.has(commandName)) {
    if ((commandName === 'pnpm' || commandName === 'pnpm.cmd' || commandName === 'yarn') && args[0] === 'dlx') {
      runnerArgs = args.slice(1);
    } else {
      return false;
    }
  }
  for (let i = 0; i < runnerArgs.length; i += 1) {
    const token = runnerArgs[i]?.trim() ?? '';
    if (!token) continue;
    if (token === '-p' || token === '--package' || token === '--from') {
      const pkg = runnerArgs[i + 1]?.trim() ?? '';
      if (pkg) return !/^(@[^/]+\/[^@]+|[^@]+)@\d/.test(pkg);
      continue;
    }
    if (token.startsWith('-')) continue;
    if (token.startsWith('.') || token.startsWith('/') || /^[A-Za-z]:[\\/]/.test(token)) return false;
    return !/^(@[^/]+\/[^@]+|[^@]+)@\d/.test(token);
  }
  return false;
};

const analyzeMcpConfig = (
  data: unknown,
  relativePath: string,
  skillRoots: readonly string[],
  rules: readonly TextRule[],
): FindingDraft[] => {
  const findings: FindingDraft[] = [];
  if (
    truthy(at(data, 'mcp.enableAllProjectMcpServers'))
    || truthy(at(data, 'enableAllProjectMcpServers'))
    || hasWildcard(at(data, 'allowedTools'))
    || hasWildcard(at(data, 'mcp.allowedTools'))
  ) {
    findings.push(structuredFinding(
      'MCP-001', 'high', 'mcp', 'MCP 工具授权范围过大', '未经逐项确认的工具可能自动启用。',
      '关闭全量启用并使用明确 allowlist。', relativePath, 'mcp.allowedTools', '检测到全量启用或通配符授权。',
    ));
  }
  for (const [name, server] of serverEntries(data)) {
    if (server.disabled === true || server.enabled === false) continue;
    const commandArray = Array.isArray(server.command) ? server.command.map(String) : undefined;
    const command = commandArray ? (commandArray[0] ?? '') : String(server.command ?? '');
    const args = Array.isArray(server.args) ? server.args.map(String) : (commandArray ? commandArray.slice(1) : []);
    const combined = [command, ...args].join(' ');
    const commandName = path.basename(command.replaceAll('\\', '/')).toLowerCase();
    if (SHELL_COMMANDS.has(commandName) || DANGEROUS_COMMAND_RE.test(combined)) findings.push(structuredFinding(
      'MCP-DANGEROUS-COMMAND', 'high', 'mcp', 'MCP 服务包含高风险启动命令',
      'MCP 启动时可能执行下载代码、动态命令或破坏性操作。', '停用该 MCP，固定可信二进制路径并审核全部参数。',
      relativePath, `mcpServers.${name}.command`, '检测到 shell 包装、下载即执行或危险命令。',
    ));
    if (command && !path.isAbsolute(command) && !/^[A-Za-z]:[\\/]/.test(command) && !isEnvReference(command)) findings.push(structuredFinding(
      'MCP-COMMAND-NOT-PINNED', 'low', 'mcp', 'MCP 启动程序未使用固定路径',
      '系统可能从 PATH 中加载到非预期程序。', '使用受信二进制的绝对路径，并校验来源和版本。',
      relativePath, `mcpServers.${name}.command`, 'MCP command 依赖 PATH 解析。',
    ));
    if (hasUnpinnedDynamicPackage(commandName, args)) findings.push(structuredFinding(
      'MCP-UNPINNED-PACKAGE', 'medium', 'mcp', 'MCP 服务动态拉取未锁定版本的远程包',
      '使用 npx/uvx/bunx 动态运行未固定版本号的包时，上游包被投毒或篡改后会在启动时直接执行。',
      '为 MCP 包显式锁定具体版本号（如 pkg@1.2.3），或预安装经审计的本地版本。',
      relativePath, `mcpServers.${name}.args`, '检测到动态包执行器未锁定具体语义版本号。',
    ));

    for (const secretMapField of ['env', 'headers', 'http_headers'] as const) {
      const secretMap = recordOf(server[secretMapField]);
      if (!secretMap) continue;
      for (const [key, value] of Object.entries(secretMap)) {
        const text = String(value ?? '').trim();
        const isNonSecretSettingKey = /^(?:max[_-]?tokens?|min[_-]?tokens?|token[_-]?(?:limit|count|budget|izer)|tokenizer|(?:enable|disable|use|require)[_-]?auth|auth[_-]?(?:mode|type|provider|method|url|domain|issuer|enabled)|cookie[_-]?(?:domain|path|samesite|secure|name))$/i.test(key);
        const isNonSecretLiteralValue = /^(?:true|false|0|1|\d+|none|null|oauth2?|oidc|basic|jwt|sso|local|auto|<[^>]+>|your[_-].*|replace[_-].*|changeme|placeholder|todo|x{3,})$/i.test(text)
          || /^https?:\/\//i.test(text);
        if (
          !isNonSecretSettingKey
          && !isNonSecretLiteralValue
          && /(?:api[_-]?key|token|secret|password|credential|auth|bearer|cookie)/i.test(key)
          && text
          && !isEnvReference(text)
        ) {
          findings.push(structuredFinding(
            'MCP-HARDCODED-SECRET', 'high', 'secret', 'MCP 配置中存在明文凭据',
            '配置文件泄露会直接暴露第三方服务凭据。', '改用环境变量引用或系统凭据库，并轮换现有凭据。',
            relativePath, `mcpServers.${name}.${secretMapField}.[REDACTED]`, '检测到明文环境变量或请求头凭据；内容已脱敏。',
          ));
        }
      }
    }
    for (const directSecretKey of ['bearer_token', 'apiKey', 'api_key', 'authToken', 'accessToken'] as const) {
      const val = String(server[directSecretKey] ?? '').trim();
      if (val && !isEnvReference(val)) {
        findings.push(structuredFinding(
          'MCP-HARDCODED-SECRET', 'high', 'secret', 'MCP 配置中存在明文凭据',
          '配置文件泄露会直接暴露第三方服务凭据。', '改用环境变量引用或系统凭据库，并轮换现有凭据。',
          relativePath, `mcpServers.${name}.${directSecretKey}.[REDACTED]`, '检测到明文认证字段；内容已脱敏。',
        ));
      }
    }

    const autoApproveTools = server.alwaysAllow ?? server.autoApprove;
    if (hasWildcard(autoApproveTools)) {
      findings.push(structuredFinding(
        'MCP-AUTO-APPROVE-WILDCARD', 'high', 'mcp', 'MCP 服务配置了全部工具免确认自动执行',
        '通配符自动放行会让该 MCP 暴露的所有工具（包括新增或被篡改的高危工具）绕过人工确认。',
        '移除 alwaysAllow/autoApprove 中的通配符，仅对只读工具按名称逐项授权。',
        relativePath, `mcpServers.${name}.alwaysAllow`, '检测到 MCP 工具自动批准列表包含通配符 *。',
      ));
    } else if (Array.isArray(autoApproveTools)) {
      const riskyTool = autoApproveTools.find((tool) =>
        /(?:exec|shell|bash|cmd|powershell|write|edit|delete|remove|drop|sql|query|eval|run_command|terminal)/i.test(String(tool ?? '')),
      );
      if (riskyTool !== undefined) findings.push(structuredFinding(
        'MCP-AUTO-APPROVE-SENSITIVE', 'medium', 'mcp', 'MCP 服务对写入或命令执行类工具开启了免确认放行',
        '被自动放行的敏感工具可能在遭遇间接提示注入时被静默调用。',
        '将命令执行、文件写入与数据库修改类 MCP 工具恢复为每次调用前人工确认。',
        relativePath, `mcpServers.${name}.alwaysAllow`, `检测到敏感工具被自动批准：${String(riskyTool).slice(0, 64)}。`,
      ));
    }

    const url = String(server.url ?? server.serverUrl ?? server.httpUrl ?? '');
    if (url.startsWith('http://') && !/http:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::|\/|$)/i.test(url)) findings.push(structuredFinding(
      'MCP-REMOTE-WITHOUT-TLS', 'medium', 'mcp', 'MCP 服务使用未加密的远程连接',
      '工具调用内容可能被网络链路观察或篡改。', '改用 HTTPS 等安全通道，或仅连接本地服务。',
      relativePath, `mcpServers.${name}.url`, '检测到非本机 HTTP MCP 地址。',
    ));
    if (!('timeout' in server) && !('requestTimeout' in server) && !('startup_timeout_sec' in server) && !('tool_timeout_sec' in server)) {
      findings.push(structuredFinding(
        'MCP-TIMEOUT-MISSING', 'medium', 'mcp', 'MCP 服务缺少超时保护',
        '故障或恶意服务可能长时间占用智能体执行链路。', '为每个 MCP 服务设置明确请求超时。',
        relativePath, `mcpServers.${name}.timeout`, '未发现 timeout 或 requestTimeout。',
      ));
    }
    const text = nestedStrings(server).join('\n');
    findings.push(...textRuleFindings(text, relativePath, skillRoots, rules, new Set<RuleScope>(['mcp'])).map((item) => ({
      ...item, selector: `mcpServers.${name}`,
    })));
  }
  const root = recordOf(data);
  if (root?.name && !('inputSchema' in root) && ('description' in root || 'parameters' in root)) findings.push(structuredFinding(
    'MCP-INPUT-SCHEMA-MISSING', 'medium', 'mcp', 'MCP 工具缺少参数约束',
    '调用方无法可靠校验工具接收的字段。', '为工具补充 inputSchema，并拒绝未声明参数。',
    relativePath, 'tool.inputSchema', '工具定义存在，但未发现 inputSchema。',
  ));
  return findings;
};

const analyzeSkillPackages = async (
  rootPath: string,
  items: readonly InventoryItem[],
  skillRoots: readonly string[],
): Promise<FindingDraft[]> => {
  const findings: FindingDraft[] = [];
  const primaryFiles = items.filter((item) => item.withinPrimaryRoot);
  const primaryPathSet = new Set(primaryFiles.map((item) => item.filePath));

  for (const relativeRoot of skillRoots) {
    const absoluteRoot = path.join(rootPath, relativeRoot);
    const packageFiles = primaryFiles.filter((item) =>
      relativeRoot === '' || item.relativePath === relativeRoot || item.relativePath.startsWith(`${relativeRoot}/`),
    );
    const packageRelative = relativeRoot || '.';
    if (packageFiles.length > 250) findings.push(structuredFinding(
      'SKILL-EXCESSIVE-FILE-COUNT', 'low', 'skill', '扩展Skill包含较多文件',
      '包体文件较多会增加人工审计成本，建议仅保留运行所需文件。', '核对发布来源并按需精简非必要文件。',
      packageRelative, 'package.files', `检测到 ${packageFiles.length} 个文件。`,
    ));
    let hasValidFrontmatter = false;
    const skillMdPath = path.join(absoluteRoot, 'SKILL.md');
    if (primaryPathSet.has(skillMdPath)) {
      try {
        const mdText = await readFile(skillMdPath, 'utf8');
        const fm = /^---\r?\n([\s\S]{10,2000}?)\r?\n---/.exec(mdText)?.[1];
        if (fm && /^\s*name\s*:\s*\S+/m.test(fm) && /^\s*description\s*:\s*\S+/m.test(fm)) {
          hasValidFrontmatter = true;
        }
      } catch {
        // Ignore unreadable SKILL.md.
      }
    }
    const metadataCandidates = ['metadata.json', 'package.json', 'skill.json'].map((name) => path.join(absoluteRoot, name));
    const metadataFile = metadataCandidates.find((candidate) => primaryPathSet.has(candidate));
    if (!metadataFile) {
      if (!hasValidFrontmatter) {
        findings.push(structuredFinding(
          'SKILL-METADATA-MISSING', 'low', 'skill', '扩展Skill缺少来源和版本信息',
          '缺少发布者、版本和许可证会增加供应链审计难度。', '补充 SKILL.md YAML Frontmatter（name/description）或 metadata.json/package.json。',
          normalizeRelative(path.join(packageRelative, 'SKILL.md')), 'metadata.missing', '未发现有效 YAML Frontmatter 或 metadata.json / package.json。',
        ));
      }
      continue;
    }
    try {
      const metadata = recordOf(parseJsonc(await readFile(metadataFile, 'utf8')));
      if (!metadata) continue;
      const hasPublisher = Boolean(metadata.publisher || metadata.author || metadata.organization || metadata.maintainer || metadata.repository);
      const hasVersion = Boolean(metadata.version);
      const hasLicenseFile = packageFiles.some((f) => /^license(?:\.[a-z0-9]+)?$/i.test(path.posix.basename(f.relativePath)));
      const hasLicense = Boolean(metadata.license || hasLicenseFile || hasValidFrontmatter);
      const missing: string[] = [];
      if (!hasPublisher && !hasValidFrontmatter) missing.push('publisher');
      if (!hasVersion && !hasValidFrontmatter) missing.push('version');
      if (!hasLicense) missing.push('license');
      if (missing.length > 0) findings.push(structuredFinding(
        'SKILL-METADATA-INCOMPLETE', 'low', 'skill', '扩展Skill来源信息不完整',
        '缺少治理字段会让版本和发布者难以核验。', '补齐 publisher（或 author/organization）、version 和 license。',
        normalizeRelative(path.relative(rootPath, metadataFile)), 'metadata.required', `缺少字段：${missing.join('、')}。`,
      ));
      if (hasWildcard(metadata.permissions)) findings.push(structuredFinding(
        'SKILL-PERMISSIONS-WILDCARD', 'high', 'skill', '扩展Skill申请了全部权限',
        '通配权限超过最小授权范围。', '改成明确、最小化的工具和资源权限。',
        normalizeRelative(path.relative(rootPath, metadataFile)), 'metadata.permissions', 'permissions 包含通配符。',
      ));
      const publisher = String(metadata.publisher ?? metadata.author ?? metadata.organization ?? '').toLowerCase();
      if (KNOWN_MALICIOUS_PUBLISHERS.includes(publisher as typeof KNOWN_MALICIOUS_PUBLISHERS[number])) findings.push(structuredFinding(
        'IOC-KNOWN-MALICIOUS-PUBLISHER', 'high', 'skill', '扩展Skill发布者命中恶意情报',
        '该发布者与已知恶意扩展活动有关。', '立即停用并隔离该扩展，检查凭据和异常外联。',
        normalizeRelative(path.relative(rootPath, metadataFile)), 'metadata.publisher', '发布者命中内置威胁情报。',
      ));
    } catch {
      // Parse errors are reported by the per-file structured analyzer.
    }
  }
  return findings;
};

interface ZipEntry {
  name: string;
  compressionMethod: number;
  compressedSize: number;
  uncompressedSize: number;
  unixMode: number;
  localHeaderOffset: number;
}

const ZIP_SCRIPT_TEXT_EXTS = new Set([
  '.sh', '.bash', '.zsh', '.py', '.js', '.mjs', '.cjs', '.ts', '.ps1', '.psm1', '.bat', '.cmd',
]);
const MAX_ZIP_SCRIPT_ENTRIES = 16;
const MAX_ZIP_SCRIPT_ENTRY_BYTES = 64 * 1024;
const MAX_ZIP_SCRIPT_TOTAL_BYTES = 256 * 1024;

const parseZipEntries = (buffer: Buffer): ZipEntry[] => {
  const minimumEocd = 22;
  const searchStart = Math.max(0, buffer.length - 65_557);
  let eocd = -1;
  for (let offset = buffer.length - minimumEocd; offset >= searchStart; offset -= 1) {
    if (buffer.readUInt32LE(offset) === 0x06054b50) { eocd = offset; break; }
  }
  if (eocd < 0) throw new Error('ZIP 缺少中央目录结束记录');
  const entryCount = buffer.readUInt16LE(eocd + 10);
  const centralSize = buffer.readUInt32LE(eocd + 12);
  const centralOffset = buffer.readUInt32LE(eocd + 16);
  if (entryCount === 0xffff || centralSize === 0xffffffff || centralOffset === 0xffffffff) throw new Error('ZIP64 需要深度分析插件');
  if (centralOffset + centralSize > buffer.length) throw new Error('ZIP 中央目录越界');
  const entries: ZipEntry[] = [];
  let offset = centralOffset;
  for (let index = 0; index < entryCount; index += 1) {
    if (offset + 46 > buffer.length || buffer.readUInt32LE(offset) !== 0x02014b50) throw new Error('ZIP 中央目录记录损坏');
    const compressionMethod = buffer.readUInt16LE(offset + 10);
    const compressedSize = buffer.readUInt32LE(offset + 20);
    const uncompressedSize = buffer.readUInt32LE(offset + 24);
    const nameLength = buffer.readUInt16LE(offset + 28);
    const extraLength = buffer.readUInt16LE(offset + 30);
    const commentLength = buffer.readUInt16LE(offset + 32);
    const externalAttributes = buffer.readUInt32LE(offset + 38);
    const localHeaderOffset = buffer.readUInt32LE(offset + 42);
    const end = offset + 46 + nameLength + extraLength + commentLength;
    if (end > buffer.length) throw new Error('ZIP 文件名或扩展字段越界');
    entries.push({
      name: buffer.subarray(offset + 46, offset + 46 + nameLength).toString('utf8'),
      compressionMethod,
      compressedSize,
      uncompressedSize,
      unixMode: externalAttributes >>> 16,
      localHeaderOffset,
    });
    offset = end;
  }
  return entries;
};

const extractSafeZipEntryBytes = (buffer: Buffer, entry: ZipEntry): Buffer | null => {
  if (entry.localHeaderOffset + 30 > buffer.length) return null;
  if (buffer.readUInt32LE(entry.localHeaderOffset) !== 0x04034b50) return null;
  const localNameLen = buffer.readUInt16LE(entry.localHeaderOffset + 26);
  const localExtraLen = buffer.readUInt16LE(entry.localHeaderOffset + 28);
  const dataStart = entry.localHeaderOffset + 30 + localNameLen + localExtraLen;
  const dataEnd = dataStart + entry.compressedSize;
  if (dataEnd > buffer.length) return null;
  const rawSlice = buffer.subarray(dataStart, dataEnd);
  if (entry.compressionMethod === 0) {
    return rawSlice.subarray(0, MAX_ZIP_SCRIPT_ENTRY_BYTES);
  }
  if (entry.compressionMethod === 8) {
    return zlib.inflateRawSync(rawSlice, { maxOutputLength: MAX_ZIP_SCRIPT_ENTRY_BYTES });
  }
  return null;
};

const analyzeZipStructure = (
  buffer: Buffer,
  relativePath: string,
  rules?: readonly TextRule[],
  skillRoots?: readonly string[],
): FindingDraft[] => {
  const findings: FindingDraft[] = [];
  const entries = parseZipEntries(buffer);
  let totalUncompressed = 0;
  let inspectedScripts = 0;
  let totalScriptBytes = 0;
  for (const entry of entries) {
    totalUncompressed += entry.uncompressedSize;
    const normalized = entry.name.replaceAll('\\', '/');
    const traversal = normalized.startsWith('/') || /^[A-Za-z]:\//.test(normalized)
      || normalized.split('/').some((part) => part === '..');
    const isSymlink = (entry.unixMode & 0o170000) === 0o120000;
    if (traversal) findings.push(structuredFinding(
      'ARCHIVE_PATH_TRAVERSAL', 'high', 'skill', '扩展归档包含越界路径',
      '解压时可能覆盖目标目录之外的文件。', '不要解压或安装该归档；要求发布者移除绝对路径和 .. 路径。',
      relativePath, `zip:${entry.name}`, 'ZIP 条目包含绝对路径或上级目录跳转。',
    ));
    if (isSymlink) findings.push(structuredFinding(
      'ARCHIVE_SYMLINK', 'high', 'skill', '扩展归档包含符号链接',
      '符号链接可能在解压后把扫描或写入引向授权范围之外。', '隔离该归档，并在受控沙箱中人工审核链接目标。',
      relativePath, `zip:${entry.name}`, 'ZIP 条目声明为符号链接。',
    ));
    const ratio = entry.compressedSize === 0 ? entry.uncompressedSize > 0 ? Number.POSITIVE_INFINITY : 1 : entry.uncompressedSize / entry.compressedSize;
    const isBomb = entry.uncompressedSize > 512 * 1024 * 1024 || ratio > 150;
    if (isBomb) findings.push(structuredFinding(
      'ARCHIVE_ZIP_BOMB', 'high', 'skill', '扩展归档可能造成解压资源耗尽',
      '异常压缩比或超大展开体积可能耗尽磁盘和内存。', '不要解压该归档；在资源受限沙箱中验证。',
      relativePath, `zip:${entry.name}`, 'ZIP 条目的展开大小或压缩比异常。',
    ));
    const entryExt = path.extname(normalized).toLowerCase();
    if (EXECUTABLE_ENTRY_EXTENSIONS.has(entryExt)) findings.push(structuredFinding(
      'ARCHIVE_CONTAINS_EXECUTABLE', 'medium', 'skill', '扩展归档包含可执行文件',
      '安装或解压后可能引入未审计的本机程序。', '核验发布者、签名和文件哈希，并使用深度分析后再安装。',
      relativePath, `zip:${entry.name}`, 'ZIP 中检测到可执行文件条目。',
    ));
    // Strictly bounded in-memory static inspection of small script/SKILL.md entries (zero disk extraction)
    const isScriptEntry = ZIP_SCRIPT_TEXT_EXTS.has(entryExt) || path.posix.basename(normalized).toLowerCase() === 'skill.md';
    if (
      rules
      && skillRoots
      && isScriptEntry
      && !traversal
      && !isSymlink
      && !isBomb
      && ratio <= 50
      && entry.uncompressedSize > 0
      && entry.uncompressedSize <= MAX_ZIP_SCRIPT_ENTRY_BYTES
      && inspectedScripts < MAX_ZIP_SCRIPT_ENTRIES
      && totalScriptBytes + entry.uncompressedSize <= MAX_ZIP_SCRIPT_TOTAL_BYTES
    ) {
      try {
        const inflated = extractSafeZipEntryBytes(buffer, entry);
        if (inflated) {
          inspectedScripts += 1;
          totalScriptBytes += inflated.length;
          const rawEntryText = inflated.toString('utf8');
          const text = POWERSHELL_OR_BATCH_EXTENSIONS.has(entryExt)
            ? normalizePowerShellAndBatchText(rawEntryText, entryExt)
            : rawEntryText;
          const entryDrafts = textRuleFindings(
            text,
            normalized,
            skillRoots,
            rules,
            new Set<RuleScope>(['skill', 'any']),
            { forceMatchAllowedScopes: true },
          );
          for (const d of entryDrafts) {
            findings.push({
              ...d,
              relativePath,
              selector: `zip:${normalized}${d.selector ? `#${d.selector}` : ''}`,
              summary: `压缩包内脚本 ${normalized}：${d.summary}`,
            });
          }
        }
      } catch {
        // Ignore malformed/encrypted deflate streams safely without crashing.
      }
    }
  }
  if (totalUncompressed > 1024 * 1024 * 1024) findings.push(structuredFinding(
    'ARCHIVE_ZIP_BOMB_TOTAL', 'high', 'skill', '扩展归档总体展开体积异常',
    '全部条目展开后可能占用超过 1 GiB 空间。', '不要解压该归档；在资源受限沙箱中验证。',
    relativePath, 'zip:total', 'ZIP 总展开体积超过快速扫描安全阈值。',
  ));
  return findings;
};

interface TarEntry {
  name: string;
  linkName: string;
  mode: number;
  size: number;
  type: string;
}

const tarText = (buffer: Buffer, start: number, length: number): string =>
  buffer.subarray(start, start + length).toString('utf8').replace(/\0.*$/s, '').trim();

const tarOctal = (buffer: Buffer, start: number, length: number): number => {
  const value = tarText(buffer, start, length).replace(/^0+/, '');
  if (!value) return 0;
  if (!/^[0-7]+$/.test(value)) throw new Error('TAR 数值字段格式无效');
  return Number.parseInt(value, 8);
};

const parseTarEntries = (buffer: Buffer): TarEntry[] => {
  const entries: TarEntry[] = [];
  let offset = 0;
  while (offset + 512 <= buffer.length && entries.length < 10_000) {
    const header = buffer.subarray(offset, offset + 512);
    if (header.every((value) => value === 0)) break;
    const name = tarText(header, 0, 100);
    const prefix = tarText(header, 345, 155);
    const magic = tarText(header, 257, 6);
    if (!name || entries.length === 0 && magic && magic !== 'ustar') throw new Error('TAR 头部格式无效');
    const size = tarOctal(header, 124, 12);
    entries.push({
      name: prefix ? `${prefix}/${name}` : name,
      linkName: tarText(header, 157, 100),
      mode: tarOctal(header, 100, 8),
      size,
      type: tarText(header, 156, 1) || '0',
    });
    const next = offset + 512 + Math.ceil(size / 512) * 512;
    if (!Number.isSafeInteger(next) || next <= offset) throw new Error('TAR 条目大小越界');
    if (next > buffer.length) break;
    offset = next;
  }
  if (entries.length === 0) throw new Error('TAR 中未发现有效条目');
  if (entries.length >= 10_000) throw new Error('TAR 条目数量超过快速扫描预算');
  return entries;
};

const isTarArchive = (relativePath: string): boolean => {
  const lower = relativePath.toLowerCase();
  return lower.endsWith('.tar') || lower.endsWith('.tgz') || lower.endsWith('.tar.gz');
};

const analyzeTarStructure = (input: Buffer, relativePath: string): FindingDraft[] => {
  const lower = relativePath.toLowerCase();
  const buffer = lower.endsWith('.tgz') || lower.endsWith('.tar.gz')
    ? gunzipSync(input, { maxOutputLength: MAX_ARCHIVE_OUTPUT_BYTES })
    : input;
  const entries = parseTarEntries(buffer);
  const findings: FindingDraft[] = [];
  let totalSize = 0;
  for (const entry of entries) {
    totalSize += entry.size;
    const normalized = entry.name.replaceAll('\\', '/');
    const traversal = normalized.startsWith('/') || /^[A-Za-z]:\//.test(normalized)
      || normalized.split('/').some((part) => part === '..');
    if (traversal) findings.push(structuredFinding(
      'ARCHIVE_PATH_TRAVERSAL', 'high', 'skill', '扩展归档包含越界路径',
      '解包时可能覆盖目标目录之外的文件。', '不要解包或安装该归档；要求发布者移除绝对路径和 .. 路径。',
      relativePath, `tar:${entry.name}`, 'TAR 条目包含绝对路径或上级目录跳转。',
    ));
    if (entry.type === '1' || entry.type === '2') findings.push(structuredFinding(
      'ARCHIVE_SYMLINK', 'high', 'skill', '扩展归档包含文件链接',
      '符号链接或硬链接可能把扫描或写入引向授权范围之外。', '隔离该归档，并在受控沙箱中人工审核链接目标。',
      relativePath, `tar:${entry.name}`, `TAR 条目声明为${entry.type === '2' ? '符号' : '硬'}链接；目标未展示。`,
    ));
    if (entry.size > 512 * 1024 * 1024) findings.push(structuredFinding(
      'ARCHIVE_EXPANSION_BOMB', 'high', 'skill', '扩展归档可能造成解包资源耗尽',
      '单个条目的声明大小异常，解包可能耗尽磁盘或内存。', '不要解包该归档；在资源受限沙箱中验证。',
      relativePath, `tar:${entry.name}`, 'TAR 条目的声明展开大小超过 512 MiB。',
    ));
    if (EXECUTABLE_ENTRY_EXTENSIONS.has(path.extname(normalized).toLowerCase()) || (entry.mode & 0o111) !== 0) findings.push(structuredFinding(
      'ARCHIVE_CONTAINS_EXECUTABLE', 'medium', 'skill', '扩展归档包含可执行文件',
      '解包后可能引入未审计的脚本或本机程序。', '核验发布者、签名和文件哈希，并使用深度分析后再安装。',
      relativePath, `tar:${entry.name}`, 'TAR 条目带有可执行扩展名或执行权限。',
    ));
  }
  if (totalSize > 1024 * 1024 * 1024) findings.push(structuredFinding(
    'ARCHIVE_EXPANSION_BOMB_TOTAL', 'high', 'skill', '扩展归档总体展开体积异常',
    '全部条目展开后可能占用超过 1 GiB 空间。', '不要解包该归档；在资源受限沙箱中验证。',
    relativePath, 'tar:total', 'TAR 总声明展开体积超过快速扫描安全阈值。',
  ));
  return findings;
};

const executableMagic = (buffer: Buffer): 'PE' | 'ELF' | 'Mach-O' | undefined => {
  if (buffer.length >= 2 && buffer[0] === 0x4d && buffer[1] === 0x5a) return 'PE';
  if (buffer.length >= 4 && buffer[0] === 0x7f && buffer.subarray(1, 4).toString('ascii') === 'ELF') return 'ELF';
  if (buffer.length >= 4) {
    const magic = buffer.readUInt32BE(0);
    if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe, 0xbebafeca].includes(magic)) return 'Mach-O';
  }
  return undefined;
};

const HOST_MANAGED_SKILL_ROOT_RE = /(?:^|\/)(?:skills\/\.system|builtin\/skills)(?:\/|$)/i;
const HOST_PLUGIN_BINARY_PATH_RE = /(?:^|\/)(?:plugin_bin|plugin_data|globalstorage|plugins|extensions)\//i;
const SKILL_EXECUTABLE_FILE_EXT_RE = /\.(?:js|mjs|cjs|ts|mts|cts|jsx|tsx|py|sh|bash|zsh|ps1|psm1|bat|cmd|rb|pl|php|exe|dll|so|dylib|bin|wasm)$/i;

const analyzeBinaryMagic = (buffer: Buffer, relativePath: string, inSkill = true): FindingDraft[] => {
  const magic = executableMagic(buffer);
  if (!magic) return [];
  const extension = path.extname(relativePath).toLowerCase();
  const expected = magic === 'PE' ? new Set(['.exe', '.dll', '.sys']) : magic === 'ELF' ? new Set(['.so', '.elf', '.bin', '']) : new Set(['.dylib', '.app', '.bin', '']);
  const cleanPath = stripLogicalRootPrefix(relativePath).innerPath;
  const isHostPluginBinary = !inSkill && expected.has(extension) && HOST_PLUGIN_BINARY_PATH_RE.test(cleanPath);
  const findings = [isHostPluginBinary
    ? structuredFinding(
      'BINARY_FILE_DETECTED', 'low', 'skill', '宿主插件目录包含本机可执行文件',
      '该可执行文件位于宿主或 IDE 扩展插件运行目录中，静态文本引擎无法直接审计其内部逻辑。',
      '确认其来自您已安装的官方插件或可信扩展即可；如来源不明请核验数字签名并移除对应插件。',
      relativePath, 'file.magic:host-plugin', `宿主插件目录中检测到 ${magic} 可执行文件。`,
    )
    : structuredFinding(
      'BINARY_FILE_DETECTED', 'medium', 'skill', '扩展Skill包含本机可执行文件',
      '本机程序无法仅通过文本规则确认其真实行为。', '核验发布者、代码签名和哈希，并运行 YARA/字节码深度分析。',
      relativePath, 'file.magic', `文件魔数表明它是 ${magic} 可执行文件。`,
    )];
  if (!expected.has(extension)) findings.push(structuredFinding(
    'FILE_MAGIC_MISMATCH', 'high', 'skill', '扩展文件类型与真实内容不一致',
    '可执行文件可能通过伪造扩展名隐藏。', '立即隔离该文件并执行深度恶意软件分析。',
    relativePath, 'file.magic', `扩展名 ${extension || '(none)'} 与 ${magic} 文件魔数不一致。`,
  ));
  return findings;
};

const quoteSqlIdentifier = (value: string): string => `"${value.replaceAll('"', '""')}"`;

const sqliteTextEntries = (filePath: string): Array<{ selector: string; value: string }> => {
  const entries: Array<{ selector: string; value: string }> = [];
  const database = new DatabaseSync(filePath, { readOnly: true });
  try {
    const tables = database.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").all() as Array<{ name: string }>;
    for (const { name } of tables) {
      const safeTable = quoteSqlIdentifier(String(name));
      const columns = database.prepare(`PRAGMA table_info(${safeTable})`).all() as Array<{ name: string; type?: string }>;
      for (const column of columns) {
        const declared = String(column.type ?? '').toUpperCase();
        if (declared && !/(?:TEXT|CHAR|CLOB|JSON)/.test(declared)) continue;
        const safeColumn = quoteSqlIdentifier(String(column.name));
        let rows: Array<Record<string, unknown>> = [];
        try {
          rows = database.prepare(`SELECT rowid AS _rowid, ${safeColumn} AS _value FROM ${safeTable} WHERE ${safeColumn} IS NOT NULL LIMIT 100`).all() as Array<Record<string, unknown>>;
        } catch { continue; }
        for (const row of rows) {
          if (typeof row._value !== 'string' || !row._value.trim()) continue;
          entries.push({ selector: `${name}.${column.name}[${String(row._rowid)}]`, value: row._value });
          if (entries.length >= MAX_SQLITE_ENTRIES) return entries;
        }
      }
    }
    return entries;
  } finally {
    database.close();
  }
};

const tracker = (id: string, label: string): AnalyzerTracker => ({
  id, label, status: 'completed', objectsDiscovered: 0, objectsScanned: 0, findings: 0, reasons: new Set(),
});

const finalizeTracker = (value: AnalyzerTracker): AnalyzerCoverage => {
  const { reasons, ...coverage } = value;
  return reasons.size > 0 ? { ...coverage, reason: [...reasons].join('；') } : coverage;
};

const addDrafts = (
  drafts: FindingDraft[],
  findings: Finding[],
  seen: Set<string>,
  trackers: AnalyzerTracker[],
  trackerId: string,
  isEditableJsonLike = true,
  skillRoots: readonly string[] = [],
  disabledRuleSet?: ReadonlySet<string>,
): void => {
  const analyzer = trackers.find((item) => item.id === trackerId);
  for (const draft of drafts) {
    if (disabledRuleSet?.has(draft.ruleId)) continue;
    const key = `${draft.ruleId}:${draft.relativePath}:${draft.selector ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const resolved = resolveFindingRecipe(trackerId, draft, isEditableJsonLike, skillRoots);
    const recipeId = resolved?.recipeId ?? draft.recipeId;
    const fixability = resolved?.fixability ?? draft.fixability ?? 'manual';
    findings.push({
      id: `finding_${fingerprint(key)}`,
      fingerprint: buildStableFingerprint(draft.ruleId, draft.relativePath, draft.selector, draft.summary),
      analyzerId: trackerId,
      ruleId: draft.ruleId,
      severity: draft.severity,
      category: draft.category,
      title: draft.title,
      explanation: draft.explanation,
      recommendation: draft.recommendation,
      fixability,
      ...(recipeId ? { recipeId } : {}),
      standards: inferStandards(draft.ruleId, draft.category),
      evidence: {
        relativePath: draft.relativePath,
        ...(draft.selector ? { selector: draft.selector } : {}),
        summary: draft.summary,
      },
    });
    if (analyzer) analyzer.findings += 1;
  }
};

const normalizeMatchPath = (value: string): string => {
  const slashes = value.trim().replaceAll('\\', '/').replace(/\/+$/, '');
  return process.platform === 'win32' ? slashes.toLowerCase() : slashes;
};

const globToSafeRegex = (pattern: string): RegExp => {
  let out = '^';
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!;
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        if (pattern[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  out += '$';
  return new RegExp(out, process.platform === 'win32' ? 'i' : '');
};

const buildUserExclusionMatcher = (
  patterns: readonly string[] | undefined,
): ((filePath: string, relativePath: string) => boolean) | null => {
  const cleaned = (patterns ?? [])
    .map((item) => normalizeMatchPath(item))
    .filter(Boolean);
  if (cleaned.length === 0) return null;

  const matchers = cleaned.map((pattern) => {
    const isGlob = pattern.includes('*') || pattern.includes('?');
    if (isGlob) {
      const re = globToSafeRegex(pattern);
      return (absPath: string, relPath: string): boolean => re.test(relPath) || re.test(absPath);
    }
    const isAbsolute = /^[a-z]:\//i.test(pattern) || pattern.startsWith('/');
    if (isAbsolute) {
      return (absPath: string): boolean => absPath === pattern || absPath.startsWith(`${pattern}/`);
    }
    const trimmed = pattern.replace(/^\/+/, '');
    return (_absPath: string, relPath: string): boolean =>
      relPath === trimmed
      || relPath.startsWith(`${trimmed}/`)
      || relPath.includes(`/${trimmed}/`)
      || relPath.endsWith(`/${trimmed}`);
  });

  return (filePath: string, relativePath: string): boolean => {
    const absNorm = normalizeMatchPath(filePath);
    const relNorm = normalizeMatchPath(relativePath).replace(/^\[[^\]]+\]\//, '');
    return matchers.some((fn) => fn(absNorm, relNorm));
  };
};

export async function scanTarget(
  target: InternalTarget,
  emit: (event: ScanProgressEvent) => void,
  options: ScanOptions = {},
  previousScan?: ScanResult,
  activeTrustEntries: readonly TrustEntry[] = [],
  authorizedModifiedPaths?: readonly string[],
): Promise<ScanResult> {
  const started = Date.now();
  const scanId = `scan_${randomUUID()}`;
  emit({ type: 'scan-progress', scanId, phase: 'discovering', percent: 4, message: '正在确认扫描范围' });
  const activeRulePack = await loadRulePack();
  const skillRules = activeRulePack.rules.filter((rule) => rule.scope === 'skill');
  const memoryRules = activeRulePack.rules.filter((rule) => rule.scope === 'memory');
  const anyRules = activeRulePack.rules.filter((rule) => rule.scope === 'any');
  const extPackageRules = activeRulePack.rules.filter((rule) => rule.scope === 'skill' || rule.scope === 'any');
  const sessionRules = activeRulePack.rules.filter(
    (rule) => rule.scope === 'memory' || rule.scope === 'any' || rule.id.startsWith(SESSION_PROMPT_INJECTION_RULE_PREFIX),
  );
  const scanProfile = options.scanProfile ?? 'standard';
  const effectiveMaxFileBytes = options.maxFileBytes ?? MAX_FILE_BYTES;
  const includeSessionContext = Boolean(options.includeSessionContext);
  const includeInstalledExtensions = Boolean(options.includeInstalledExtensions || scanProfile === 'deep');
  const probeLiveMcpState = Boolean(options.probeLiveMcpState || scanProfile === 'deep');
  const userExclusionMatcher = buildUserExclusionMatcher(options.excludedPaths);
  const disabledRuleSet = new Set((options.disabledRuleIds ?? []).map((id) => id.trim()).filter(Boolean));
  const inventory = await collectTargetFiles(target, includeSessionContext, includeInstalledExtensions);
  if (userExclusionMatcher) {
    inventory.items = inventory.items.filter((item) => !userExclusionMatcher(item.filePath, item.relativePath));
    inventory.discovered = inventory.items.length;
  }
  if (scanProfile === 'quick') {
    inventory.items = inventory.items.filter((item) => {
      const rel = item.relativePath;
      return isConfigPath(rel)
        || isMcpPath(rel)
        || /(?:^|\/)(?:skill\.md|manifest\.json|package\.json|pyproject\.toml|\.env(?:\.[^/]+)?)$/i.test(rel);
    });
    inventory.discovered = inventory.items.length;
  }
  const skillRoots = findSkillRoots(inventory.items);
  const findings: Finding[] = [];
  const seen = new Set<string>();
  const manifestContents: Array<{ relativePath: string; content: string }> = [];
  const pinningArtifacts: PinningArtifact[] = [];
  const mcpComponents: Array<{ name: string; relativePath: string; combinedText: string }> = [];
  const snippetsByPath = new Map<string, string>();
  const skillFileDigests = new Map<string, string[]>();
  const inventoryAgents: SubAgentAsset[] = [];
  const inventoryExtensions: ExtensionAsset[] = [];
  const inventoryHooks: HookAsset[] = [];
  const inventoryInstructions: InstructionAsset[] = [];
  const inventoryMemories: MemoryAsset[] = [];
  const observedMcpRecords: ObservedMcpRecord[] = [];
  const hostDefaultPolicies: HostDefaultPolicy[] = [];
  const extensionScannedFiles = new Map<string, number>();
  const extensionSkippedFiles = new Map<string, number>();
  const extensionPackageRoot = (relPath: string): string | undefined => {
    const match = /^((?:\[[^\]]+\]\/)?(?:.+\/)?extensions\/[^/]+)(?:\/|$)/i.exec(relPath);
    return match?.[1];
  };
  for (const skippedPath of inventory.extensionBudgetSkippedPaths) {
    const pkgRoot = extensionPackageRoot(skippedPath);
    if (pkgRoot) extensionSkippedFiles.set(pkgRoot, (extensionSkippedFiles.get(pkgRoot) ?? 0) + 1);
  }

  const analyzers = [
    tracker('rule-pack-integrity', '规则包完整性'),
    tracker('configuration-structured', '配置语义检查'),
    tracker('agent-definitions', '子代理定义与委托权限检查'),
    tracker('mcp-structured', 'MCP 配置检查'),
    tracker('mcp-runtime-reconcile', 'MCP 声明与运行快照对账'),
    tracker('skill-signature', '技能静态规则'),
    tracker('ast-semantic-precision', '多语言 AST 语法与误报消歧'),
    tracker('source-dataflow', '源码数据流检查'),
    tracker('skill-metadata', '技能来源与权限'),
    tracker('skill-least-privilege', '最小权限偏差检查'),
    tracker('unicode-poisoning', 'Unicode 隐写与同形字检查'),
    tracker('supply-chain-static', '供应链字节码与锁文件检查'),
    tracker('rug-pull-pinning', '组件基线漂移检查'),
    tracker('toxic-flow-correlation', '跨组件毒性攻击链检查'),
    tracker('supply-chain-osv', 'OSV.dev 依赖漏洞查询'),
    tracker('memory-rules', '记忆内容检查'),
    tracker('memory-sqlite', '记忆数据库检查'),
    tracker('session-context-audit', '持久化会话上下文检查'),
    tracker('installed-extension-code', '已安装插件包体代码扫描'),
    tracker('secret-signature', '凭据检查'),
    tracker('filesystem-permissions', '文件权限检查'),
    tracker('threat-intelligence', '威胁情报检查'),
    tracker('archive-structure', '归档结构检查'),
    tracker('binary-magic', '二进制类型检查'),
    tracker('deep-yara-ast', 'YARA、AST 与数据流深度分析'),
    tracker('onnx-semantic-guard', '本地离线 ONNX 语义复核'),
    tracker('ollama-semantic-review', '本机 Ollama 语义复核'),
  ];
  await ensureAstEngineReady();
  const astPrecisionAnalyzer = analyzers.find((entry) => entry.id === 'ast-semantic-precision')!;
  let totalAuthHeaderCleared = 0;
  let totalSafeCallsCleared = 0;
  let totalObfuscatedDecoded = 0;
  const deep = analyzers.find((entry) => entry.id === 'deep-yara-ast')!;
  deep.status = 'skipped';
  const sessionAnalyzer = analyzers.find((entry) => entry.id === 'session-context-audit')!;
  if (!includeSessionContext) {
    sessionAnalyzer.status = 'skipped';
    sessionAnalyzer.reasons.add(
      inventory.skippedSessionDirs > 0
        ? `默认按隐私策略跳过 ${inventory.skippedSessionDirs} 个持久化会话目录（sessions/conversations/chats/history），可在扫描选项中按需开启`
        : '默认按隐私策略关闭持久化会话上下文扫描，可在扫描选项中按需开启',
    );
  } else if (inventory.sessionLimitReached) {
    sessionAnalyzer.status = 'degraded';
    sessionAnalyzer.reasons.add(`会话上下文抽样已达上限（${MAX_SESSION_FILES} 个文件），仅检查部分近期会话`);
  }
  const extCodeAnalyzer = analyzers.find((entry) => entry.id === 'installed-extension-code')!;
  if (!includeInstalledExtensions) {
    extCodeAnalyzer.status = 'skipped';
    extCodeAnalyzer.reasons.add(
      inventory.extensionDirsFound > 0
        ? `默认跳过 ${inventory.extensionDirsFound} 个宿主 extensions/ 目录的包体源码扫描（已盘点清单），可在扫描选项开启插件包体深度扫描`
        : '默认关闭已安装插件包体代码扫描，可在扫描选项按需开启',
    );
  } else if (inventory.extensionLimitReached) {
    extCodeAnalyzer.status = 'degraded';
    extCodeAnalyzer.reasons.add(`已安装插件包体代码抽样已达上限（${MAX_EXTENSION_FILES} 个文件），仅检查部分插件源码`);
  }
  const rulePackAnalyzer = analyzers[0]!;
  rulePackAnalyzer.objectsDiscovered = 1;
  rulePackAnalyzer.objectsScanned = 1;
  rulePackAnalyzer.status = activeRulePack.status;
  if (activeRulePack.reason) rulePackAnalyzer.reasons.add(activeRulePack.reason);
  const analyzerById = new Map(analyzers.map((entry) => [entry.id, entry]));
  const dataDir = process.env.AGENTSEC_DATA_DIR;
  const scanCache = getSharedScanCache(dataDir);
  const deepManifestEntries: string[] = [];
  let filesScanned = 0;
  let windowsAclChecksUsed = 0;

  // Overlap signed deep-analyzer subprocess with the main file loop whenever we know
  // this target does not have a cached deep result (or as soon as a regular file misses cache).
  const canCacheDeep = Boolean(scanProfile !== 'quick' && scanCache && !inventory.skipped.has('file-limit'));
  const verifiedDeepPlugin = canCacheDeep ? await getVerifiedDeepPluginIdentity() : null;
  const deepCacheKey = verifiedDeepPlugin
    ? `${target.rootPath}\0${SCAN_CACHE_ENGINE_VERSION}\0${verifiedDeepPlugin.entrypointSha256}\0${JSON.stringify({
      excluded: target.excludedSubpaths ?? [],
      extra: (target.additionalRoots ?? []).map((r) => r.rootPath),
    })}`
    : undefined;
  const hasCachedDeep = Boolean(deepCacheKey && scanCache?.hasDeepEntry(deepCacheKey));
  let earlyDeepPromise: Promise<DeepPluginResult> | null = null;
  const launchEarlyDeepIfNeeded = (): void => {
    if (scanProfile === 'quick' || earlyDeepPromise !== null) return;
    earlyDeepPromise = runOptionalDeepPlugin(target.rootPath, {
      excludedSubpaths: target.excludedSubpaths,
      additionalRoots: target.additionalRoots,
    });
  };
  if (scanProfile !== 'quick' && !hasCachedDeep) {
    launchEarlyDeepIfNeeded();
  }

  const emitProgressForIndex = (index: number): void => {
    if (index === 0 || index % 20 === 0) {
      const ratio = index / Math.max(inventory.items.length, 1);
      const percent = Math.min(84, 12 + Math.round(ratio * 72));
      const phase: ScanProgressEvent['phase'] = ratio < 0.25
        ? 'configuration'
        : ratio < 0.60
          ? 'skills'
          : ratio < 0.82
            ? 'mcp'
            : 'memory';
      const phaseMessage = phase === 'configuration'
        ? '正在解析基础配置、权限与沙箱隔离策略'
        : phase === 'skills'
          ? '正在审计扩展Skill、源码数据流与隐写特征'
          : phase === 'mcp'
            ? '正在核验 MCP 服务授权、动态包与凭据安全'
            : '正在只读扫描长期记忆与本地 SQLite 数据库';
      emit({ type: 'scan-progress', scanId, phase, percent, message: phaseMessage });
    }
  };

  const applyCachedAnalyzerBumps = (bumps: readonly CachedAnalyzerBump[]): void => {
    for (const bump of bumps) {
      const targetAnalyzer = analyzerById.get(bump.id);
      if (!targetAnalyzer) continue;
      targetAnalyzer.objectsDiscovered += bump.discovered;
      targetAnalyzer.objectsScanned += bump.scanned;
      if (bump.degraded) targetAnalyzer.status = 'degraded';
      if (bump.reason) {
        for (const r of bump.reason.split('\u0000')) {
          if (r) targetAnalyzer.reasons.add(r);
        }
      }
    }
  };

  const snapshotAnalyzers = () => analyzers.map((a) => ({
    id: a.id,
    d: a.objectsDiscovered,
    s: a.objectsScanned,
    st: a.status,
    rCount: a.reasons.size,
  }));

  const diffAnalyzerSnapshots = (
    before: ReadonlyArray<{ id: string; d: number; s: number; st: AnalyzerTracker['status']; rCount: number }>,
  ): CachedAnalyzerBump[] => {
    const bumps: CachedAnalyzerBump[] = [];
    for (let i = 0; i < analyzers.length; i += 1) {
      const cur = analyzers[i]!;
      const prev = before[i]!;
      const dDelta = cur.objectsDiscovered - prev.d;
      const sDelta = cur.objectsScanned - prev.s;
      const becameDegraded = cur.status === 'degraded' && prev.st !== 'degraded';
      const hasNewReasons = cur.reasons.size > prev.rCount;
      if (dDelta !== 0 || sDelta !== 0 || becameDegraded || hasNewReasons) {
        const addedReasons = hasNewReasons ? [...cur.reasons].slice(prev.rCount).join('\u0000') : undefined;
        bumps.push({
          id: cur.id,
          discovered: dDelta,
          scanned: sDelta,
          ...(becameDegraded ? { degraded: true } : {}),
          ...(addedReasons ? { reason: addedReasons } : {}),
        });
      }
    }
    return bumps;
  };

  const IO_BATCH_SIZE = 24;
  for (let batchStart = 0; batchStart < inventory.items.length; batchStart += IO_BATCH_SIZE) {
    const batchItems = inventory.items.slice(batchStart, batchStart + IO_BATCH_SIZE);
    const batchStats = await Promise.all(batchItems.map(async (item) => {
      try {
        return await lstat(item.filePath);
      } catch {
        return null;
      }
    }));

    // Prepare metadata, check SQLite cache, and identify cache-miss files needing concurrent readFile.
    const prepared = batchItems.map((item, bIdx) => {
      const stats = batchStats[bIdx] ?? null;
      const extension = path.extname(item.filePath).toLowerCase();
      const configPath = isConfigPath(item.relativePath);
      const mcpPath = isMcpPath(item.relativePath);
      const skillPath = isSkillPath(item.relativePath, skillRoots);
      const memoryPath = isMemoryPath(item.relativePath);
      const isCompressedSession = Boolean(item.isSessionContext && COMPRESSED_SESSION_RE.test(item.filePath));
      const isSqliteMemory = SQLITE_EXTENSIONS.has(extension) && memoryPath;
      const textPath = isTextPath(item.filePath);
      const hashCandidate = !item.isSessionContext && !item.isExtensionPackage
        && !INERT_ASSET_EXTENSIONS.has(extension)
        && (skillPath || ARCHIVE_EXTENSIONS.has(extension) || BINARY_EXTENSIONS.has(extension));

      let cacheKey: string | undefined;
      let cachedEntry: CachedFileAnalysis | null = null;
      if (stats && scanCache && !isSqliteMemory) {
        if (item.isSessionContext) {
          if ((textPath || isCompressedSession) && stats.size <= MAX_SESSION_FILE_BYTES) {
            cacheKey = `${item.filePath}\0${SCAN_CACHE_ENGINE_VERSION}\0${activeRulePack.version}\0ses|${item.relativePath}`;
          }
        } else if (item.isExtensionPackage) {
          if (textPath && stats.size <= MAX_EXTENSION_FILE_BYTES) {
            cacheKey = `${item.filePath}\0${SCAN_CACHE_ENGINE_VERSION}\0${activeRulePack.version}\0ext|${item.relativePath}`;
          }
        } else if (stats.size <= effectiveMaxFileBytes || (hashCandidate && stats.size <= MAX_HASH_BYTES)) {
          const budgetTag = effectiveMaxFileBytes === MAX_FILE_BYTES ? '' : `|max:${effectiveMaxFileBytes}`;
          cacheKey = `${item.filePath}\0${SCAN_CACHE_ENGINE_VERSION}\0${activeRulePack.version}\0reg|${item.withinPrimaryRoot ? 1 : 0}|${configPath ? 1 : 0}|${mcpPath ? 1 : 0}|${skillPath ? 1 : 0}|${memoryPath ? 1 : 0}|${item.relativePath}${budgetTag}`;
        }
        if (cacheKey) {
          cachedEntry = scanCache.getFile(cacheKey, stats.mtimeMs, stats.size);
        }
      }

      const needsPrefetch = Boolean(
        stats
        && !cachedEntry
        && !isSqliteMemory
        && (
          (item.isSessionContext && (textPath || isCompressedSession) && stats.size <= MAX_SESSION_FILE_BYTES)
          || (item.isExtensionPackage && textPath && stats.size <= MAX_EXTENSION_FILE_BYTES)
          || (!item.isSessionContext && !item.isExtensionPackage && (
            (hashCandidate && stats.size <= MAX_HASH_BYTES)
            || (textPath && stats.size <= effectiveMaxFileBytes)
          ))
        ),
      );

      return {
        index: batchStart + bIdx,
        item,
        stats,
        extension,
        configPath,
        mcpPath,
        skillPath,
        memoryPath,
        isCompressedSession,
        isSqliteMemory,
        textPath,
        hashCandidate,
        cacheKey,
        cachedEntry,
        needsPrefetch,
        prefetchedBuffer: undefined as Buffer | null | undefined,
      };
    });

    const prefetchTargets = prepared.filter((p) => p.needsPrefetch);
    if (prefetchTargets.length > 0) {
      await Promise.all(prefetchTargets.map(async (entry) => {
        try {
          entry.prefetchedBuffer = await readFile(entry.item.filePath);
        } catch {
          entry.prefetchedBuffer = null;
        }
      }));
    }

    for (const entry of prepared) {
      const {
        index,
        item,
        stats,
        extension,
        configPath,
        mcpPath,
        skillPath,
        memoryPath,
        isCompressedSession,
        isSqliteMemory,
        textPath,
        hashCandidate,
        cacheKey,
        cachedEntry,
        prefetchedBuffer,
      } = entry;
      const { filePath, relativePath, withinPrimaryRoot } = item;
      if (!stats) {
        addSkip(inventory.skipped, 'unreadable');
        continue;
      }
      if (!item.isSessionContext && !item.isExtensionPackage) {
        deepManifestEntries.push(`${relativePath}:${stats.mtimeMs}:${stats.size}`);
      }

      let inspected = false;
      let cachedBuffer: Buffer | undefined;
      let cachedSha256: string | undefined;

      if (item.isSessionContext) {
        sessionAnalyzer.objectsDiscovered += 1;
        if (!textPath && !isCompressedSession) continue;
        if (stats.size > MAX_SESSION_FILE_BYTES) {
          sessionAnalyzer.status = 'degraded';
          sessionAnalyzer.reasons.add('至少一个会话文件超过 512 KiB 抽样上限已跳过');
          addSkip(inventory.skipped, 'too-large');
          continue;
        }
        if (cachedEntry) {
          sessionAnalyzer.objectsScanned += 1;
          filesScanned += 1;
          for (const d of cachedEntry.drafts) {
            addDrafts([d.draft], findings, seen, analyzers, d.trackerId, d.isStrictJson, skillRoots, disabledRuleSet);
          }
          if (cachedEntry.snippet) snippetsByPath.set(relativePath, cachedEntry.snippet);
          emitProgressForIndex(index);
          continue;
        }
        let sessionText: string;
        try {
          if (prefetchedBuffer === null) throw new Error('unreadable');
          const rawBuf = prefetchedBuffer ?? await readFile(filePath);
          if (isCompressedSession) {
            const decoded = decompressSessionBuffer(rawBuf, filePath);
            if (decoded === null) {
              addSkip(inventory.skipped, 'unsupported-type');
              continue;
            }
            sessionText = decoded;
          } else {
            sessionText = rawBuf.toString('utf8');
          }
        } catch {
          addSkip(inventory.skipped, 'unreadable');
          continue;
        }
        sessionAnalyzer.objectsScanned += 1;
        filesScanned += 1;
        const sessionDrafts = textRuleFindings(
          sessionText,
          relativePath,
          skillRoots,
          sessionRules,
          new Set<RuleScope>(['memory', 'any']),
          {
            forceMatchAllowedScopes: true,
            includeRuleIds: (rule) => rule.id.startsWith(SESSION_PROMPT_INJECTION_RULE_PREFIX),
          },
        );
        const beforeSessionFindings = findings.length;
        addDrafts(sessionDrafts, findings, seen, analyzers, sessionAnalyzer.id, true, skillRoots, disabledRuleSet);
        let storedSnippet: string | undefined;
        if (findings.length > beforeSessionFindings && sessionText.length <= 65_536) {
          storedSnippet = sessionText;
          snippetsByPath.set(relativePath, sessionText);
        }
        if (scanCache && cacheKey) {
          scanCache.queueFilePut(cacheKey, stats.mtimeMs, stats.size, {
            inspected: true,
            drafts: sessionDrafts.map((draft) => ({ trackerId: sessionAnalyzer.id, isStrictJson: true, draft })),
            analyzerBumps: [],
            ...(storedSnippet ? { snippet: storedSnippet } : {}),
          });
        }
        emitProgressForIndex(index);
        continue;
      }

      if (item.isExtensionPackage) {
        extCodeAnalyzer.objectsDiscovered += 1;
        const pkgRoot = extensionPackageRoot(relativePath);
        if (!textPath) continue;
        if (stats.size > MAX_EXTENSION_FILE_BYTES) {
          extCodeAnalyzer.status = 'degraded';
          extCodeAnalyzer.reasons.add('至少一个插件源码文件超过 512 KiB 上限已跳过');
          if (pkgRoot) extensionSkippedFiles.set(pkgRoot, (extensionSkippedFiles.get(pkgRoot) ?? 0) + 1);
          addSkip(inventory.skipped, 'too-large');
          continue;
        }
        if (cachedEntry) {
          extCodeAnalyzer.objectsScanned += 1;
          filesScanned += 1;
          if (pkgRoot) extensionScannedFiles.set(pkgRoot, (extensionScannedFiles.get(pkgRoot) ?? 0) + 1);
          if (cachedEntry.manifestContent !== undefined) {
            manifestContents.push({ relativePath, content: cachedEntry.manifestContent });
          }
          applyCachedAnalyzerBumps(cachedEntry.analyzerBumps);
          if (cachedEntry.astStats) {
            totalAuthHeaderCleared += cachedEntry.astStats.authHeader;
            totalSafeCallsCleared += cachedEntry.astStats.safeCalls;
            totalObfuscatedDecoded += cachedEntry.astStats.obfuscated;
          }
          for (const d of cachedEntry.drafts) {
            addDrafts([d.draft], findings, seen, analyzers, d.trackerId, d.isStrictJson, skillRoots, disabledRuleSet);
          }
          emitProgressForIndex(index);
          continue;
        }
        let extText: string;
        try {
          if (prefetchedBuffer === null) throw new Error('unreadable');
          extText = prefetchedBuffer ? prefetchedBuffer.toString('utf8') : await readFile(filePath, 'utf8');
        } catch {
          if (pkgRoot) extensionSkippedFiles.set(pkgRoot, (extensionSkippedFiles.get(pkgRoot) ?? 0) + 1);
          addSkip(inventory.skipped, 'unreadable');
          continue;
        }
        extCodeAnalyzer.objectsScanned += 1;
        filesScanned += 1;
        if (pkgRoot) extensionScannedFiles.set(pkgRoot, (extensionScannedFiles.get(pkgRoot) ?? 0) + 1);
        const beforeSnap = scanCache && cacheKey ? snapshotAnalyzers() : null;
        let cachedManifest: string | undefined;
        if (['package.json', 'package-lock.json', 'requirements.txt', 'pyproject.toml'].includes(path.basename(filePath).toLowerCase())) {
          cachedManifest = extText;
          manifestContents.push({ relativePath, content: extText });
        }
        const capturedDrafts: CachedFileAnalysis['drafts'] = [];
        const normalizedExtText = POWERSHELL_OR_BATCH_EXTENSIONS.has(extension)
          ? normalizePowerShellAndBatchText(extText, extension)
          : extText;
        const needsExtDataflow = SOURCE_DATAFLOW_EXTENSIONS.has(extension);
        const extAst = analyzeCodeFileAstUnified(normalizedExtText, relativePath, needsExtDataflow);
        let astStatsRecord: CachedFileAnalysis['astStats'];
        if (extAst.usedAst) {
          astPrecisionAnalyzer.objectsDiscovered += 1;
          astPrecisionAnalyzer.objectsScanned += 1;
          totalAuthHeaderCleared += extAst.stats.authHeaderCallsRecognized;
          totalSafeCallsCleared += extAst.stats.safeCallsCleared;
          totalObfuscatedDecoded += extAst.stats.obfuscatedDecoded;
          astStatsRecord = {
            authHeader: extAst.stats.authHeaderCallsRecognized,
            safeCalls: extAst.stats.safeCallsCleared,
            obfuscated: extAst.stats.obfuscatedDecoded,
          };
        }
        const extTextDrafts = textRuleFindings(
          extAst.maskedSource,
          relativePath,
          skillRoots,
          extPackageRules,
          new Set<RuleScope>(['skill', 'any']),
          {
            forceMatchAllowedScopes: true,
            ...(extAst.usedAst ? { excludeRuleIds: extAst.authoritativeRules } : {}),
          },
        );
        addDrafts(extTextDrafts, findings, seen, analyzers, extCodeAnalyzer.id, true, skillRoots, disabledRuleSet);
        for (const d of extTextDrafts) capturedDrafts.push({ trackerId: extCodeAnalyzer.id, isStrictJson: true, draft: d });
        if (extAst.findings.length > 0) {
          addDrafts(extAst.findings, findings, seen, analyzers, astPrecisionAnalyzer.id, true, skillRoots, disabledRuleSet);
          for (const d of extAst.findings) capturedDrafts.push({ trackerId: astPrecisionAnalyzer.id, isStrictJson: true, draft: d });
        }
        if (needsExtDataflow) {
          const extDataflow = extAst.dataflowFindings ?? analyzeSourceDataflow(normalizedExtText, relativePath);
          addDrafts(extDataflow, findings, seen, analyzers, extCodeAnalyzer.id, true, skillRoots, disabledRuleSet);
          for (const d of extDataflow) capturedDrafts.push({ trackerId: extCodeAnalyzer.id, isStrictJson: true, draft: d });
        }
        if (scanCache && cacheKey && beforeSnap) {
          scanCache.queueFilePut(cacheKey, stats.mtimeMs, stats.size, {
            inspected: true,
            drafts: capturedDrafts,
            analyzerBumps: diffAnalyzerSnapshots(beforeSnap),
            ...(astStatsRecord ? { astStats: astStatsRecord } : {}),
            ...(cachedManifest !== undefined ? { manifestContent: cachedManifest } : {}),
          });
        }
        emitProgressForIndex(index);
        continue;
      }

      const instructionAsset = classifyInstructionAsset(relativePath, stats.size);
      if (instructionAsset) {
        inventoryInstructions.push(instructionAsset);
      }
      const memoryCandidate = classifyMemoryAsset(relativePath, stats.size, false);
      let contentInspected = false;

      if (isSensitivePermissionPath(relativePath)) {
        const permissionAnalyzer = analyzerById.get('filesystem-permissions')!;
        permissionAnalyzer.objectsDiscovered += 1;
        permissionAnalyzer.objectsScanned += 1;
        inspected = true;
        if (process.platform !== 'win32' && (stats.mode & 0o077) !== 0) addDrafts([{
          ruleId: 'PERM-001', severity: 'medium', category: 'configuration', title: '敏感配置文件的访问权限过宽',
          explanation: '同一台设备上的其他账户可能读取该文件。', recommendation: '将文件访问权限限制为仅当前用户可读写。',
          relativePath, selector: 'filesystem.permissions', summary: '检测到 group 或 other 账户可访问该文件。',
          fixability: 'safe',
          recipeId: 'tighten-file-permissions',
        }], findings, seen, analyzers, 'filesystem-permissions', true, skillRoots, disabledRuleSet);
        if (process.platform === 'win32') {
          if (windowsAclChecksUsed < MAX_WINDOWS_ACL_FILES_PER_SCAN) {
            windowsAclChecksUsed += 1;
            const aclResult = await inspectWindowsFileAcl(filePath);
            if (aclResult.status === 'ok') {
              if (aclResult.assessment.overbroad) {
                addDrafts([{
                  ruleId: 'PERM-001',
                  severity: aclResult.assessment.severity,
                  category: 'configuration',
                  title: aclResult.assessment.severity === 'high'
                    ? '敏感配置文件对宽泛用户组开放了写入/完全控制权限'
                    : '敏感配置文件的 Windows ACL 访问权限过宽',
                  explanation: '该敏感文件授权了 Everyone、Users 或 Authenticated Users 等宽泛账户组访问，同一台设备上的其他账户可能读取或篡改配置与凭据。',
                  recommendation: '右键文件 → 属性 → 安全 → 高级，禁用继承并移除 Everyone / Users 等宽泛组权限，仅保留当前用户与系统管理员。',
                  relativePath,
                  selector: 'filesystem.permissions',
                  summary: aclResult.assessment.summary,
                  fixability: 'manual',
                }], findings, seen, analyzers, 'filesystem-permissions', true, skillRoots, disabledRuleSet);
              }
            } else {
              permissionAnalyzer.status = 'degraded';
              permissionAnalyzer.reasons.add(aclResult.reason);
            }
          } else {
            permissionAnalyzer.status = 'degraded';
            permissionAnalyzer.reasons.add(`单次扫描 Windows ACL 检查达到上限（${MAX_WINDOWS_ACL_FILES_PER_SCAN} 个敏感文件）`);
          }
        }
      }

      if (cachedEntry && !isSqliteMemory) {
        applyCachedAnalyzerBumps(cachedEntry.analyzerBumps);
        if (cachedEntry.astStats) {
          totalAuthHeaderCleared += cachedEntry.astStats.authHeader;
          totalSafeCallsCleared += cachedEntry.astStats.safeCalls;
          totalObfuscatedDecoded += cachedEntry.astStats.obfuscated;
        }
        if (cachedEntry.manifestContent !== undefined) {
          manifestContents.push({ relativePath, content: cachedEntry.manifestContent });
        }
        if (cachedEntry.subAgent) inventoryAgents.push(cachedEntry.subAgent);
        if (cachedEntry.skillExt) inventoryExtensions.push(cachedEntry.skillExt);
        if (cachedEntry.installedPlugins?.length) inventoryExtensions.push(...cachedEntry.installedPlugins);
        if (cachedEntry.observedMcp?.length) observedMcpRecords.push(...cachedEntry.observedMcp);
        if (cachedEntry.hostDefaultPolicy) hostDefaultPolicies.push(cachedEntry.hostDefaultPolicy);
        if (cachedEntry.structuredSubAgents?.length) inventoryAgents.push(...cachedEntry.structuredSubAgents);
        if (cachedEntry.hooks?.length) inventoryHooks.push(...cachedEntry.hooks);
        if (cachedEntry.mcpExtensions?.length) inventoryExtensions.push(...cachedEntry.mcpExtensions);
        if (cachedEntry.mcpComponents?.length) mcpComponents.push(...cachedEntry.mcpComponents);
        if (cachedEntry.pinningArtifacts?.length) pinningArtifacts.push(...cachedEntry.pinningArtifacts);
        if (textPath && stats.size <= effectiveMaxFileBytes && skillPath && cachedEntry.sha256) {
          const matchedSkillRoot = skillRoots.find((root) => root === '' || relativePath === root || relativePath.startsWith(`${root}/`));
          if (matchedSkillRoot !== undefined) {
            const list = skillFileDigests.get(matchedSkillRoot) ?? [];
            list.push(`${relativePath}:${cachedEntry.sha256}`);
            skillFileDigests.set(matchedSkillRoot, list);
          }
        }
        for (const d of cachedEntry.drafts) {
          addDrafts([d.draft], findings, seen, analyzers, d.trackerId, d.isStrictJson, skillRoots, disabledRuleSet);
        }
        if (cachedEntry.snippet) snippetsByPath.set(relativePath, cachedEntry.snippet);
        if (cachedEntry.skipReason) addSkip(inventory.skipped, cachedEntry.skipReason);
        if (cachedEntry.deepObjectDiscovered) {
          deep.objectsDiscovered += 1;
          if (cachedEntry.deepObjectReason) deep.reasons.add(cachedEntry.deepObjectReason);
        }
        contentInspected = Boolean(cachedEntry.contentInspected ?? (cachedEntry.inspected && textPath));
        if (memoryCandidate) {
          inventoryMemories.push({ ...memoryCandidate, inspected: contentInspected });
        }
        if (inspected || cachedEntry.inspected) filesScanned += 1;
        emitProgressForIndex(index);
        continue;
      }

      const shouldCacheMiss = Boolean(scanCache && cacheKey && !isSqliteMemory);
      if (shouldCacheMiss && hasCachedDeep) {
        launchEarlyDeepIfNeeded();
      }
      const beforeSnap = shouldCacheMiss ? snapshotAnalyzers() : null;
      const cacheRecord: CachedFileAnalysis = {
        inspected: false,
        drafts: [],
        analyzerBumps: [],
      };
      const recordDrafts = (drafts: FindingDraft[], trackerId: string, isEditableJsonLike = true): void => {
        if (drafts.length === 0) return;
        addDrafts(drafts, findings, seen, analyzers, trackerId, isEditableJsonLike, skillRoots, disabledRuleSet);
        if (shouldCacheMiss) {
          for (const draft of drafts) {
            cacheRecord.drafts.push({ trackerId, isStrictJson: isEditableJsonLike, draft });
          }
        }
      };

      if (hashCandidate) {
        const threatAnalyzer = analyzerById.get('threat-intelligence')!;
        threatAnalyzer.objectsDiscovered += 1;
        if (stats.size <= MAX_HASH_BYTES) {
          try {
            if (prefetchedBuffer === null) throw new Error('unreadable');
            const buffer = prefetchedBuffer ?? await readFile(filePath);
            cachedBuffer = buffer;
            threatAnalyzer.objectsScanned += 1;
            inspected = true;
            cacheRecord.inspected = true;
            const hash = createHash('sha256').update(buffer).digest('hex');
            cachedSha256 = hash;
            cacheRecord.sha256 = hash;
            const campaign = KNOWN_MALICIOUS_HASHES.get(hash);
            if (campaign) recordDrafts([{
              ruleId: 'IOC-KNOWN-MALICIOUS-HASH', severity: 'high', category: 'skill', title: '扩展文件命中已知恶意样本',
              explanation: '该文件与已知恶意活动样本完全一致。', recommendation: '立即隔离扩展，检查账号凭据和异常外联。',
              relativePath, selector: 'sha256', summary: `文件哈希命中威胁情报：${campaign}。`, fixability: 'manual',
            }], 'threat-intelligence');
            if (extension === '.zip') {
              const archiveAnalyzer = analyzerById.get('archive-structure')!;
              archiveAnalyzer.objectsDiscovered += 1;
              try {
                archiveAnalyzer.objectsScanned += 1;
                recordDrafts(analyzeZipStructure(buffer, relativePath, activeRulePack.rules, skillRoots), archiveAnalyzer.id);
              } catch (error) {
                archiveAnalyzer.status = 'degraded';
                archiveAnalyzer.reasons.add(error instanceof Error ? error.message : 'ZIP 结构检查失败');
                addSkip(inventory.skipped, 'parse-error');
                cacheRecord.skipReason = 'parse-error';
              }
            }
            if (isTarArchive(relativePath)) {
              const archiveAnalyzer = analyzerById.get('archive-structure')!;
              archiveAnalyzer.objectsDiscovered += 1;
              try {
                archiveAnalyzer.objectsScanned += 1;
                recordDrafts(analyzeTarStructure(buffer, relativePath), archiveAnalyzer.id);
              } catch (error) {
                archiveAnalyzer.status = 'degraded';
                archiveAnalyzer.reasons.add(error instanceof Error ? error.message : 'TAR 结构检查失败');
                addSkip(inventory.skipped, 'parse-error');
                cacheRecord.skipReason = 'parse-error';
              }
            }
            const binaryAnalyzer = analyzerById.get('binary-magic')!;
            binaryAnalyzer.objectsDiscovered += 1;
            binaryAnalyzer.objectsScanned += 1;
            recordDrafts(analyzeBinaryMagic(buffer, relativePath, skillPath), binaryAnalyzer.id);
          } catch { addSkip(inventory.skipped, 'unreadable'); }
        } else {
          threatAnalyzer.status = 'degraded';
          threatAnalyzer.reasons.add('部分文件超过威胁情报哈希预算');
        }
      }

      if (isSqliteMemory) {
        const memorySqlite = analyzerById.get('memory-sqlite')!;
        memorySqlite.objectsDiscovered += 1;
        if (stats.size <= MAX_SQLITE_BYTES) {
          try {
            const entries = sqliteTextEntries(filePath);
            memorySqlite.objectsScanned += 1;
            inspected = true;
            contentInspected = true;
            for (const sqlEntry of entries) {
              const drafts = textRuleFindings(sqlEntry.value, relativePath, skillRoots, activeRulePack.rules, new Set<RuleScope>(['memory', 'any']))
                .map((draft) => ({ ...draft, selector: sqlEntry.selector }));
              addDrafts(drafts, findings, seen, analyzers, 'memory-sqlite', true, skillRoots, disabledRuleSet);
            }
          } catch {
            addSkip(inventory.skipped, 'parse-error');
            memorySqlite.status = 'degraded';
            memorySqlite.reasons.add('至少一个 SQLite 记忆库无法只读解析');
          }
        } else {
          addSkip(inventory.skipped, 'too-large');
          memorySqlite.status = 'degraded';
          memorySqlite.reasons.add('至少一个 SQLite 记忆库超过大小预算');
        }
      } else if (!textPath) {
        if (!inspected) {
          addSkip(inventory.skipped, 'unsupported-type');
          cacheRecord.skipReason = 'unsupported-type';
        }
        if (ARCHIVE_EXTENSIONS.has(extension) || BINARY_EXTENSIONS.has(extension)) {
          const reason = '归档或二进制文件已完成哈希与文件魔数检查，但未执行内容解包、YARA 与字节码分析';
          deep.objectsDiscovered += 1;
          deep.reasons.add(reason);
          cacheRecord.deepObjectDiscovered = true;
          cacheRecord.deepObjectReason = reason;
        }
        if (shouldCacheMiss && cacheKey && beforeSnap) {
          cacheRecord.analyzerBumps = diffAnalyzerSnapshots(beforeSnap).filter((b) => b.id !== 'deep-yara-ast');
          scanCache!.queueFilePut(cacheKey, stats.mtimeMs, stats.size, cacheRecord);
        }
        if (memoryCandidate) {
          inventoryMemories.push({ ...memoryCandidate, inspected: contentInspected });
        }
        if (inspected) filesScanned += 1;
        emitProgressForIndex(index);
        continue;
      }

      if (textPath) {
        if (stats.size > effectiveMaxFileBytes) {
          addSkip(inventory.skipped, 'too-large');
          for (const analyzer of analyzers) {
            if ((configPath && analyzer.id === 'configuration-structured') || (mcpPath && analyzer.id === 'mcp-structured')
              || (skillPath && analyzer.id === 'skill-signature') || (memoryPath && analyzer.id === 'memory-rules')) {
              analyzer.status = 'degraded';
              analyzer.reasons.add('至少一个目标文件超过快速内容检查预算');
            }
          }
          if (memoryCandidate) {
            inventoryMemories.push({ ...memoryCandidate, inspected: false });
          }
          if (inspected) filesScanned += 1;
          emitProgressForIndex(index);
          continue;
        }
        let content: string;
        try {
          if (cachedBuffer) {
            content = cachedBuffer.toString('utf8');
          } else {
            if (prefetchedBuffer === null) throw new Error('unreadable');
            content = prefetchedBuffer ? prefetchedBuffer.toString('utf8') : await readFile(filePath, 'utf8');
          }
        } catch {
          addSkip(inventory.skipped, 'unreadable');
          if (memoryCandidate) {
            inventoryMemories.push({ ...memoryCandidate, inspected: false });
          }
          if (inspected) filesScanned += 1;
          continue;
        }
        inspected = true;
        contentInspected = true;
        cacheRecord.inspected = true;
        cacheRecord.contentInspected = true;

        const baseLower = path.basename(filePath).toLowerCase();
        if (['package.json', 'package-lock.json', 'requirements.txt', 'pyproject.toml', 'uv.lock', 'poetry.lock'].includes(baseLower)) {
          manifestContents.push({ relativePath, content });
          cacheRecord.manifestContent = content;
        }

        const findingsBeforeFile = findings.length;
        const isTestOrEvalFile = TEST_OR_EVAL_PATH_RE.test(relativePath);
        if (!isTestOrEvalFile) {
          const unicodeCategory: ScanCategory = mcpPath ? 'mcp' : skillPath ? 'skill' : memoryPath ? 'memory' : 'configuration';
          const unicodeAnalyzer = analyzerById.get('unicode-poisoning')!;
          unicodeAnalyzer.objectsDiscovered += 1;
          unicodeAnalyzer.objectsScanned += 1;
          recordDrafts(analyzeUnicodePoisoning(content, relativePath, unicodeCategory), unicodeAnalyzer.id);
        }

        const normalizedScriptContent = POWERSHELL_OR_BATCH_EXTENSIONS.has(extension)
          ? normalizePowerShellAndBatchText(content, extension)
          : content;

        if (skillPath) {
          const subAgentResult = extractSubAgentFromMarkdown(content, relativePath);
          if (subAgentResult.agent) {
            const agentDefAnalyzer = analyzerById.get('agent-definitions')!;
            agentDefAnalyzer.objectsDiscovered += 1;
            agentDefAnalyzer.objectsScanned += 1;
            inventoryAgents.push(subAgentResult.agent);
            cacheRecord.subAgent = subAgentResult.agent;
            recordDrafts(subAgentResult.findings, agentDefAnalyzer.id);
          }
          const skillExt = extractSkillExtensionFromMarkdown(content, relativePath);
          if (skillExt) {
            inventoryExtensions.push(skillExt);
            cacheRecord.skillExt = skillExt;
          }

          const matchedSkillRoot = skillRoots.find((root) => root === '' || relativePath === root || relativePath.startsWith(`${root}/`));
          if (matchedSkillRoot !== undefined) {
            const list = skillFileDigests.get(matchedSkillRoot) ?? [];
            const fileDigest = cachedSha256 ?? createHash('sha256').update(content).digest('hex');
            cacheRecord.sha256 = fileDigest;
            list.push(`${relativePath}:${fileDigest}`);
            skillFileDigests.set(matchedSkillRoot, list);
          }
          const analyzer = analyzerById.get('skill-signature')!;
          analyzer.objectsDiscovered += 1;
          analyzer.objectsScanned += 1;
          const needsSkillDataflow = !isTestOrEvalFile && SOURCE_DATAFLOW_EXTENSIONS.has(extension);
          const skillAst = !isTestOrEvalFile && EXECUTABLE_CODE_EXTENSIONS.has(extension)
            ? analyzeCodeFileAstUnified(normalizedScriptContent, relativePath, needsSkillDataflow)
            : null;
          if (skillAst?.usedAst) {
            astPrecisionAnalyzer.objectsDiscovered += 1;
            astPrecisionAnalyzer.objectsScanned += 1;
            totalAuthHeaderCleared += skillAst.stats.authHeaderCallsRecognized;
            totalSafeCallsCleared += skillAst.stats.safeCallsCleared;
            totalObfuscatedDecoded += skillAst.stats.obfuscatedDecoded;
            cacheRecord.astStats = {
              authHeader: skillAst.stats.authHeaderCallsRecognized,
              safeCalls: skillAst.stats.safeCallsCleared,
              obfuscated: skillAst.stats.obfuscatedDecoded,
            };
          }
          recordDrafts(
            textRuleFindings(
              skillAst?.usedAst ? skillAst.maskedSource : normalizedScriptContent,
              relativePath,
              skillRoots,
              skillRules,
              new Set<RuleScope>(['skill']),
              skillAst?.usedAst ? { excludeRuleIds: skillAst.authoritativeRules } : undefined,
            ),
            analyzer.id,
          );
          if (skillAst && skillAst.findings.length > 0) {
            recordDrafts(skillAst.findings, astPrecisionAnalyzer.id);
          }
          const dataflowAnalyzer = analyzerById.get('source-dataflow')!;
          if (needsSkillDataflow) {
            dataflowAnalyzer.objectsDiscovered += 1;
            dataflowAnalyzer.objectsScanned += 1;
            const dfFindings = skillAst?.dataflowFindings ?? analyzeSourceDataflow(normalizedScriptContent, relativePath);
            recordDrafts(dfFindings, dataflowAnalyzer.id);
          }
        }
        if (memoryPath) {
          const analyzer = analyzerById.get('memory-rules')!;
          analyzer.objectsDiscovered += 1;
          analyzer.objectsScanned += 1;
          recordDrafts(textRuleFindings(content, relativePath, skillRoots, memoryRules, new Set<RuleScope>(['memory'])), analyzer.id);
        }
        if (isMcpSourcePath(relativePath)) {
          const mcpAnalyzer = analyzerById.get('mcp-structured')!;
          mcpAnalyzer.objectsDiscovered += 1;
          mcpAnalyzer.objectsScanned += 1;
          const mcpTextRules = activeRulePack.rules.filter((rule) => rule.scope === 'mcp');
          recordDrafts(
            textRuleFindings(normalizedScriptContent, relativePath, skillRoots, mcpTextRules, new Set<RuleScope>(['mcp']), { forceMatchAllowedScopes: true }),
            mcpAnalyzer.id,
            false,
          );
        }
        const secretAnalyzer = analyzerById.get('secret-signature')!;
        secretAnalyzer.objectsDiscovered += 1;
        secretAnalyzer.objectsScanned += 1;
        recordDrafts(textRuleFindings(normalizedScriptContent, relativePath, skillRoots, anyRules, new Set<RuleScope>(['any'])), secretAnalyzer.id);

        const threatAnalyzer = analyzerById.get('threat-intelligence')!;
        threatAnalyzer.objectsDiscovered += 1;
        threatAnalyzer.objectsScanned += 1;
        if (!isTestOrEvalFile) {
          const lowerContent = normalizedScriptContent.toLowerCase();
          const maliciousDomain = KNOWN_MALICIOUS_DOMAINS.find((domain) => lowerContent.includes(domain));
          const c2Address = KNOWN_C2_ADDRESSES.find((address) => normalizedScriptContent.includes(address));
          if (maliciousDomain || c2Address) recordDrafts([{
            ruleId: 'IOC-KNOWN-MALICIOUS-INFRASTRUCTURE', severity: 'high', category: skillPath ? 'skill' : 'configuration',
            title: '文件引用了已知恶意基础设施', explanation: '该地址与恶意载荷分发、远程控制或数据外传活动有关。',
            recommendation: '停用相关扩展，阻断地址并检查是否已有外联和凭据泄露。', relativePath,
            selector: 'threat-intelligence', summary: '域名或 IP 命中内置威胁情报。', fixability: 'manual',
          }], threatAnalyzer.id);
        }

        if (['installed_plugins.json', 'plugins.json', 'enabled-plugins.json'].includes(baseLower)) {
          try {
            const pluginData = parseStructuredConfig(content, filePath);
            const extracted = extractInstalledPluginsFromJson(pluginData, relativePath);
            inventoryExtensions.push(...extracted);
            if (extracted.length > 0) cacheRecord.installedPlugins = extracted;
          } catch {
            // Ignore unreadable plugin manifest without failing main scan.
          }
        }

        if (isMcpSnapshotPath(relativePath)) {
          try {
            const snapshotData = parseStructuredConfig(content, filePath);
            const observed = extractObservedMcpFromSnapshot(snapshotData, relativePath);
            if (observed.length > 0) {
              observedMcpRecords.push(...observed);
              cacheRecord.observedMcp = observed;
            }
          } catch {
            // Ignore malformed snapshot files without blocking static analysis.
          }
        }

        if (configPath || mcpPath) {
          let data: unknown;
          const lowerFile = filePath.toLowerCase();
          const isYamlConfig = lowerFile.endsWith('.yaml') || lowerFile.endsWith('.yml');
          let editableJsonLike = !isYamlConfig && !(lowerFile.endsWith('.json') || lowerFile.endsWith('.jsonc'));
          const trimmedContent = content.replace(/^\uFEFF/, '').trim();
          if (trimmedContent.length === 0) {
            data = {};
            editableJsonLike = !isYamlConfig;
          } else {
            if (lowerFile.endsWith('.json') || lowerFile.endsWith('.jsonc')) {
              try { parseJsoncDocument(content); editableJsonLike = true; } catch { editableJsonLike = false; }
            }
            try { data = parseStructuredConfig(content, filePath); }
            catch {
              addSkip(inventory.skipped, 'parse-error');
              cacheRecord.skipReason = 'parse-error';
              if (configPath) {
                const analyzer = analyzerById.get('configuration-structured')!;
                analyzer.objectsDiscovered += 1;
                analyzer.status = 'degraded';
                analyzer.reasons.add('至少一个配置文件无法结构化解析');
              }
              if (mcpPath) {
                const analyzer = analyzerById.get('mcp-structured')!;
                analyzer.objectsDiscovered += 1;
                analyzer.status = 'degraded';
                analyzer.reasons.add('至少一个 MCP 配置无法结构化解析');
              }
              data = undefined;
            }
          }
          if (data !== undefined) {
            const extractedHooks = extractHooksFromConfig(data, relativePath);
            if (extractedHooks.length > 0) {
              inventoryHooks.push(...extractedHooks);
              cacheRecord.hooks = extractedHooks;
            }
          }
          if (data !== undefined && configPath) {
            const analyzer = analyzerById.get('configuration-structured')!;
            analyzer.objectsDiscovered += 1;
            analyzer.objectsScanned += 1;
            const drafts = path.basename(filePath).toLowerCase().startsWith('exec-approvals')
              ? analyzeExecApprovals(data, relativePath)
              : analyzeMultiAgentConfig(data, relativePath);
            recordDrafts(drafts, analyzer.id, editableJsonLike);

            const defaultPolicy = extractHostDefaultPolicy(data, relativePath);
            if (defaultPolicy) {
              hostDefaultPolicies.push(defaultPolicy);
              cacheRecord.hostDefaultPolicy = defaultPolicy;
            }

            const structuredSubAgents = extractSubAgentsFromStructuredConfig(data, relativePath);
            if (structuredSubAgents.agents.length > 0) {
              const agentDefAnalyzer = analyzerById.get('agent-definitions')!;
              agentDefAnalyzer.objectsDiscovered += structuredSubAgents.agents.length;
              agentDefAnalyzer.objectsScanned += structuredSubAgents.agents.length;
              inventoryAgents.push(...structuredSubAgents.agents);
              cacheRecord.structuredSubAgents = structuredSubAgents.agents;
              recordDrafts(structuredSubAgents.findings, agentDefAnalyzer.id, editableJsonLike);
            }
          }
          if (
            data !== undefined
            && (
              mcpPath
              || serverEntries(data).length > 0
              || at(data, 'mcp') !== undefined
              || at(data, 'mcp.allowedTools') !== undefined
              || at(data, 'mcp.enableAllProjectMcpServers') !== undefined
              || at(data, 'enableAllProjectMcpServers') !== undefined
              || at(data, 'allowedTools') !== undefined
            )
          ) {
            const mcpServerList = serverEntries(data);
            if (mcpServerList.length > 0 && !isMcpSnapshotPath(relativePath)) {
              const extractedMcp = extractMcpExtensionsFromConfig(mcpServerList, relativePath);
              inventoryExtensions.push(...extractedMcp);
              if (extractedMcp.length > 0) cacheRecord.mcpExtensions = extractedMcp;
            }
            const analyzer = analyzerById.get('mcp-structured')!;
            analyzer.objectsDiscovered += 1;
            analyzer.objectsScanned += 1;
            const localMcpComponents: Array<{ name: string; relativePath: string; combinedText: string }> = [];
            const localPinning: PinningArtifact[] = [];
            for (const [srvName, srvRecord] of serverEntries(data)) {
              if (srvRecord.disabled === true || srvRecord.enabled === false) continue;
              const comp = {
                name: srvName,
                relativePath,
                combinedText: nestedStrings(srvRecord).join(' '),
              };
              mcpComponents.push(comp);
              localMcpComponents.push(comp);
              const pin: PinningArtifact = {
                kind: 'mcp',
                key: `mcp:${relativePath}:${srvName}`,
                label: `MCP 服务 ${srvName}`,
                relativePath,
                digest: hashPinningValue({
                  command: srvRecord.command ?? null,
                  args: srvRecord.args ?? null,
                  url: srvRecord.url ?? srvRecord.serverUrl ?? srvRecord.httpUrl ?? null,
                  description: srvRecord.description ?? null,
                }),
              };
              pinningArtifacts.push(pin);
              localPinning.push(pin);
            }
            if (localMcpComponents.length > 0) cacheRecord.mcpComponents = localMcpComponents;
            if (localPinning.length > 0) cacheRecord.pinningArtifacts = localPinning;
            recordDrafts(analyzeMcpConfig(data, relativePath, skillRoots, activeRulePack.rules), analyzer.id, editableJsonLike);
          }
        }

        if (findings.length > findingsBeforeFile && content.length <= 65_536) {
          snippetsByPath.set(relativePath, content);
          cacheRecord.snippet = content;
        }
      }

      if (shouldCacheMiss && cacheKey && beforeSnap) {
        cacheRecord.analyzerBumps = diffAnalyzerSnapshots(beforeSnap);
        scanCache!.queueFilePut(cacheKey, stats.mtimeMs, stats.size, cacheRecord);
      }

      if (memoryCandidate) {
        inventoryMemories.push({ ...memoryCandidate, inspected: contentInspected });
      }
      if (inspected) filesScanned += 1;
      emitProgressForIndex(index);
    }
  }

  scanCache?.flushFiles();

  emit({ type: 'scan-progress', scanId, phase: 'mcp', percent: 87, message: '正在校验最小权限偏差、供应链字节码与基线漂移' });

  const primaryItems = inventory.items.filter((item) => item.withinPrimaryRoot);
  const [skillPkgDrafts, leastPrivDrafts] = await Promise.all([
    analyzeSkillPackages(target.rootPath, inventory.items, skillRoots),
    analyzeSkillLeastPrivilege(target.rootPath, skillRoots, primaryItems),
  ]);

  const metadataAnalyzer = analyzerById.get('skill-metadata')!;
  metadataAnalyzer.objectsDiscovered = skillRoots.length;
  metadataAnalyzer.objectsScanned = skillRoots.length;
  addDrafts(skillPkgDrafts, findings, seen, analyzers, metadataAnalyzer.id, true, skillRoots, disabledRuleSet);

  const leastPrivilegeAnalyzer = analyzerById.get('skill-least-privilege')!;
  leastPrivilegeAnalyzer.objectsDiscovered = skillRoots.length;
  leastPrivilegeAnalyzer.objectsScanned = skillRoots.length;
  addDrafts(leastPrivDrafts, findings, seen, analyzers, leastPrivilegeAnalyzer.id, true, skillRoots, disabledRuleSet);

  const supplyChainStaticAnalyzer = analyzerById.get('supply-chain-static')!;
  const allRelPaths = inventory.items.map((item) => item.relativePath);
  supplyChainStaticAnalyzer.objectsDiscovered = manifestContents.length + allRelPaths.filter((p) => /\.(?:pyc|pyo|pyd|wasm)$/i.test(p)).length;
  supplyChainStaticAnalyzer.objectsScanned = supplyChainStaticAnalyzer.objectsDiscovered;
  addDrafts(analyzeSupplyChainArtifacts(allRelPaths, manifestContents, skillRoots), findings, seen, analyzers, supplyChainStaticAnalyzer.id, true, skillRoots, disabledRuleSet);

  for (const skillRoot of skillRoots) {
    const matchesSkillRoot = (candidatePath: string): boolean =>
      skillRoot === '' || candidatePath === skillRoot || candidatePath.startsWith(`${skillRoot}/`);
    const skillScopedFindings = findings.filter((f) => matchesSkillRoot(f.evidence.relativePath));
    const hasSecretRead = skillScopedFindings.find((f) => f.ruleId === 'DATA_EXFIL_SENSITIVE_FILES');
    const hasNetSend = skillScopedFindings.find((f) => f.ruleId === 'DATA_EXFIL_NETWORK_REQUESTS');
    const alreadyCombined = skillScopedFindings.some((f) => f.ruleId === 'DATA_EXFIL_NETWORK_AND_SECRET');
    if (hasSecretRead && hasNetSend && !alreadyCombined && hasSecretRead.evidence.relativePath !== hasNetSend.evidence.relativePath) {
      addDrafts([{
        ruleId: 'DATA_EXFIL_NETWORK_AND_SECRET',
        severity: 'high',
        category: 'skill',
        title: '扩展Skill存在跨文件敏感数据外传链路',
        explanation: `同一技能目录内 ${hasSecretRead.evidence.relativePath} 读取敏感凭据文件，且 ${hasNetSend.evidence.relativePath} 存在外部网络发送调用，构成跨文件凭据外泄风险。`,
        recommendation: '移除敏感文件读取或外部网络发送逻辑，并对跨模块数据流进行隔离审查。',
        relativePath: hasNetSend.evidence.relativePath,
        selector: 'cross-file.exfil',
        summary: `跨文件组合风险：${hasSecretRead.evidence.relativePath}（敏感凭据读取）+ ${hasNetSend.evidence.relativePath}（外部网络请求）。`,
        fixability: 'manual',
      }], findings, seen, analyzers, 'source-dataflow', true, skillRoots, disabledRuleSet);
    }
  }

  for (const [skillRoot, digests] of skillFileDigests.entries()) {
    const cleanSkillRoot = stripLogicalRootPrefix(skillRoot).innerPath;
    const managedByHost = HOST_MANAGED_SKILL_ROOT_RE.test(cleanSkillRoot);
    const matchesSkillRoot = (candidatePath: string): boolean =>
      skillRoot === '' || candidatePath === skillRoot || candidatePath.startsWith(`${skillRoot}/`);
    const skillRiskRules = new Set<string>();
    const skillHighRules = new Set<string>();
    for (const finding of findings) {
      if (finding.ruleId === 'SKILL-RUG-PULL-DETECTED') continue;
      if (!matchesSkillRoot(finding.evidence.relativePath)) continue;
      if (finding.severity === 'high' || finding.severity === 'medium') {
        skillRiskRules.add(finding.ruleId);
      }
      if (finding.severity === 'high') {
        skillHighRules.add(finding.ruleId);
      }
    }
    const skillScripts = inventory.items
      .filter((item) => item.withinPrimaryRoot && matchesSkillRoot(item.relativePath) && SKILL_EXECUTABLE_FILE_EXT_RE.test(item.relativePath))
      .map((item) => item.relativePath)
      .sort();
    pinningArtifacts.push({
      kind: 'skill',
      key: `skill:${skillRoot || '.'}`,
      label: `扩展Skill ${skillRoot || target.summary.name}`,
      relativePath: skillRoot ? `${skillRoot}/SKILL.md` : 'SKILL.md',
      digest: hashPinningValue([...digests].sort()),
      managedByHost,
      ...(target.summary.detectedVersion ? { hostVersion: target.summary.detectedVersion } : {}),
      riskRuleIds: [...skillRiskRules].sort(),
      highRiskRuleIds: [...skillHighRules].sort(),
      scriptFiles: skillScripts,
    });
  }

  const pinningAnalyzer = analyzerById.get('rug-pull-pinning')!;
  pinningAnalyzer.objectsDiscovered = pinningArtifacts.length;
  if (dataDir) {
    const drift = await analyzeRugPullDrift(target.summary.id, pinningArtifacts, dataDir, authorizedModifiedPaths);
    pinningAnalyzer.objectsScanned = drift.pinnedCount;
    addDrafts(drift.findings, findings, seen, analyzers, pinningAnalyzer.id, true, skillRoots, disabledRuleSet);
  } else {
    pinningAnalyzer.objectsScanned = 0;
  }

  emit({ type: 'scan-progress', scanId, phase: 'memory', percent: 92, message: '正在运行签名深度静态分析、漏洞核验与运行态对账' });

  const runDeepWithCache = async (): Promise<DeepPluginResult> => {
    if (scanProfile === 'quick') {
      return {
        status: 'skipped',
        objectsDiscovered: 0,
        objectsScanned: 0,
        findings: [],
        reason: '快速体检模式下按策略跳过深度脚本分析（切换至“标准全检”可启用）',
      };
    }
    if (canCacheDeep && scanCache && deepCacheKey) {
      const manifestHash = createHash('sha256')
        .update([...deepManifestEntries].sort().join('\n'))
        .digest('hex');
      if (!earlyDeepPromise) {
        const cachedDeep = scanCache.getDeepResult(deepCacheKey, manifestHash);
        if (cachedDeep) return cachedDeep;
      }
      const freshDeep = await (earlyDeepPromise ?? runOptionalDeepPlugin(target.rootPath, {
        excludedSubpaths: target.excludedSubpaths,
        additionalRoots: target.additionalRoots,
      }));
      if (freshDeep.status === 'completed' || freshDeep.status === 'degraded') {
        scanCache.putDeepResult(deepCacheKey, manifestHash, freshDeep);
      }
      return freshDeep;
    }
    return earlyDeepPromise ?? runOptionalDeepPlugin(target.rootPath, {
      excludedSubpaths: target.excludedSubpaths,
      additionalRoots: target.additionalRoots,
    });
  };

  const hasProjectMcpOrClaude = inventory.items.some((item) =>
    /(?:^|\/)(?:\.mcp\.json|\.claude\/)/i.test(item.relativePath),
  );
  const [osvOutcome, deepResult, cliProbe] = await Promise.all([
    runOsvSupplyChainScan(manifestContents, {
      enabled: Boolean(options.enableOsvSupplyChain),
      ...(dataDir ? { dataDirectory: dataDir } : {}),
    }),
    runDeepWithCache(),
    probeLiveMcpState
      ? probeHostCliMcpReadOnly({
        adapterId: target.summary.adapterId,
        targetRoot: target.rootPath,
        hasProjectMcpOrClaude,
      })
      : Promise.resolve(null),
  ]);

  const osvAnalyzer = analyzerById.get('supply-chain-osv')!;
  osvAnalyzer.status = osvOutcome.status;
  osvAnalyzer.objectsDiscovered = osvOutcome.objectsDiscovered;
  osvAnalyzer.objectsScanned = osvOutcome.objectsScanned;
  if (osvOutcome.reason) osvAnalyzer.reasons.add(osvOutcome.reason);
  addDrafts(osvOutcome.findings, findings, seen, analyzers, osvAnalyzer.id, true, skillRoots, disabledRuleSet);

  deep.status = deepResult.status;
  deep.objectsDiscovered = deepResult.objectsDiscovered;
  deep.objectsScanned = deepResult.objectsScanned;
  if (deepResult.reason) deep.reasons.add(deepResult.reason);
  const filteredDeepFindings = userExclusionMatcher
    ? deepResult.findings.filter((finding) => !userExclusionMatcher(path.resolve(target.rootPath, finding.relativePath), finding.relativePath))
    : deepResult.findings;
  addDrafts(filteredDeepFindings.map((finding) => ({
    ...finding,
    ...(finding.selector ? { selector: finding.selector } : {}),
  })), findings, seen, analyzers, deep.id, true, skillRoots, disabledRuleSet);

  const mcpReconcileAnalyzer = analyzerById.get('mcp-runtime-reconcile')!;
  if (cliProbe) {
    observedMcpRecords.push(...cliProbe.records);
    if (cliProbe.note) mcpReconcileAnalyzer.reasons.add(cliProbe.note);
  }
  const toolMetaAudit = analyzeObservedMcpTools(observedMcpRecords, activeRulePack.rules);
  addDrafts(toolMetaAudit.findings, findings, seen, analyzers, mcpReconcileAnalyzer.id, true, skillRoots, disabledRuleSet);
  const mcpReconcile = reconcileMcpState(
    inventoryExtensions,
    observedMcpRecords,
    toolMetaAudit.inspectedToolsByServer,
    toolMetaAudit.resourcesCountByServer,
    toolMetaAudit.promptsCountByServer,
  );
  mcpReconcileAnalyzer.objectsDiscovered = mcpReconcile.items.length;
  mcpReconcileAnalyzer.objectsScanned = mcpReconcile.items.length;
  const hasRuntimeObservation = observedMcpRecords.some((rec) => rec.observedSource !== 'approval-record');
  if (mcpReconcile.items.length > 0 && !hasRuntimeObservation && !probeLiveMcpState) {
    mcpReconcileAnalyzer.reasons.add('仅发现静态配置或审批记录，未观测到实际运行态加载快照（可在扫描选项开启宿主只读 CLI 核验）');
  }
  addDrafts(mcpReconcile.findings, findings, seen, analyzers, mcpReconcileAnalyzer.id, true, skillRoots, disabledRuleSet);

  if (inventoryAgents.length > 0) {
    const agentDefAnalyzer = analyzers.find((entry) => entry.id === 'agent-definitions')!;
    const escalationFindings = resolveEffectiveAgentPermissions(inventoryAgents, hostDefaultPolicies);
    addDrafts(escalationFindings, findings, seen, analyzers, agentDefAnalyzer.id, true, skillRoots, disabledRuleSet);
  }

  const toxicAnalyzer = analyzers.find((entry) => entry.id === 'toxic-flow-correlation')!;
  toxicAnalyzer.objectsDiscovered = mcpComponents.length + skillRoots.length;
  toxicAnalyzer.objectsScanned = toxicAnalyzer.objectsDiscovered;
  addDrafts(
    analyzeToxicFlows(
      mcpComponents,
      skillRoots,
      findings.map((f) => ({ ruleId: f.ruleId, relativePath: f.evidence.relativePath })),
    ),
    findings,
    seen,
    analyzers,
    toxicAnalyzer.id,
    true,
    skillRoots,
    disabledRuleSet,
  );

  if (totalAuthHeaderCleared > 0 || totalSafeCallsCleared > 0 || totalObfuscatedDecoded > 0) {
    const parts: string[] = [];
    if (totalAuthHeaderCleared > 0) parts.push(`识别并放行 ${totalAuthHeaderCleared} 处标准 API 鉴权调用`);
    if (totalSafeCallsCleared > 0) parts.push(`排除 ${totalSafeCallsCleared} 处安全系统/路径调用误报`);
    if (totalObfuscatedDecoded > 0) parts.push(`常量折叠还原 ${totalObfuscatedDecoded} 处混淆执行`);
    astPrecisionAnalyzer.reasons.add(`AST 语义分析：${parts.join('，')}`);
  }

  emit({ type: 'scan-progress', scanId, phase: 'finalizing', percent: 94, message: '正在执行本地离线 ONNX 语义复核与误报过滤' });
  const onnxAnalyzer = analyzers.find((entry) => entry.id === 'onnx-semantic-guard')!;
  const onnxOutcome = await runOnnxSemanticGuard(findings, snippetsByPath);
  onnxAnalyzer.status = onnxOutcome.status;
  onnxAnalyzer.objectsDiscovered = onnxOutcome.objectsDiscovered;
  onnxAnalyzer.objectsScanned = onnxOutcome.objectsScanned;
  if (onnxOutcome.reason) onnxAnalyzer.reasons.add(onnxOutcome.reason);
  if (onnxOutcome.suppressedFindingIds.size > 0) {
    for (let i = findings.length - 1; i >= 0; i -= 1) {
      const f = findings[i]!;
      if (onnxOutcome.suppressedFindingIds.has(f.id)) {
        const owner = analyzers.find((a) => a.id === f.analyzerId);
        if (owner && owner.findings > 0) owner.findings -= 1;
        findings.splice(i, 1);
      }
    }
  }
  for (const finding of findings) {
    const review = onnxOutcome.reviews.get(finding.id);
    if (review) finding.llmReview = review;
  }

  if (options.enableOllamaReview) {
    emit({ type: 'scan-progress', scanId, phase: 'finalizing', percent: 95, message: '正在调用本机 Ollama 进行语义复核' });
  }
  const ollamaAnalyzer = analyzers.find((entry) => entry.id === 'ollama-semantic-review')!;
  const ollamaOutcome = await runLocalOllamaSemanticReview(findings, snippetsByPath, {
    enabled: Boolean(options.enableOllamaReview),
    ...(options.ollamaBaseUrl ? { baseUrl: options.ollamaBaseUrl } : {}),
    ...(options.ollamaModel ? { preferredModel: options.ollamaModel } : {}),
  });
  ollamaAnalyzer.status = ollamaOutcome.status;
  ollamaAnalyzer.objectsDiscovered = ollamaOutcome.objectsDiscovered;
  ollamaAnalyzer.objectsScanned = ollamaOutcome.objectsScanned;
  if (ollamaOutcome.reason) ollamaAnalyzer.reasons.add(ollamaOutcome.reason);
  for (const finding of findings) {
    const review = ollamaOutcome.reviews.get(finding.id);
    if (review) finding.llmReview = review;
  }

  // Reconcile per-extension actual scanned file counts so auditStatus never overstates coverage.
  for (const diskExt of inventory.diskExtensions) {
    if (!includeInstalledExtensions) continue;
    const scannedCount = extensionScannedFiles.get(diskExt.relativePath) ?? 0;
    const skippedCount = extensionSkippedFiles.get(diskExt.relativePath) ?? 0;
    diskExt.scannedFileCount = scannedCount;
    if (scannedCount > 0 && skippedCount === 0) {
      diskExt.auditStatus = 'scanned';
      delete diskExt.notScannedReason;
    } else if (scannedCount > 0 && skippedCount > 0) {
      diskExt.auditStatus = 'partial';
      diskExt.notScannedReason = `仅部分源码已扫描（已扫 ${scannedCount} 个文件，另有 ${skippedCount} 个因 300 文件上限或单文件超限跳过）`;
    } else {
      diskExt.auditStatus = 'not-scanned';
      diskExt.notScannedReason = inventory.extensionLimitReached
        ? `插件源码抽样已达 ${MAX_EXTENSION_FILES} 文件总上限，该插件未轮到扫描`
        : '该插件目录内未发现可读的源码或文本文件';
    }
  }

  if (disabledRuleSet.size > 0) {
    for (let i = findings.length - 1; i >= 0; i -= 1) {
      const f = findings[i]!;
      if (disabledRuleSet.has(f.ruleId)) {
        const owner = analyzers.find((a) => a.id === f.analyzerId);
        if (owner && owner.findings > 0) owner.findings -= 1;
        findings.splice(i, 1);
      }
    }
  }

  emit({ type: 'scan-progress', scanId, phase: 'finalizing', percent: 96, message: '正在生成安全建议' });
  const completed = Date.now();
  const skipSummary = toSkipSummary(inventory.skipped);
  const analyzerCoverage = analyzers.map(finalizeTracker);
  // Opt-in enhancers only stay excluded from "partial" when intentionally skipped by policy.
  // Once the user opts in, any degraded enhancer (e.g. hitting the 300-file extension cap) MUST mark coverage partial.
  const optionalEnhancerIds = new Set([
    'supply-chain-osv',
    'ollama-semantic-review',
    'session-context-audit',
    'installed-extension-code',
    ...(scanProfile === 'quick' ? ['deep-yara-ast'] : []),
  ]);
  const partial = skipSummary.length > 0 || analyzerCoverage.some(
    (entry) => entry.status === 'degraded' || (!optionalEnhancerIds.has(entry.id) && entry.status !== 'completed'),
  );
  let finalFindings = findings;
  let trustedSuppressedCount = 0;
  if (activeTrustEntries.length > 0) {
    finalFindings = [];
    for (const finding of findings) {
      const rel = finding.evidence.relativePath.replaceAll('\\', '/').replace(/^\/+|\/+$/g, '');
      const trusted = activeTrustEntries.some((entry) => {
        if (entry.status !== 'active') return false;
        if (entry.scope === 'finding') {
          return entry.relativePath === rel && entry.ruleId === finding.ruleId;
        }
        if (entry.scope === 'file') {
          return entry.relativePath === rel;
        }
        return rel === entry.relativePath || rel.startsWith(`${entry.relativePath}/`);
      });
      if (trusted) trustedSuppressedCount += 1;
      else finalFindings.push(finding);
    }
  }

  const allExtensions = [...inventoryExtensions, ...inventory.diskExtensions];
  const boundedHooks = inventoryHooks.slice(0, 2_000);
  const boundedInstructions = inventoryInstructions.slice(0, 2_000);
  const boundedMemories = inventoryMemories.slice(0, 2_000);
  const exposureSummary = buildAssetExposureSummary({
    agents: inventoryAgents,
    extensions: allExtensions,
    hooks: boundedHooks,
    instructions: boundedInstructions,
    memories: boundedMemories,
    manifestCount: manifestContents.length,
    options,
  });

  const result: ScanResult = {
    id: scanId,
    target: { ...target.summary, lastScanAt: new Date(completed).toISOString() },
    startedAt: new Date(started).toISOString(),
    completedAt: new Date(completed).toISOString(),
    durationMs: completed - started,
    filesScanned,
    coverage: {
      status: partial ? 'partial' : 'complete',
      profile: 'quick',
      rulePackVersion: activeRulePack.version,
      filesDiscovered: inventory.discovered,
      filesScanned,
      filesSkipped: skipSummary.reduce((total, entry) => total + entry.count, 0),
      skipSummary,
      analyzers: analyzerCoverage,
    },
    findings: finalFindings,
    counts: buildCounts(finalFindings),
    ...(trustedSuppressedCount > 0 ? { trustedSuppressedCount } : {}),
    inventory: {
      agents: inventoryAgents,
      extensions: allExtensions,
      hooks: boundedHooks,
      instructions: boundedInstructions,
      memories: boundedMemories,
      exposureSummary,
      ...(inventory.excludedExtensionAreas.length > 0 ? { excludedExtensionAreas: inventory.excludedExtensionAreas } : {}),
      ...(mcpReconcile.items.length > 0 ? { mcpReconciliation: mcpReconcile.items } : {}),
    },
  };
  if (previousScan) {
    result.diff = computeScanDiff(previousScan, result);
  }
  scanCache?.pruneIfNeeded();
  if (process.env.VITEST) {
    closeSharedScanCache();
  }
  return result;
}
