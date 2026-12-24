import { existsSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';

import { summarizeEffectiveRisks } from '../renderer/utils/score';
import type { RiskCounts, ScanOptions, ScanProfileMode, ScanResult } from '../shared/contracts';
import { APP_VERSION, APP_VERSION_TAG } from '../shared/version';
import { shutdownDeepPluginDaemon } from '../worker/deep-plugin';
import {
  discoverTargets,
  registerDirectoryTargets,
  registerManualSingleTarget,
  type InternalTarget,
} from '../worker/discovery';
import { buildFormattedReport, redactSensitivePaths } from '../worker/report-exporter';
import { buildSarifReport } from '../worker/sarif';
import { closeSharedScanCache } from '../worker/scan-cache';
import { scanTarget } from '../worker/scanner';

export type CliFormat = 'text' | 'json' | 'sarif' | 'markdown';
export type CliFailOn = 'high' | 'medium' | 'low' | 'none';

export interface CliDependencies {
  stdout?: (msg: string) => void;
  stderr?: (msg: string) => void;
  cwd?: string;
}

interface ParsedCliOptions {
  help: boolean;
  discover: boolean;
  targets: string[];
  profile: ScanProfileMode;
  format: CliFormat;
  outFile?: string;
  failOn: CliFailOn;
  redact: boolean;
  osv: boolean;
}

const VALID_PROFILES = new Set<ScanProfileMode>(['quick', 'standard', 'deep']);
const VALID_FORMATS = new Set<CliFormat>(['text', 'json', 'sarif', 'markdown']);
const VALID_FAIL_ON = new Set<CliFailOn>(['high', 'medium', 'low', 'none']);

const CONCISE_USAGE = [
  `用法 / Usage: agentsec-scanner (--target <dir> | --discover) [options]`,
  `示例 / Example: npm run cli -- --discover --format text --fail-on high`,
  `运行 --help 查看完整参数说明 / Run with --help for full option details.`,
].join('\n');

const HELP_TEXT = [
  `AgentSec Scanner ${APP_VERSION_TAG} — 本地 AI 智能体离线安全扫描 CLI (Headless Security Scanner)`,
  '',
  '用法 / Usage:',
  '  agentsec-scanner --target <dir> [--target <dir2> ...] [options]',
  '  agentsec-scanner --discover [options]',
  '',
  '参数 / Options:',
  '  --target <dir>                      指定扫描目标目录（可多次传入） / Target directory to scan (repeatable)',
  '  --discover                          自动发现并扫描本机（含运行中 WSL）智能体 / Auto-discover and scan local & WSL agents',
  '  --profile <quick|standard|deep>     扫描深度档位（默认: standard） / Scan depth profile (default: standard)',
  '  --format <text|json|sarif|markdown> 输出报告格式（默认: text） / Output format (default: text)',
  '  --out <file>                        将报告写入指定文件（默认输出到 stdout） / Write formatted report to file',
  '  --fail-on <high|medium|low|none>    有效风险门禁阈值（默认: high，忽略独立能力提示） / CI failure threshold (default: high)',
  '  --redact                            对导出报告中的本机主目录与用户名脱敏 / Redact local user home & username in output',
  '  --osv                               启用离线/在线 OSV 依赖漏洞核查 / Enable OSV supply-chain vulnerability check',
  '  -h, --help                          显示帮助信息并退出 / Show this help message and exit',
  '',
  '退出码 / Exit Codes:',
  '  0  未触发门禁阈值（或 --help） / Clean or below --fail-on threshold',
  '  1  检出达到或超过 --fail-on 级别的有效安全风险 / Effective risk meets or exceeds --fail-on severity',
  '  2  命令行参数错误或目标目录不可用 / Invalid CLI arguments or inaccessible target directory',
].join('\n');

const parseCliArgs = (argv: string[]): { options?: ParsedCliOptions; error?: string } => {
  const options: ParsedCliOptions = {
    help: false,
    discover: false,
    targets: [],
    profile: 'standard',
    format: 'text',
    failOn: 'high',
    redact: false,
    osv: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const rawArg = argv[i]!;
    let flag = rawArg;
    let inlineValue: string | undefined;
    if (rawArg.startsWith('--')) {
      const eqIdx = rawArg.indexOf('=');
      if (eqIdx > 0) {
        flag = rawArg.slice(0, eqIdx);
        inlineValue = rawArg.slice(eqIdx + 1);
      }
    }

    const consumeValue = (): string | undefined => {
      if (inlineValue !== undefined) return inlineValue;
      const next = argv[i + 1];
      if (next === undefined) return undefined;
      i += 1;
      return next;
    };

    switch (flag) {
      case '-h':
      case '--help': {
        if (inlineValue !== undefined) return { error: `参数 ${flag} 不接受值 / ${flag} does not take a value.` };
        options.help = true;
        break;
      }
      case '--discover': {
        if (inlineValue !== undefined) return { error: '参数 --discover 不接受值 / --discover does not take a value.' };
        options.discover = true;
        break;
      }
      case '--redact': {
        if (inlineValue !== undefined) return { error: '参数 --redact 不接受值 / --redact does not take a value.' };
        options.redact = true;
        break;
      }
      case '--osv': {
        if (inlineValue !== undefined) return { error: '参数 --osv 不接受值 / --osv does not take a value.' };
        options.osv = true;
        break;
      }
      case '--target': {
        const val = consumeValue()?.trim();
        if (!val) return { error: '参数 --target 缺少目录路径 / Missing directory path for --target.' };
        options.targets.push(val);
        break;
      }
      case '--profile': {
        const val = consumeValue()?.trim() as ScanProfileMode | undefined;
        if (!val || !VALID_PROFILES.has(val)) {
          return { error: `无效的 --profile 值 "${val ?? ''}"（可选: quick | standard | deep）。` };
        }
        options.profile = val;
        break;
      }
      case '--format': {
        const val = consumeValue()?.trim() as CliFormat | undefined;
        if (!val || !VALID_FORMATS.has(val)) {
          return { error: `无效的 --format 值 "${val ?? ''}"（可选: text | json | sarif | markdown）。` };
        }
        options.format = val;
        break;
      }
      case '--out': {
        const val = consumeValue()?.trim();
        if (!val) return { error: '参数 --out 缺少输出文件路径 / Missing file path for --out.' };
        options.outFile = val;
        break;
      }
      case '--fail-on': {
        const val = consumeValue()?.trim() as CliFailOn | undefined;
        if (!val || !VALID_FAIL_ON.has(val)) {
          return { error: `无效的 --fail-on 值 "${val ?? ''}"（可选: high | medium | low | none）。` };
        }
        options.failOn = val;
        break;
      }
      default:
        return { error: `未知命令行参数 "${rawArg}" / Unknown CLI argument "${rawArg}".` };
    }
  }

  if (!options.help && !options.discover && options.targets.length === 0) {
    return { error: '请至少指定 --target <dir> 或 --discover / Must specify either --target <dir> or --discover.' };
  }

  return { options };
};

const configureSiblingDeepPluginManifest = (): void => {
  if (process.env.AGENTSEC_DEEP_PLUGIN_MANIFEST) return;
  if (typeof __dirname === 'string' && __dirname.length > 0) {
    const siblingManifest = path.join(__dirname, 'deep-plugin', 'manifest.json');
    if (existsSync(siblingManifest)) {
      process.env.AGENTSEC_DEEP_PLUGIN_MANIFEST = siblingManifest;
    }
  }
};

const aggregateRawCounts = (results: readonly ScanResult[]): RiskCounts => {
  const acc: RiskCounts = { high: 0, medium: 0, low: 0, total: 0, safelyFixable: 0 };
  for (const r of results) {
    acc.high += r.counts.high;
    acc.medium += r.counts.medium;
    acc.low += r.counts.low;
    acc.total += r.counts.total;
    acc.safelyFixable += r.counts.safelyFixable;
  }
  return acc;
};

const formatTextReport = (results: readonly ScanResult[], redact: boolean): string => {
  const lines: string[] = [
    `AgentSec Scanner ${APP_VERSION_TAG} · Headless Security Audit`,
    '='.repeat(64),
  ];

  if (results.length === 0) {
    lines.push('未发现可扫描的本地智能体目标 (No agent targets discovered).');
    return redact ? redactSensitivePaths(lines.join('\n')) : lines.join('\n');
  }

  let totalEffectiveHigh = 0;
  let totalEffectiveMedium = 0;
  let totalEffectiveLow = 0;
  let totalNotices = 0;
  let totalFiles = 0;

  for (const result of results) {
    const eff = summarizeEffectiveRisks(result);
    totalEffectiveHigh += eff.high;
    totalEffectiveMedium += eff.medium;
    totalEffectiveLow += eff.low;
    totalNotices += eff.notices;
    totalFiles += result.filesScanned;

    lines.push('');
    lines.push(`▶ ${result.target.name} [${result.target.kind}]`);
    lines.push(
      `  已检文件: ${result.filesScanned} · 覆盖: ${result.coverage.status} · 有效风险: 高危 ${eff.high} / 中危 ${eff.medium} / 低危 ${eff.low}${eff.notices > 0 ? ` (另有 ${eff.notices} 项独立能力提示)` : ''}`,
    );

    if (result.findings.length === 0) {
      lines.push('  ✓ 未发现安全风险 (Clean)');
    } else {
      for (const finding of result.findings) {
        const loc = `${finding.evidence.relativePath}${finding.evidence.selector ? ` (${finding.evidence.selector})` : ''}`;
        lines.push(`  - [${finding.severity.toUpperCase()}] ${finding.ruleId} · ${finding.title}`);
        lines.push(`    位置: ${loc}`);
        lines.push(`    摘要: ${finding.evidence.summary}`);
      }
    }
  }

  lines.push('');
  lines.push('-'.repeat(64));
  lines.push(
    `汇总 / Summary: 目标 ${results.length} 个 · 文件 ${totalFiles} 个 · 有效高危 ${totalEffectiveHigh} · 中危 ${totalEffectiveMedium} · 低危 ${totalEffectiveLow}${totalNotices > 0 ? ` · 能力提示 ${totalNotices}` : ''}`,
  );

  const raw = lines.join('\n');
  return redact ? redactSensitivePaths(raw) : raw;
};

const formatSarifOutput = (results: readonly ScanResult[], redact: boolean): string => {
  if (results.length === 1) {
    const single = results[0]!;
    const sarif = buildSarifReport(single);
    return redact ? redactSensitivePaths(sarif.sarifJson) : sarif.sarifJson;
  }

  const runs: unknown[] = [];
  for (const result of results) {
    const payload = buildFormattedReport(result, 'sarif', redact);
    const parsed = JSON.parse(payload.content) as { runs?: unknown[] };
    if (Array.isArray(parsed.runs)) {
      runs.push(...parsed.runs);
    }
  }

  const combined = JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs,
  }, null, 2);

  return redact ? redactSensitivePaths(combined) : combined;
};

const formatJsonOutput = (results: readonly ScanResult[], redact: boolean): string => {
  if (results.length === 1) {
    return buildFormattedReport(results[0]!, 'json', redact).content;
  }

  const perTarget = results.map((result) =>
    JSON.parse(buildFormattedReport(result, 'json', redact).content) as Record<string, unknown> & { findings?: unknown[] },
  );
  const combined = JSON.stringify({
    tool: 'AgentSec Scanner',
    version: APP_VERSION,
    exportedAt: new Date().toISOString(),
    redacted: redact,
    targetCount: results.length,
    filesScanned: results.reduce((sum, r) => sum + r.filesScanned, 0),
    counts: aggregateRawCounts(results),
    findings: perTarget.flatMap((entry) => (Array.isArray(entry.findings) ? entry.findings : [])),
    results: perTarget,
  }, null, 2);

  return redact ? redactSensitivePaths(combined) : combined;
};

const formatMarkdownOutput = (results: readonly ScanResult[], redact: boolean): string => {
  if (results.length === 0) {
    const emptyMd = '# AgentSec Scanner 安全扫描报告\n\n本次扫描未发现可检测的本地智能体目标。\n';
    return redact ? redactSensitivePaths(emptyMd) : emptyMd;
  }
  if (results.length === 1) {
    return buildFormattedReport(results[0]!, 'markdown', redact).content;
  }
  return results
    .map((result) => buildFormattedReport(result, 'markdown', redact).content)
    .join('\n\n---\n\n');
};

const formatCliOutput = (results: readonly ScanResult[], format: CliFormat, redact: boolean): string => {
  switch (format) {
    case 'sarif':
      return formatSarifOutput(results, redact);
    case 'json':
      return formatJsonOutput(results, redact);
    case 'markdown':
      return formatMarkdownOutput(results, redact);
    case 'text':
      return formatTextReport(results, redact);
  }
};

const exceedsFailOnThreshold = (results: readonly ScanResult[], failOn: CliFailOn): boolean => {
  if (failOn === 'none') return false;
  for (const result of results) {
    const effective = summarizeEffectiveRisks(result);
    if (failOn === 'high' && effective.high > 0) return true;
    if (failOn === 'medium' && (effective.high > 0 || effective.medium > 0)) return true;
    if (failOn === 'low' && (effective.high > 0 || effective.medium > 0 || effective.low > 0)) return true;
  }
  return false;
};

export async function runCli(argv: string[], deps: CliDependencies = {}): Promise<number> {
  const writeOut = deps.stdout ?? ((msg: string): void => {
    process.stdout.write(msg.endsWith('\n') ? msg : `${msg}\n`);
  });
  const writeErr = deps.stderr ?? ((msg: string): void => {
    process.stderr.write(msg.endsWith('\n') ? msg : `${msg}\n`);
  });
  const baseCwd = deps.cwd ?? process.cwd();

  const parsed = parseCliArgs(argv);
  if (parsed.error || !parsed.options) {
    writeErr(`${parsed.error ?? '命令行参数错误'}\n${CONCISE_USAGE}`);
    return 2;
  }

  const opts = parsed.options;
  if (opts.help) {
    writeOut(HELP_TEXT);
    return 0;
  }

  configureSiblingDeepPluginManifest();

  try {
    const targets: InternalTarget[] = [];
    const seenRoots = new Set<string>();
    const pushTarget = (target: InternalTarget): void => {
      const key = target.rootPath.toLowerCase();
      if (seenRoots.has(key)) return;
      seenRoots.add(key);
      targets.push(target);
    };

    if (opts.discover) {
      const discovered = await discoverTargets();
      for (const target of discovered) {
        pushTarget(target);
      }
    }

    for (const rawDir of opts.targets) {
      const resolvedDir = path.resolve(baseCwd, rawDir);
      try {
        const registered = await registerDirectoryTargets(resolvedDir);
        if (registered.length > 0) {
          for (const target of registered) pushTarget(target);
        } else {
          pushTarget(await registerManualSingleTarget(resolvedDir));
        }
      } catch (error) {
        writeErr(`无法加载扫描目标目录 "${rawDir}": ${error instanceof Error ? error.message : String(error)}`);
        return 2;
      }
    }

    const scanOptions: ScanOptions = {
      scanProfile: opts.profile,
      ...(opts.osv ? { enableOsvSupplyChain: true } : {}),
    };

    const results: ScanResult[] = [];
    for (const target of targets) {
      const result = await scanTarget(target, () => {}, scanOptions);
      results.push(result);
    }

    const formatted = formatCliOutput(results, opts.format, opts.redact);
    if (opts.outFile) {
      const resolvedOut = path.resolve(baseCwd, opts.outFile);
      try {
        await mkdir(path.dirname(resolvedOut), { recursive: true });
        await writeFile(resolvedOut, formatted.endsWith('\n') ? formatted : `${formatted}\n`, 'utf8');
      } catch (error) {
        writeErr(`无法写入输出文件 "${opts.outFile}": ${error instanceof Error ? error.message : String(error)}`);
        return 2;
      }
    } else {
      writeOut(formatted);
    }

    return exceedsFailOnThreshold(results, opts.failOn) ? 1 : 0;
  } finally {
    shutdownDeepPluginDaemon();
  }
}

const isExecutedAsMain = (): boolean => {
  if (process.env.VITEST) return false;
  if (typeof require === 'function' && typeof module !== 'undefined' && require.main === module) {
    return true;
  }
  const entry = process.argv[1];
  if (!entry) return false;
  const base = path.basename(entry).toLowerCase();
  return base === 'cli.cjs' || base === 'scan-cli.ts' || base === 'scan-cli.js';
};

if (isExecutedAsMain()) {
  void runCli(process.argv.slice(2))
    .then((code) => {
      closeSharedScanCache();
      process.exitCode = code;
    })
    .catch((error: unknown) => {
      shutdownDeepPluginDaemon();
      closeSharedScanCache();
      process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 2;
    });
}
