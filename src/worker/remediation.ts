import { createHash, randomUUID } from 'node:crypto';
import { chmod, lstat, mkdir, readFile, realpath, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';

import type {
  BatchRemediationItemPreview,
  BatchRemediationPreview,
  McpDisablePreview,
  QuarantineItem,
  RemediationActionKind,
  RemediationItem,
  RemediationPlan,
  RemediationPreview,
  RemediationRecipeId,
  RemediationTransaction,
  ScanResult,
  Severity,
} from '../shared/contracts';
import type { InternalTarget } from './discovery';
import {
  moveToQuarantine,
  resolveFileQuarantineTarget,
  resolveSkillQuarantineDir,
  restoreFromQuarantine,
} from './quarantine';
import {
  buildCompactDiffLines,
  collectRelatedFindingsForPreview,
  computeFilePatch,
  extractMcpServerNameFromSelector,
  locateMcpServerObject,
  RECIPE_METADATA,
} from './remediation-recipes';

interface ChmodChangeRecord {
  kind?: 'chmod';
  relativePath: string;
  previousMode: number;
  contentHash: string;
}

interface FileBackupChangeRecord {
  kind: 'file-backup';
  relativePath: string;
  backupPath: string;
  afterHash: string;
  label: string;
  serverName?: string;
}

interface QuarantineChangeRecord {
  kind: 'quarantine';
  quarantineKind: 'skill' | 'file';
  relativePath: string;
  quarantinePath: string;
  manifestHash: string;
  fileCount: number;
  reason?: string;
  ruleIds?: string[];
  restored?: boolean;
  purged?: boolean;
}

type ChangeRecord = ChmodChangeRecord | FileBackupChangeRecord | QuarantineChangeRecord;

interface StoredTransaction extends RemediationTransaction {
  changes: ChangeRecord[];
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const digestBuffer = (buf: Buffer): string =>
  createHash('sha256').update(buf).digest('hex');

const digestFile = async (filePath: string): Promise<string> =>
  digestBuffer(await readFile(filePath));

const resolveInside = async (rootPath: string, relativePath: string): Promise<string> => {
  const resolved = path.resolve(rootPath, relativePath);
  const normalizedRoot = `${path.resolve(rootPath)}${path.sep}`;
  if (!`${resolved}${path.sep}`.startsWith(normalizedRoot)) {
    throw new Error('修复目标超出智能体目录，已拒绝操作。');
  }
  const [canonicalRoot, canonicalTarget] = await Promise.all([realpath(rootPath), realpath(resolved)]);
  if (!`${canonicalTarget}${path.sep}`.startsWith(`${canonicalRoot}${path.sep}`)) {
    throw new Error('修复目标通过符号链接超出智能体目录，已拒绝操作。');
  }
  return canonicalTarget;
};

export const extractMcpServerName = extractMcpServerNameFromSelector;

const isKnownRecipeId = (value: string | undefined): value is RemediationRecipeId =>
  Boolean(value && value in RECIPE_METADATA);

const summarizeMcpEndpoint = (server: Record<string, unknown>): string => {
  const command = typeof server.command === 'string' ? server.command.trim() : '';
  const args = Array.isArray(server.args)
    ? server.args.map((item) => String(item)).filter(Boolean).slice(0, 3)
    : [];
  if (command) {
    return [command, ...args].join(' ').slice(0, 180);
  }
  const rawUrl = String(server.url ?? server.serverUrl ?? server.httpUrl ?? '').trim();
  if (rawUrl) {
    try {
      const parsed = new URL(rawUrl);
      return `${parsed.protocol}//${parsed.host}${parsed.pathname}`.slice(0, 180);
    } catch {
      return rawUrl.slice(0, 180);
    }
  }
  return '（未声明启动命令或远端地址）';
};

const FILE_PATCH_RECIPES = new Set<RemediationRecipeId>([
  'strip-unicode-poisoning',
  'add-mcp-timeout',
  'disable-mcp-server',
  'harden-json-config',
  'harden-toml-config',
  'remove-dangerous-hook',
]);

const MAX_CACHED_PLANS = 200;

export class RemediationStore {
  private readonly plans = new Map<string, RemediationPlan>();
  private readonly transactions = new Map<string, StoredTransaction>();
  private writeQueue: Promise<void> = Promise.resolve();

  public constructor(private readonly dataDirectory: string) {}

  private rememberPlan(plan: RemediationPlan): RemediationPlan {
    this.plans.delete(plan.id);
    this.plans.set(plan.id, plan);
    while (this.plans.size > MAX_CACHED_PLANS) {
      const oldest = this.plans.keys().next().value;
      if (oldest === undefined) break;
      this.plans.delete(oldest);
    }
    return plan;
  }

  public async initialize(): Promise<void> {
    try {
      const source = path.join(this.dataDirectory, 'remediation-history.json');
      const saved = JSON.parse(await readFile(source, 'utf8')) as StoredTransaction[];
      for (const transaction of saved) this.transactions.set(transaction.id, transaction);
    } catch {
      // A missing or unreadable history file must not prevent a scan from starting.
    }
  }

  public getPlan(planId: string): RemediationPlan | undefined {
    return this.plans.get(planId);
  }

  public createPlan(scan: ScanResult): RemediationPlan {
    const items: RemediationItem[] = [];
    const seenSanitizePaths = new Set<string>();
    const seenChmodPaths = new Set<string>();

    for (const finding of scan.findings) {
      if (finding.fixability !== 'safe' || !finding.recipeId) continue;
      if (finding.recipeId === 'strip-unicode-poisoning') {
        if (seenSanitizePaths.has(finding.evidence.relativePath)) continue;
        seenSanitizePaths.add(finding.evidence.relativePath);
      }
      if (finding.recipeId === 'tighten-file-permissions') {
        if (seenChmodPaths.has(finding.evidence.relativePath)) continue;
        seenChmodPaths.add(finding.evidence.relativePath);
      }
      const serverName = extractMcpServerNameFromSelector(finding.evidence.selector);
      items.push({
        findingId: finding.id,
        title: finding.title,
        relativePath: finding.evidence.relativePath,
        recipeId: finding.recipeId,
        ruleId: finding.ruleId,
        ...(serverName ? { serverName } : {}),
        ...(finding.evidence.selector ? { selector: finding.evidence.selector } : {}),
      });
    }

    const plan: RemediationPlan = {
      id: `plan_${randomUUID()}`,
      scanId: scan.id,
      targetId: scan.target.id,
      createdAt: new Date().toISOString(),
      items,
    };
    return this.rememberPlan(plan);
  }

  public async createMcpDisablePlan(
    scan: ScanResult,
    findingId: string,
    target: InternalTarget,
  ): Promise<McpDisablePreview> {
    const finding = scan.findings.find((item) => item.id === findingId);
    if (!finding) throw new Error('未找到对应的告警项，请重新扫描后再试。');
    if (finding.recipeId !== 'disable-mcp-server') {
      throw new Error('该告警当前不支持自动停用 MCP 操作。');
    }
    const serverName = extractMcpServerName(finding.evidence.selector);
    if (!serverName) {
      throw new Error('无法从告警证据中定位具体的 MCP 服务名称。');
    }
    if (!finding.evidence.relativePath.toLowerCase().endsWith('.json')) {
      throw new Error('当前仅支持修改标准 JSON 格式的 MCP 配置文件。');
    }

    const filePath = await resolveInside(target.rootPath, finding.evidence.relativePath);
    const rawText = await readFile(filePath, 'utf8');
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      throw new Error('该配置文件包含非标准 JSON 语法（如注释或尾逗号），为避免破坏原格式已拒绝自动修改。');
    }
    if (!isRecord(parsed)) {
      throw new Error('MCP 配置文件根节点不是有效 JSON 对象。');
    }
    const serverObj = locateMcpServerObject(parsed, serverName);
    if (!serverObj) {
      throw new Error(`未在配置文件中找到名为“${serverName}”的 MCP 服务定义。`);
    }

    const relatedFindings = scan.findings.filter(
      (item) =>
        item.evidence.relativePath === finding.evidence.relativePath
        && extractMcpServerName(item.evidence.selector) === serverName,
    );
    const impactedRules = [...new Set(relatedFindings.map((item) => item.ruleId))];
    const commandOrUrl = summarizeMcpEndpoint(serverObj);

    const plan: RemediationPlan = {
      id: `plan_${randomUUID()}`,
      scanId: scan.id,
      targetId: target.summary.id,
      createdAt: new Date().toISOString(),
      items: [
        {
          findingId: finding.id,
          title: `停用 MCP 服务：${serverName}`,
          relativePath: finding.evidence.relativePath,
          recipeId: 'disable-mcp-server',
          ruleId: finding.ruleId,
          serverName,
          ...(finding.evidence.selector ? { selector: finding.evidence.selector } : {}),
        },
      ],
    };
    this.plans.set(plan.id, plan);

    return {
      planId: plan.id,
      scanId: scan.id,
      targetId: target.summary.id,
      findingId: finding.id,
      relativePath: finding.evidence.relativePath,
      serverName,
      commandOrUrl,
      impactedFindingCount: relatedFindings.length,
      impactedRules,
      summary: `将在 ${finding.evidence.relativePath} 中为 MCP 服务“${serverName}”写入 disabled: true（保留原配置备份，可随时一键恢复）。停用后该 MCP 提供的工具将暂停加载，预计可消除 ${relatedFindings.length} 条关联风险。`,
    };
  }

  public async createRemediationPreview(
    scan: ScanResult,
    findingId: string,
    target: InternalTarget,
  ): Promise<RemediationPreview> {
    const finding = scan.findings.find((item) => item.id === findingId);
    if (!finding) throw new Error('未找到对应的告警项，请重新扫描后再试。');
    if (!isKnownRecipeId(finding.recipeId)) {
      throw new Error('该告警目前仅支持手工核查，暂未提供自动修复方案。');
    }

    const recipeId = finding.recipeId;
    const meta = RECIPE_METADATA[recipeId];
    const serverName = extractMcpServerNameFromSelector(finding.evidence.selector);

    if (recipeId === 'tighten-file-permissions') {
      await resolveInside(target.rootPath, finding.evidence.relativePath);
      const plan = this.registerSingleItemPlan(scan, target, {
        findingId: finding.id,
        title: `${meta.actionLabel}：${finding.evidence.relativePath}`,
        relativePath: finding.evidence.relativePath,
        recipeId,
        ruleId: finding.ruleId,
        ...(finding.evidence.selector ? { selector: finding.evidence.selector } : {}),
      });
      return {
        planId: plan.id,
        scanId: scan.id,
        targetId: target.summary.id,
        findingId: finding.id,
        recipeId,
        actionKind: meta.actionKind,
        actionLabel: meta.actionLabel,
        relativePath: finding.evidence.relativePath,
        summary: `将 ${finding.evidence.relativePath} 的权限收敛为 0600（仅当前用户可读写），原权限记录会自动保存以支持一键恢复。`,
        userImpact: meta.userImpact,
        impactedFindingCount: 1,
        impactedRules: [finding.ruleId],
        reversible: true,
      };
    }

    if (recipeId === 'quarantine-skill' || recipeId === 'quarantine-file') {
      const resolved = recipeId === 'quarantine-skill'
        ? await resolveSkillQuarantineDir(target.rootPath, finding.evidence.relativePath)
        : await resolveFileQuarantineTarget(target.rootPath, finding.evidence.relativePath);

      const related = collectRelatedFindingsForPreview(scan.findings, finding, recipeId, resolved.sourceRelativePath);
      const impactedRules = [...new Set(related.map((item) => item.ruleId))];
      const plan = this.registerSingleItemPlan(scan, target, {
        findingId: finding.id,
        title: `${meta.actionLabel}：${resolved.sourceRelativePath}`,
        relativePath: resolved.sourceRelativePath,
        recipeId,
        ruleId: finding.ruleId,
        ...(finding.evidence.selector ? { selector: finding.evidence.selector } : {}),
      });

      const summary = resolved.kind === 'skill'
        ? `将技能目录 ${resolved.sourceRelativePath}（共 ${resolved.fileCount} 个文件）整体移入本机隔离区并记录 SHA-256 清单，预计消除 ${related.length} 条关联风险。`
        : `将可疑文件 ${resolved.sourceRelativePath} 移入本机隔离区并记录 SHA-256 哈希，预计消除 ${related.length} 条关联风险。`;

      return {
        planId: plan.id,
        scanId: scan.id,
        targetId: target.summary.id,
        findingId: finding.id,
        recipeId,
        actionKind: 'quarantine',
        actionLabel: meta.actionLabel,
        relativePath: resolved.sourceRelativePath,
        summary,
        userImpact: meta.userImpact,
        impactedFindingCount: related.length,
        impactedRules,
        reversible: true,
        quarantineInfo: {
          kind: resolved.kind,
          sourceRelativePath: resolved.sourceRelativePath,
          fileCount: resolved.fileCount,
        },
      };
    }

    if (FILE_PATCH_RECIPES.has(recipeId)) {
      const filePath = await resolveInside(target.rootPath, finding.evidence.relativePath);
      const rawText = await readFile(filePath, 'utf8');
      const patch = computeFilePatch(recipeId, rawText, {
        relativePath: finding.evidence.relativePath,
        ruleId: finding.ruleId,
        ...(finding.evidence.selector ? { selector: finding.evidence.selector } : {}),
        ...(serverName ? { serverName } : {}),
      });

      const diffLines = buildCompactDiffLines(
        patch.displayDiffBefore ?? rawText,
        patch.displayDiffAfter ?? patch.updatedText,
      );
      const related = collectRelatedFindingsForPreview(scan.findings, finding, recipeId);
      const impactedRules = [...new Set(related.map((item) => item.ruleId))];

      const actionLabel = recipeId === 'disable-mcp-server' && serverName
        ? `停用 MCP 服务：${serverName}`
        : recipeId === 'add-mcp-timeout' && serverName
          ? `为 ${serverName} 补全超时保护`
          : meta.actionLabel;

      const plan = this.registerSingleItemPlan(scan, target, {
        findingId: finding.id,
        title: actionLabel,
        relativePath: finding.evidence.relativePath,
        recipeId,
        ruleId: finding.ruleId,
        ...(serverName ? { serverName } : {}),
        ...(finding.evidence.selector ? { selector: finding.evidence.selector } : {}),
      });

      const warnings = [...patch.warnings];
      if (recipeId === 'disable-mcp-server' && serverName) {
        try {
          const parsed = JSON.parse(rawText) as Record<string, unknown>;
          const serverObj = locateMcpServerObject(parsed, serverName);
          if (serverObj) {
            warnings.push(`待停用启动命令 / 地址：${summarizeMcpEndpoint(serverObj)}`);
          }
        } catch {
          // Already validated in computeFilePatch.
        }
      }

      return {
        planId: plan.id,
        scanId: scan.id,
        targetId: target.summary.id,
        findingId: finding.id,
        recipeId,
        actionKind: meta.actionKind,
        actionLabel,
        relativePath: finding.evidence.relativePath,
        summary: patch.summary,
        userImpact: patch.userImpact,
        impactedFindingCount: related.length,
        impactedRules,
        reversible: true,
        ...(warnings.length > 0 ? { warnings } : {}),
        ...(diffLines.length > 0 ? { diffLines } : {}),
      };
    }

    throw new Error(`暂不支持该修复方案：${recipeId}`);
  }

  public async createBatchRemediationPreview(
    scan: ScanResult,
    target: InternalTarget,
  ): Promise<BatchRemediationPreview> {
    const items: BatchRemediationItemPreview[] = [];
    const seenKeys = new Set<string>();
    const severityOrder: Record<Severity, number> = { high: 3, medium: 2, low: 1 };

    for (const finding of scan.findings) {
      if (!isKnownRecipeId(finding.recipeId)) continue;
      const recipeId = finding.recipeId;
      const serverName = extractMcpServerNameFromSelector(finding.evidence.selector);

      let dedupeKey: string;
      if (recipeId === 'strip-unicode-poisoning' || recipeId === 'tighten-file-permissions' || recipeId === 'quarantine-file') {
        dedupeKey = `${recipeId}:${finding.evidence.relativePath}`;
      } else if (recipeId === 'disable-mcp-server') {
        dedupeKey = `${recipeId}:${finding.evidence.relativePath}:${serverName ?? finding.id}`;
      } else if (recipeId === 'quarantine-skill') {
        try {
          const resolved = await resolveSkillQuarantineDir(target.rootPath, finding.evidence.relativePath);
          dedupeKey = `${recipeId}:${resolved.sourceRelativePath}`;
        } catch {
          continue;
        }
      } else {
        dedupeKey = `${recipeId}:${finding.evidence.relativePath}:${finding.ruleId}:${finding.evidence.selector ?? ''}`;
      }

      if (seenKeys.has(dedupeKey)) continue;
      seenKeys.add(dedupeKey);

      try {
        const preview = await this.createRemediationPreview(scan, finding.id, target);
        // Clean up temporary single-item plan created by preview helper so memory stays tight.
        this.plans.delete(preview.planId);
        const isSafe = finding.fixability === 'safe';
        items.push({
          findingId: finding.id,
          ruleId: finding.ruleId,
          title: finding.title,
          severity: finding.severity,
          recipeId: preview.recipeId,
          actionKind: preview.actionKind,
          actionLabel: preview.actionLabel,
          relativePath: preview.relativePath,
          defaultSelected: isSafe,
          group: isSafe ? 'safe' : 'confirm',
          summary: preview.summary,
          userImpact: preview.userImpact,
          impactedFindingCount: preview.impactedFindingCount,
          impactedRules: preview.impactedRules,
          ...(preview.diffLines ? { diffLines: preview.diffLines } : {}),
          ...(preview.quarantineInfo ? { quarantineInfo: preview.quarantineInfo } : {}),
        });
      } catch {
        // Skip items whose underlying file cannot be safely auto-patched.
      }
    }

    items.sort((a, b) => {
      if (a.group !== b.group) return a.group === 'safe' ? -1 : 1;
      return severityOrder[b.severity] - severityOrder[a.severity];
    });

    const safeCount = items.filter((item) => item.group === 'safe').length;
    return {
      scanId: scan.id,
      targetId: target.summary.id,
      items,
      safeCount,
      confirmCount: items.length - safeCount,
    };
  }

  public async createSelectedPlan(
    scan: ScanResult,
    findingIds: readonly string[],
    target: InternalTarget,
  ): Promise<RemediationPlan> {
    const selectedSet = new Set(findingIds);
    const selectedFindings = scan.findings.filter((item) => selectedSet.has(item.id) && isKnownRecipeId(item.recipeId));
    if (selectedFindings.length === 0) {
      throw new Error('请至少勾选一项可修复的风险后再执行。');
    }

    const quarantinedSkillDirs = new Set<string>();
    const quarantineItems: RemediationItem[] = [];
    const otherItems: RemediationItem[] = [];
    const seenKeys = new Set<string>();

    for (const finding of selectedFindings) {
      const recipeId = finding.recipeId as RemediationRecipeId;
      if (recipeId === 'quarantine-skill') {
        const resolved = await resolveSkillQuarantineDir(target.rootPath, finding.evidence.relativePath);
        const key = `quarantine-skill:${resolved.sourceRelativePath}`;
        if (seenKeys.has(key)) continue;
        seenKeys.add(key);
        quarantinedSkillDirs.add(resolved.sourceRelativePath);
        quarantineItems.push({
          findingId: finding.id,
          title: finding.title,
          relativePath: resolved.sourceRelativePath,
          recipeId,
          ruleId: finding.ruleId,
          ...(finding.evidence.selector ? { selector: finding.evidence.selector } : {}),
        });
      } else if (recipeId === 'quarantine-file') {
        const resolved = await resolveFileQuarantineTarget(target.rootPath, finding.evidence.relativePath);
        const key = `quarantine-file:${resolved.sourceRelativePath}`;
        if (seenKeys.has(key)) continue;
        seenKeys.add(key);
        quarantineItems.push({
          findingId: finding.id,
          title: finding.title,
          relativePath: resolved.sourceRelativePath,
          recipeId,
          ruleId: finding.ruleId,
          ...(finding.evidence.selector ? { selector: finding.evidence.selector } : {}),
        });
      }
    }

    for (const finding of selectedFindings) {
      const recipeId = finding.recipeId as RemediationRecipeId;
      if (recipeId === 'quarantine-skill' || recipeId === 'quarantine-file') continue;
      // Skip redundant file-level patches inside a skill directory that is being quarantined as a whole.
      const insideQuarantinedSkill = [...quarantinedSkillDirs].some(
        (dir) => finding.evidence.relativePath === dir || finding.evidence.relativePath.startsWith(`${dir}/`),
      );
      if (insideQuarantinedSkill) continue;

      const serverName = extractMcpServerNameFromSelector(finding.evidence.selector);
      const key = recipeId === 'strip-unicode-poisoning' || recipeId === 'tighten-file-permissions'
        ? `${recipeId}:${finding.evidence.relativePath}`
        : recipeId === 'disable-mcp-server'
          ? `${recipeId}:${finding.evidence.relativePath}:${serverName ?? finding.id}`
          : `${recipeId}:${finding.evidence.relativePath}:${finding.ruleId}:${finding.evidence.selector ?? ''}`;
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);

      otherItems.push({
        findingId: finding.id,
        title: finding.title,
        relativePath: finding.evidence.relativePath,
        recipeId,
        ruleId: finding.ruleId,
        ...(serverName ? { serverName } : {}),
        ...(finding.evidence.selector ? { selector: finding.evidence.selector } : {}),
      });
    }

    const plan: RemediationPlan = {
      id: `plan_${randomUUID()}`,
      scanId: scan.id,
      targetId: target.summary.id,
      createdAt: new Date().toISOString(),
      items: [...otherItems, ...quarantineItems],
    };
    return this.rememberPlan(plan);
  }

  public async apply(
    planId: string,
    target: InternalTarget,
  ): Promise<RemediationTransaction> {
    const plan = this.plans.get(planId);
    if (!plan || plan.targetId !== target.summary.id) throw new Error('修复计划已失效，请重新扫描。');
    const changes: ChangeRecord[] = [];
    const primaryKind = this.inferPlanActionKind(plan);
    const transaction: StoredTransaction = {
      id: `tx_${randomUUID()}`,
      planId,
      targetId: target.summary.id,
      createdAt: new Date().toISOString(),
      status: 'applied',
      ...(primaryKind ? { actionKind: primaryKind } : {}),
      changedCount: 0,
      message: plan.items.length === 0 ? '没有可执行的修复项。' : '安全修复已完成。',
      changes,
    };

    const fileBackupByPath = new Map<string, FileBackupChangeRecord>();

    try {
      const summaryLabels: string[] = [];
      let appliedOperations = 0;

      for (let idx = 0; idx < plan.items.length; idx += 1) {
        const item = plan.items[idx]!;
        if (!isKnownRecipeId(item.recipeId)) {
          throw new Error(`未知修复配方：${item.recipeId}`);
        }
        const recipeId = item.recipeId;

        if (recipeId === 'tighten-file-permissions') {
          const filePath = await resolveInside(target.rootPath, item.relativePath);
          const stats = await lstat(filePath);
          changes.push({
            kind: 'chmod',
            relativePath: item.relativePath,
            previousMode: stats.mode & 0o777,
            contentHash: await digestFile(filePath),
          });
          await chmod(filePath, 0o600);
          appliedOperations += 1;
          summaryLabels.push(`收紧权限 ${item.relativePath}`);
          continue;
        }

        if (recipeId === 'quarantine-skill' || recipeId === 'quarantine-file') {
          const resolved = recipeId === 'quarantine-skill'
            ? await resolveSkillQuarantineDir(target.rootPath, item.relativePath)
            : await resolveFileQuarantineTarget(target.rootPath, item.relativePath);
          const quarantineEntryDir = path.join(this.dataDirectory, 'quarantine', `${transaction.id}-${idx}`);
          const moved = await moveToQuarantine(
            resolved.sourceAbs,
            quarantineEntryDir,
            resolved.sourceRelativePath,
            resolved.kind,
          );
          changes.push({
            kind: 'quarantine',
            quarantineKind: resolved.kind,
            relativePath: resolved.sourceRelativePath,
            quarantinePath: moved.quarantinePath,
            manifestHash: moved.manifestHash,
            fileCount: moved.fileCount,
            reason: item.title,
            ...(item.ruleId ? { ruleIds: [item.ruleId] } : {}),
          });
          appliedOperations += 1;
          summaryLabels.push(
            resolved.kind === 'skill'
              ? `已隔离技能目录 ${resolved.sourceRelativePath}（${moved.fileCount} 个文件）`
              : `已隔离可疑文件 ${resolved.sourceRelativePath}`,
          );
          continue;
        }

        if (FILE_PATCH_RECIPES.has(recipeId)) {
          const filePath = await resolveInside(target.rootPath, item.relativePath);
          const originalBytes = await readFile(filePath);
          const originalText = originalBytes.toString('utf8');
          const serverName = item.serverName ?? extractMcpServerName(item.selector);
          const patch = computeFilePatch(recipeId, originalText, {
            relativePath: item.relativePath,
            ...(item.ruleId ? { ruleId: item.ruleId } : {}),
            ...(item.selector ? { selector: item.selector } : {}),
            ...(serverName ? { serverName } : {}),
          });

          if (patch.updatedText === originalText) {
            continue;
          }

          const updatedBytes = Buffer.from(patch.updatedText, 'utf8');
          const existingRecord = fileBackupByPath.get(item.relativePath);
          if (existingRecord) {
            await writeFile(filePath, updatedBytes);
            existingRecord.afterHash = digestBuffer(updatedBytes);
          } else {
            const backupDir = path.join(this.dataDirectory, 'remediation-backups');
            await mkdir(backupDir, { recursive: true, mode: 0o700 });
            const ext = path.extname(item.relativePath) || '.bak';
            const backupPath = path.join(backupDir, `${transaction.id}-${idx}${ext}`);
            await writeFile(backupPath, originalBytes, { mode: 0o600 });
            await writeFile(filePath, updatedBytes);

            const label = recipeId === 'disable-mcp-server' && serverName
              ? `MCP 服务 ${serverName}`
              : item.relativePath;
            const record: FileBackupChangeRecord = {
              kind: 'file-backup',
              relativePath: item.relativePath,
              backupPath,
              afterHash: digestBuffer(updatedBytes),
              label,
              ...(serverName ? { serverName } : {}),
            };
            changes.push(record);
            fileBackupByPath.set(item.relativePath, record);
          }

          appliedOperations += 1;
          if (recipeId === 'disable-mcp-server' && serverName) {
            summaryLabels.push(`已停用 MCP 服务：${serverName}`);
          } else if (recipeId === 'add-mcp-timeout' && serverName) {
            summaryLabels.push(`已为 MCP 服务 ${serverName} 补全超时`);
          } else if (recipeId === 'strip-unicode-poisoning') {
            summaryLabels.push(`已清除 ${item.relativePath} 隐写字符`);
          } else if (recipeId === 'remove-dangerous-hook') {
            summaryLabels.push(`已移除 ${item.relativePath} 危险 Hook`);
          } else {
            summaryLabels.push(`已加固 ${item.relativePath}`);
          }
        }
      }

      transaction.changedCount = appliedOperations;
      if (summaryLabels.length > 0) {
        const previewText = summaryLabels.slice(0, 3).join('、');
        const suffix = summaryLabels.length > 3 ? ` 等 ${summaryLabels.length} 项` : '';
        transaction.message = `${previewText}${suffix}（已自动备份，支持一键恢复）。`;
      }
    } catch (error) {
      for (const change of [...changes].reverse()) {
        if (change.kind === 'file-backup') {
          await Promise.all([
            resolveInside(target.rootPath, change.relativePath),
            readFile(change.backupPath),
          ])
            .then(([filePath, originalBytes]) => writeFile(filePath, originalBytes))
            .catch(() => undefined);
        } else if (change.kind === 'quarantine') {
          await restoreFromQuarantine(
            target.rootPath,
            change.relativePath,
            change.quarantinePath,
            change.manifestHash,
            change.quarantineKind,
          ).catch(() => undefined);
        } else {
          await resolveInside(target.rootPath, change.relativePath)
            .then((filePath) => chmod(filePath, change.previousMode))
            .catch(() => undefined);
        }
      }
      transaction.status = 'failed';
      transaction.changedCount = 0;
      transaction.message = error instanceof Error ? error.message : '修复失败。';
    }

    this.transactions.set(transaction.id, transaction);
    await this.persist();
    return this.publicTransaction(transaction);
  }

  public async rollback(transactionId: string, target: InternalTarget): Promise<RemediationTransaction> {
    const original = this.transactions.get(transactionId);
    if (!original || original.targetId !== target.summary.id) throw new Error('未找到可回滚的修复记录。');
    if (original.status !== 'applied') throw new Error('该修复记录当前不可回滚。');

    const activeChanges = original.changes.filter(
      (change) => !(change.kind === 'quarantine' && (change.purged || change.restored)),
    );
    if (activeChanges.length === 0) {
      throw new Error('该记录中的隔离项已还原或已彻底删除，无可回滚内容。');
    }

    for (const change of activeChanges) {
      if (change.kind === 'quarantine') continue;
      const filePath = await resolveInside(target.rootPath, change.relativePath);
      const expectedHash = change.kind === 'file-backup' ? change.afterHash : change.contentHash;
      if (await digestFile(filePath) !== expectedHash) {
        throw new Error('目标文件在修复后已发生变化，为避免覆盖新内容，已停止回滚。');
      }
    }

    const restoredLabels: string[] = [];
    let restoredQuarantine = false;

    for (const change of [...activeChanges].reverse()) {
      if (change.kind === 'quarantine') {
        await restoreFromQuarantine(
          target.rootPath,
          change.relativePath,
          change.quarantinePath,
          change.manifestHash,
          change.quarantineKind,
        );
        restoredQuarantine = true;
        restoredLabels.push(change.relativePath);
      } else if (change.kind === 'file-backup') {
        const filePath = await resolveInside(target.rootPath, change.relativePath);
        const backupBytes = await readFile(change.backupPath);
        await writeFile(filePath, backupBytes);
        restoredLabels.push(change.label || change.serverName || change.relativePath);
      } else {
        const filePath = await resolveInside(target.rootPath, change.relativePath);
        await chmod(filePath, change.previousMode);
      }
    }

    original.status = 'rolled_back';
    if (restoredQuarantine) {
      original.message = `已从隔离区还原：${restoredLabels.join('、')}。`;
    } else if (restoredLabels.length > 0) {
      original.message = `已恢复原配置 / 文件内容：${restoredLabels.join('、')}。`;
    } else {
      original.message = '修复已回滚，原文件权限已恢复。';
    }
    await this.persist();
    return this.publicTransaction(original);
  }

  public list(): RemediationTransaction[] {
    return [...this.transactions.values()]
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((item) => this.publicTransaction(item));
  }

  public listQuarantine(getTargetName: (targetId: string) => string): QuarantineItem[] {
    const items: QuarantineItem[] = [];
    const sorted = [...this.transactions.values()].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    for (const tx of sorted) {
      for (const change of tx.changes) {
        if (change.kind !== 'quarantine') continue;
        const status: QuarantineItem['status'] = change.purged
          ? 'purged'
          : (change.restored || tx.status === 'rolled_back')
            ? 'restored'
            : 'quarantined';
        items.push({
          transactionId: tx.id,
          targetId: tx.targetId,
          targetName: getTargetName(tx.targetId),
          kind: change.quarantineKind,
          sourceRelativePath: change.relativePath,
          fileCount: change.fileCount,
          quarantinedAt: tx.createdAt,
          reason: change.reason ?? tx.message,
          ruleIds: change.ruleIds ?? [],
          status,
        });
      }
    }
    return items;
  }

  public getQuarantineDetails(
    transactionId: string,
    sourceRelativePath?: string,
  ): {
    targetId: string;
    quarantineKind: 'skill' | 'file';
    relativePath: string;
    reason: string;
    ruleIds: string[];
  } | undefined {
    const tx = this.transactions.get(transactionId);
    if (!tx) return undefined;
    const change = tx.changes.find(
      (item): item is QuarantineChangeRecord =>
        item.kind === 'quarantine'
        && (!sourceRelativePath || item.relativePath === sourceRelativePath),
    );
    if (!change) return undefined;
    return {
      targetId: tx.targetId,
      quarantineKind: change.quarantineKind,
      relativePath: change.relativePath,
      reason: change.reason ?? tx.message,
      ruleIds: change.ruleIds ?? [],
    };
  }

  public async restoreQuarantineOnly(
    transactionId: string,
    target: InternalTarget,
    sourceRelativePath?: string,
  ): Promise<RemediationTransaction> {
    const original = this.transactions.get(transactionId);
    if (!original || original.targetId !== target.summary.id) {
      throw new Error('未找到对应的隔离记录。');
    }
    const quarantineChanges = original.changes.filter(
      (item): item is QuarantineChangeRecord =>
        item.kind === 'quarantine'
        && !item.purged
        && !item.restored
        && (!sourceRelativePath || item.relativePath === sourceRelativePath),
    );
    if (quarantineChanges.length === 0) {
      throw new Error('该隔离项已还原或已被彻底删除。');
    }

    const restoredPaths: string[] = [];
    for (const change of [...quarantineChanges].reverse()) {
      await restoreFromQuarantine(
        target.rootPath,
        change.relativePath,
        change.quarantinePath,
        change.manifestHash,
        change.quarantineKind,
      );
      change.restored = true;
      restoredPaths.push(change.relativePath);
    }

    const hasRemainingActive = original.changes.some(
      (change) => change.kind !== 'quarantine' || (!change.purged && !change.restored),
    );
    if (!hasRemainingActive) {
      original.status = 'rolled_back';
      original.message = `已从隔离区还原：${restoredPaths.join('、')}。`;
    } else {
      original.message = `${original.message}（隔离项 ${restoredPaths.join('、')} 已单独还原）`;
    }
    await this.persist();
    return this.publicTransaction(original);
  }

  public async purgeQuarantine(
    transactionId: string,
    target: InternalTarget,
    sourceRelativePath?: string,
  ): Promise<void> {
    const original = this.transactions.get(transactionId);
    if (!original || original.targetId !== target.summary.id) {
      throw new Error('未找到对应的隔离记录。');
    }
    if (original.status !== 'applied') {
      throw new Error('该隔离项已还原或不可彻底删除。');
    }
    const quarantineChanges = original.changes.filter(
      (item): item is QuarantineChangeRecord =>
        item.kind === 'quarantine'
        && !item.purged
        && !item.restored
        && (!sourceRelativePath || item.relativePath === sourceRelativePath),
    );
    if (quarantineChanges.length === 0) {
      throw new Error('该记录中没有待清理的隔离文件。');
    }

    const purgedPaths: string[] = [];
    for (const change of quarantineChanges) {
      await rm(change.quarantinePath, { recursive: true, force: true });
      change.purged = true;
      purgedPaths.push(change.relativePath);
    }
    const hasRemainingActive = original.changes.some(
      (change) => change.kind !== 'quarantine' || (!change.purged && !change.restored),
    );
    if (!hasRemainingActive) {
      original.status = 'rolled_back';
    }
    original.message = `已从隔离区彻底删除：${purgedPaths.join('、')}。`;
    await this.persist();
  }

  private registerSingleItemPlan(
    scan: ScanResult,
    target: InternalTarget,
    item: RemediationItem,
  ): RemediationPlan {
    const plan: RemediationPlan = {
      id: `plan_${randomUUID()}`,
      scanId: scan.id,
      targetId: target.summary.id,
      createdAt: new Date().toISOString(),
      items: [item],
    };
    return this.rememberPlan(plan);
  }

  private inferPlanActionKind(plan: RemediationPlan): RemediationActionKind | undefined {
    const first = plan.items[0];
    if (!first || !isKnownRecipeId(first.recipeId)) return undefined;
    return RECIPE_METADATA[first.recipeId].actionKind;
  }

  private publicTransaction(item: StoredTransaction): RemediationTransaction {
    const { changes: _privateChanges, ...safe } = item;
    return safe;
  }

  private async persist(): Promise<void> {
    const payload = JSON.stringify([...this.transactions.values()], null, 2);
    const destination = path.join(this.dataDirectory, 'remediation-history.json');
    this.writeQueue = this.writeQueue.then(async () => {
      await mkdir(this.dataDirectory, { recursive: true, mode: 0o700 });
      const tempPath = `${destination}.${process.pid}.${randomUUID()}.tmp`;
      await writeFile(tempPath, payload, { encoding: 'utf8', mode: 0o600 });
      await rename(tempPath, destination);
    });
    await this.writeQueue;
  }
}
