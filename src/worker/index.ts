import { createInterface } from 'node:readline';
import path from 'node:path';

import type {
  RemediationTransaction,
  ScanProgressEvent,
  WorkerMessage,
  WorkerMessageInput,
  WorkerRequest,
} from '../shared/contracts';
import { WORKER_SCHEMA_VERSION } from '../shared/contracts';
import { workerRequestSchema } from '../shared/schemas';
import { discoverTargets, registerTarget, type InternalTarget } from './discovery';
import { buildFindingPreview, resolveSafeFindingPath } from './finding-inspector';
import { RemediationStore } from './remediation';
import { buildSarifReport } from './sarif';
import { scanTarget } from './scanner';
import { WorkerStateStore } from './state-store';
import { TrustStore } from './trust-store';

const dataDirectory = process.env.AGENTSEC_DATA_DIR ?? path.join(process.cwd(), '.agentsec-data');
const remediation = new RemediationStore(dataDirectory);
const stateStore = new WorkerStateStore(dataDirectory);
const trustStore = new TrustStore(dataDirectory);
const ready = Promise.all([remediation.initialize(), stateStore.initialize(), trustStore.initialize()]);

const send = (message: WorkerMessageInput): void => {
  const versioned = { ...message, schemaVersion: WORKER_SCHEMA_VERSION } satisfies WorkerMessage;
  process.stdout.write(`${JSON.stringify(versioned)}\n`);
};

const requireTarget = (targetId: string): InternalTarget => {
  const target = stateStore.getTarget(targetId);
  if (!target) throw new Error('未找到该智能体，请重新检测。');
  return target;
};

const handle = async (request: WorkerRequest): Promise<void> => {
  await ready;
  let payload;
  switch (request.operation) {
    case 'discover': {
      const found = await discoverTargets();
      const merged = await stateStore.mergeDiscoveredTargets(found, (rootPath) => registerTarget(rootPath));
      payload = merged.map((target) => target.summary);
      break;
    }
    case 'register-target': {
      const target = await registerTarget(request.rootPath);
      await stateStore.registerManualTarget(target);
      payload = target.summary;
      break;
    }
    case 'scan': {
      const emit = (event: ScanProgressEvent): void =>
        send({ type: 'event', requestId: request.requestId, event });
      const target = requireTarget(request.targetId);
      const previousScan = stateStore.getLatestScanForTarget(target.summary.id);
      const activeTrust = await trustStore.evaluateForTarget(target);
      const result = await scanTarget(target, emit, request.options, previousScan, activeTrust);
      await stateStore.saveScan(result, request.options ?? {});
      payload = result;
      break;
    }
    case 'export-sarif': {
      const scan = stateStore.getScan(request.scanId);
      if (!scan) throw new Error('扫描结果已失效，请重新扫描后再导出 SARIF。');
      payload = buildSarifReport(scan);
      break;
    }
    case 'plan-fixes': {
      const scan = stateStore.getScan(request.scanId);
      if (!scan) throw new Error('扫描结果已失效，请重新扫描。');
      payload = remediation.createPlan(scan);
      break;
    }
    case 'plan-mcp-disable': {
      const scan = stateStore.getScan(request.scanId);
      if (!scan) throw new Error('扫描结果已失效，请重新扫描。');
      payload = await remediation.createMcpDisablePlan(scan, request.findingId, requireTarget(scan.target.id));
      break;
    }
    case 'preview-remediation': {
      const scan = stateStore.getScan(request.scanId);
      if (!scan) throw new Error('扫描结果已失效，请重新扫描。');
      payload = await remediation.createRemediationPreview(scan, request.findingId, requireTarget(scan.target.id));
      break;
    }
    case 'preview-batch-remediation': {
      const scan = stateStore.getScan(request.scanId);
      if (!scan) throw new Error('扫描结果已失效，请重新扫描。');
      payload = await remediation.createBatchRemediationPreview(scan, requireTarget(scan.target.id));
      break;
    }
    case 'plan-selected-fixes': {
      const scan = stateStore.getScan(request.scanId);
      if (!scan) throw new Error('扫描结果已失效，请重新扫描。');
      payload = await remediation.createSelectedPlan(scan, request.findingIds, requireTarget(scan.target.id));
      break;
    }
    case 'preview-finding': {
      const scan = stateStore.getScan(request.scanId);
      if (!scan) throw new Error('扫描结果已失效，请重新扫描。');
      payload = await buildFindingPreview(scan, request.findingId, requireTarget(scan.target.id));
      break;
    }
    case 'resolve-finding-path': {
      const scan = stateStore.getScan(request.scanId);
      if (!scan) throw new Error('扫描结果已失效，请重新扫描。');
      const finding = scan.findings.find((item) => item.id === request.findingId);
      if (!finding) throw new Error('未找到该告警记录。');
      const absolutePath = await resolveSafeFindingPath(requireTarget(scan.target.id), finding.evidence.relativePath);
      payload = { absolutePath };
      break;
    }
    case 'apply-fixes': {
      const plan = remediation.getPlan(request.planId);
      if (!plan) throw new Error('修复计划已失效，请重新扫描。');
      const target = requireTarget(plan.targetId);
      const previousScan = stateStore.getLatestScanForTarget(plan.targetId);
      const savedOptions = stateStore.getScanOptions(plan.targetId);
      const transaction = await remediation.apply(request.planId, target);
      if (transaction.status === 'applied') {
        const activeTrust = await trustStore.evaluateForTarget(target);
        const rescan = await scanTarget(
          target,
          (event) => send({ type: 'event', requestId: request.requestId, event }),
          savedOptions,
          previousScan,
          activeTrust,
        );
        await stateStore.saveScan(rescan);
        payload = { ...transaction, rescan } satisfies RemediationTransaction;
      } else {
        payload = transaction;
      }
      break;
    }
    case 'rollback': {
      const transaction = remediation.list().find((item) => item.id === request.transactionId);
      if (!transaction) throw new Error('未找到可回滚的修复记录。');
      const target = requireTarget(transaction.targetId);
      const previousScan = stateStore.getLatestScanForTarget(transaction.targetId);
      const savedOptions = stateStore.getScanOptions(transaction.targetId);
      const rolledBack = await remediation.rollback(request.transactionId, target);
      const activeTrust = await trustStore.evaluateForTarget(target);
      const rescan = await scanTarget(
        target,
        (event) => send({ type: 'event', requestId: request.requestId, event }),
        savedOptions,
        previousScan,
        activeTrust,
      );
      await stateStore.saveScan(rescan);
      payload = { ...rolledBack, rescan } satisfies RemediationTransaction;
      break;
    }
    case 'list-quarantine': {
      payload = remediation.listQuarantine((targetId) => stateStore.getTarget(targetId)?.summary.name ?? targetId);
      break;
    }
    case 'restore-quarantine': {
      const details = remediation.getQuarantineDetails(request.transactionId, request.sourceRelativePath);
      if (!details) throw new Error('未找到对应的隔离记录。');
      const target = requireTarget(details.targetId);
      const previousScan = stateStore.getLatestScanForTarget(details.targetId);
      const savedOptions = stateStore.getScanOptions(details.targetId);
      const rolledBack = await remediation.restoreQuarantineOnly(
        request.transactionId,
        target,
        request.sourceRelativePath,
      );
      if (request.alsoTrust) {
        await trustStore.addEntry({
          target,
          relativePath: details.relativePath,
          scope: details.quarantineKind === 'skill' ? 'skill' : 'file',
          title: `已从隔离区还原并信任：${details.relativePath}`,
        });
      }
      const activeTrust = await trustStore.evaluateForTarget(target);
      const rescan = await scanTarget(
        target,
        (event) => send({ type: 'event', requestId: request.requestId, event }),
        savedOptions,
        previousScan,
        activeTrust,
      );
      await stateStore.saveScan(rescan);
      payload = {
        ...rolledBack,
        message: request.alsoTrust
          ? `已从隔离区还原 ${details.relativePath} 并按当前内容指纹加入信任区（后续若被篡改将自动重新预警）。`
          : rolledBack.message,
        rescan,
      } satisfies RemediationTransaction;
      break;
    }
    case 'purge-quarantine': {
      const details = remediation.getQuarantineDetails(request.transactionId, request.sourceRelativePath);
      if (!details) throw new Error('未找到对应的隔离记录。');
      await remediation.purgeQuarantine(
        request.transactionId,
        requireTarget(details.targetId),
        request.sourceRelativePath,
      );
      payload = { ok: true as const };
      break;
    }
    case 'list-trust': {
      payload = await trustStore.list((targetId) => stateStore.getTarget(targetId));
      break;
    }
    case 'trust-finding': {
      const scan = stateStore.getScan(request.scanId);
      if (!scan) throw new Error('扫描结果已失效，请重新扫描。');
      const finding = scan.findings.find((item) => item.id === request.findingId);
      if (!finding) throw new Error('未找到对应的告警项。');
      const target = requireTarget(scan.target.id);
      const savedOptions = stateStore.getScanOptions(scan.target.id);
      const entry = await trustStore.addEntry({
        target,
        relativePath: finding.evidence.relativePath,
        scope: request.scope,
        title: request.scope === 'skill' ? `信任技能目录：${finding.title}` : finding.title,
        ...(request.scope === 'finding' ? { ruleId: finding.ruleId } : {}),
      });
      const activeTrust = await trustStore.evaluateForTarget(target);
      const rescan = await scanTarget(
        target,
        (event) => send({ type: 'event', requestId: request.requestId, event }),
        savedOptions,
        scan,
        activeTrust,
      );
      await stateStore.saveScan(rescan);
      payload = { entry, rescan };
      break;
    }
    case 'remove-trust': {
      const removed = await trustStore.remove(request.entryId);
      const target = stateStore.getTarget(removed.targetId);
      const previousScan = stateStore.getLatestScanForTarget(removed.targetId);
      if (target && previousScan) {
        const savedOptions = stateStore.getScanOptions(removed.targetId);
        const activeTrust = await trustStore.evaluateForTarget(target);
        const rescan = await scanTarget(
          target,
          (event) => send({ type: 'event', requestId: request.requestId, event }),
          savedOptions,
          previousScan,
          activeTrust,
        );
        await stateStore.saveScan(rescan);
        payload = { ok: true as const, rescan };
      } else {
        payload = { ok: true as const };
      }
      break;
    }
    case 'prune-trust': {
      const removedCount = await trustStore.pruneStale((targetId) => stateStore.getTarget(targetId));
      payload = { removedCount };
      break;
    }
    case 'history':
      payload = remediation.list();
      break;
    case 'scan-history':
      payload = stateStore.listScans(request.targetId);
      break;
  }
  send({ type: 'response', requestId: request.requestId, ok: true, payload });
};

let requestQueue: Promise<void> = Promise.resolve();
const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
input.on('line', (line) => {
  requestQueue = requestQueue.then(async () => {
    let requestId = 'unknown';
    try {
      const raw: unknown = JSON.parse(line);
      const parsed = workerRequestSchema.parse(raw) as WorkerRequest;
      requestId = parsed.requestId;
      await handle(parsed);
    } catch (error) {
      send({
        type: 'response',
        requestId,
        ok: false,
        error: error instanceof Error ? error.message : '扫描工作进程发生未知错误。',
      });
    }
  });
});
