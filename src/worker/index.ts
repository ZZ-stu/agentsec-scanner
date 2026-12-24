import os from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { isMainThread, parentPort, Worker } from 'node:worker_threads';

import type {
  RemediationTransaction,
  ScanOptions,
  ScanProgressEvent,
  ScanResult,
  TrustEntry,
  WorkerMessage,
  WorkerMessageInput,
  WorkerRequest,
} from '../shared/contracts';
import { QUICK_RULE_PACK_VERSION, WORKER_SCHEMA_VERSION } from '../shared/contracts';
import { workerRequestSchema } from '../shared/schemas';
import { confirmBaselineDriftEntry } from './advanced-static';
import { getVerifiedDeepPluginIdentity, shutdownDeepPluginDaemon } from './deep-plugin';
import {
  discoverTargets,
  registerDirectoryTargets,
  registerManualSingleTarget,
  type InternalTarget,
} from './discovery';
import { buildFindingPreview, resolveSafeFindingPath } from './finding-inspector';
import { probeLocalOllama } from './ollama-judge';
import { inspectOnnxModelStatus } from './onnx-semantic-guard';
import { RemediationStore } from './remediation';
import { buildFormattedReport } from './report-exporter';
import { listRuleCatalog } from './rule-catalog';
import { buildSarifReport } from './sarif';
import { clearScanCacheStore, closeSharedScanCache, getScanCacheStats } from './scan-cache';
import { scanTarget } from './scanner';
import { WorkerStateStore } from './state-store';
import { TrustStore } from './trust-store';

interface ThreadScanJob {
  type: 'scan';
  requestId: string;
  target: InternalTarget;
  options: ScanOptions | undefined;
  previousScan: ScanResult | undefined;
  activeTrust: TrustEntry[];
  authorizedModifiedPaths?: string[];
}

type ThreadOutMessage =
  | { type: 'event'; requestId: string; event: ScanProgressEvent }
  | { type: 'result'; requestId: string; result: ScanResult }
  | { type: 'error'; requestId: string; error: string };

if (!isMainThread && parentPort) {
  const port = parentPort;
  let threadQueue: Promise<void> = Promise.resolve();
  port.on('message', (message: ThreadScanJob | { type: 'shutdown' }) => {
    if (message.type === 'shutdown') {
      threadQueue = threadQueue.finally(() => {
        shutdownDeepPluginDaemon();
        closeSharedScanCache();
        process.exit(0);
      });
      return;
    }
    if (message.type === 'scan') {
      threadQueue = threadQueue.then(async () => {
        try {
          const emit = (event: ScanProgressEvent): void => {
            port.postMessage({ type: 'event', requestId: message.requestId, event } satisfies ThreadOutMessage);
          };
          const result = await scanTarget(
            message.target,
            emit,
            message.options ?? {},
            message.previousScan,
            message.activeTrust,
            message.authorizedModifiedPaths,
          );
          port.postMessage({ type: 'result', requestId: message.requestId, result } satisfies ThreadOutMessage);
        } catch (error) {
          port.postMessage({
            type: 'error',
            requestId: message.requestId,
            error: error instanceof Error ? error.message : '扫描线程发生未知错误。',
          } satisfies ThreadOutMessage);
        }
      });
    }
  });
}

export interface WorkerRuntime {
  request: (raw: unknown) => Promise<WorkerMessage>;
  dispatchLine: (line: string) => void;
  shutdown: () => Promise<void>;
}

export function createWorkerRuntime(
  dataDirectory: string,
  onMessage?: (message: WorkerMessage) => void,
): WorkerRuntime {
  const remediation = new RemediationStore(dataDirectory);
  const stateStore = new WorkerStateStore(dataDirectory);
  const trustStore = new TrustStore(dataDirectory);
  const ready = Promise.all([remediation.initialize(), stateStore.initialize(), trustStore.initialize()]);
  const responseWaiters = new Map<string, (message: WorkerMessage) => void>();

  const send = (message: WorkerMessageInput): void => {
    const versioned = { ...message, schemaVersion: WORKER_SCHEMA_VERSION } satisfies WorkerMessage;
    onMessage?.(versioned);
    if (versioned.type === 'response') {
      const waiter = responseWaiters.get(versioned.requestId);
      if (waiter) {
        responseWaiters.delete(versioned.requestId);
        waiter(versioned);
      }
    }
  };

  interface PoolSlot {
    worker: Worker;
    busy: boolean;
    activeJob: {
      requestId: string;
      emit: (event: ScanProgressEvent) => void;
      resolve: (result: ScanResult) => void;
      reject: (error: Error) => void;
    } | null;
  }

  class ScanThreadPool {
    private readonly maxThreads: number;
    private readonly slots: PoolSlot[] = [];
    private readonly waitQueue: Array<{
      job: ThreadScanJob;
      emit: (event: ScanProgressEvent) => void;
      resolve: (result: ScanResult) => void;
      reject: (error: Error) => void;
    }> = [];
    private closed = false;

    public constructor(private readonly workerScriptPath: string) {
      const cpus = Math.max(1, os.cpus().length);
      this.maxThreads = Math.min(6, Math.max(2, Math.floor(cpus / 2)));
    }

    public runScan(
      job: ThreadScanJob,
      emit: (event: ScanProgressEvent) => void,
    ): Promise<ScanResult> {
      return new Promise<ScanResult>((resolve, reject) => {
        if (this.closed) {
          reject(new Error('扫描线程池已关闭。'));
          return;
        }
        const idleSlot = this.slots.find((slot) => !slot.busy);
        if (idleSlot) {
          this.dispatch(idleSlot, job, emit, resolve, reject);
          return;
        }
        if (this.slots.length < this.maxThreads) {
          const created = this.spawnSlot();
          this.dispatch(created, job, emit, resolve, reject);
          return;
        }
        this.waitQueue.push({ job, emit, resolve, reject });
      });
    }

    public async shutdown(): Promise<void> {
      this.closed = true;
      for (const pending of this.waitQueue.splice(0, this.waitQueue.length)) {
        pending.reject(new Error('扫描已停止。'));
      }
      await Promise.allSettled(this.slots.map(async (slot) => {
        try {
          slot.worker.postMessage({ type: 'shutdown' });
          await Promise.race([
            new Promise<void>((resolve) => slot.worker.once('exit', () => resolve())),
            new Promise<void>((resolve) => setTimeout(() => {
              void slot.worker.terminate();
              resolve();
            }, 1_500)),
          ]);
        } catch {
          try { await slot.worker.terminate(); } catch { /* ignore */ }
        }
      }));
      this.slots.length = 0;
    }

    private spawnSlot(): PoolSlot {
      const worker = new Worker(this.workerScriptPath);
      const slot: PoolSlot = { worker, busy: false, activeJob: null };
      this.slots.push(slot);

      worker.on('message', (msg: ThreadOutMessage) => {
        const active = slot.activeJob;
        if (!active || active.requestId !== msg.requestId) return;
        if (msg.type === 'event') {
          active.emit(msg.event);
          return;
        }
        slot.activeJob = null;
        slot.busy = false;
        if (msg.type === 'result') active.resolve(msg.result);
        else active.reject(new Error(msg.error));
        this.pump(slot);
      });

      const handleFailure = (err: Error): void => {
        const idx = this.slots.indexOf(slot);
        if (idx >= 0) this.slots.splice(idx, 1);
        const active = slot.activeJob;
        slot.activeJob = null;
        slot.busy = false;
        if (active) active.reject(err);
        if (!this.closed && this.waitQueue.length > 0 && this.slots.length < this.maxThreads) {
          const next = this.waitQueue.shift()!;
          const replacement = this.spawnSlot();
          this.dispatch(replacement, next.job, next.emit, next.resolve, next.reject);
        }
      };

      worker.once('error', (error) => handleFailure(error instanceof Error ? error : new Error(String(error))));
      worker.once('exit', (code) => {
        if (slot.activeJob) {
          handleFailure(new Error(`扫描线程异常退出（code ${code}）。`));
        } else {
          const idx = this.slots.indexOf(slot);
          if (idx >= 0) this.slots.splice(idx, 1);
        }
      });

      return slot;
    }

    private dispatch(
      slot: PoolSlot,
      job: ThreadScanJob,
      emit: (event: ScanProgressEvent) => void,
      resolve: (result: ScanResult) => void,
      reject: (error: Error) => void,
    ): void {
      slot.busy = true;
      slot.activeJob = { requestId: job.requestId, emit, resolve, reject };
      slot.worker.postMessage(job);
    }

    private pump(slot: PoolSlot): void {
      if (this.closed || slot.busy) return;
      const next = this.waitQueue.shift();
      if (!next) return;
      this.dispatch(slot, next.job, next.emit, next.resolve, next.reject);
    }
  }

  const canUseThreadPool = typeof __filename === 'string'
    && __filename.endsWith('.cjs')
    && !process.env.VITEST
    && process.env.AGENTSEC_DISABLE_THREAD_POOL !== '1';
  const scanPool = canUseThreadPool ? new ScanThreadPool(__filename) : null;

  const requireTarget = (targetId: string): InternalTarget => {
    const target = stateStore.getTarget(targetId);
    if (!target) throw new Error('未找到该智能体，请重新检测。');
    return target;
  };

  const executeScan = async (
    requestId: string,
    target: InternalTarget,
    options: ScanOptions | undefined,
    previousScan: ScanResult | undefined,
    activeTrust: TrustEntry[],
    authorizedModifiedPaths?: string[],
  ): Promise<ScanResult> => {
    const emit = (event: ScanProgressEvent): void =>
      send({ type: 'event', requestId, event });
    if (scanPool) {
      return scanPool.runScan(
        { type: 'scan', requestId, target, options, previousScan, activeTrust, ...(authorizedModifiedPaths ? { authorizedModifiedPaths } : {}) },
        emit,
      );
    }
    return scanTarget(target, emit, options ?? {}, previousScan, activeTrust, authorizedModifiedPaths);
  };

  const handle = async (request: WorkerRequest): Promise<void> => {
    await ready;
    let payload;
    switch (request.operation) {
      case 'discover': {
        const found = await discoverTargets();
        const merged = await stateStore.mergeDiscoveredTargets(found, (rootPath) => registerManualSingleTarget(rootPath));
        payload = merged.map((target) => target.summary);
        break;
      }
      case 'register-target': {
        const target = await registerManualSingleTarget(request.rootPath);
        await stateStore.registerManualTarget(target);
        payload = target.summary;
        break;
      }
      case 'register-directory': {
        const discoveredTargets = await registerDirectoryTargets(request.rootPath);
        for (const target of discoveredTargets) {
          await stateStore.registerManualTarget(target);
        }
        payload = discoveredTargets.map((target) => target.summary);
        break;
      }
      case 'scan': {
        const target = requireTarget(request.targetId);
        const previousScan = stateStore.getLatestScanForTarget(target.summary.id);
        const activeTrust = await trustStore.evaluateForTarget(target);
        const result = await executeScan(request.requestId, target, request.options, previousScan, activeTrust);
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
      case 'export-report': {
        const scan = stateStore.getScan(request.scanId);
        if (!scan) throw new Error('扫描结果已失效，请重新扫描后再导出报告。');
        payload = buildFormattedReport(scan, request.format, request.redactPaths);
        break;
      }
      case 'list-rules': {
        payload = listRuleCatalog();
        break;
      }
      case 'plan-fixes': {
        const scan = stateStore.getScan(request.scanId);
        if (!scan) throw new Error('扫描结果已失效，请重新扫描后再导出。');
        payload = remediation.createPlan(scan);
        break;
      }
      case 'plan-mcp-disable': {
        const scan = stateStore.getScan(request.scanId);
        if (!scan) throw new Error('扫描结果已失效，请重新扫描后再试。');
        payload = await remediation.createMcpDisablePlan(scan, request.findingId, requireTarget(scan.target.id));
        break;
      }
      case 'preview-remediation': {
        const scan = stateStore.getScan(request.scanId);
        if (!scan) throw new Error('扫描结果已失效，请重新扫描后再试。');
        payload = await remediation.createRemediationPreview(scan, request.findingId, requireTarget(scan.target.id));
        break;
      }
      case 'preview-batch-remediation': {
        const scan = stateStore.getScan(request.scanId);
        if (!scan) throw new Error('扫描结果已失效，请重新扫描后再试。');
        payload = await remediation.createBatchRemediationPreview(scan, requireTarget(scan.target.id));
        break;
      }
      case 'plan-selected-fixes': {
        const scan = stateStore.getScan(request.scanId);
        if (!scan) throw new Error('扫描结果已失效，请重新扫描后再试。');
        payload = await remediation.createSelectedPlan(scan, request.findingIds, requireTarget(scan.target.id));
        break;
      }
      case 'preview-finding': {
        const scan = stateStore.getScan(request.scanId);
        if (!scan) throw new Error('扫描结果已失效，请重新扫描后再试。');
        payload = await buildFindingPreview(scan, request.findingId, requireTarget(scan.target.id));
        break;
      }
      case 'resolve-finding-path': {
        const scan = stateStore.getScan(request.scanId);
        if (!scan) throw new Error('扫描结果已失效，请重新扫描后再试。');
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
          const modifiedPaths = remediation.getTransactionModifiedPaths(transaction.id);
          const activeTrust = await trustStore.evaluateForTarget(target);
          const rescan = await executeScan(request.requestId, target, savedOptions, previousScan, activeTrust, modifiedPaths);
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
        const modifiedPaths = remediation.getTransactionModifiedPaths(request.transactionId);
        const rolledBack = await remediation.rollback(request.transactionId, target);
        const activeTrust = await trustStore.evaluateForTarget(target);
        const rescan = await executeScan(request.requestId, target, savedOptions, previousScan, activeTrust, modifiedPaths);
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
        const rescan = await executeScan(request.requestId, target, savedOptions, previousScan, activeTrust, [details.relativePath]);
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
        const rescan = await executeScan(request.requestId, target, savedOptions, scan, activeTrust);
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
          const rescan = await executeScan(request.requestId, target, savedOptions, previousScan, activeTrust);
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
      case 'confirm-baseline-drift': {
        const scan = stateStore.getScan(request.scanId);
        if (!scan) throw new Error('扫描结果已失效，请重新扫描。');
        const finding = scan.findings.find((item) => item.id === request.findingId);
        if (!finding) throw new Error('未找到对应的告警项。');
        if (finding.ruleId !== 'SKILL-RUG-PULL-DETECTED' && finding.ruleId !== 'MCP-RUG-PULL-DETECTED') {
          throw new Error('该告警不是组件基线漂移项，无法执行基线确认。');
        }
        const target = requireTarget(scan.target.id);
        const confirmed = await confirmBaselineDriftEntry(
          target.summary.id,
          finding.evidence.selector ?? '',
          dataDirectory,
        );
        if (!confirmed) {
          throw new Error('未找到待确认的组件基线漂移记录，请重新扫描后再试。');
        }
        const savedOptions = stateStore.getScanOptions(scan.target.id);
        const activeTrust = await trustStore.evaluateForTarget(target);
        const rescan = await executeScan(request.requestId, target, savedOptions, scan, activeTrust);
        await stateStore.saveScan(rescan);
        payload = rescan;
        break;
      }
      case 'history':
        payload = remediation.list();
        break;
      case 'scan-history':
        payload = stateStore.listScans(request.targetId);
        break;
      case 'get-diagnostics': {
        const cacheStats = getScanCacheStats(dataDirectory);
        const onnxStatus = inspectOnnxModelStatus();
        let pluginIdentity: Awaited<ReturnType<typeof getVerifiedDeepPluginIdentity>> = null;
        let pluginError: string | undefined;
        try {
          pluginIdentity = await getVerifiedDeepPluginIdentity();
          if (!pluginIdentity) {
            pluginError = process.env.AGENTSEC_DEEP_PLUGIN_MANIFEST
              ? '深度检测组件校验未通过（若刚刚更新或重新构建过程序，请重启应用后重试）'
              : '当前未启用外部深度检测组件';
          }
        } catch (err) {
          pluginError = err instanceof Error ? err.message : '深度分析插件验签失败';
        }
        payload = {
          rulePackVersion: QUICK_RULE_PACK_VERSION,
          dataDirectory,
          cacheFileCount: cacheStats.fileCount,
          cacheDeepCount: cacheStats.deepCount,
          cacheBytes: cacheStats.bytes,
          deepPluginVerified: Boolean(pluginIdentity),
          ...(pluginIdentity ? {
            deepPluginId: pluginIdentity.id,
            deepPluginVersion: pluginIdentity.version,
            deepPluginSha256: pluginIdentity.entrypointSha256,
          } : {}),
          ...(pluginError ? { deepPluginError: pluginError } : {}),
          onnxAvailable: onnxStatus.available,
          onnxModelName: onnxStatus.modelName,
          onnxModelBytes: onnxStatus.modelBytes,
          treeSitterLanguages: ['Python', 'JavaScript', 'TypeScript', 'TSX', 'Bash'],
        };
        break;
      }
      case 'clear-scan-cache': {
        payload = clearScanCacheStore(dataDirectory);
        break;
      }
      case 'probe-ollama': {
        payload = await probeLocalOllama(request.baseUrl);
        break;
      }
    }
    send({ type: 'response', requestId: request.requestId, ok: true, payload });
  };

  let mutationQueue: Promise<void> = Promise.resolve();
  const activeScans = new Set<Promise<void>>();

  const dispatchRequest = (parsed: WorkerRequest): void => {
    const runSafely = async (): Promise<void> => {
      try {
        await handle(parsed);
      } catch (error) {
        send({
          type: 'response',
          requestId: parsed.requestId,
          ok: false,
          error: error instanceof Error ? error.message : '扫描工作进程发生未知错误。',
        });
      }
    };

    if (parsed.operation === 'scan') {
      const scanTask = mutationQueue.then(runSafely);
      activeScans.add(scanTask);
      void scanTask.finally(() => activeScans.delete(scanTask));
      return;
    }

    mutationQueue = mutationQueue.then(async () => {
      if (activeScans.size > 0) {
        await Promise.allSettled([...activeScans]);
      }
      await runSafely();
    });
  };

  const dispatchLine = (line: string): void => {
    let requestId = 'unknown';
    try {
      const raw: unknown = JSON.parse(line);
      const parsed = workerRequestSchema.parse(raw) as WorkerRequest;
      requestId = parsed.requestId;
      dispatchRequest(parsed);
    } catch (error) {
      send({
        type: 'response',
        requestId,
        ok: false,
        error: error instanceof Error ? error.message : '扫描工作进程发生未知错误。',
      });
    }
  };

  const request = (raw: unknown): Promise<WorkerMessage> =>
    new Promise((resolve) => {
      let requestId = 'unknown';
      try {
        const parsed = workerRequestSchema.parse(raw) as WorkerRequest;
        requestId = parsed.requestId;
        responseWaiters.set(requestId, resolve);
        dispatchRequest(parsed);
      } catch (error) {
        resolve({
          schemaVersion: WORKER_SCHEMA_VERSION,
          type: 'response',
          requestId,
          ok: false,
          error: error instanceof Error ? error.message : '扫描工作进程发生未知错误。',
        });
      }
    });

  const gracefulShutdown = async (): Promise<void> => {
    await mutationQueue;
    if (activeScans.size > 0) {
      await Promise.allSettled([...activeScans]);
    }
    if (scanPool) await scanPool.shutdown();
    shutdownDeepPluginDaemon();
    closeSharedScanCache();
  };

  return {
    request,
    dispatchLine,
    shutdown: gracefulShutdown,
  };
}

const isStandaloneWorkerProcess = (isMainThread || !parentPort)
  && (!process.env.VITEST || (typeof __filename === 'string' && __filename.endsWith('.cjs')));

if (isStandaloneWorkerProcess) {
  const defaultDataDirectory = process.env.AGENTSEC_DATA_DIR ?? path.join(process.cwd(), '.agentsec-data');
  const runtime = createWorkerRuntime(defaultDataDirectory, (versioned) => {
    process.stdout.write(`${JSON.stringify(versioned)}\n`);
  });

  const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
  input.on('line', (line) => runtime.dispatchLine(line));
  input.on('close', () => {
    void runtime.shutdown().finally(() => process.exit(0));
  });
  process.once('SIGTERM', () => {
    void runtime.shutdown().finally(() => process.exit(0));
  });
  process.once('SIGINT', () => {
    void runtime.shutdown().finally(() => process.exit(0));
  });
}
