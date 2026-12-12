import { access, mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';

import type { ScanOptions, ScanResult } from '../shared/contracts';
import type { InternalTarget } from './discovery';

const STATE_FILE_NAME = 'worker-state.json';
const MAX_PERSISTED_SCANS = 40;

interface PersistedWorkerState {
  version: 1;
  manualRootPaths: string[];
  targets: InternalTarget[];
  scans: ScanResult[];
  scanOptionsByTarget?: Record<string, ScanOptions>;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null;

const isValidInternalTarget = (value: unknown): value is InternalTarget =>
  isRecord(value)
  && typeof value.rootPath === 'string'
  && isRecord(value.summary)
  && typeof value.summary.id === 'string'
  && typeof value.summary.name === 'string';

const isValidScanResult = (value: unknown): value is ScanResult =>
  isRecord(value)
  && typeof value.id === 'string'
  && isRecord(value.target)
  && typeof value.target.id === 'string'
  && Array.isArray(value.findings)
  && isRecord(value.coverage);

/**
 * Persists Worker scan results and registered targets (including manually chosen directories)
 * under the local AgentSec data directory so cancelling/timing out a scan or restarting the
 * Worker never invalidates prior SARIF exports, remediation plans, or manual target registrations.
 */
export class WorkerStateStore {
  private readonly statePath: string;
  private readonly targets = new Map<string, InternalTarget>();
  private readonly scans = new Map<string, ScanResult>();
  private readonly manualRootPaths = new Set<string>();
  private readonly scanOptionsByTarget = new Map<string, ScanOptions>();
  private writeQueue: Promise<void> = Promise.resolve();

  public constructor(private readonly dataDirectory: string) {
    this.statePath = path.join(dataDirectory, STATE_FILE_NAME);
  }

  public async initialize(): Promise<void> {
    try {
      const raw = await readFile(this.statePath, 'utf8');
      const parsed: unknown = JSON.parse(raw);
      if (!isRecord(parsed) || parsed.version !== 1) return;

      if (Array.isArray(parsed.manualRootPaths)) {
        for (const rootPath of parsed.manualRootPaths) {
          if (typeof rootPath === 'string' && rootPath.trim()) {
            this.manualRootPaths.add(rootPath);
          }
        }
      }

      if (Array.isArray(parsed.targets)) {
        for (const item of parsed.targets) {
          if (isValidInternalTarget(item)) {
            this.targets.set(item.summary.id, item);
          }
        }
      }

      if (Array.isArray(parsed.scans)) {
        for (const item of parsed.scans.slice(-MAX_PERSISTED_SCANS)) {
          if (isValidScanResult(item)) {
            this.scans.set(item.id, item);
          }
        }
      }

      if (isRecord(parsed.scanOptionsByTarget)) {
        for (const [targetId, rawOpts] of Object.entries(parsed.scanOptionsByTarget)) {
          if (isRecord(rawOpts)) {
            this.scanOptionsByTarget.set(targetId, rawOpts as ScanOptions);
          }
        }
      }
    } catch {
      // Missing or corrupted local state file starts cleanly without blocking scans.
    }
  }

  public getTarget(targetId: string): InternalTarget | undefined {
    return this.targets.get(targetId);
  }

  public getScan(scanId: string): ScanResult | undefined {
    return this.scans.get(scanId);
  }

  public getLatestScanForTarget(targetId: string): ScanResult | undefined {
    const all = [...this.scans.values()];
    for (let i = all.length - 1; i >= 0; i -= 1) {
      if (all[i]?.target.id === targetId) return all[i];
    }
    return undefined;
  }

  public listScans(targetId?: string): ScanResult[] {
    const all = [...this.scans.values()].reverse();
    return targetId ? all.filter((scan) => scan.target.id === targetId) : all;
  }

  public async registerManualTarget(target: InternalTarget): Promise<void> {
    this.manualRootPaths.add(target.rootPath);
    this.targets.set(target.summary.id, target);
    await this.persist();
  }

  public async mergeDiscoveredTargets(
    discovered: InternalTarget[],
    resolveManual: (rootPath: string) => Promise<InternalTarget>,
  ): Promise<InternalTarget[]> {
    const nextTargets = new Map<string, InternalTarget>();
    for (const target of discovered) {
      nextTargets.set(target.summary.id, target);
    }

    const validManualPaths: string[] = [];
    for (const rootPath of this.manualRootPaths) {
      try {
        await access(rootPath);
        const target = await resolveManual(rootPath);
        validManualPaths.push(target.rootPath);
        if (!nextTargets.has(target.summary.id)) {
          nextTargets.set(target.summary.id, target);
        }
      } catch {
        // Drop manual directories that no longer exist on disk.
      }
    }

    this.manualRootPaths.clear();
    for (const rootPath of validManualPaths) this.manualRootPaths.add(rootPath);

    this.targets.clear();
    for (const [id, target] of nextTargets.entries()) {
      this.targets.set(id, target);
    }

    await this.persist();
    return [...this.targets.values()];
  }

  public getScanOptions(targetId: string): ScanOptions | undefined {
    return this.scanOptionsByTarget.get(targetId);
  }

  public async saveScan(result: ScanResult, options?: ScanOptions): Promise<void> {
    if (options !== undefined) {
      this.scanOptionsByTarget.set(result.target.id, options);
    }
    // Re-insert so Map iteration order reflects recency.
    this.scans.delete(result.id);
    this.scans.set(result.id, result);
    while (this.scans.size > MAX_PERSISTED_SCANS) {
      const oldestKey = this.scans.keys().next().value;
      if (oldestKey === undefined) break;
      this.scans.delete(oldestKey);
    }
    await this.persist();
  }

  private async persist(): Promise<void> {
    const snapshot: PersistedWorkerState = {
      version: 1,
      manualRootPaths: [...this.manualRootPaths],
      targets: [...this.targets.values()],
      scans: [...this.scans.values()],
      ...(this.scanOptionsByTarget.size > 0
        ? { scanOptionsByTarget: Object.fromEntries(this.scanOptionsByTarget.entries()) }
        : {}),
    };
    const payload = JSON.stringify(snapshot, null, 2);

    this.writeQueue = this.writeQueue.then(async () => {
      await mkdir(this.dataDirectory, { recursive: true, mode: 0o700 });
      const tempPath = `${this.statePath}.${process.pid}.${Date.now()}.tmp`;
      await writeFile(tempPath, payload, { encoding: 'utf8', mode: 0o600 });
      await rename(tempPath, this.statePath);
    });
    await this.writeQueue;
  }
}
