import { mkdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import type { ExtensionAsset, HookAsset, ScanCategory, Severity, SkipSummary, SubAgentAsset } from '../shared/contracts';
import type { PinningArtifact } from './advanced-static';
import type { HostDefaultPolicy } from './asset-inventory';
import type { DeepPluginResult } from './deep-plugin';
import type { ObservedMcpRecord } from './mcp-reconcile';

export const SCAN_CACHE_ENGINE_VERSION = 'v2026.12.3-aibom3';
const MAX_FILE_CACHE_ROWS = 60_000;

export interface CachedFindingDraft {
  ruleId: string;
  severity: Severity;
  category: ScanCategory;
  title: string;
  explanation: string;
  recommendation: string;
  relativePath: string;
  selector?: string;
  summary: string;
  fixability?: 'safe' | 'manual' | 'none';
  recipeId?: string;
}

export interface CachedAnalyzerBump {
  id: string;
  discovered: number;
  scanned: number;
  degraded?: boolean;
  reason?: string;
}

export interface CachedFileAnalysis {
  inspected: boolean;
  contentInspected?: boolean;
  sha256?: string;
  drafts: Array<{ trackerId: string; isStrictJson: boolean; draft: CachedFindingDraft }>;
  analyzerBumps: CachedAnalyzerBump[];
  astStats?: {
    authHeader: number;
    safeCalls: number;
    obfuscated: number;
  };
  manifestContent?: string;
  subAgent?: SubAgentAsset;
  skillExt?: ExtensionAsset;
  installedPlugins?: ExtensionAsset[];
  observedMcp?: ObservedMcpRecord[];
  hostDefaultPolicy?: HostDefaultPolicy;
  structuredSubAgents?: SubAgentAsset[];
  hooks?: HookAsset[];
  mcpExtensions?: ExtensionAsset[];
  mcpComponents?: Array<{ name: string; relativePath: string; combinedText: string }>;
  pinningArtifacts?: PinningArtifact[];
  snippet?: string;
  skipReason?: SkipSummary['reason'];
  deepObjectDiscovered?: boolean;
  deepObjectReason?: string;
}

interface PendingFileWrite {
  cacheKey: string;
  mtimeMs: number;
  size: number;
  payloadJson: string;
  updatedAt: number;
}

const measureSqliteBytes = (dbPath: string): number => {
  let total = 0;
  for (const suffix of ['', '-wal', '-shm']) {
    try {
      total += statSync(`${dbPath}${suffix}`).size;
    } catch {
      // Sidecar WAL/SHM files may not exist yet.
    }
  }
  return total;
};

export class ScanCacheStore {
  private readonly db: DatabaseSync;
  private readonly dbPath: string;
  private readonly selectFileStmt;
  private readonly upsertFileStmt;
  private readonly selectDeepStmt;
  private readonly upsertDeepStmt;
  private readonly pendingFileWrites: PendingFileWrite[] = [];

  private constructor(db: DatabaseSync, dbPath: string) {
    this.db = db;
    this.dbPath = dbPath;
    this.selectFileStmt = db.prepare(
      'SELECT mtime_ms, size, payload_json FROM file_analysis_cache WHERE cache_key = ?',
    );
    this.upsertFileStmt = db.prepare(
      `INSERT INTO file_analysis_cache (cache_key, mtime_ms, size, payload_json, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(cache_key) DO UPDATE SET
         mtime_ms = excluded.mtime_ms,
         size = excluded.size,
         payload_json = excluded.payload_json,
         updated_at = excluded.updated_at`,
    );
    this.selectDeepStmt = db.prepare(
      'SELECT manifest_hash, result_json FROM deep_target_cache WHERE cache_key = ?',
    );
    this.upsertDeepStmt = db.prepare(
      `INSERT INTO deep_target_cache (cache_key, manifest_hash, result_json, updated_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(cache_key) DO UPDATE SET
         manifest_hash = excluded.manifest_hash,
         result_json = excluded.result_json,
         updated_at = excluded.updated_at`,
    );
  }

  public static open(dataDirectory: string | undefined): ScanCacheStore | null {
    if (!dataDirectory || process.env.AGENTSEC_DISABLE_SCAN_CACHE === '1') return null;
    try {
      mkdirSync(dataDirectory, { recursive: true, mode: 0o700 });
      const dbPath = path.join(dataDirectory, 'scan-cache.sqlite');
      const db = new DatabaseSync(dbPath);
      db.exec(`
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA busy_timeout = 5000;
        PRAGMA temp_store = MEMORY;
        CREATE TABLE IF NOT EXISTS file_analysis_cache (
          cache_key TEXT PRIMARY KEY,
          mtime_ms REAL NOT NULL,
          size INTEGER NOT NULL,
          payload_json TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS deep_target_cache (
          cache_key TEXT PRIMARY KEY,
          manifest_hash TEXT NOT NULL,
          result_json TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        );
      `);
      return new ScanCacheStore(db, dbPath);
    } catch {
      return null;
    }
  }

  public getFile(cacheKey: string, mtimeMs: number, size: number): CachedFileAnalysis | null {
    try {
      const row = this.selectFileStmt.get(cacheKey) as
        | { mtime_ms: number; size: number; payload_json: string }
        | undefined;
      if (!row || row.mtime_ms !== mtimeMs || row.size !== size) return null;
      return JSON.parse(row.payload_json) as CachedFileAnalysis;
    } catch {
      return null;
    }
  }

  public queueFilePut(cacheKey: string, mtimeMs: number, size: number, value: CachedFileAnalysis): void {
    try {
      this.pendingFileWrites.push({
        cacheKey,
        mtimeMs,
        size,
        payloadJson: JSON.stringify(value),
        updatedAt: Date.now(),
      });
    } catch {
      // Skip non-serializable entries silently.
    }
  }

  public flushFiles(): void {
    if (this.pendingFileWrites.length === 0) return;
    const batch = this.pendingFileWrites.splice(0, this.pendingFileWrites.length);
    try {
      this.db.exec('BEGIN IMMEDIATE');
      for (let i = 0; i < batch.length; i += 1) {
        const entry = batch[i]!;
        this.upsertFileStmt.run(entry.cacheKey, entry.mtimeMs, entry.size, entry.payloadJson, entry.updatedAt);
      }
      this.db.exec('COMMIT');
    } catch {
      try { this.db.exec('ROLLBACK'); } catch { /* ignore */ }
    }
  }

  public hasDeepEntry(cacheKey: string): boolean {
    try {
      const row = this.selectDeepStmt.get(cacheKey) as { manifest_hash: string } | undefined;
      return Boolean(row);
    } catch {
      return false;
    }
  }

  public getDeepResult(cacheKey: string, manifestHash: string): DeepPluginResult | null {
    try {
      const row = this.selectDeepStmt.get(cacheKey) as
        | { manifest_hash: string; result_json: string }
        | undefined;
      if (!row || row.manifest_hash !== manifestHash) return null;
      return JSON.parse(row.result_json) as DeepPluginResult;
    } catch {
      return null;
    }
  }

  public putDeepResult(cacheKey: string, manifestHash: string, result: DeepPluginResult): void {
    try {
      this.upsertDeepStmt.run(cacheKey, manifestHash, JSON.stringify(result), Date.now());
    } catch {
      // Ignore cache write errors so scans never fail.
    }
  }

  public pruneIfNeeded(): void {
    try {
      const countRow = this.db.prepare('SELECT COUNT(*) AS cnt FROM file_analysis_cache').get() as { cnt: number } | undefined;
      if (countRow && countRow.cnt > MAX_FILE_CACHE_ROWS) {
        this.db.exec(`
          DELETE FROM file_analysis_cache
          WHERE cache_key IN (
            SELECT cache_key FROM file_analysis_cache
            ORDER BY updated_at ASC
            LIMIT ${Math.floor(MAX_FILE_CACHE_ROWS * 0.2)}
          )
        `);
      }
    } catch {
      // Best-effort pruning.
    }
  }

  public getStats(): { fileCount: number; deepCount: number; bytes: number } {
    this.flushFiles();
    try {
      const fileRow = this.db.prepare('SELECT COUNT(*) AS cnt FROM file_analysis_cache').get() as { cnt: number } | undefined;
      const deepRow = this.db.prepare('SELECT COUNT(*) AS cnt FROM deep_target_cache').get() as { cnt: number } | undefined;
      return {
        fileCount: Number(fileRow?.cnt ?? 0),
        deepCount: Number(deepRow?.cnt ?? 0),
        bytes: measureSqliteBytes(this.dbPath),
      };
    } catch {
      return { fileCount: 0, deepCount: 0, bytes: measureSqliteBytes(this.dbPath) };
    }
  }

  public clearAll(): { clearedFiles: number; clearedDeep: number; freedBytes: number } {
    const before = this.getStats();
    this.pendingFileWrites.length = 0;
    try {
      this.db.exec('DELETE FROM file_analysis_cache; DELETE FROM deep_target_cache;');
      try {
        this.db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
        this.db.exec('VACUUM;');
      } catch {
        // Ignore checkpoint/vacuum contention if another thread holds a reader briefly.
      }
    } catch {
      // Ignore cache clear failure.
    }
    const afterBytes = measureSqliteBytes(this.dbPath);
    return {
      clearedFiles: before.fileCount,
      clearedDeep: before.deepCount,
      freedBytes: Math.max(0, before.bytes - afterBytes),
    };
  }

  public close(): void {
    this.flushFiles();
    try {
      this.db.close();
    } catch {
      // Ignore close error.
    }
  }
}

let sharedCache: ScanCacheStore | null = null;
let sharedCacheDir = '';

export function getSharedScanCache(dataDirectory: string | undefined): ScanCacheStore | null {
  if (!dataDirectory || process.env.AGENTSEC_DISABLE_SCAN_CACHE === '1') return null;
  if (sharedCache && sharedCacheDir === dataDirectory) return sharedCache;
  if (sharedCache) {
    sharedCache.close();
    sharedCache = null;
  }
  sharedCache = ScanCacheStore.open(dataDirectory);
  sharedCacheDir = dataDirectory;
  return sharedCache;
}

export function closeSharedScanCache(): void {
  if (sharedCache) {
    sharedCache.close();
    sharedCache = null;
    sharedCacheDir = '';
  }
}

export function getScanCacheStats(dataDirectory: string | undefined): { fileCount: number; deepCount: number; bytes: number } {
  const store = getSharedScanCache(dataDirectory);
  if (!store) return { fileCount: 0, deepCount: 0, bytes: 0 };
  return store.getStats();
}

export function clearScanCacheStore(dataDirectory: string | undefined): { clearedFiles: number; clearedDeep: number; freedBytes: number } {
  const store = getSharedScanCache(dataDirectory);
  if (!store) return { clearedFiles: 0, clearedDeep: 0, freedBytes: 0 };
  return store.clearAll();
}
