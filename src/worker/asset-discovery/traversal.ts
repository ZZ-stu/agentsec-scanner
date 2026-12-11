import { lstat, opendir, realpath } from 'node:fs/promises';
import type { Dir } from 'node:fs';
import path from 'node:path';

export const DEFAULT_TRAVERSAL_LIMITS = Object.freeze({
  maxEntries: 100_000, maxDepth: 64, maxDurationMs: 10 * 60 * 1000,
});
export type TraversalIssueReason = 'excluded' | 'program-output' | 'link' | 'unreadable' | 'outside-root'
  | 'duplicate-directory' | 'unsupported-type' | 'entry-limit' | 'depth-limit' | 'time-limit' | 'cancelled';
export interface TraversalEntry {
  /** Worker-local absolute path; do not send directly to the Renderer. */
  path: string;
  relativePath: string;
  type: 'file' | 'directory';
  depth: number;
}
export interface TraversalIssue {
  path: string;
  relativePath: string;
  reason: TraversalIssueReason;
  code?: string;
}
export interface TraversalProgress {
  entriesVisited: number;
  filesFound: number;
  directoriesFound: number;
  /** Includes the selected root when it was opened successfully. */
  directoriesOpened: number;
  issues: number;
  elapsedMs: number;
  currentRelativePath: string;
}
export interface TraversalResult extends TraversalProgress {
  rootPath: string;
  status: 'completed' | 'partial' | 'cancelled';
  stopReason?: 'entry-limit' | 'depth-limit' | 'time-limit' | 'cancelled';
  /** Open directory scopes not fully enumerated, including the root as ".". */
  unfinishedScopes: string[];
  issueCounts: Partial<Record<TraversalIssueReason, number>>;
  issueExamples: TraversalIssue[];
  issueExamplesOmitted: number;
}
export interface TraversalOptions {
  maxEntries?: number;
  maxDepth?: number;
  maxDurationMs?: number;
  /** Exact relative subtrees. No implicit cache or hidden-directory exclusions. */
  excludePaths?: string[];
  /** Exact generated output files, recorded separately from user exclusions. */
  outputPaths?: string[];
  signal?: AbortSignal;
  onEntry?: (entry: TraversalEntry) => void | Promise<void>;
  /** Called only after the selected root is successfully opened. */
  onRoot?: (entry: TraversalEntry) => void | Promise<void>;
  onIssue?: (issue: TraversalIssue) => void | Promise<void>;
  onProgress?: (progress: TraversalProgress) => void | Promise<void>;
}
interface Frame { directory: Dir; path: string; depth: number }

const within = (root: string, candidate: string): boolean => {
  const relative = path.relative(root, candidate);
  return relative === '' || relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative);
};
const positiveInteger = (value: number, name: string): number => {
  if (!Number.isSafeInteger(value) || value < 1) throw new Error(name + ' 必须为正整数。');
  return value;
};
const errorCode = (error: unknown): string =>
  error !== null && typeof error === 'object' && 'code' in error && typeof error.code === 'string'
    ? error.code : 'IO_ERROR';

/** Metadata-only, streaming, bounded traversal. Does not read or execute file contents. */
export async function traverseDirectory(input: string, options: TraversalOptions = {}): Promise<TraversalResult> {
  if (!input.trim()) throw new Error('目录路径不能为空。');
  const maxEntries = positiveInteger(options.maxEntries ?? DEFAULT_TRAVERSAL_LIMITS.maxEntries, '条目上限');
  const maxDepth = positiveInteger(options.maxDepth ?? DEFAULT_TRAVERSAL_LIMITS.maxDepth, '深度上限');
  const maxDurationMs = positiveInteger(options.maxDurationMs ?? DEFAULT_TRAVERSAL_LIMITS.maxDurationMs, '时间上限');
  const requestedRoot = path.resolve(input);
  const rootInfo = await lstat(requestedRoot);
  if (rootInfo.isSymbolicLink()) throw new Error('所选目录本身是链接，请选择实际目录。');
  if (!rootInfo.isDirectory()) throw new Error('请选择目录，而不是文件。');
  const root = await realpath(requestedRoot);
  const resolveRelative = (relative: string): string => {
    if (!relative.trim() || path.isAbsolute(relative)) throw new Error('排除项必须是根目录下的相对路径。');
    const resolved = path.resolve(root, relative);
    if (resolved === root || !within(root, resolved)) throw new Error('排除项不能指向根目录或范围外的位置。');
    return resolved;
  };
  const exclusions = (options.excludePaths ?? []).map(resolveRelative);
  const outputs = (options.outputPaths ?? []).map(resolveRelative);
  const started = performance.now();
  let lastProgress = -Infinity;
  const frames: Frame[] = [];
  const visited = new Set<string>();
  const result: TraversalResult = {
    rootPath: root, status: 'completed', entriesVisited: 0, filesFound: 0, directoriesFound: 0,
    directoriesOpened: 0, issues: 0, elapsedMs: 0, currentRelativePath: '.',
    unfinishedScopes: [], issueCounts: {}, issueExamples: [], issueExamplesOmitted: 0,
  };
  const elapsed = (): number => Math.max(0, Math.round(performance.now() - started));
  const relative = (location: string): string => path.relative(root, location).split(path.sep).join('/') || '.';
  const report = async (location: string, reason: TraversalIssueReason, code?: string): Promise<void> => {
    const issue: TraversalIssue = { path: location, relativePath: relative(location), reason, ...(code ? { code } : {}) };
    result.issues++;
    result.issueCounts[reason] = (result.issueCounts[reason] ?? 0) + 1;
    if (result.issueExamples.length < 20) result.issueExamples.push(issue);
    else result.issueExamplesOmitted++;
    result.status = 'partial';
    await options.onIssue?.(issue);
  };
  const progress = async (force = false): Promise<void> => {
    result.elapsedMs = elapsed();
    if (!force && result.elapsedMs - lastProgress < 200) return;
    lastProgress = result.elapsedMs;
    await options.onProgress?.({
      entriesVisited: result.entriesVisited, filesFound: result.filesFound, directoriesFound: result.directoriesFound,
      directoriesOpened: result.directoriesOpened, issues: result.issues, elapsedMs: result.elapsedMs,
      currentRelativePath: result.currentRelativePath,
    });
  };
  const stop = async (reason: NonNullable<TraversalResult['stopReason']>, location: string): Promise<void> => {
    await report(location, reason);
    result.stopReason = reason;
    if (reason === 'cancelled') result.status = 'cancelled';
    result.unfinishedScopes = [...new Set([...frames.map((frame) => relative(frame.path)), relative(location)])];
  };
  const interrupted = async (location: string): Promise<boolean> => {
    if (options.signal?.aborted) { await stop('cancelled', location); return true; }
    if (elapsed() >= maxDurationMs) { await stop('time-limit', location); return true; }
    return false;
  };
  try {
    if (await interrupted(root)) return result;
    try {
      frames.push({ directory: await opendir(root), path: root, depth: 0 });
      visited.add(process.platform === 'win32' ? root.toLowerCase() : root);
      result.directoriesOpened++;
    } catch (error) {
      await report(root, 'unreadable', errorCode(error));
      result.unfinishedScopes = ['.'];
      return result;
    }
    await options.onRoot?.({ path: root, relativePath: '.', type: 'directory', depth: 0 });
    while (frames.length) {
      const frame = frames.at(-1)!;
      if (await interrupted(frame.path)) break;
      let dirent;
      try { dirent = await frame.directory.read(); }
      catch (error) {
        await report(frame.path, 'unreadable', errorCode(error));
        result.unfinishedScopes.push(relative(frame.path));
        frames.pop();
        await frame.directory.close().catch(() => undefined);
        continue;
      }
      if (!dirent) {
        frames.pop();
        await frame.directory.close();
        continue;
      }
      const location = path.join(frame.path, dirent.name);
      result.currentRelativePath = relative(location);
      if (await interrupted(location)) break;
      if (result.entriesVisited >= maxEntries) { await stop('entry-limit', frame.path); break; }
      result.entriesVisited++;
      if (exclusions.some((excluded) => within(excluded, location))) {
        await report(location, 'excluded'); await progress(); continue;
      }
      if (outputs.some((output) => path.relative(output, location) === '')) {
        await report(location, 'program-output'); await progress(); continue;
      }
      let info;
      try { info = await lstat(location); }
      catch (error) { await report(location, 'unreadable', errorCode(error)); await progress(); continue; }
      if (info.isSymbolicLink()) { await report(location, 'link'); await progress(); continue; }
      const depth = frame.depth + 1;
      if (info.isFile()) {
        result.filesFound++;
        await options.onEntry?.({ path: location, relativePath: relative(location), type: 'file', depth });
      } else if (info.isDirectory()) {
        result.directoriesFound++;
        await options.onEntry?.({ path: location, relativePath: relative(location), type: 'directory', depth });
        if (await interrupted(location)) break;
        if (depth > maxDepth) { await stop('depth-limit', location); break; }
        let canonical;
        try { canonical = await realpath(location); }
        catch (error) { await report(location, 'unreadable', errorCode(error)); await progress(); continue; }
        if (!within(root, canonical)) { await report(location, 'outside-root'); await progress(); continue; }
        const identity = process.platform === 'win32' ? canonical.toLowerCase() : canonical;
        if (visited.has(identity)) { await report(location, 'duplicate-directory'); await progress(); continue; }
        try {
          // Recheck immediately before opening. Directory handles cannot lock an entire changing tree.
          if ((await lstat(location)).isSymbolicLink()) { await report(location, 'link'); continue; }
          const directory = await opendir(location);
          visited.add(identity);
          frames.push({ directory, path: location, depth });
          result.directoriesOpened++;
        } catch (error) { await report(location, 'unreadable', errorCode(error)); }
      } else await report(location, 'unsupported-type');
      await progress();
    }
    if (!result.stopReason && options.signal?.aborted) await stop('cancelled', root);
    return result;
  } finally {
    for (const frame of frames.reverse()) await frame.directory.close().catch(() => undefined);
    result.unfinishedScopes = [...new Set(result.unfinishedScopes)];
    await progress(true);
  }
}
