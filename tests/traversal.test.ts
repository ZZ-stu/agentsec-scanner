import * as fs from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs/promises')>();
  return { ...actual, opendir: vi.fn(actual.opendir), readFile: vi.fn(actual.readFile) };
});
const actualFs = await vi.importActual<typeof fs>('node:fs/promises');

import { traverseDirectory, DEFAULT_TRAVERSAL_LIMITS } from '../src/worker/asset-discovery';
import type { TraversalEntry, TraversalIssue } from '../src/worker/asset-discovery';

const roots: string[] = [];
const fixture = async (): Promise<string> => {
  const root = await fs.mkdtemp(path.join(tmpdir(), 'agentsec-traversal-'));
  roots.push(root);
  return root;
};
afterEach(async () => {
  vi.restoreAllMocks();
  vi.mocked(fs.opendir).mockImplementation(actualFs.opendir);
  vi.mocked(fs.readFile).mockImplementation(actualFs.readFile).mockClear();
  for (const root of roots.splice(0)) await fs.rm(root, { recursive: true, force: true });
});

describe('metadata-only directory traversal', () => {
  it('walks nested, hidden and cache directories without implicit exclusions or reading file content', async () => {
    const root = await fixture();
    for (const directory of ['.hidden', 'node_modules/pkg', 'nested/deeper']) await fs.mkdir(path.join(root, directory), { recursive: true });
    for (const name of ['.hidden/config.json', 'node_modules/pkg/code.js', 'nested/deeper/private.txt', 'readme.txt']) {
      await fs.writeFile(path.join(root, name), 'this body must not be read or executed');
    }
    const read = vi.spyOn(fs, 'readFile');
    const entries: TraversalEntry[] = [];
    const progress = vi.fn();
    const result = await traverseDirectory(root, { onEntry: (entry) => { entries.push(entry); }, onProgress: progress });
    expect(result).toMatchObject({ status: 'completed', entriesVisited: 9, filesFound: 4, directoriesFound: 5, directoriesOpened: 6, issues: 0 });
    expect(entries.map((entry) => entry.relativePath)).toContain('node_modules/pkg/code.js');
    expect(entries.map((entry) => entry.relativePath)).toContain('.hidden/config.json');
    expect(read).not.toHaveBeenCalled();
    expect(progress).toHaveBeenCalled();
    expect(result.unfinishedScopes).toEqual([]);
  });

  it('excludes only explicit relative subtrees and reports the missing scope', async () => {
    const root = await fixture();
    await fs.mkdir(path.join(root, 'skip', 'nested'), { recursive: true });
    await fs.writeFile(path.join(root, 'skip', 'nested', 'ignored.txt'), 'ignored');
    await fs.mkdir(path.join(root, 'skip-similar'));
    await fs.writeFile(path.join(root, 'skip-similar', 'included.txt'), 'included');
    const entries: TraversalEntry[] = [];
    const result = await traverseDirectory(root, { excludePaths: ['skip'], onEntry: (entry) => { entries.push(entry); } });
    expect(result.status).toBe('partial');
    expect(result.issueCounts.excluded).toBe(1);
    expect(result.issueExamples[0]).toMatchObject({ relativePath: 'skip', reason: 'excluded' });
    expect(entries.map((entry) => entry.relativePath)).toContain('skip-similar/included.txt');
    expect(entries.some((entry) => entry.relativePath.startsWith('skip/'))).toBe(false);
  });

  it('stops at the entry budget without claiming the remaining tree was checked', async () => {
    const root = await fixture();
    await fs.writeFile(path.join(root, 'a.txt'), 'a');
    await fs.writeFile(path.join(root, 'b.txt'), 'b');
    const result = await traverseDirectory(root, { maxEntries: 1 });
    expect(result).toMatchObject({ status: 'partial', stopReason: 'entry-limit', entriesVisited: 1, filesFound: 1 });
    expect(result.unfinishedScopes).toContain('.');
  });

  it('finishes a tree that exactly fits the entry budget', async () => {
    const root = await fixture();
    await fs.writeFile(path.join(root, 'only.txt'), 'a');
    expect(await traverseDirectory(root, { maxEntries: 1 })).toMatchObject({ status: 'completed', entriesVisited: 1 });
  });

  it('stops before opening directories deeper than the limit', async () => {
    const root = await fixture();
    await fs.mkdir(path.join(root, 'one', 'two'), { recursive: true });
    await fs.writeFile(path.join(root, 'one', 'two', 'hidden.txt'), 'not reached');
    const result = await traverseDirectory(root, { maxDepth: 1 });
    expect(result).toMatchObject({ status: 'partial', stopReason: 'depth-limit', filesFound: 0, directoriesOpened: 2 });
    expect(result.unfinishedScopes).toContain('one/two');
  });

  it('does not follow links to outside directories or directory cycles', async () => {
    const root = await fixture();
    const outside = await fixture();
    await fs.writeFile(path.join(outside, 'outside-secret.txt'), 'outside');
    await fs.symlink(outside, path.join(root, 'outside-link'), process.platform === 'win32' ? 'junction' : 'dir');
    await fs.symlink(root, path.join(root, 'loop'), process.platform === 'win32' ? 'junction' : 'dir');
    const result = await traverseDirectory(root);
    expect(result).toMatchObject({ status: 'partial', entriesVisited: 2, filesFound: 0, directoriesOpened: 1 });
    expect(result.issueCounts.link).toBe(2);
  });

  it('rejects a linked root rather than silently traversing its target', async () => {
    const parent = await fixture();
    const target = await fixture();
    const link = path.join(parent, 'link');
    await fs.symlink(target, link, process.platform === 'win32' ? 'junction' : 'dir');
    await expect(traverseDirectory(link)).rejects.toThrow('链接');
  });

  it('can cancel before opening any directory', async () => {
    const root = await fixture();
    const controller = new AbortController(); controller.abort();
    expect(await traverseDirectory(root, { signal: controller.signal })).toMatchObject({
      status: 'cancelled', stopReason: 'cancelled', entriesVisited: 0, directoriesOpened: 0, unfinishedScopes: ['.'],
    });
  });

  it('retains statistics on cancellation and closes open directories', async () => {
    const root = await fixture();
    for (let i = 0; i < 3; i++) await fs.writeFile(path.join(root, i + '.txt'), 'x');
    const controller = new AbortController();
    const result = await traverseDirectory(root, { signal: controller.signal, onEntry: () => { controller.abort(); } });
    expect(result).toMatchObject({ status: 'cancelled', filesFound: 1, entriesVisited: 1 });
    // A fresh traversal can use the same directory after cancellation.
    expect((await traverseDirectory(root)).filesFound).toBe(3);
  });

  it('checks the time budget between operations', async () => {
    const root = await fixture();
    await fs.mkdir(path.join(root, 'child'));
    const clock = vi.spyOn(performance, 'now').mockReturnValue(0);
    const result = await traverseDirectory(root, { maxDurationMs: 10, onEntry: () => { clock.mockReturnValue(20); } });
    expect(result).toMatchObject({ status: 'partial', stopReason: 'time-limit', directoriesOpened: 1 });
    expect(result.unfinishedScopes).toContain('child');
  });

  it('records inaccessible subdirectories and continues with accessible siblings', async () => {
    const root = await fixture();
    await fs.mkdir(path.join(root, 'blocked'));
    await fs.writeFile(path.join(root, 'good.txt'), 'good');
    const actualOpen = actualFs.opendir;
    vi.spyOn(fs, 'opendir').mockImplementation((async (target: string, ...args: unknown[]) => {
      if (String(target) === path.join(root, 'blocked')) throw Object.assign(new Error('denied'), { code: 'EACCES' });
      return actualOpen(target, ...(args as []));
    }) as typeof fs.opendir);
    const result = await traverseDirectory(root);
    expect(result).toMatchObject({ status: 'partial', filesFound: 1 });
    expect(result.issueCounts.unreadable).toBe(1);
    expect(result.issueExamples[0]).toMatchObject({ relativePath: 'blocked', code: 'EACCES' });
  });

  it('reports an inaccessible selected root without claiming completion', async () => {
    const root = await fixture();
    vi.spyOn(fs, 'opendir').mockRejectedValue(Object.assign(new Error('denied'), { code: 'EACCES' }));
    expect(await traverseDirectory(root)).toMatchObject({
      status: 'partial', directoriesOpened: 0, unfinishedScopes: ['.'], issueCounts: { unreadable: 1 },
    });
  });

  it('limits terminal examples but streams every skip record for optional exports', async () => {
    const root = await fixture();
    const excludePaths: string[] = [];
    for (let i = 0; i < 25; i++) {
      const name = 'excluded-' + i;
      excludePaths.push(name);
      await fs.mkdir(path.join(root, name));
    }
    const issues: TraversalIssue[] = [];
    const result = await traverseDirectory(root, { excludePaths, onIssue: (issue) => { issues.push(issue); } });
    expect(result.issueExamples).toHaveLength(20);
    expect(result.issueExamplesOmitted).toBe(5);
    expect(issues).toHaveLength(25);
  });

  it('rejects missing roots, files and invalid or out-of-scope options', async () => {
    const root = await fixture();
    const file = path.join(root, 'file.txt'); await fs.writeFile(file, 'a');
    await expect(traverseDirectory('')).rejects.toThrow('不能为空');
    await expect(traverseDirectory(path.join(root, 'missing'))).rejects.toMatchObject({ code: 'ENOENT' });
    await expect(traverseDirectory(file)).rejects.toThrow('目录');
    for (const options of [{ maxEntries: 0 }, { maxDepth: -1 }, { maxDurationMs: NaN }, { maxEntries: 1.5 }]) {
      await expect(traverseDirectory(root, options)).rejects.toThrow('正整数');
    }
    for (const exclusion of ['', '.', '..', '../outside', path.join(root, 'absolute')]) {
      await expect(traverseDirectory(root, { excludePaths: [exclusion] })).rejects.toThrow('排除项');
    }
  });

  it('releases directory handles and surfaces consumer failures instead of swallowing them', async () => {
    const root = await fixture();
    await fs.writeFile(path.join(root, 'file.txt'), 'a');
    await expect(traverseDirectory(root, { onEntry: () => { throw new Error('export disk full'); } })).rejects.toThrow('export disk full');
    expect((await traverseDirectory(root)).status).toBe('completed');
  });

  it('uses the agreed default budgets', () => {
    expect(DEFAULT_TRAVERSAL_LIMITS).toEqual({ maxEntries: 100000, maxDepth: 64, maxDurationMs: 600000 });
  });
});
