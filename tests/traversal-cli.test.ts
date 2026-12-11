import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { build } from 'vite';

let sandbox: string;
let executable: string;
let target: string;
let agentTarget: string;
const invoke = (answers: string[]) => spawnSync(process.execPath, [executable], {
  input: answers.join('\n') + '\n', encoding: 'utf8', timeout: 10_000, windowsHide: true,
});
beforeAll(async () => {
  sandbox = await mkdtemp(path.join(tmpdir(), 'agentsec-traversal-cli-'));
  target = path.join(sandbox, '用户选择的目录');
  await mkdir(target);
  await mkdir(path.join(target, '.hidden'));
  await writeFile(path.join(target, '.hidden', 'file.txt'), 'not read');
  await writeFile(path.join(target, 'readme.txt'), 'not read');
  agentTarget = path.join(sandbox, 'asset-target');
  await mkdir(path.join(agentTarget, '.codex'), { recursive: true });
  await writeFile(path.join(agentTarget, '.codex', 'config.toml'), 'model="example"\napproval_policy="on-request"');
  const outDir = path.join(sandbox, 'cli');
  await build({
    configFile: false, logLevel: 'silent',
    build: {
      ssr: fileURLToPath(new URL('../src/worker/asset-discovery/traversal-cli.ts', import.meta.url)),
      outDir, emptyOutDir: false, minify: false, target: 'node22',
      rollupOptions: { external: [/^node:/], output: { format: 'cjs', entryFileNames: 'cli.cjs' } },
    },
  });
  executable = path.join(outDir, 'cli.cjs');
}, 20_000);
afterAll(async () => {
  if (sandbox) await rm(sandbox, { recursive: true, force: true });
});

describe('interactive traversal test entry', () => {
  it('asks for a path and limits, validates bad input, then traverses the user-selected directory', () => {
    const output = invoke([path.join(sandbox, 'missing'), '""', '"' + target + '"', '0', '', '', '', '', '', 'y']);
    expect(output.status).toBe(0);
    expect(output.stdout).toContain('目录不存在或无法访问');
    expect(output.stdout).toContain('正整数');
    expect(output.stdout).toContain('即将遍历：' + target);
    expect(output.stdout).toContain('遍历结果：已完成');
    expect(output.stdout).toContain('文件：2');
    expect(output.stdout).toContain('不导出');
    expect(output.stderr).toBe('');
  });

  it('does not traverse without explicit final confirmation', () => {
    const output = invoke([target, '', '', '', '', '', 'n']);
    expect(output.status).toBe(0);
    expect(output.stdout).toContain('未开始遍历');
    expect(output.stdout).not.toContain('遍历结果：');
  });

  it('lets the user quit without selecting or scanning a path', () => {
    const output = invoke(['q']);
    expect(output.status).toBe(0);
    expect(output.stdout).not.toContain('即将遍历：');
  });

  it('exports complete records and a summary only when requested', async () => {
    const output = invoke([target, '', '', '', '', 'y', 'y']);
    expect(output.stdout).not.toContain('请输入导出文件路径');
    const destination = output.stdout.match(/完整明细已保存：([^\r\n]+)/)?.[1];
    expect(destination).toBeTruthy();
    expect(path.dirname(destination!)).toBe(path.join(sandbox, 'traversal-reports'));
    expect(output.status).toBe(0);
    expect(output.stdout).toContain('完整明细已保存');
    const records = (await readFile(destination!, 'utf8')).trim().split('\n').map((line) => JSON.parse(line));
    expect(records[0]).toMatchObject({ recordType: 'start', rootPath: target });
    expect(records.filter((record) => record.recordType === 'entry')).toHaveLength(3);
    expect(records.find((record) => record.recordType === 'entry' && record.relativePath === '.hidden/file.txt'))
      .toMatchObject({ type: 'file' });
    expect(records.at(-1)).toMatchObject({ recordType: 'summary', status: 'completed', filesFound: 2 });
  });

  it('creates a different filename on every export and preserves existing reports', async () => {
    const first = invoke([target, '', '', '', '', 'y', 'y']);
    const firstPath = first.stdout.match(/完整明细已保存：([^\r\n]+)/)?.[1];
    expect(first.status).toBe(0);
    expect(firstPath).toBeTruthy();
    const original = await readFile(firstPath!, 'utf8');
    const second = invoke([target, '', '', '', '', 'y', 'y']);
    const secondPath = second.stdout.match(/完整明细已保存：([^\r\n]+)/)?.[1];
    expect(second.status).toBe(0);
    expect(secondPath).toBeTruthy();
    expect(secondPath).not.toBe(firstPath);
    expect(await readFile(firstPath!, 'utf8')).toBe(original);
  });

  it('skips only its own active report when the chosen tree contains the export folder', async () => {
    const output = invoke([sandbox, '', '', '', '', 'y', 'y']);
    expect(output.status).toBe(0);
    expect(output.stdout).toContain('本次生成的导出文件自动跳过');
    expect(output.stdout).toContain('遍历已结束，存在');
    expect(output.stdout).toContain('程序输出排除：1');
    expect(output.stdout).not.toContain('用户排除：');
    const destination = output.stdout.match(/完整明细已保存：([^\r\n]+)/)?.[1];
    expect(destination).toBeTruthy();
    const records = (await readFile(destination!, 'utf8')).trim().split('\n').map((line) => JSON.parse(line));
    expect(records.some((record) => record.recordType === 'entry' && record.path === destination)).toBe(false);
    expect(records.find((record) => record.recordType === 'issue' && record.path === destination)).toMatchObject({ reason: 'program-output' });
    expect(records.at(-1)).toMatchObject({ recordType: 'summary', status: 'partial' });
  });

  it('accepts user-defined budgets and reports incomplete traversal', () => {
    const output = invoke([target, '1', '', '', '', '', 'y']);
    expect(output.status).toBe(0);
    expect(output.stdout).toContain('上限：1 条目');
    expect(output.stdout).toContain('遍历结果：提前停止');
    expect(output.stdout).toContain('未完成');
    expect(output.stdout).toContain('达到条目上限');
  });

  it('shows identified assets and exports evidence without secret values', async () => {
    const output = invoke([agentTarget, '', '', '', '', 'y', 'y']);
    expect(output.status).toBe(0);
    expect(output.stdout).toContain('基础资产识别：');
    expect(output.stdout).toContain('Codex');
    expect(output.stdout).toContain('依据：');
    expect(output.stdout).toContain('可信度：');
    const destination = output.stdout.match(/完整明细已保存：([^\r\n]+)/)?.[1];
    const records = (await readFile(destination!, 'utf8')).trim().split('\n').map((line) => JSON.parse(line));
    expect(records.find((item) => item.recordType === 'asset' && item.kind === 'configuration')).toMatchObject({ agentId: 'codex', identity: 'matched' });
    expect(records.some((item) => item.recordType === 'identification-summary')).toBe(true);
    expect(records.find((item) => item.recordType === 'agent-instance')).toMatchObject({ agentId: 'codex', installationStatus: 'unconfirmed', enabledStatus: 'unconfirmed' });
    expect(output.stdout).toContain('【配置实例汇总】1 个候选实例');
  });
});
