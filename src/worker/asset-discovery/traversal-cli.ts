import { createInterface } from 'node:readline';
import { lstat, mkdir, open, realpath } from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { DEFAULT_TRAVERSAL_LIMITS } from './traversal';
import { discoverDirectoryAssets } from './directory-discovery';
import type { IdentificationSummary } from './identification-types';
import type { TraversalResult } from './traversal';
import { traversalStatusLabel } from './traversal-summary';
import { formatIdentificationSummary } from './identification-summary';
import { summarizeAgentInstances } from './instance-summary';

const labels: Record<string, string> = {
  'program-output': '程序输出排除', excluded: '用户排除', link: '目录或文件链接', unreadable: '无法读取', 'outside-root': '超出范围',
  'duplicate-directory': '重复目录', 'unsupported-type': '特殊文件类型',
  'entry-limit': '达到条目上限', 'depth-limit': '达到深度上限', 'time-limit': '达到时间上限', cancelled: '用户取消',
};
const input = createInterface({ input: process.stdin, terminal: false, crlfDelay: Infinity });
const lines = input[Symbol.asyncIterator]();
let cancelling: AbortController | undefined;
let interrupted = false;
const onInterrupt = (): void => {
  interrupted = true;
  if (cancelling) { console.log('\n正在取消，保留已完成统计…'); cancelling.abort(); }
  else input.close();
};
process.on('SIGINT', onInterrupt);
const ask = async (prompt: string): Promise<string | undefined> => {
  process.stdout.write(prompt);
  const next = await lines.next();
  if (next.done || interrupted) return undefined;
  return next.value.trim();
};
const unquote = (value: string): string => value.replace(/^"(.*)"$|^'(.*)'$/g, (_match, double, single) => double ?? single);
const numberInput = async (prompt: string, fallback: number): Promise<number | undefined> => {
  while (true) {
    const answer = await ask(prompt + ' [默认 ' + fallback + ']：');
    if (answer === undefined || answer.toLowerCase() === 'q') return undefined;
    if (!answer) return fallback;
    const parsed = Number(answer);
    if (Number.isSafeInteger(parsed) && parsed > 0) return parsed;
    console.log('请输入正整数，或直接回车使用默认值。');
  }
};
const printSummary = (result: TraversalResult): void => {
  console.log('\n遍历结果：' + traversalStatusLabel(result));
  console.log('目录：' + result.rootPath);
  console.log('条目：' + result.entriesVisited + '；文件：' + result.filesFound + '；发现子目录：' + result.directoriesFound
    + '；成功打开目录（含根目录）：' + result.directoriesOpened + '；耗时：' + result.elapsedMs + ' ms');
  for (const [reason, count] of Object.entries(result.issueCounts)) console.log((labels[reason] ?? reason) + '：' + count);
  for (const issue of result.issueExamples) console.log('跳过示例：' + issue.relativePath + ' — ' + labels[issue.reason] + (issue.code ? ' (' + issue.code + ')' : ''));
  if (result.issueExamplesOmitted) console.log('其余 ' + result.issueExamplesOmitted + ' 条记录未在终端展开。');
  if (result.unfinishedScopes.length) console.log('中断/未遍历完的目录范围：' + result.unfinishedScopes.join('、'));
  console.log('以下为本次已处理范围的识别结果，不代表程序已安装、来源可信或已完成安全扫描。');
};

const printIdentification = (summary: IdentificationSummary): void => {
  for (const line of formatIdentificationSummary(summary)) console.log(line);
};

async function main(): Promise<void> {
  console.log('指定目录遍历与资产识别测试（输入 q 退出，遍历时按 Ctrl+C 取消）');
  console.log('注：包含隐藏目录；无默认排除项；跳过目录/文件链接；仅限量读取配置和描述文件用于识别，不执行程序、不联网；');
  let root: string | undefined;
  while (!root) {
    const answer = await ask('请输入需要遍历的目录路径：');
    if (answer === undefined || answer.toLowerCase() === 'q') return;
    if (!answer) { console.log('目录不能为空。'); continue; }
    try {
      const selected = unquote(answer).trim();
      if (!selected) { console.log('目录不能为空。'); continue; }
      const candidate = path.resolve(selected);
      const info = await lstat(candidate);
      if (info.isSymbolicLink()) { console.log('该目录是链接，请输入实际目录。'); continue; }
      if (!info.isDirectory()) { console.log('这不是目录，请重新输入。'); continue; }
      root = await realpath(candidate);
    } catch { console.log('目录不存在或无法访问，请重新输入。'); }
  }
  const maxEntries = await numberInput('文件与目录总条目上限（不含根目录）', DEFAULT_TRAVERSAL_LIMITS.maxEntries);
  if (maxEntries === undefined) return;
  const maxDepth = await numberInput('子目录深度上限（根目录为 0 层）', DEFAULT_TRAVERSAL_LIMITS.maxDepth);
  if (maxDepth === undefined) return;
  const duration = await numberInput('时间上限（秒）', DEFAULT_TRAVERSAL_LIMITS.maxDurationMs / 1000);
  if (duration === undefined || !Number.isSafeInteger(duration * 1000)) return;
  const excludePaths: string[] = [];
  while (true) {
    const answer = await ask('添加一个排除目录的相对路径（回车结束；q 退出）：');
    if (answer === undefined || answer.toLowerCase() === 'q') return;
    if (!answer) break;
    const resolved = path.resolve(root, unquote(answer));
    const relative = path.relative(root, resolved);
    if (path.isAbsolute(unquote(answer)) || !relative || relative === '..' || relative.startsWith('..' + path.sep)) {
      console.log('请输入根目录内部的相对路径，不能排除根目录本身。'); continue;
    }
    excludePaths.push(relative);
  }
  let exportPath: string | undefined;
  let sink: FileHandle | undefined;
  const exportChoice = await ask('是否导出完整明细？文件含本机路径，JSONL 格式 [y/N]：');
  if (exportChoice === undefined || exportChoice.toLowerCase() === 'q') return;
  if (/^(y|yes)$/i.test(exportChoice)) {
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    exportPath = path.join(__dirname, '..', 'traversal-reports', '遍历明细-' + timestamp + '-' + randomUUID() + '.jsonl');
  }
  console.log('\n即将遍历：' + root);
  console.log('上限：' + maxEntries + ' 条目 / ' + maxDepth + ' 层 / ' + duration + ' 秒');
  console.log('排除目录：' + (excludePaths.join('、') || '无'));
  console.log('完整明细：' + (exportPath ?? '不导出'));
  const confirmed = await ask('确认开始？[y/N]：');
  if (!confirmed || !/^(y|yes)$/i.test(confirmed)) { console.log('未开始遍历。'); return; }
  const outputPaths: string[] = [];
  if (exportPath) {
    await mkdir(path.dirname(exportPath), { recursive: true });
    exportPath = path.join(await realpath(path.dirname(exportPath)), path.basename(exportPath));
    sink = await open(exportPath, 'wx', 0o600);
    const relativeExport = path.relative(root, exportPath);
    if (relativeExport && relativeExport !== '..' && !relativeExport.startsWith('..' + path.sep) && !path.isAbsolute(relativeExport)) {
      outputPaths.push(relativeExport);
      console.log('本次生成的导出文件自动跳过，避免遍历自己的输出；该跳过会计入结果。');
    }
  }
  cancelling = new AbortController();
  const write = async (record: unknown): Promise<void> => { if (sink) await sink.writeFile(JSON.stringify(record) + '\n'); };
  try {
    await write({ recordType: 'start', rootPath: root, maxEntries, maxDepth, maxDurationMs: duration * 1000, excludePaths, outputPaths });
    let lastPrint = -Infinity;
    const discovered = await discoverDirectoryAssets(root, {
      maxEntries, maxDepth, maxDurationMs: duration * 1000, excludePaths, outputPaths, signal: cancelling.signal,
      onEntry: async (entry) => write({ recordType: 'entry', ...entry }),
      onIssue: async (issue) => write({ recordType: 'issue', ...issue }),
      onAsset: async (asset) => write({ recordType: 'asset', ...asset }),
      onIdentificationIssue: async (issue) => write({ recordType: 'identification-issue', ...issue }),
      onProgress: (progress) => {
        if (progress.elapsedMs - lastPrint < 1000) return;
        lastPrint = progress.elapsedMs;
        console.log('已遍历 ' + progress.entriesVisited + ' 条目，文件 ' + progress.filesFound + '，跳过/中断 ' + progress.issues
          + '，耗时 ' + (progress.elapsedMs / 1000).toFixed(1) + ' 秒');
      },
    });
    const result = discovered.traversal;
    for (const instance of summarizeAgentInstances(discovered.identification.assets)) await write({ recordType: 'agent-instance', ...instance });
    await write({ recordType: 'identification-summary', ...discovered.identification, assets: undefined });
    await write({ recordType: 'summary', ...result });
    printSummary(result);
    printIdentification(discovered.identification);
    if (exportPath) console.log('完整明细已保存：' + exportPath);
  } finally {
    await sink?.close();
    cancelling = undefined;
  }
}
main().catch((error: unknown) => {
  console.error('测试未正常完成：' + (error instanceof Error ? error.message : '未知错误'));
  process.exitCode = 1;
}).finally(() => { process.off('SIGINT', onInterrupt); input.close(); });
