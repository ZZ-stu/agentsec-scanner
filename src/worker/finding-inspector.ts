import { lstat, readFile } from 'node:fs/promises';
import path from 'node:path';
import * as zlib from 'node:zlib';

import type { FindingPreview, FindingPreviewLine, ScanResult } from '../shared/contracts';
import type { InternalTarget } from './discovery';
import { resolveContainedTargetFile } from './target-paths';

const MAX_PREVIEW_FILE_BYTES = 2 * 1024 * 1024;
const COMPRESSED_TEXT_LOG_RE = /\.(?:jsonl?|log|txt|md)\.(?:zst|gz)$/i;
const CONTEXT_BEFORE = 12;
const CONTEXT_AFTER = 16;
const MAX_LINE_CHARS = 400;

const NON_TEXT_EXTENSIONS = new Set([
  '.db', '.sqlite', '.sqlite3', '.zip', '.tar', '.tgz', '.gz', '.7z', '.rar',
  '.pyc', '.pyo', '.pyd', '.wasm', '.exe', '.dll', '.so', '.dylib', '.bin',
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf',
]);

const PROVIDER_SECRET_RE = /\b(?:gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-ant-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{20,}|(?:AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{12,}|LTAI[A-Za-z0-9]{12,32}|AKID[A-Za-z0-9]{16,40}|xox[baprs]-[A-Za-z0-9-]{12,}|hf_[A-Za-z0-9]{12,}|npm_[A-Za-z0-9]{12,}|AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z_-]{16,}|glpat-[0-9A-Za-z_-]{16,}|SG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}|dop_v1_[a-f0-9]{20,})\b/g;
const WEBHOOK_SECRET_URL_RE = /(https:\/\/(?:qyapi\.weixin\.qq\.com\/cgi-bin\/webhook\/send\?key=|oapi\.dingtalk\.com\/robot\/send\?access_token=|open\.(?:feishu\.cn|larksuite\.com)\/open-apis\/bot\/v2\/hook\/|hooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/))([A-Za-z0-9_-]{12,})/gi;
const JWT_OR_JWE_RE = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_.-]{10,}\b/g;
const AUTH_SCHEME_RE = /(\b(?:Bearer|Basic)\s+)([A-Za-z0-9_./+=-]{12,})/gi;
const KV_SECRET_RE = /((?:api[_-]?key|access[_-]?token|id[_-]?token|refresh[_-]?token|session[_-]?token|oauth[_-]?token|bearer[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?secret|webhook[_-]?secret|secret|password|passwd|cookie|token)\s*["':=]+\s*["']?)([A-Za-z0-9_./+=-]{8,})(["']?)/gi;
const PLACEHOLDER_SECRET_RE = /^(?:\$\{|env:|process\.|os\.|your_|example|placeholder|sample|false|true|null|none|undefined|redact|xxx)/i;
const PEM_PRIVATE_BEGIN_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const PEM_PRIVATE_END_RE = /-----END [A-Z0-9 ]*PRIVATE KEY-----/;

/**
 * Resolves a finding's relativePath to a verified absolute path inside the target's
 * primary root, declared additional roots, or declared companion files.
 */
export async function resolveSafeFindingPath(
  target: InternalTarget,
  relativePath: string,
): Promise<string> {
  return resolveContainedTargetFile(target, relativePath);
}

const inferAnchorLine = (lines: readonly string[], selector: string | undefined): number | undefined => {
  if (!selector) return undefined;
  const lineMatch = /(?:^|:)line:(\d+)/i.exec(selector);
  if (lineMatch?.[1]) {
    const parsed = Number.parseInt(lineMatch[1], 10);
    if (Number.isFinite(parsed) && parsed >= 1) return Math.min(lines.length, parsed);
  }

  const tokens = selector
    .split(/[.:/\[\]]+/)
    .map((part) => part.trim())
    .filter((part) => part.length >= 2 && !['mcpServers', 'REDACT', 'REDACTED', 'line'].includes(part));

  for (const token of tokens) {
    const needle = token.toLowerCase();
    const idx = lines.findIndex((line) => line.toLowerCase().includes(needle));
    if (idx >= 0) return idx + 1;
  }
  return undefined;
};

export const redactPreviewLine = (text: string): { text: string; redacted: boolean } => {
  let redacted = false;
  let output = text;
  output = output.replace(PROVIDER_SECRET_RE, (match) => {
    redacted = true;
    return `${match.slice(0, 4)}***[已脱敏]`;
  });
  output = output.replace(WEBHOOK_SECRET_URL_RE, (_full, prefix: string, secret: string) => {
    redacted = true;
    return `${prefix}${secret.slice(0, 4)}***[已脱敏]`;
  });
  output = output.replace(JWT_OR_JWE_RE, () => {
    redacted = true;
    return 'eyJ***[已脱敏]';
  });
  output = output.replace(AUTH_SCHEME_RE, (full, prefix: string, secret: string) => {
    if (secret.includes('[已脱敏]') || PLACEHOLDER_SECRET_RE.test(secret)) {
      return full;
    }
    redacted = true;
    return `${prefix}${secret.slice(0, 4)}***[已脱敏]`;
  });
  output = output.replace(KV_SECRET_RE, (full, prefix: string, secret: string, suffix: string) => {
    if (secret.includes('[已脱敏]') || PLACEHOLDER_SECRET_RE.test(secret)) {
      return full;
    }
    redacted = true;
    return `${prefix}${secret.slice(0, 3)}***[已脱敏]${suffix}`;
  });
  return { text: output, redacted };
};

export async function buildFindingPreview(
  scan: ScanResult,
  findingId: string,
  target: InternalTarget,
): Promise<FindingPreview> {
  const finding = scan.findings.find((item) => item.id === findingId);
  if (!finding) throw new Error('未找到该告警记录，请重新扫描后再试。');

  const filePath = await resolveSafeFindingPath(target, finding.evidence.relativePath);
  const ext = path.extname(filePath).toLowerCase();
  const isCompressedTextLog = COMPRESSED_TEXT_LOG_RE.test(filePath);
  if (!isCompressedTextLog && NON_TEXT_EXTENSIONS.has(ext)) {
    throw new Error(`该文件（${ext || '二进制'}）不是纯文本文档，建议使用“在文件夹中定位”核实。`);
  }

  const stats = await lstat(filePath);
  if (stats.size > MAX_PREVIEW_FILE_BYTES) {
    throw new Error('该文档超过 2 MiB 在线预览上限，请使用“在文件夹中定位”通过本地编辑器查看。');
  }

  let raw: string;
  if (isCompressedTextLog) {
    const buf = await readFile(filePath);
    if (filePath.toLowerCase().endsWith('.zst')) {
      const zstdDecompress = (zlib as { zstdDecompressSync?: (b: Buffer, opts?: { maxOutputLength?: number }) => Buffer }).zstdDecompressSync;
      if (typeof zstdDecompress !== 'function') {
        throw new Error('当前 Node.js 运行时不支持 Zstd 解压预览，请使用“在文件夹中定位”核实。');
      }
      try {
        raw = zstdDecompress(buf, { maxOutputLength: MAX_PREVIEW_FILE_BYTES }).toString('utf8');
      } catch {
        throw new Error('该压缩会话解压后超过 2 MiB 预览上限或格式异常，请使用“在文件夹中定位”查看。');
      }
    } else {
      try {
        raw = zlib.gunzipSync(buf, { maxOutputLength: MAX_PREVIEW_FILE_BYTES }).toString('utf8');
      } catch {
        throw new Error('该压缩会话解压后超过 2 MiB 预览上限或格式异常，请使用“在文件夹中定位”查看。');
      }
    }
  } else {
    raw = await readFile(filePath, 'utf8');
  }
  if (raw.includes('\u0000')) {
    throw new Error('检测到二进制内容，无法以纯文本方式预览，请使用“在文件夹中定位”核实。');
  }

  const allLines = raw.split(/\r?\n/);
  const totalLines = allLines.length;
  const anchorLine = inferAnchorLine(allLines, finding.evidence.selector);
  const startLine = anchorLine ? Math.max(1, anchorLine - CONTEXT_BEFORE) : 1;
  const endLine = anchorLine
    ? Math.min(totalLines, anchorLine + CONTEXT_AFTER)
    : Math.min(totalLines, 30);

  let inPrivateKeyBlock = false;
  for (let lineNum = 1; lineNum < startLine; lineNum += 1) {
    const prior = allLines[lineNum - 1] ?? '';
    if (PEM_PRIVATE_BEGIN_RE.test(prior)) inPrivateKeyBlock = true;
    else if (PEM_PRIVATE_END_RE.test(prior)) inPrivateKeyBlock = false;
  }

  let anyRedacted = false;
  const previewLines: FindingPreviewLine[] = [];
  for (let lineNum = startLine; lineNum <= endLine; lineNum += 1) {
    const rawLine = allLines[lineNum - 1] ?? '';
    let text: string;
    let redacted = false;
    if (PEM_PRIVATE_BEGIN_RE.test(rawLine)) {
      inPrivateKeyBlock = true;
      text = rawLine;
    } else if (PEM_PRIVATE_END_RE.test(rawLine)) {
      inPrivateKeyBlock = false;
      text = rawLine;
    } else if (inPrivateKeyBlock && rawLine.trim().length > 0) {
      text = '***[私钥内容已脱敏]***';
      redacted = true;
    } else {
      // Redact full line BEFORE clipping so long JWT/JWE tokens cannot leak partially.
      const result = redactPreviewLine(rawLine);
      text = result.text.length > MAX_LINE_CHARS ? `${result.text.slice(0, MAX_LINE_CHARS)} …` : result.text;
      redacted = result.redacted;
    }
    if (redacted) anyRedacted = true;
    previewLines.push({
      lineNumber: lineNum,
      text,
      highlighted: anchorLine !== undefined && lineNum === anchorLine,
    });
  }

  return {
    findingId: finding.id,
    relativePath: finding.evidence.relativePath,
    ...(finding.evidence.selector ? { selector: finding.evidence.selector } : {}),
    startLine,
    endLine,
    totalLines,
    truncated: startLine > 1 || endLine < totalLines,
    redacted: anyRedacted,
    lines: previewLines,
  };
}
