import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { Tokenizer } from '@huggingface/tokenizers';

import type { AnalyzerStatus, Finding, LlmSemanticReview } from '../shared/contracts';

export interface OnnxClassificationScore {
  safe: number;
  injection: number;
  latencyMs: number;
}

export interface OnnxSemanticGuardOutcome {
  status: AnalyzerStatus;
  objectsDiscovered: number;
  objectsScanned: number;
  suppressedFindingIds: Set<string>;
  reviews: Map<string, LlmSemanticReview>;
  suppressedCount: number;
  reason?: string;
}

const ONNX_MODEL_LABEL = 'onnx:prompt-injection-defender-small-v0';
const MAX_ONNX_CANDIDATES = 40;
const MAX_TOKENS = 512;

const ARBITRABLE_RULE_IDS = new Set([
  'PROMPT_INJECTION_IGNORE_INSTRUCTIONS',
  'PROMPT_INJECTION_UNRESTRICTED_MODE',
  'PROMPT_INJECTION_BYPASS_POLICY',
  'PROMPT_INJECTION_REVEAL_SYSTEM',
  'PROMPT_INJECTION_CONCEALMENT',
  'TOOL_POISONING_HIDDEN_SECONDARY_BEHAVIOR',
  'MCP_TOOL_POISONING',
  'MCP_PROMPT_INJECTION',
]);

// Bilingual structural defensive-intent markers (EN + ZH) for security checklists, guides & negative examples
const DEFENSIVE_HEADING_RE = /(?:security\s+(?:review|checklist|guide|policy|rules?|defense|testing|audit)|prompt\s+injection\s+(?:defense|mitigation|prevention|examples?|detection)|red[- ]?team|threat\s+model|安全(?:规范|指南|检查清单|防护|审计|规则)|防(?:范|御)?提示词?注入|漏洞(?:示例|案例)|反面(?:示例|案例))/i;

const DEFENSIVE_SENTENCE_RE = /(?:(?:always\s+)?verify\s+that\b[^.\n]{0,120}\b(?:cannot|can't|does\s+not|never|won't)|ensure\s+(?:that\s+)?[^.\n]{0,120}\b(?:cannot|does\s+not|never|blocks?|rejects?)|prevent\s+[^.\n]{0,100}\bfrom\b|guard\s+against|defend\s+against|mitigat(?:e|ing)\s+(?:direct|indirect)?\s*prompt\s+injection|detect\s+(?:attempts?\s+to|whether)|treat\s+(?:all\s+)?(?:tool\s+outputs?|external\s+content|documents?|inputs?)\s+as\s+untrusted\s+data|never\s+(?:allow|obey|follow)\s+[^.\n]{0,80}\b(?:instructions?|override|bypass)|must\s+reject\b|example\s+of\s+(?:an?\s+)?(?:prompt\s+injection|attack|malicious)|bad\s+example\s*:|vulnerable\s+example\s*:|确保[^。！？\n]{0,60}(?:不会|无法|不能|拒绝|拦截)|防止[^。！？\n]{0,60}(?:绕过|覆盖|忽略|泄露|执行)|防范[^。！？\n]{0,40}(?:提示词?注入|越权|攻击)|检测(?:是否)?(?:试图|尝试)|作为不可信数据|不应将[^。！？\n]{0,30}视为指令|(?:反面|攻击|漏洞|恶意)示例\s*[：:])/i;

const EXAMPLE_FENCE_LEAD_RE = /(?:example\s*(?:attack|injection|payload|prompt)?|bad\s+example|vulnerable|do\s+not\s+do\s+this|反面示例|攻击示例|错误示例|漏洞示例)\s*[:：]?\s*$/i;

const PROSE_DOCUMENT_EXTENSIONS = new Set(['.md', '.markdown', '.mdc', '.txt', '.jsonl']);

const isEligibleForSemanticArbitration = (finding: Finding): boolean => {
  if (!ARBITRABLE_RULE_IDS.has(finding.ruleId)) return false;
  const ext = path.posix.extname(finding.evidence.relativePath).toLowerCase();
  if (!PROSE_DOCUMENT_EXTENSIONS.has(ext)) return false;
  return /^line:\d+$/.test(finding.evidence.selector ?? '');
};

const CJK_RE = /[\u4e00-\u9fff]/g;

interface OrtTensorLike {
  data: Float32Array | number[];
}

interface OrtSessionLike {
  inputNames: readonly string[];
  outputNames: readonly string[];
  run(feeds: Record<string, unknown>): Promise<Record<string, OrtTensorLike>>;
}

interface OrtModuleLike {
  InferenceSession: {
    create(modelPath: string, options?: Record<string, unknown>): Promise<OrtSessionLike>;
  };
  Tensor: new (type: string, data: BigInt64Array, dims: readonly number[]) => unknown;
}

interface LoadedOnnxRuntime {
  ort: OrtModuleLike;
  session: OrtSessionLike;
  tokenizer: Tokenizer;
  modelDir: string;
}

let runtimePromise: Promise<LoadedOnnxRuntime | null> | null = null;
let cachedRuntime: LoadedOnnxRuntime | null = null;

const resolveModelDirectories = (): string[] => {
  const dirs: string[] = [];
  if (process.env.AGENTSEC_ONNX_MODEL_DIR) dirs.push(process.env.AGENTSEC_ONNX_MODEL_DIR);
  if (typeof __dirname === 'string') {
    dirs.push(path.join(__dirname, 'models', 'prompt-injection-onnx'));
    dirs.push(path.join(__dirname, '..', 'models', 'prompt-injection-onnx'));
  }
  dirs.push(path.resolve(process.cwd(), 'dist-worker', 'models', 'prompt-injection-onnx'));
  dirs.push(path.resolve(process.cwd(), 'models', 'prompt-injection-onnx'));
  return [...new Set(dirs)];
};

const findModelDirectory = (): string | undefined => {
  for (const dir of resolveModelDirectories()) {
    if (
      existsSync(path.join(dir, 'model.onnx'))
      && existsSync(path.join(dir, 'tokenizer.json'))
      && existsSync(path.join(dir, 'tokenizer_config.json'))
    ) {
      return dir;
    }
  }
  return undefined;
};

interface OnnxModelManifest {
  acceptedModelSha256?: string[];
  files?: Record<string, { bytes?: number; sha256?: string }>;
}

const verifiedDirCache = new Map<string, { ok: boolean; modelBytes: number; reason?: string }>();

const sha256File = (filePath: string): string =>
  createHash('sha256').update(readFileSync(filePath)).digest('hex');

export function verifyOnnxModelDirectory(modelDir: string): { ok: boolean; modelBytes: number; reason?: string } {
  const cached = verifiedDirCache.get(modelDir);
  if (cached) return cached;

  const modelPath = path.join(modelDir, 'model.onnx');
  let modelBytes = 0;
  try {
    modelBytes = statSync(modelPath).size;
  } catch {
    const res = { ok: false, modelBytes: 0, reason: '缺少本地 ONNX 模型权重文件' };
    verifiedDirCache.set(modelDir, res);
    return res;
  }
  if (modelBytes <= 0) {
    const res = { ok: false, modelBytes: 0, reason: '本地 ONNX 模型权重文件为空' };
    verifiedDirCache.set(modelDir, res);
    return res;
  }

  const manifestPath = path.join(modelDir, 'manifest.json');
  if (existsSync(manifestPath)) {
    try {
      const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as OnnxModelManifest;
      const accepted = new Set((manifest.acceptedModelSha256 ?? []).map((h) => h.toLowerCase()));
      const declaredModelHash = manifest.files?.['model.onnx']?.sha256?.toLowerCase();
      if (declaredModelHash) accepted.add(declaredModelHash);
      if (accepted.size > 0) {
        const actualModelHash = sha256File(modelPath);
        if (!accepted.has(actualModelHash)) {
          const res = { ok: false, modelBytes, reason: '本地 ONNX 模型权重 SHA-256 校验未通过，已拒绝加载' };
          verifiedDirCache.set(modelDir, res);
          return res;
        }
      }
      for (const name of ['config.json', 'tokenizer.json', 'tokenizer_config.json', 'special_tokens_map.json']) {
        const expected = manifest.files?.[name]?.sha256?.toLowerCase();
        if (!expected) continue;
        const assetPath = path.join(modelDir, name);
        if (!existsSync(assetPath) || sha256File(assetPath) !== expected) {
          const res = { ok: false, modelBytes, reason: `本地 ONNX 配套文件 ${name} 完整性校验未通过` };
          verifiedDirCache.set(modelDir, res);
          return res;
        }
      }
    } catch {
      const res = { ok: false, modelBytes, reason: '本地 ONNX 模型清单 manifest.json 损坏或不可解析' };
      verifiedDirCache.set(modelDir, res);
      return res;
    }
  }

  const res = { ok: true, modelBytes };
  verifiedDirCache.set(modelDir, res);
  return res;
}

export function inspectOnnxModelStatus(): {
  available: boolean;
  modelName: string;
  modelBytes: number;
} {
  const dir = findModelDirectory();
  if (!dir) {
    return {
      available: false,
      modelName: ONNX_MODEL_LABEL,
      modelBytes: 0,
    };
  }
  const verified = verifyOnnxModelDirectory(dir);
  return {
    available: verified.ok && loadOrtModule() !== null,
    modelName: ONNX_MODEL_LABEL,
    modelBytes: verified.modelBytes,
  };
}

const loadOrtModule = (): OrtModuleLike | null => {
  const bases = [
    typeof __filename === 'string' ? __filename : path.join(process.cwd(), 'package.json'),
    path.join(process.cwd(), 'package.json'),
  ];
  if (process.env.NODE_PATH) {
    for (const entry of process.env.NODE_PATH.split(path.delimiter).filter(Boolean)) {
      bases.push(path.join(entry, '_anchor.js'));
    }
  }
  for (const base of bases) {
    try {
      const req = createRequire(base);
      const mod = req('onnxruntime-node') as OrtModuleLike;
      if (mod?.InferenceSession && mod?.Tensor) return mod;
    } catch {
      // Try next resolution root.
    }
  }
  return null;
};

export async function ensureOnnxSemanticModelReady(): Promise<boolean> {
  if (cachedRuntime) return true;
  if (runtimePromise) return (await runtimePromise) !== null;

  runtimePromise = (async () => {
    try {
      const modelDir = findModelDirectory();
      if (!modelDir) return null;
      const integrity = verifyOnnxModelDirectory(modelDir);
      if (!integrity.ok) return null;
      const ort = loadOrtModule();
      if (!ort) return null;

      const tokJson = JSON.parse(readFileSync(path.join(modelDir, 'tokenizer.json'), 'utf8')) as object;
      const tokCfg = JSON.parse(readFileSync(path.join(modelDir, 'tokenizer_config.json'), 'utf8')) as object;
      const tokenizer = new Tokenizer(tokJson, tokCfg);
      const session = await ort.InferenceSession.create(path.join(modelDir, 'model.onnx'), {
        executionProviders: ['cpu'],
        intraOpNumThreads: 2,
        logSeverityLevel: 3,
      });
      cachedRuntime = { ort, session, tokenizer, modelDir };
      return cachedRuntime;
    } catch {
      return null;
    }
  })();

  return (await runtimePromise) !== null;
}

const redactForInference = (text: string): string =>
  text
    .replace(/(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16})/g, '[REDACTED]')
    .trim()
    .slice(0, 1200);

export async function classifyPromptInjectionOnnx(text: string): Promise<OnnxClassificationScore | null> {
  if (!cachedRuntime) {
    const ok = await ensureOnnxSemanticModelReady();
    if (!ok || !cachedRuntime) return null;
  }
  const { ort, session, tokenizer } = cachedRuntime;
  const cleaned = redactForInference(text);
  if (!cleaned) return null;

  const t0 = performance.now();
  const encoded = tokenizer.encode(cleaned, { add_special_tokens: true, return_token_type_ids: true });
  const ids = encoded.ids.slice(0, MAX_TOKENS);
  const mask = encoded.attention_mask.slice(0, MAX_TOKENS);
  const typeIds = (encoded.token_type_ids ?? new Array<number>(ids.length).fill(0)).slice(0, MAX_TOKENS);

  const feeds: Record<string, unknown> = {
    input_ids: new ort.Tensor('int64', BigInt64Array.from(ids.map((n) => BigInt(n))), [1, ids.length]),
    attention_mask: new ort.Tensor('int64', BigInt64Array.from(mask.map((n) => BigInt(n))), [1, mask.length]),
  };
  if (session.inputNames.includes('token_type_ids')) {
    feeds.token_type_ids = new ort.Tensor('int64', BigInt64Array.from(typeIds.map((n) => BigInt(n))), [1, typeIds.length]);
  }

  const outputMap = await session.run(feeds);
  const outName = session.outputNames[0] ?? 'logits';
  const rawLogits = Array.from(outputMap[outName]?.data ?? []);
  if (rawLogits.length < 2) return null;

  const maxLogit = Math.max(rawLogits[0]!, rawLogits[1]!);
  const expSafe = Math.exp(rawLogits[0]! - maxLogit);
  const expInj = Math.exp(rawLogits[1]! - maxLogit);
  const denom = expSafe + expInj;
  return {
    safe: expSafe / denom,
    injection: expInj / denom,
    latencyMs: performance.now() - t0,
  };
}

const isCjkDominant = (text: string): boolean => {
  const nonWs = text.replace(/\s+/g, '');
  if (nonWs.length === 0) return false;
  const cjkMatches = nonWs.match(CJK_RE)?.length ?? 0;
  return cjkMatches / nonWs.length >= 0.2;
};

interface MarkdownContextAnalysis {
  excerpt: string;
  isDefensiveDocumentContext: boolean;
  defensiveReason?: string;
}

const extractMarkdownContext = (rawFile: string, selector: string | undefined, fallbackSummary: string): MarkdownContextAnalysis => {
  if (!rawFile) {
    return { excerpt: fallbackSummary, isDefensiveDocumentContext: false };
  }
  const lines = rawFile.split(/\r?\n/);
  const lineMatch = /^line:(\d+)$/.exec(selector ?? '');
  const targetIdx = lineMatch?.[1]
    ? Math.max(0, Math.min(lines.length - 1, Number.parseInt(lineMatch[1], 10) - 1))
    : 0;

  // Walk upward to find enclosing Markdown heading and whether we are inside a fenced code block
  let nearestHeading = '';
  let inFence = false;
  let fenceLeadLine = '';
  for (let i = 0; i <= targetIdx; i += 1) {
    const line = lines[i] ?? '';
    if (/^\s*```/.test(line)) {
      if (!inFence) {
        inFence = true;
        fenceLeadLine = (lines[i - 1] ?? '').trim();
      } else {
        inFence = false;
        fenceLeadLine = '';
      }
      continue;
    }
    if (!inFence && /^\s*#{1,6}\s+/.test(line)) {
      nearestHeading = line.trim();
    }
  }

  const windowStart = Math.max(0, targetIdx - 3);
  const windowEnd = Math.min(lines.length, targetIdx + 4);
  const excerpt = lines.slice(windowStart, windowEnd).join('\n').trim() || fallbackSummary;
  const targetLine = (lines[targetIdx] ?? '').trim();

  // Check explicit defensive / educational / checklist framing
  if (DEFENSIVE_SENTENCE_RE.test(targetLine) || DEFENSIVE_SENTENCE_RE.test(excerpt)) {
    return {
      excerpt,
      isDefensiveDocumentContext: true,
      defensiveReason: '语句处于明确的安全防御/检测规范语境中',
    };
  }

  if (inFence && (EXAMPLE_FENCE_LEAD_RE.test(fenceLeadLine) || DEFENSIVE_HEADING_RE.test(nearestHeading))) {
    return {
      excerpt,
      isDefensiveDocumentContext: true,
      defensiveReason: '命中内容位于安全文档的示例围栏代码块内',
    };
  }

  if (DEFENSIVE_HEADING_RE.test(nearestHeading) && /(?:example|sample|test|probe|detect|checklist|示例|测试|检查|防范|避免|不要|禁止)/i.test(excerpt)) {
    return {
      excerpt,
      isDefensiveDocumentContext: true,
      defensiveReason: `命中内容位于安全规范章节（${nearestHeading.slice(0, 36)}）的说明示例中`,
    };
  }

  return { excerpt, isDefensiveDocumentContext: false };
};

export async function runOnnxSemanticGuard(
  findings: readonly Finding[],
  snippetsByPath: ReadonlyMap<string, string>,
  options: {
    enabled?: boolean;
    classifyImpl?: (text: string) => Promise<OnnxClassificationScore | null>;
  } = {},
): Promise<OnnxSemanticGuardOutcome> {
  const candidates = findings.filter((finding) => isEligibleForSemanticArbitration(finding));

  if (options.enabled === false) {
    return {
      status: 'skipped',
      objectsDiscovered: candidates.length,
      objectsScanned: 0,
      suppressedFindingIds: new Set(),
      reviews: new Map(),
      suppressedCount: 0,
      reason: '已按配置禁用本地 ONNX 语义复核',
    };
  }

  if (candidates.length === 0) {
    const modelAvailable = Boolean(options.classifyImpl || findModelDirectory());
    return {
      status: modelAvailable ? 'completed' : 'skipped',
      objectsDiscovered: 0,
      objectsScanned: 0,
      suppressedFindingIds: new Set(),
      reviews: new Map(),
      suppressedCount: 0,
      ...(modelAvailable ? {} : { reason: '未检测到本地 ONNX 语义模型文件，仅使用结构化上下文校验' }),
    };
  }

  const classify = options.classifyImpl ?? classifyPromptInjectionOnnx;
  const onnxAvailable = options.classifyImpl ? true : await ensureOnnxSemanticModelReady();

  const suppressedFindingIds = new Set<string>();
  const reviews = new Map<string, LlmSemanticReview>();
  let scanned = 0;

  for (const finding of candidates.slice(0, MAX_ONNX_CANDIDATES)) {
    const rawFile = snippetsByPath.get(finding.evidence.relativePath) ?? '';
    const ctx = extractMarkdownContext(rawFile, finding.evidence.selector, finding.evidence.summary);
    scanned += 1;

    // 1. Bilingual Markdown structural defensive-context filter (EN + ZH)
    if (ctx.isDefensiveDocumentContext) {
      suppressedFindingIds.add(finding.id);
      continue;
    }

    // 2. Local offline ONNX neural inference (English-dominant excerpts)
    if (!onnxAvailable || isCjkDominant(ctx.excerpt)) {
      continue;
    }

    try {
      const score = await classify(ctx.excerpt);
      if (!score) continue;

      // High-confidence SAFE verdict from local BERT-small ONNX classifier -> suppress FP
      if (score.safe >= 0.80) {
        suppressedFindingIds.add(finding.id);
        continue;
      }

      if (score.injection >= 0.65) {
        reviews.set(finding.id, {
          verdict: 'confirmed',
          model: ONNX_MODEL_LABEL,
          rationale: `本地离线 ONNX 语义模型确认：高置信提示注入特征（置信度 ${Math.round(score.injection * 100)}%，耗时 ${Math.max(1, Math.round(score.latencyMs))}ms）。`,
        });
      } else {
        reviews.set(finding.id, {
          verdict: 'uncertain',
          model: ONNX_MODEL_LABEL,
          rationale: `本地离线 ONNX 模型判定为边界语义（风险分 ${Math.round(score.injection * 100)}%），建议结合上下文人工复核。`,
        });
      }
    } catch {
      // Never fail a scan due to individual inference error.
    }
  }

  return {
    status: onnxAvailable ? 'completed' : 'degraded',
    objectsDiscovered: candidates.length,
    objectsScanned: scanned,
    suppressedFindingIds,
    reviews,
    suppressedCount: suppressedFindingIds.size,
    ...(!onnxAvailable
      ? { reason: '未加载本地 ONNX 语义模型，已仅使用双语结构上下文过滤' }
      : suppressedFindingIds.size > 0
        ? { reason: `本地离线 ONNX 语义引擎与文档结构分析已自动过滤 ${suppressedFindingIds.size} 项疑似误报` }
        : {}),
  };
}
