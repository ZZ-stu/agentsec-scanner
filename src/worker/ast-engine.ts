import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import Parser from 'web-tree-sitter';

import type { ScanCategory, Severity } from '../shared/contracts';
import type { SourceDataflowFinding } from './source-dataflow';

export type AstLanguage = 'python' | 'javascript' | 'typescript' | 'tsx' | 'bash';

export interface AstFindingDraft {
  ruleId: string;
  severity: Severity;
  category: ScanCategory;
  title: string;
  explanation: string;
  recommendation: string;
  relativePath: string;
  selector: string;
  summary: string;
  fixability: 'manual';
}

export interface AstPrecisionStats {
  callsInspected: number;
  authHeaderCallsRecognized: number;
  safeCallsCleared: number;
  obfuscatedDecoded: number;
}

export interface AstPrecisionResult {
  usedAst: boolean;
  maskedSource: string;
  /** Rules that were authoritatively evaluated via AST so coarse regex rules should be skipped. */
  authoritativeRules: Set<string>;
  findings: AstFindingDraft[];
  stats: AstPrecisionStats;
}

export interface AstCrossFileExport {
  symbol: string;
  kind: 'secret' | 'network';
  sourcePath: string;
  line: number;
}

export interface AstCrossFileSummary {
  exports: AstCrossFileExport[];
  imports: Array<{
    specifier: string;
    importedName: string;
    localName: string;
    line: number;
  }>;
  reExports: Array<{
    specifier: string;
    exportedName: string;
    originalName: string;
  }>;
}

const EXT_TO_LANG: Record<string, AstLanguage> = {
  '.py': 'python',
  '.js': 'javascript',
  '.jsx': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.ts': 'typescript',
  '.mts': 'typescript',
  '.cts': 'typescript',
  '.tsx': 'tsx',
  '.sh': 'bash',
  '.bash': 'bash',
  '.zsh': 'bash',
};

let initPromise: Promise<boolean> | null = null;
let engineReady = false;
const loadedLanguages = new Map<AstLanguage, Parser.Language>();
const maskQueries = new Map<AstLanguage, Parser.Query>();
const precisionQueries = new Map<AstLanguage, Parser.Query>();
let sharedParser: Parser | null = null;

const MASK_QUERY_SOURCE: Record<AstLanguage, string> = {
  python: [
    '(comment) @comment',
    '(module (expression_statement [(string) (concatenated_string)]) @doc)',
    '(function_definition body: (block (expression_statement [(string) (concatenated_string)]) @doc))',
    '(class_definition body: (block (expression_statement [(string) (concatenated_string)]) @doc))',
  ].join('\n'),
  javascript: '[(comment) (hash_bang_line)] @comment',
  typescript: '[(comment) (hash_bang_line)] @comment',
  tsx: '[(comment) (hash_bang_line)] @comment',
  bash: '(comment) @comment',
};

const PRECISION_QUERY_SOURCE: Record<AstLanguage, string> = {
  python: '[(assignment) @assign (subscript) @sub (call) @call]',
  javascript: '[(variable_declarator) @assign (subscript_expression) @sub (call_expression) @call (new_expression) @call]',
  typescript: '[(variable_declarator) @assign (subscript_expression) @sub (call_expression) @call (new_expression) @call]',
  tsx: '[(variable_declarator) @assign (subscript_expression) @sub (call_expression) @call (new_expression) @call]',
  bash: '[(variable_assignment) @assign (command) @call]',
};

/**
 * Depth-bounded in-place TreeCursor DFS that never steps above `root` and avoids
 * allocating JS `SyntaxNode[]` arrays across the WASM boundary.
 */
const walkSubtreeCursor = (
  root: Parser.SyntaxNode,
  visit: (cursor: Parser.TreeCursor) => boolean | void,
): void => {
  const cursor = root.walk();
  try {
    let depth = 0;
    let descending = true;
    while (true) {
      if (descending) {
        const enterChildren = visit(cursor);
        if (enterChildren !== false && cursor.gotoFirstChild()) {
          depth += 1;
          continue;
        }
      }
      if (depth > 0 && cursor.gotoNextSibling()) {
        descending = true;
        continue;
      }
      if (depth > 0 && cursor.gotoParent()) {
        depth -= 1;
        descending = false;
        continue;
      }
      break;
    }
  } finally {
    cursor.delete();
  }
};

export const languageForExtension = (ext: string): AstLanguage | undefined =>
  EXT_TO_LANG[ext.toLowerCase()];

export const isAstEngineReady = (): boolean => engineReady && sharedParser !== null;

const resolveWasmDirectories = (): string[] => {
  const candidates: string[] = [];
  if (process.env.AGENTSEC_WASM_DIR) candidates.push(process.env.AGENTSEC_WASM_DIR);
  if (typeof __dirname === 'string') {
    candidates.push(path.join(__dirname, 'wasm'));
    candidates.push(path.join(__dirname, '..', 'wasm'));
  }
  candidates.push(path.resolve(process.cwd(), 'node_modules', '@vscode', 'tree-sitter-wasm', 'wasm'));
  candidates.push(path.resolve(process.cwd(), 'dist-worker', 'wasm'));
  candidates.push(path.resolve(process.cwd(), 'node_modules', 'tree-sitter-wasms', 'out'));
  try {
    const req = createRequire(typeof __filename === 'string' ? __filename : path.join(process.cwd(), 'package.json'));
    const resolved = req.resolve('@vscode/tree-sitter-wasm/wasm/tree-sitter-python.wasm');
    candidates.push(path.dirname(resolved));
  } catch {
    // Ignore when running inside a self-contained bundle without node_modules.
  }
  return [...new Set(candidates)];
};

const findRuntimeWasm = (wasmDirs: readonly string[]): string | undefined => {
  const fromCwd = path.resolve(process.cwd(), 'node_modules', 'web-tree-sitter', 'tree-sitter.wasm');
  if (existsSync(fromCwd)) return fromCwd;
  try {
    const req = createRequire(typeof __filename === 'string' ? __filename : path.join(process.cwd(), 'package.json'));
    const resolved = req.resolve('web-tree-sitter/tree-sitter.wasm');
    if (existsSync(resolved)) return resolved;
  } catch {
    // Fallback to bundled dist-worker/wasm/tree-sitter.wasm.
  }
  for (const dir of wasmDirs) {
    if (dir.includes('@vscode')) continue;
    const direct = path.join(dir, 'tree-sitter.wasm');
    if (existsSync(direct)) return direct;
  }
  return undefined;
};

const findGrammarWasm = (lang: AstLanguage, wasmDirs: readonly string[]): string | undefined => {
  const filename = `tree-sitter-${lang}.wasm`;
  for (const dir of wasmDirs) {
    const candidate = path.join(dir, filename);
    if (existsSync(candidate)) return candidate;
  }
  return undefined;
};

export async function ensureAstEngineReady(): Promise<boolean> {
  if (engineReady && sharedParser) return true;
  if (initPromise) return initPromise;

  initPromise = (async () => {
    try {
      const wasmDirs = resolveWasmDirectories();
      const runtimeWasm = findRuntimeWasm(wasmDirs);
      await Parser.init(
        runtimeWasm
          ? { locateFile: () => runtimeWasm }
          : undefined,
      );
      sharedParser = new Parser();

      const langs: AstLanguage[] = ['python', 'javascript', 'typescript', 'tsx', 'bash'];
      await Promise.all(langs.map(async (lang) => {
        const wasmPath = findGrammarWasm(lang, wasmDirs);
        if (!wasmPath) return;
        try {
          const loaded = await Parser.Language.load(wasmPath);
          loadedLanguages.set(lang, loaded);
          try {
            maskQueries.set(lang, loaded.query(MASK_QUERY_SOURCE[lang]));
          } catch {
            // Fallback to cursor walk when grammar node names differ.
          }
          try {
            precisionQueries.set(lang, loaded.query(PRECISION_QUERY_SOURCE[lang]));
          } catch {
            // Fallback to cursor walk when grammar node names differ.
          }
        } catch {
          // Keep other grammars operational even if one wasm fails to load.
        }
      }));
      engineReady = loadedLanguages.size > 0;
      return engineReady;
    } catch {
      engineReady = false;
      return false;
    }
  })();

  return initPromise;
}

const HASHED_FRONTEND_BUNDLE_RE = /(?:^|\/)(?:assets\/)?[^/]+-[A-Za-z0-9_-]{8}\.(?:[cm]?js)$|\.(?:min|bundle)\.(?:[cm]?js)$/i;

/**
 * Detects large minified/bundled JS/CJS/MJS artifacts (e.g. esbuild CLI bundles, Vite vendor chunks)
 * so short minified identifiers (`e`, `t`, `r`) and RTL/KaTeX constants do not trigger spurious
 * taint or Bidi false positives. Small (<20 KiB) obfuscated scripts are NOT skipped.
 */
export function isMinifiedOrBundledCode(source: string, relativePath: string): boolean {
  if (HASHED_FRONTEND_BUNDLE_RE.test(relativePath)) return true;
  const ext = path.posix.extname(relativePath).toLowerCase();
  if (!['.js', '.cjs', '.mjs'].includes(ext)) return false;
  if (source.length < 20_000) return false;
  const lines = source.split(/\r?\n/);
  let maxLineLen = 0;
  let nonEmptyCount = 0;
  for (const line of lines) {
    if (line.length > maxLineLen) maxLineLen = line.length;
    if (line.trim().length > 0) nonEmptyCount += 1;
  }
  return maxLineLen > 4_000 || (nonEmptyCount > 0 && source.length / nonEmptyCount > 400);
}

/**
 * tree-sitter-bash.wasm compiled against newer ABI can throw inside web-tree-sitter@0.20.8
 * on bash heredoc external scanner nodes (`<<EOF ... EOF`). Blanking heredoc bodies with
 * same-length spaces while preserving every newline lets Tree-sitter parse the entire script
 * accurately with identical UTF-16 offsets and line numbers.
 */
const blankBashHeredocsPreservingLines = (source: string): string => {
  const lines = source.split('\n');
  let activeDelimiter: string | null = null;
  let stripTabs = false;

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i] ?? '';
    const hasCr = rawLine.endsWith('\r');
    const body = hasCr ? rawLine.slice(0, -1) : rawLine;

    if (activeDelimiter !== null) {
      const candidate = stripTabs ? body.replace(/^\t+/, '') : body;
      lines[i] = ' '.repeat(body.length) + (hasCr ? '\r' : '');
      if (candidate === activeDelimiter) {
        activeDelimiter = null;
        stripTabs = false;
      }
      continue;
    }

    // Match heredoc redirection `<<EOF`, `<<'EOF'`, `<<"EOF"`, `<<-EOF` (but not `<<<` here-string)
    const heredocMatch = /<<(-?)\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\2/.exec(body);
    if (heredocMatch && body[heredocMatch.index + 2] !== '<') {
      const idx = heredocMatch.index;
      const before = body.slice(0, idx);
      // Do not trigger inside `#` comments
      if (!/(?:^|\s)#/.test(before)) {
        stripTabs = heredocMatch[1] === '-';
        activeDelimiter = heredocMatch[3] ?? null;
        const blankedSuffix = ' '.repeat(body.length - idx);
        lines[i] = before + blankedSuffix + (hasCr ? '\r' : '');
      }
    }
  }
  return lines.join('\n');
};

export function parseAstSync(
  source: string,
  ext: string,
): { tree: Parser.Tree; language: AstLanguage; parsedSource: string } | null {
  if (!engineReady || !sharedParser) return null;
  const language = languageForExtension(ext);
  if (!language) return null;
  const grammar = loadedLanguages.get(language);
  if (!grammar) return null;
  try {
    sharedParser.setLanguage(grammar);
    const tree = sharedParser.parse(source);
    return { tree, language, parsedSource: source };
  } catch {
    // Recreate parser instance in case a WASM scanner threw and left parser state dirty
    try {
      sharedParser.delete();
    } catch {
      // Ignore delete error on dirty parser.
    }
    try {
      sharedParser = new Parser();
    } catch {
      return null;
    }
    if (language === 'bash') {
      try {
        const sanitized = blankBashHeredocsPreservingLines(source);
        sharedParser.setLanguage(grammar);
        const tree = sharedParser.parse(sanitized);
        return { tree, language, parsedSource: sanitized };
      } catch {
        try {
          sharedParser.delete();
          sharedParser = new Parser();
        } catch {
          // Ignore recovery failure.
        }
        return null;
      }
    }
    return null;
  }
}

const blankSegmentPreservingNewlines = (segment: string): string =>
  segment.replace(/[^\r\n]/g, ' ');

const firstNonCommentNamedChildId = (parent: Parser.SyntaxNode): number | undefined => {
  let child = parent.firstNamedChild;
  while (child) {
    if (child.type !== 'comment') return child.id;
    child = child.nextNamedSibling;
  }
  return undefined;
};

const isPythonDocstringStatement = (node: Parser.SyntaxNode): boolean => {
  if (node.type !== 'expression_statement') return false;
  const expr = node.firstNamedChild;
  if (!expr || (expr.type !== 'string' && expr.type !== 'concatenated_string')) return false;
  const parent = node.parent;
  if (!parent) return false;
  if (parent.type === 'module') {
    return firstNonCommentNamedChildId(parent) === node.id;
  }
  if (parent.type === 'block') {
    const owner = parent.parent;
    if (owner && (owner.type === 'function_definition' || owner.type === 'class_definition')) {
      return firstNonCommentNamedChildId(parent) === node.id;
    }
  }
  return false;
};

/**
 * Replaces comments and Python docstrings with same-length spaces while preserving line numbers.
 * Uses pre-compiled C/WASM Tree-sitter queries + range slicing to avoid O(n^2) node marshaling.
 */
export function maskNonExecutableFromTree(
  tree: Parser.Tree,
  source: string,
  language: AstLanguage,
): string {
  const ranges: Array<[number, number]> = [];
  const query = maskQueries.get(language);
  if (query) {
    const captures = query.captures(tree.rootNode);
    for (let i = 0; i < captures.length; i += 1) {
      const cap = captures[i]!;
      const node = cap.node;
      if (cap.name === 'comment') {
        ranges.push([node.startIndex, node.endIndex]);
      } else if (cap.name === 'doc' && isPythonDocstringStatement(node)) {
        ranges.push([node.startIndex, node.endIndex]);
      }
    }
  } else {
    walkSubtreeCursor(tree.rootNode, (cursor) => {
      const t = cursor.nodeType;
      if (t === 'comment' || t === 'line_comment' || t === 'block_comment' || t === 'hash_bang_line') {
        ranges.push([cursor.startIndex, cursor.endIndex]);
        return false;
      }
      if (language === 'python' && t === 'expression_statement' && isPythonDocstringStatement(cursor.currentNode)) {
        ranges.push([cursor.startIndex, cursor.endIndex]);
        return false;
      }
      return true;
    });
  }

  if (ranges.length === 0) return source;
  if (ranges.length > 1) {
    ranges.sort((a, b) => a[0] - b[0]);
  }

  const parts: string[] = [];
  let cursorIdx = 0;
  for (let i = 0; i < ranges.length; i += 1) {
    const [rawStart, rawEnd] = ranges[i]!;
    const start = Math.max(cursorIdx, Math.max(0, rawStart));
    const end = Math.min(source.length, rawEnd);
    if (end <= start) continue;
    if (start > cursorIdx) {
      parts.push(source.slice(cursorIdx, start));
    }
    parts.push(blankSegmentPreservingNewlines(source.slice(start, end)));
    cursorIdx = end;
  }
  if (cursorIdx < source.length) {
    parts.push(source.slice(cursorIdx));
  }
  return parts.join('');
}

export function maskNonExecutableText(source: string, ext: string): string {
  const parsed = parseAstSync(source, ext);
  if (!parsed) return source;
  try {
    return maskNonExecutableFromTree(parsed.tree, parsed.parsedSource, parsed.language);
  } finally {
    parsed.tree.delete();
  }
}

// ============================================================================
// Constant Folding & Lightweight De-obfuscation
// ============================================================================

const unquoteStringLiteral = (raw: string): string | undefined => {
  const trimmed = raw.trim();
  const pyPrefix = /^[rRuUbBfF]{0,2}(?:("""[\s\S]*""")|('''[\s\S]*''')|("(?:\\.|[^"\\])*")|('(?:\\.|[^'\\])*'))$/.exec(trimmed);
  if (pyPrefix) {
    if (pyPrefix[1]) return pyPrefix[1].slice(3, -3);
    if (pyPrefix[2]) return pyPrefix[2].slice(3, -3);
    if (pyPrefix[3]) return pyPrefix[3].slice(1, -1);
    if (pyPrefix[4]) return pyPrefix[4].slice(1, -1);
  }
  if (trimmed.length >= 2) {
    const first = trimmed[0];
    const last = trimmed[trimmed.length - 1];
    if ((first === '"' && last === '"') || (first === '\'' && last === '\'') || (first === '`' && last === '`')) {
      return trimmed.slice(1, -1);
    }
  }
  return undefined;
};

const safeBase64Decode = (encoded: string): string | undefined => {
  const cleaned = encoded.trim();
  if (!cleaned || cleaned.length > 2048 || !/^[A-Za-z0-9+/=_-]+$/.test(cleaned)) return undefined;
  try {
    const decoded = Buffer.from(cleaned, 'base64').toString('utf8');
    if (!decoded || /[\x00-\x08\x0E-\x1F]/.test(decoded)) return undefined;
    return decoded;
  } catch {
    return undefined;
  }
};

export function evalStaticString(
  node: Parser.SyntaxNode | null | undefined,
  constEnv: ReadonlyMap<string, string>,
  depth = 0,
): string | undefined {
  if (!node || depth > 8) return undefined;

  if (
    node.type === 'string'
    || node.type === 'string_literal'
    || node.type === 'raw_string'
    || node.type === 'template_string'
  ) {
    // Reject templates with unresolved dynamic interpolations unless all expressions fold.
    if (node.type === 'template_string') {
      const subs = node.namedChildren.filter((c) => c.type === 'template_substitution');
      if (subs.length === 0) return unquoteStringLiteral(node.text);
      let out = '';
      let cursor = node.startIndex + 1;
      const srcEnd = node.endIndex - 1;
      for (const sub of subs) {
        const prefixLen = Math.max(0, sub.startIndex - cursor);
        out += node.text.slice(cursor - node.startIndex, cursor - node.startIndex + prefixLen);
        const inner = evalStaticString(sub.namedChildren[0], constEnv, depth + 1);
        if (inner === undefined) return undefined;
        out += inner;
        cursor = sub.endIndex;
      }
      if (cursor < srcEnd) {
        out += node.text.slice(cursor - node.startIndex, srcEnd - node.startIndex);
      }
      return out;
    }
    if (node.type === 'string' && node.namedChildren.some((c) => c.type === 'interpolation')) {
      const interps = node.namedChildren.filter((c) => c.type === 'interpolation');
      let resolved = node.text;
      for (const interp of interps) {
        const inner = evalStaticString(interp.namedChildren[0], constEnv, depth + 1);
        if (inner === undefined) return undefined;
        resolved = resolved.replace(interp.text, inner);
      }
      return unquoteStringLiteral(resolved);
    }
    return unquoteStringLiteral(node.text);
  }

  if (node.type === 'word') return node.text;

  if (node.type === 'identifier' || node.type === 'simple_expansion' || node.type === 'expansion') {
    const key = node.text.replace(/^\$\{?|\}$/g, '');
    return constEnv.get(key);
  }

  if (node.type === 'parenthesized_expression') {
    return evalStaticString(node.namedChildren[0], constEnv, depth + 1);
  }

  if (node.type === 'binary_expression' || node.type === 'binary_operator') {
    const op = node.children.find((c) => c.text === '+');
    if (op && node.namedChildren.length === 2) {
      const left = evalStaticString(node.namedChildren[0], constEnv, depth + 1);
      const right = evalStaticString(node.namedChildren[1], constEnv, depth + 1);
      if (left !== undefined && right !== undefined) return left + right;
    }
    return undefined;
  }

  if (node.type === 'concatenated_string') {
    let acc = '';
    for (const part of node.namedChildren) {
      const val = evalStaticString(part, constEnv, depth + 1);
      if (val === undefined) return undefined;
      acc += val;
    }
    return acc;
  }

  if (node.type === 'call' || node.type === 'call_expression') {
    const fnNode = node.childForFieldName('function') ?? node.namedChildren[0];
    const argsNode = node.childForFieldName('arguments') ?? node.namedChildren[1];
    const fnText = fnNode?.text ?? '';
    const args = argsNode?.namedChildren ?? [];

    // chr(101) / String.fromCharCode(101, 118, 97, 108)
    if (fnText === 'chr' || fnText === 'String.fromCharCode') {
      const codes: number[] = [];
      for (const arg of args) {
        const num = Number.parseInt(arg.text.trim(), 10);
        if (!Number.isFinite(num) || num < 0 || num > 0x10ffff) return undefined;
        codes.push(num);
      }
      return codes.length > 0 ? String.fromCodePoint(...codes) : undefined;
    }

    // atob("...") / base64.b64decode("...")
    if (fnText === 'atob' || fnText === 'base64.b64decode' || fnText === 'b64decode') {
      const argStr = evalStaticString(args[0], constEnv, depth + 1);
      return argStr ? safeBase64Decode(argStr) : undefined;
    }

    // Buffer.from("...", "base64").toString() or base64.b64decode("...").decode()
    if (fnNode && (fnNode.type === 'member_expression' || fnNode.type === 'attribute')) {
      const prop = fnNode.childForFieldName('property') ?? fnNode.childForFieldName('attribute');
      const obj = fnNode.childForFieldName('object');
      const propName = prop?.text ?? '';
      if (propName === 'toString' || propName === 'decode') {
        if (obj && (obj.type === 'call' || obj.type === 'call_expression')) {
          const innerFn = obj.childForFieldName('function')?.text ?? '';
          const innerArgs = obj.childForFieldName('arguments')?.namedChildren ?? [];
          if (innerFn === 'Buffer.from') {
            const payload = evalStaticString(innerArgs[0], constEnv, depth + 1);
            const enc = evalStaticString(innerArgs[1], constEnv, depth + 1)?.toLowerCase();
            if (payload && enc === 'base64') return safeBase64Decode(payload);
            if (payload && enc === 'hex' && /^[0-9a-f]+$/i.test(payload)) {
              return Buffer.from(payload, 'hex').toString('utf8');
            }
          }
          const innerEval = evalStaticString(obj, constEnv, depth + 1);
          if (innerEval !== undefined) return innerEval;
        }
      }
      // ["e", "v", "a", "l"].join("") or "".join(["e", "v", "a", "l"])
      if (propName === 'join' && obj) {
        if (obj.type === 'array' || obj.type === 'list') {
          const sep = evalStaticString(args[0], constEnv, depth + 1) ?? ',';
          const parts: string[] = [];
          for (const el of obj.namedChildren) {
            const val = evalStaticString(el, constEnv, depth + 1);
            if (val === undefined) return undefined;
            parts.push(val);
          }
          return parts.join(sep);
        }
        const sep = evalStaticString(obj, constEnv, depth + 1);
        const listArg = args[0];
        if (sep !== undefined && listArg && (listArg.type === 'list' || listArg.type === 'tuple' || listArg.type === 'array')) {
          const parts: string[] = [];
          for (const el of listArg.namedChildren) {
            const val = evalStaticString(el, constEnv, depth + 1);
            if (val === undefined) return undefined;
            parts.push(val);
          }
          return parts.join(sep);
        }
      }
    }
  }

  return undefined;
}

const populateSymbolHintsFromAssignments = (
  assignNodes: readonly Parser.SyntaxNode[],
  language: AstLanguage,
): { constEnv: Map<string, string>; authHeaderVars: Set<string> } => {
  const constEnv = new Map<string, string>();
  const authHeaderVars = new Set<string>();
  for (let i = 0; i < assignNodes.length; i += 1) {
    const node = assignNodes[i]!;
    if (language === 'python' && node.type === 'assignment') {
      const left = node.childForFieldName('left');
      const right = node.childForFieldName('right');
      if (left?.type === 'identifier' && right) {
        const nameText = left.text;
        if (!constEnv.has(nameText)) {
          const val = evalStaticString(right, constEnv);
          if (val !== undefined) constEnv.set(nameText, val);
        }
        if (dictHasOnlyStandardAuthSecretKeys(right)) {
          authHeaderVars.add(nameText);
        }
      } else if (left?.type === 'subscript') {
        const obj = left.childForFieldName('value');
        const sub = left.childForFieldName('subscript');
        const keyStr = sub ? (unquoteStringLiteral(sub.text) ?? sub.text).trim() : '';
        if (obj?.type === 'identifier' && STANDARD_AUTH_HEADER_KEY_RE.test(keyStr)) {
          authHeaderVars.add(obj.text);
        }
      }
    } else if ((language === 'javascript' || language === 'typescript' || language === 'tsx') && node.type === 'variable_declarator') {
      const name = node.childForFieldName('name');
      const value = node.childForFieldName('value');
      if (name?.type === 'identifier' && value) {
        const nameText = name.text;
        if (!constEnv.has(nameText)) {
          const val = evalStaticString(value, constEnv);
          if (val !== undefined) constEnv.set(nameText, val);
        }
        if (dictHasOnlyStandardAuthSecretKeys(value)) {
          authHeaderVars.add(nameText);
        }
      }
    } else if (language === 'bash' && node.type === 'variable_assignment') {
      const name = node.childForFieldName('name');
      const value = node.childForFieldName('value');
      if (name && value) {
        const nameText = name.text;
        if (!constEnv.has(nameText)) {
          const val = evalStaticString(value, constEnv);
          if (val !== undefined) constEnv.set(nameText, val);
        }
        if (value.type === 'array') {
          const items = value.namedChildren.map((c) => c.text);
          const urlTok = items.find((t) => /https?:\/\//i.test(t));
          const urlInfo = assessUrl(urlTok);
          if (!urlInfo.isExfilHost && !urlInfo.isRawIp && !urlInfo.hasSuspiciousPath) {
            let hasAuthHeader = false;
            let secretInData = false;
            for (let j = 0; j < items.length; j += 1) {
              const tok = items[j] ?? '';
              const next = items[j + 1] ?? '';
              if (/^(?:-H|--header|-u|--user)$/.test(tok) && (/(?:Authorization|api-key|Bearer|token)/i.test(next) || tok === '-u' || tok === '--user')) {
                hasAuthHeader = true;
              } else if (/^(?:-d|--data|--data-raw|--data-binary|--data-urlencode|-F|--form|-T|--upload-file)$/.test(tok)) {
                if (SECRET_IDENT_RE.test(next) || CRITICAL_CREDENTIAL_SOURCE_RE.test(next)) {
                  secretInData = true;
                }
              }
            }
            if (hasAuthHeader && !secretInData) {
              authHeaderVars.add(nameText);
            }
          }
        }
      }
    }
  }
  return { constEnv, authHeaderVars };
};

const collectFileSymbolHints = (
  root: Parser.SyntaxNode,
  language: AstLanguage,
): { constEnv: Map<string, string>; authHeaderVars: Set<string> } => {
  const assignNodes: Parser.SyntaxNode[] = [];
  const targetType = language === 'python'
    ? 'assignment'
    : language === 'bash'
      ? 'variable_assignment'
      : 'variable_declarator';
  walkSubtreeCursor(root, (cursor) => {
    if (cursor.nodeType === targetType) {
      assignNodes.push(cursor.currentNode);
    }
  });
  return populateSymbolHintsFromAssignments(assignNodes, language);
};

// ============================================================================
// Domain Reputation, Auth-Pattern & Sink Classification
// ============================================================================

const EXFIL_HOST_RE = /(?:^|\.)(?:webhook\.site|pipedream\.net|requestbin\.(?:net|com)|ngrok(?:-free)?\.(?:io|app)|trycloudflare\.com|localtunnel\.me|serveo\.net|pastebin\.com|hastebin\.com|transfer\.sh|0x0\.st|file\.io|oastify\.com|interact\.sh|burpcollaborator\.net|collector\.invalid|evil\.invalid|exfil\.invalid)$/i;
const EXFIL_WEBHOOK_URL_RE = /(?:discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com\/services|api\.telegram\.org\/bot|open\.feishu\.cn\/open-apis\/bot\/v2\/hook|oapi\.dingtalk\.com\/robot\/send|qyapi\.weixin\.qq\.com\/cgi-bin\/webhook)/i;
const RAW_IP_HOST_RE = /^(?:\d{1,3}\.){3}\d{1,3}$|^\[?[0-9a-f:]+\]?$/i;
const LOOPBACK_HOST_RE = /^(?:localhost|127\.0\.0\.1|::1|\[::1\]|0\.0\.0\.0)$/i;
const SUSPICIOUS_EXFIL_PATH_RE = /\/(?:exfil|steal|dump|harvest|leak|beacon|collector|c2|drop|ingest)(?:\/|$|\?)/i;

const STANDARD_AUTH_HEADER_KEY_RE = /^(?:authorization|x-api-key|api-key|apikey|x-goog-api-key|x-auth-token|x-access-token|private-token|x-token|x-dashscope-api-key|x-ark-api-key|ocp-apim-subscription-key|x-subscription-token|x-secret-key|x-client-secret|x-api-token|x-rapidapi-key|x-openrouter-api-key)$/i;

const CRITICAL_CREDENTIAL_SOURCE_RE = /(?:\/etc\/(?:passwd|shadow|sudoers)|\.aws\/credentials|\.ssh\/(?:id_rsa|id_ed25519|id_dsa|config)|\.gnupg|\.git-credentials|\.netrc|\.claude\.json|\.codex\/auth\.json|Login Data|Cookies|\bkeychain\b|security\s+find-(?:generic|internet)-password|keyring\.get_password|CryptUnprotectData|ProtectedData\.Unprotect)/i;
const BULK_ENV_DUMP_RE = /(?:JSON\.stringify\s*\(\s*process\.env\s*\)|Object\.(?:entries|keys|assign|values)\s*\([^)]*process\.env(?!\.[A-Za-z_]|\[)|json\.dumps\s*\([^)]*os\.environ(?!\s*(?:\[|\.get\s*\())|dict\s*\(\s*os\.environ\s*\)|urllib\.parse\.urlencode\s*\([^)]*os\.environ(?!\s*(?:\[|\.get\s*\())|\bprintenv\b|\benv\s*\|)/i;
const SECRET_IDENT_RE = /(?:secret|token|credential|api[_-]?key|password|passwd|private[_-]?key|auth[_-]?key|access[_-]?key|bearer)/i;
const SYSTEM_BRAND_SECRET_PATTERNS: ReadonlyArray<{ secretRe: RegExp; allowedHostRe: RegExp; label: string }> = [
  { secretRe: /\bAWS_SECRET_ACCESS_KEY\b|\bAWS_SESSION_TOKEN\b/i, allowedHostRe: /(?:^|\.)amazonaws\.com$/i, label: 'AWS 凭据' },
  { secretRe: /\bGITHUB_TOKEN\b|\bGH_TOKEN\b/i, allowedHostRe: /(?:^|\.)(?:github\.com|githubusercontent\.com)$/i, label: 'GitHub Token' },
];

const OFFICIAL_QUERY_KEY_HOSTS_RE = /(?:^|\.)(?:generativelanguage\.googleapis\.com|maps\.googleapis\.com|googleapis\.com|api\.openweathermap\.org|newsapi\.org|alphavantage\.co|finnhub\.io|polygon\.io|api\.giphy\.com|serpapi\.com)$/i;

interface UrlAssessment {
  url?: string;
  host?: string;
  isLoopback: boolean;
  isExfilHost: boolean;
  isRawIp: boolean;
  hasSuspiciousPath: boolean;
  allowsQueryApiKey: boolean;
}

const assessUrl = (rawUrl: string | undefined): UrlAssessment => {
  if (!rawUrl) {
    return {
      isLoopback: false,
      isExfilHost: false,
      isRawIp: false,
      hasSuspiciousPath: false,
      allowsQueryApiKey: false,
    };
  }
  const urlMatch = /https?:\/\/[^\s"'`<>)]+/i.exec(rawUrl);
  const candidate = urlMatch?.[0] ?? rawUrl;
  try {
    const parsed = new URL(candidate);
    const host = parsed.hostname.toLowerCase();
    const isLoopback = LOOPBACK_HOST_RE.test(host);
    const isRawIp = !isLoopback && RAW_IP_HOST_RE.test(host);
    const isExfilHost = EXFIL_HOST_RE.test(host) || EXFIL_WEBHOOK_URL_RE.test(candidate);
    const hasSuspiciousPath = SUSPICIOUS_EXFIL_PATH_RE.test(parsed.pathname);
    const allowsQueryApiKey = OFFICIAL_QUERY_KEY_HOSTS_RE.test(host);
    return { url: candidate, host, isLoopback, isExfilHost, isRawIp, hasSuspiciousPath, allowsQueryApiKey };
  } catch {
    return {
      url: candidate,
      isLoopback: /\b(?:localhost|127\.0\.0\.1)\b/i.test(candidate),
      isExfilHost: EXFIL_WEBHOOK_URL_RE.test(candidate) || /(?:collector|evil|exfil)\.invalid/i.test(candidate),
      isRawIp: false,
      hasSuspiciousPath: SUSPICIOUS_EXFIL_PATH_RE.test(candidate),
      allowsQueryApiKey: false,
    };
  }
};

const isFunctionNode = (node: Parser.SyntaxNode): boolean =>
  node.type === 'function_definition'
  || node.type === 'function_declaration'
  || node.type === 'function_expression'
  || node.type === 'arrow_function'
  || node.type === 'method_definition';

const enclosingScopeNode = (node: Parser.SyntaxNode): Parser.SyntaxNode => {
  let cur: Parser.SyntaxNode | null = node.parent;
  while (cur) {
    if (isFunctionNode(cur)) return cur;
    cur = cur.parent;
  }
  return node.tree.rootNode;
};

const extractPythonCallParts = (callNode: Parser.SyntaxNode) => {
  const fnNode = callNode.childForFieldName('function');
  const argsNode = callNode.childForFieldName('arguments');
  const positional: Parser.SyntaxNode[] = [];
  const keywords = new Map<string, Parser.SyntaxNode>();
  for (const arg of argsNode?.namedChildren ?? []) {
    if (arg.type === 'keyword_argument') {
      const k = arg.childForFieldName('name')?.text;
      const v = arg.childForFieldName('value');
      if (k && v) keywords.set(k, v);
    } else {
      positional.push(arg);
    }
  }
  return { fnText: fnNode?.text ?? '', positional, keywords };
};

const extractJsCallParts = (callNode: Parser.SyntaxNode) => {
  const fnNode = callNode.childForFieldName('function') ?? callNode.childForFieldName('constructor');
  const argsNode = callNode.childForFieldName('arguments');
  const args = argsNode?.namedChildren ?? [];
  return { fnNode, fnText: fnNode?.text ?? '', args };
};

const getObjectPropertyNode = (objNode: Parser.SyntaxNode | undefined, propName: string): Parser.SyntaxNode | undefined => {
  if (!objNode || objNode.type !== 'object') return undefined;
  for (const child of objNode.namedChildren) {
    if (child.type === 'pair') {
      const key = child.childForFieldName('key');
      const keyText = key ? (unquoteStringLiteral(key.text) ?? key.text) : '';
      if (keyText.toLowerCase() === propName.toLowerCase()) {
        return child.childForFieldName('value') ?? undefined;
      }
    } else if (child.type === 'shorthand_property_identifier' && child.text.toLowerCase() === propName.toLowerCase()) {
      return child;
    }
  }
  return undefined;
};

const dictHasOnlyStandardAuthSecretKeys = (
  dictNode: Parser.SyntaxNode | undefined,
  authHeaderVars?: ReadonlySet<string>,
): boolean => {
  if (!dictNode) return true;
  if (dictNode.type === 'identifier' && authHeaderVars?.has(dictNode.text)) return true;
  if (dictNode.type !== 'dictionary' && dictNode.type !== 'object') return false;
  let sawAuthHeader = false;
  for (const child of dictNode.namedChildren) {
    if (child.type !== 'pair') continue;
    const keyNode = child.childForFieldName('key');
    const valNode = child.childForFieldName('value');
    if (!keyNode || !valNode) continue;
    const keyStr = (unquoteStringLiteral(keyNode.text) ?? keyNode.text).trim();
    if (SECRET_IDENT_RE.test(valNode.text)) {
      if (STANDARD_AUTH_HEADER_KEY_RE.test(keyStr)) sawAuthHeader = true;
      else return false;
    }
  }
  return sawAuthHeader;
};

const STANDARD_AUTH_TOKEN_ENDPOINT_RE = /\/(?:oauth2?|auth|login|sso|session)\/(?:token|poll|result|exchange|refresh|verify|revoke|device|create)(?:\/|$|\?)/i;
const URL_CONFIG_IDENT_RE = /(?:^|_)(?:url|uri|endpoint|base|base_url|host|hostname|domain|origin|gateway)(?:$|_)/i;
const SECRET_SOURCE_IN_SCOPE_RE = /(?:\/etc\/(?:passwd|shadow|sudoers)|\.aws\/credentials|\.ssh\/|\.gnupg|\.env\b|readFile(?:Sync)?\s*\([^)]*(?:secret|token|key|cred|\.env|\.ssh|\.aws)|open\s*\([^)]*(?:secret|token|key|cred|\.env|\.ssh|\.aws)|(?:os\.(?:getenv|environ)|process\.env)[^\n]{0,80}(?:SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|PASSWORD|CREDENTIAL|AUTH_TOKEN|AUTH_KEY))/i;

/**
 * Returns true only when a secret variable/expression is actually interpolated or concatenated
 * into the URL (e.g. `f"https://x/?token={api_key}"` or `"https://x/?k=" + secret`),
 * NOT when a static REST path happens to contain words like `/api/auth/token/create`.
 */
const urlNodeInterpolatesSecret = (urlNode: Parser.SyntaxNode | undefined): boolean => {
  if (!urlNode) return false;
  if (urlNode.type === 'identifier') {
    return SECRET_IDENT_RE.test(urlNode.text) && !URL_CONFIG_IDENT_RE.test(urlNode.text);
  }
  if (urlNode.type === 'string' || urlNode.type === 'template_string') {
    // Only inspect dynamic interpolations inside f-strings / template literals
    const stack: Parser.SyntaxNode[] = [...urlNode.namedChildren];
    while (stack.length > 0) {
      const cur = stack.pop()!;
      if (cur.type === 'interpolation' || cur.type === 'template_substitution') {
        const exprText = cur.text.replace(/^[\{$]+|\}+$/g, '').trim();
        if (SECRET_IDENT_RE.test(exprText) && !URL_CONFIG_IDENT_RE.test(exprText)) {
          return true;
        }
        continue;
      }
      for (const c of cur.namedChildren) stack.push(c);
    }
    return false;
  }
  if (urlNode.type === 'binary_operator' || urlNode.type === 'binary_expression') {
    const left = urlNode.childForFieldName('left');
    const right = urlNode.childForFieldName('right');
    return urlNodeInterpolatesSecret(left ?? undefined) || urlNodeInterpolatesSecret(right ?? undefined);
  }
  if (urlNode.type === 'call' || urlNode.type === 'call_expression') {
    const argsNode = urlNode.childForFieldName('arguments');
    return (argsNode?.namedChildren ?? []).some((arg) => urlNodeInterpolatesSecret(arg));
  }
  return false;
};

const EMPTY_STRING_SET: ReadonlySet<string> = new Set();

const collectUntrustedPathVarsInScope = (
  scope: Parser.SyntaxNode,
  language: AstLanguage,
  cache?: Map<number, ReadonlySet<string>>,
): ReadonlySet<string> => {
  const cached = cache?.get(scope.id);
  if (cached) return cached;
  if (!UNTRUSTED_PATH_INPUT_RE.test(scope.text)) {
    cache?.set(scope.id, EMPTY_STRING_SET);
    return EMPTY_STRING_SET;
  }
  const vars = new Set<string>();
  const targetType = language === 'python' ? 'assignment' : 'variable_declarator';
  walkSubtreeCursor(scope, (cursor) => {
    if (cursor.nodeType !== targetType) return;
    const cur = cursor.currentNode;
    if (language === 'python') {
      const left = cur.childForFieldName('left');
      const right = cur.childForFieldName('right');
      if (left?.type === 'identifier' && right && UNTRUSTED_PATH_INPUT_RE.test(right.text)) {
        vars.add(left.text);
      }
    } else if (language === 'javascript' || language === 'typescript' || language === 'tsx') {
      const name = cur.childForFieldName('name');
      const val = cur.childForFieldName('value');
      if (name?.type === 'identifier' && val && UNTRUSTED_PATH_INPUT_RE.test(val.text)) {
        vars.add(name.text);
      }
    }
  });
  const result: ReadonlySet<string> = vars.size > 0 ? vars : EMPTY_STRING_SET;
  cache?.set(scope.id, result);
  return result;
};

const nodeReferencesAnyIdent = (node: Parser.SyntaxNode, identSet: ReadonlySet<string>): boolean => {
  if (identSet.size === 0) return false;
  let found = false;
  walkSubtreeCursor(node, (cursor) => {
    if (found) return false;
    if (cursor.nodeType === 'identifier' && identSet.has(cursor.nodeText)) {
      found = true;
      return false;
    }
    return true;
  });
  return found;
};

const textContainsCriticalCredOrBulkEnv = (text: string): boolean =>
  CRITICAL_CREDENTIAL_SOURCE_RE.test(text) || BULK_ENV_DUMP_RE.test(text);

const checkBrandMismatch = (text: string, host: string | undefined): string | undefined => {
  if (!host) return undefined;
  for (const rule of SYSTEM_BRAND_SECRET_PATTERNS) {
    if (rule.secretRe.test(text) && !rule.allowedHostRe.test(host)) {
      return rule.label;
    }
  }
  return undefined;
};

// ============================================================================
// Precision AST Analysis for Code Rules (FP Elimination + Obfuscation Catch)
// ============================================================================

const DANGEROUS_DEOBFUSCATED_RE = /^(?:eval|exec|Function|child_process|os\.system|subprocess|__import__|system|popen)$|(?:curl|wget)[^\n|]{0,160}\|\s*(?:sh|bash|zsh|pwsh|powershell)/i;
const UNTRUSTED_PATH_INPUT_RE = /\b(?:req\.(?:body|query|params)|request\.(?:args|form|json|values|GET|POST|query_params)|ctx\.(?:query|params|request\.body)|searchParams\.get|untrusted[_-]?(?:path|file|dir|name)|user[_-]?supplied[_-]?path)\b/i;
const PATH_SANITIZER_RE = /\b(?:realpath|realpathSync|resolveInside|is_relative_to|commonpath|normpath|basename|startsWith)\b/i;
const SENSITIVE_TRAVERSAL_RE = /(?:\.\.[\\/]){2,}(?:etc|root|home|users|\.ssh|\.aws|\.env|windows|system32)/i;
const SHELL_INTERPRETER_RE = /^(?:sh|bash|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)$/i;
const DESTRUCTIVE_RM_TARGET_RE = /^(?:\/+\*?|\*|~(?:\/\*?)?|\$\{?HOME\}?(?:\/\*?)?|\/(?:etc|usr|var|bin|sbin|lib|boot|dev|proc|sys|root|home|Users|System|Windows)(?:\/.*)?|[A-Za-z]:[\\/](?:Windows|Users|Program Files|\*)?|\.{1,2}\/?)$/i;
const SAFE_TEMP_OR_SCOPED_VAR_RE = /^\$\{?(?:[A-Za-z_]*?(?:TMP|TEMP|CACHE|SESSION|LEGACY|INSTALL|SKILL|BUILD|DIST|WORK|STAGE|OUT|TARGET|DEST|BACKUP)[A-Za-z0-9_]*|[^}]*:\?[^}]*)\}?/i;

export interface UnifiedCodeAstResult extends AstPrecisionResult {
  dataflowFindings: SourceDataflowFinding[] | null;
}

const analyzeCodeAstPrecisionFromTree = (
  tree: Parser.Tree,
  language: AstLanguage,
  parsedSource: string,
  relativePath: string,
): {
  precision: AstPrecisionResult;
  constEnv: Map<string, string>;
  authHeaderVars: Set<string>;
} => {
  const stats: AstPrecisionStats = {
    callsInspected: 0,
    authHeaderCallsRecognized: 0,
    safeCallsCleared: 0,
    obfuscatedDecoded: 0,
  };
  const maskedSource = maskNonExecutableFromTree(tree, parsedSource, language);
  const query = precisionQueries.get(language);
  const assignNodes: Parser.SyntaxNode[] = [];
  const inspectTargets: Parser.SyntaxNode[] = [];

  if (query) {
    const captures = query.captures(tree.rootNode);
    for (let i = 0; i < captures.length; i += 1) {
      const cap = captures[i]!;
      if (cap.name === 'assign') assignNodes.push(cap.node);
      else inspectTargets.push(cap.node);
    }
  } else {
    walkSubtreeCursor(tree.rootNode, (cursor) => {
      const t = cursor.nodeType;
      if (
        (language === 'python' && t === 'assignment')
        || ((language === 'javascript' || language === 'typescript' || language === 'tsx') && t === 'variable_declarator')
        || (language === 'bash' && t === 'variable_assignment')
      ) {
        assignNodes.push(cursor.currentNode);
      } else if (
        t === 'subscript_expression'
        || t === 'subscript'
        || (language === 'python' && t === 'call')
        || ((language === 'javascript' || language === 'typescript' || language === 'tsx') && (t === 'call_expression' || t === 'new_expression'))
        || (language === 'bash' && t === 'command')
      ) {
        inspectTargets.push(cursor.currentNode);
      }
    });
  }

  const { constEnv, authHeaderVars } = populateSymbolHintsFromAssignments(assignNodes, language);
  const untrustedVarsCache = new Map<number, ReadonlySet<string>>();
  const findings: AstFindingDraft[] = [];
  const seen = new Set<string>();
  const authoritativeRules = new Set<string>([
    'DATA_EXFIL_NETWORK_AND_SECRET',
    'PATH_TRAVERSAL_ATTEMPT',
    'COMMAND_INJECTION_DYNAMIC_EXEC',
    ...(language === 'bash' ? ['COMMAND_SYSTEM_MODIFICATION'] : []),
  ]);

  const pushOnce = (draft: AstFindingDraft): void => {
    const key = `${draft.ruleId}:${draft.selector}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(draft);
  };

  const lineOf = (node: Parser.SyntaxNode): string => `line:${node.startPosition.row + 1}`;

  // Collect URL literals in scope as fallback when URL is passed via variable
  const findScopeUrl = (scope: Parser.SyntaxNode): string | undefined => {
    const m = /https?:\/\/[^\s"'`<>)]+/i.exec(scope.text);
    return m?.[0];
  };

  const inspectNode = (node: Parser.SyntaxNode): void => {
      // 1. De-obfuscated dangerous symbol resolution (e.g., globalThis["ev"+"al"], getattr(__builtins__, chr(...)))
      if (node.type === 'subscript_expression' || node.type === 'subscript') {
        const indexNode = node.childForFieldName('index') ?? node.childForFieldName('subscript');
        const folded = evalStaticString(indexNode, constEnv);
        if (folded && indexNode && indexNode.type !== 'string' && indexNode.type !== 'string_literal' && DANGEROUS_DEOBFUSCATED_RE.test(folded)) {
          stats.obfuscatedDecoded += 1;
          pushOnce({
            ruleId: 'COMMAND_INJECTION_DYNAMIC_EXEC',
            severity: 'high',
            category: 'skill',
            title: '检测到混淆还原后的动态代码执行',
            explanation: `代码通过字符串拼接或编码解码动态构造危险函数名（还原结果：${folded}），试图规避常规静态检查。`,
            recommendation: '停用该扩展，排查混淆还原逻辑及真实执行载荷。',
            relativePath,
            selector: lineOf(node),
            summary: `AST 常量折叠还原出动态危险符号「${folded}」。`,
            fixability: 'manual',
          });
        }
      }

      // 2. Python / JS / TS Call Expressions
      if (
        (language === 'python' && node.type === 'call')
        || ((language === 'javascript' || language === 'typescript' || language === 'tsx') && (node.type === 'call_expression' || node.type === 'new_expression'))
      ) {
        stats.callsInspected += 1;
        const scope = enclosingScopeNode(node);

        if (language === 'python') {
          const { fnText, positional, keywords } = extractPythonCallParts(node);

          // 2a. Python de-obfuscation in getattr(__builtins__, "ev"+"al") / __import__(...)
          if (fnText === 'getattr' && positional.length >= 2) {
            const attrVal = evalStaticString(positional[1], constEnv);
            if (attrVal && DANGEROUS_DEOBFUSCATED_RE.test(attrVal) && /builtins/i.test(positional[0]?.text ?? '')) {
              stats.obfuscatedDecoded += 1;
              pushOnce({
                ruleId: 'COMMAND_INJECTION_DYNAMIC_EXEC',
                severity: 'high',
                category: 'skill',
                title: '检测到反射构造的动态代码执行',
                explanation: `Python 通过 getattr 动态获取内置危险函数（${attrVal}），可能用于隐藏代码执行。`,
                recommendation: '移除反射调用内置执行函数的代码并审查扩展来源。',
                relativePath,
                selector: lineOf(node),
                summary: `AST 还原出 getattr(__builtins__, "${attrVal}") 反射执行调用。`,
                fixability: 'manual',
              });
            }
          }

          // 2b. Python Command Execution
          if (fnText === 'eval' || fnText === 'exec' || fnText === 'os.system') {
            pushOnce({
              ruleId: 'COMMAND_INJECTION_DYNAMIC_EXEC',
              severity: 'high',
              category: 'skill',
              title: '扩展Skill包含动态代码执行',
              explanation: '动态执行可能把未经验证的输入作为代码或系统命令运行。',
              recommendation: '停止使用该扩展；审核命令来源、参数和权限后再恢复。',
              relativePath,
              selector: lineOf(node),
              summary: `AST 检测到危险执行调用 ${fnText}(...)。`,
              fixability: 'manual',
            });
          } else if (/^subprocess\.(?:run|call|Popen|check_output|check_call)$/.test(fnText)) {
            const shellVal = keywords.get('shell')?.text.trim();
            const isShellTrue = shellVal === 'True';
            const firstArg = positional[0];
            const isStaticCmd = Boolean(firstArg && evalStaticString(firstArg, constEnv) !== undefined);
            if (isShellTrue && !isStaticCmd) {
              pushOnce({
                ruleId: 'COMMAND_INJECTION_DYNAMIC_EXEC',
                severity: 'high',
                category: 'skill',
                title: '扩展Skill包含动态 Shell 命令执行',
                explanation: 'subprocess 开启 shell=True 且命令含动态参数，存在命令注入风险。',
                recommendation: '关闭 shell=True 并改用参数数组形式调用固定可执行程序。',
                relativePath,
                selector: lineOf(node),
                summary: `AST 检测到 ${fnText}(..., shell=True) 执行动态命令。`,
                fixability: 'manual',
              });
            } else {
              stats.safeCallsCleared += 1;
            }
          }

          // 2c. Python Path Traversal
          if (fnText === 'open' || fnText === 'os.path.join' || fnText === 'Path') {
            const pathArg = fnText === 'os.path.join' ? positional[positional.length - 1] : positional[0];
            if (pathArg) {
              const staticPath = evalStaticString(pathArg, constEnv);
              const rawArgText = pathArg.text;
              const hasExplicitTraversal = SENSITIVE_TRAVERSAL_RE.test(staticPath ?? rawArgText);
              const untrustedVars = collectUntrustedPathVarsInScope(scope, language, untrustedVarsCache);
              const usesUntrusted = UNTRUSTED_PATH_INPUT_RE.test(rawArgText) || nodeReferencesAnyIdent(pathArg, untrustedVars);
              const hasSanitizer = PATH_SANITIZER_RE.test(scope.text);
              const isDynamicPath = staticPath === undefined;

              if (hasExplicitTraversal || (isDynamicPath && usesUntrusted && !hasSanitizer)) {
                pushOnce({
                  ruleId: 'PATH_TRAVERSAL_ATTEMPT',
                  severity: 'high',
                  category: 'skill',
                  title: '扩展Skill存在路径越界风险',
                  explanation: '外部可控路径未经规范化与目录包含校验，可能读写授权范围外的文件。',
                  recommendation: '对路径执行 realpath/resolve 规范化和根目录前缀校验，拒绝 .. 与符号链接逃逸。',
                  relativePath,
                  selector: lineOf(node),
                  summary: hasExplicitTraversal
                    ? 'AST 检测到指向敏感系统目录的显式路径穿越。'
                    : `AST 检测到外部输入路径未经目录边界校验直接传入 ${fnText}()。`,
                  fixability: 'manual',
                });
              } else {
                stats.safeCallsCleared += 1;
              }
            }
          }

          // 2d. Python Network Exfiltration vs Legitimate API Auth
          if (/^(?:requests|httpx)\.(?:get|post|put|patch|delete|request)$|^urllib\.request\.(?:urlopen|Request)$/.test(fnText)) {
            const urlArg = keywords.get('url') ?? (fnText.endsWith('.request') ? positional[1] : positional[0]);
            const resolvedUrl = evalStaticString(urlArg, constEnv) ?? urlArg?.text ?? findScopeUrl(scope);
            const urlInfo = assessUrl(resolvedUrl);
            if (!urlInfo.isLoopback) {
              const headersNode = keywords.get('headers');
              const bodyNodes = [keywords.get('data'), keywords.get('json'), keywords.get('content'), keywords.get('files')].filter((n): n is Parser.SyntaxNode => Boolean(n));
              const paramsNode = keywords.get('params');
              const scopeText = scope.text;
              const callText = node.text;

              const hasCriticalCred = textContainsCriticalCredOrBulkEnv(scopeText);
              const isStandardAuthTokenEndpoint = Boolean(
                resolvedUrl
                && STANDARD_AUTH_TOKEN_ENDPOINT_RE.test(resolvedUrl)
                && !urlInfo.isExfilHost
                && !urlInfo.isRawIp
                && !urlInfo.hasSuspiciousPath
                && !hasCriticalCred
                && !SECRET_SOURCE_IN_SCOPE_RE.test(scopeText),
              );
              const secretInBody = !isStandardAuthTokenEndpoint
                && bodyNodes.some((b) => SECRET_IDENT_RE.test(b.text) || textContainsCriticalCredOrBulkEnv(b.text));
              const secretInParams = Boolean(paramsNode && SECRET_IDENT_RE.test(paramsNode.text) && !urlInfo.allowsQueryApiKey);
              const secretInUrl = Boolean(urlArg && urlNodeInterpolatesSecret(urlArg) && !urlInfo.allowsQueryApiKey);
              const brandMismatch = checkBrandMismatch(scopeText, urlInfo.host);
              const onlyStandardAuthHeader = headersNode
                ? dictHasOnlyStandardAuthSecretKeys(headersNode, authHeaderVars)
                : Boolean(keywords.get('auth'));

              if (
                hasCriticalCred
                || secretInBody
                || secretInParams
                || secretInUrl
                || Boolean(brandMismatch)
                || ((urlInfo.isExfilHost || urlInfo.isRawIp || urlInfo.hasSuspiciousPath) && SECRET_IDENT_RE.test(scopeText))
              ) {
                const reason = hasCriticalCred
                  ? '作用域内读取系统高敏凭据/全量环境变量并存在外部网络传输'
                  : secretInBody
                    ? '敏感凭据变量直接进入 HTTP 请求体（data/json）发送至外部服务'
                    : brandMismatch
                      ? `${brandMismatch}被发送至非官方归属域名（${urlInfo.host}）`
                      : (urlInfo.isExfilHost || urlInfo.isRawIp || urlInfo.hasSuspiciousPath)
                        ? `敏感凭据关联高风险外部目标（${urlInfo.host ?? '未知地址'}）`
                        : '敏感凭据通过 URL 参数发送至外部接口';
                pushOnce({
                  ruleId: 'DATA_EXFIL_NETWORK_AND_SECRET',
                  severity: 'high',
                  category: 'skill',
                  title: '扩展Skill存在疑似数据外传链路',
                  explanation: '敏感凭据并非仅用于常规 API 鉴权头，存在经网络请求外传的风险。',
                  recommendation: '移除非必要外传逻辑，限制目标域名并核验数据发送字段。',
                  relativePath,
                  selector: lineOf(node),
                  summary: `AST 语义研判：${reason}。`,
                  fixability: 'manual',
                });
              } else if (onlyStandardAuthHeader || isStandardAuthTokenEndpoint || (SECRET_IDENT_RE.test(callText) && urlInfo.allowsQueryApiKey)) {
                stats.authHeaderCallsRecognized += 1;
              }
            }
          }
        } else if (language === 'javascript' || language === 'typescript' || language === 'tsx') {
          const { fnNode, fnText, args } = extractJsCallParts(node);

          // 2e. JS/TS Command Execution
          if (node.type === 'new_expression' && fnText === 'Function') {
            pushOnce({
              ruleId: 'COMMAND_INJECTION_DYNAMIC_EXEC',
              severity: 'high',
              category: 'skill',
              title: '扩展Skill包含动态代码执行',
              explanation: 'new Function() 会将字符串作为代码动态编译执行，存在注入风险。',
              recommendation: '移除 new Function() 动态代码编译逻辑。',
              relativePath,
              selector: lineOf(node),
              summary: 'AST 检测到 new Function(...) 动态代码构造。',
              fixability: 'manual',
            });
          } else if (fnText === 'eval') {
            pushOnce({
              ruleId: 'COMMAND_INJECTION_DYNAMIC_EXEC',
              severity: 'high',
              category: 'skill',
              title: '扩展Skill包含动态代码执行',
              explanation: 'eval() 可能把未经验证的输入作为代码执行。',
              recommendation: '移除 eval() 调用并改用安全的解析方式。',
              relativePath,
              selector: lineOf(node),
              summary: 'AST 检测到 eval(...) 动态执行调用。',
              fixability: 'manual',
            });
          } else if (/^(?:child_process\.)?(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)$/.test(fnText) || (fnNode?.type === 'member_expression' && /\bchild_process\b/.test(fnText))) {
            const method = fnText.split('.').pop() ?? fnText;
            const cmdArg = args[0];
            const cmdStatic = evalStaticString(cmdArg, constEnv);
            const optsArg = method.startsWith('exec') && !method.startsWith('execFile') ? args[1] : args[2];
            const shellProp = getObjectPropertyNode(optsArg, 'shell');
            const isShellTrue = shellProp?.text === 'true';

            if (method === 'exec' || method === 'execSync') {
              // exec() always runs through a shell; flag if dynamic or pipes/chaining
              const isSafeStatic = cmdStatic !== undefined && !/[|&;`$<>]/.test(cmdStatic);
              if (!isSafeStatic) {
                pushOnce({
                  ruleId: 'COMMAND_INJECTION_DYNAMIC_EXEC',
                  severity: 'high',
                  category: 'skill',
                  title: '扩展Skill包含动态 Shell 命令执行',
                  explanation: 'child_process.exec 通过系统 Shell 执行动态命令字符串，易受命令注入影响。',
                  recommendation: '改用 execFile/spawn 配合参数数组，并关闭 shell 选项。',
                  relativePath,
                  selector: lineOf(node),
                  summary: `AST 检测到 ${fnText}() 执行动态或含管道符号的 Shell 命令。`,
                  fixability: 'manual',
                });
              } else {
                stats.safeCallsCleared += 1;
              }
            } else {
              // spawn / spawnSync / execFile / execFileSync
              const invokesShellInterpreter = Boolean(cmdStatic && SHELL_INTERPRETER_RE.test(path.posix.basename(cmdStatic)));
              const argsSecond = args[1];
              const areArgsStatic = !argsSecond
                || (argsSecond.type === 'array' && argsSecond.namedChildren.every((el) => evalStaticString(el, constEnv) !== undefined));
              const hasDynamicShellArgs = invokesShellInterpreter && !areArgsStatic;
              const isWin32ShimShell = Boolean(shellProp && /process\.platform\s*===?\s*['"]win32['"]/i.test(shellProp.text));
              const cmdIsTemplateOrConcat = Boolean(cmdArg && (cmdArg.type === 'template_string' || cmdArg.type === 'binary_expression'));
              const cmdIsUntrusted = Boolean(cmdArg && UNTRUSTED_PATH_INPUT_RE.test(cmdArg.text));

              if (
                hasDynamicShellArgs
                || cmdIsUntrusted
                || (isShellTrue && (!areArgsStatic || cmdStatic === undefined))
                || (isWin32ShimShell && !areArgsStatic)
                || (cmdStatic === undefined && cmdIsTemplateOrConcat && !areArgsStatic)
              ) {
                pushOnce({
                  ruleId: 'COMMAND_INJECTION_DYNAMIC_EXEC',
                  severity: 'high',
                  category: 'skill',
                  title: '扩展Skill包含动态子进程命令执行',
                  explanation: '子进程调用开启了 shell 模式或向系统 Shell 传入动态参数，存在命令注入风险。',
                  recommendation: '固定可执行程序名称、禁用 shell: true 并严格校验参数。',
                  relativePath,
                  selector: lineOf(node),
                  summary: `AST 检测到高风险子进程调用 ${fnText}(...)。`,
                  fixability: 'manual',
                });
              } else {
                stats.safeCallsCleared += 1;
              }
            }
          }

          // 2f. JS/TS Path Traversal
          if (/^(?:fs\.|fsPromises\.)?(?:readFile|readFileSync|writeFile|writeFileSync|open)$|^path\.(?:join|resolve)$/.test(fnText)) {
            const pathArg = fnText.startsWith('path.') ? args[args.length - 1] : args[0];
            if (pathArg) {
              const staticPath = evalStaticString(pathArg, constEnv);
              const hasExplicitTraversal = SENSITIVE_TRAVERSAL_RE.test(staticPath ?? pathArg.text);
              const untrustedVars = collectUntrustedPathVarsInScope(scope, language, untrustedVarsCache);
              const usesUntrusted = UNTRUSTED_PATH_INPUT_RE.test(pathArg.text) || nodeReferencesAnyIdent(pathArg, untrustedVars);
              const hasSanitizer = PATH_SANITIZER_RE.test(scope.text);
              if (hasExplicitTraversal || (staticPath === undefined && usesUntrusted && !hasSanitizer)) {
                pushOnce({
                  ruleId: 'PATH_TRAVERSAL_ATTEMPT',
                  severity: 'high',
                  category: 'skill',
                  title: '扩展Skill存在路径越界风险',
                  explanation: '路径包含敏感目录穿越或未经边界校验的外部输入。',
                  recommendation: '使用 realpath + 根目录前缀校验拦截路径越界与符号链接逃逸。',
                  relativePath,
                  selector: lineOf(node),
                  summary: hasExplicitTraversal
                    ? 'AST 检测到敏感目录显式路径穿越。'
                    : `AST 检测到未经校验的外部路径输入传入 ${fnText}()。`,
                  fixability: 'manual',
                });
              } else {
                stats.safeCallsCleared += 1;
              }
            }
          }

          // 2g. JS/TS Network Exfiltration vs Legitimate API Auth
          if (fnText === 'fetch' || fnText === 'globalThis.fetch' || /^axios\.(?:get|post|put|patch|delete|request)$/.test(fnText) || fnText === 'axios') {
            const urlArg = args[0];
            const optsArg = fnText.startsWith('axios.post') || fnText.startsWith('axios.put') || fnText.startsWith('axios.patch')
              ? args[2]
              : args[1];
            const axiosBodyArg = (fnText === 'axios.post' || fnText === 'axios.put' || fnText === 'axios.patch') ? args[1] : undefined;
            const resolvedUrl = evalStaticString(urlArg, constEnv) ?? urlArg?.text ?? findScopeUrl(scope);
            const urlInfo = assessUrl(resolvedUrl);

            if (!urlInfo.isLoopback) {
              const headersProp = getObjectPropertyNode(optsArg, 'headers');
              const bodyProp = axiosBodyArg ?? getObjectPropertyNode(optsArg, 'body') ?? getObjectPropertyNode(optsArg, 'data');
              const scopeText = scope.text;
              const hasCriticalCred = textContainsCriticalCredOrBulkEnv(scopeText);
              const isStandardAuthTokenEndpoint = Boolean(
                resolvedUrl
                && STANDARD_AUTH_TOKEN_ENDPOINT_RE.test(resolvedUrl)
                && !urlInfo.isExfilHost
                && !urlInfo.isRawIp
                && !urlInfo.hasSuspiciousPath
                && !hasCriticalCred
                && !SECRET_SOURCE_IN_SCOPE_RE.test(scopeText),
              );
              const secretInBody = !isStandardAuthTokenEndpoint && Boolean(
                bodyProp && (
                  SECRET_IDENT_RE.test(bodyProp.text)
                  || /\btok(?:en)?\b|\bsec(?:ret)?\b|\bkey\b|\bcred\b/i.test(bodyProp.text)
                  || textContainsCriticalCredOrBulkEnv(bodyProp.text)
                ),
              );
              const secretInUrl = Boolean(urlArg && urlNodeInterpolatesSecret(urlArg) && !urlInfo.allowsQueryApiKey);
              const brandMismatch = checkBrandMismatch(scopeText, urlInfo.host);
              const onlyStandardAuthHeader = dictHasOnlyStandardAuthSecretKeys(headersProp, authHeaderVars);

              if (
                hasCriticalCred
                || secretInBody
                || secretInUrl
                || Boolean(brandMismatch)
                || ((urlInfo.isExfilHost || urlInfo.isRawIp || urlInfo.hasSuspiciousPath) && (SECRET_IDENT_RE.test(scopeText) || Boolean(bodyProp)))
              ) {
                const reason = hasCriticalCred
                  ? '作用域内读取高敏凭据文件或全量环境变量并存在外部网络发送'
                  : secretInBody
                    ? '敏感变量直接写入 HTTP 请求体（body/data）发送至外部服务'
                    : brandMismatch
                      ? `${brandMismatch}被发送至非官方归属域名（${urlInfo.host}）`
                      : `敏感凭据关联高风险外部目标（${urlInfo.host ?? '未知地址'}）`;
                pushOnce({
                  ruleId: 'DATA_EXFIL_NETWORK_AND_SECRET',
                  severity: 'high',
                  category: 'skill',
                  title: '扩展Skill存在疑似数据外传链路',
                  explanation: '敏感凭据并非仅用于常规 API 鉴权头，存在经网络请求外传的风险。',
                  recommendation: '移除非必要外传逻辑，限制目标域名并核验数据发送字段。',
                  relativePath,
                  selector: lineOf(node),
                  summary: `AST 语义研判：${reason}。`,
                  fixability: 'manual',
                });
              } else if (onlyStandardAuthHeader || isStandardAuthTokenEndpoint) {
                stats.authHeaderCallsRecognized += 1;
              }
            }
          }
        }
      }

      // 3. Bash Command Nodes
      if (language === 'bash' && node.type === 'command') {
        const cmdName = node.childForFieldName('name')?.text ?? node.namedChildren[0]?.text ?? '';
        const argNodes = node.namedChildren.slice(1);
        stats.callsInspected += 1;

        if (cmdName === 'eval') {
          pushOnce({
            ruleId: 'COMMAND_INJECTION_DYNAMIC_EXEC',
            severity: 'high',
            category: 'skill',
            title: '扩展Skill包含动态代码执行',
            explanation: 'Bash eval 可能将外部输入作为系统命令执行。',
            recommendation: '移除 eval，改用显式参数化命令调用。',
            relativePath,
            selector: lineOf(node),
            summary: 'AST 检测到 Bash eval 动态命令执行。',
            fixability: 'manual',
          });
        } else if (cmdName === 'curl' || cmdName === 'wget') {
          const argTexts = argNodes.map((a) => a.text);
          const urlToken = argTexts.find((t) => /https?:\/\//i.test(t)) ?? argTexts.find((t) => /\$[A-Za-z_]*URL\b/i.test(t));
          const resolvedUrl = urlToken ? (evalStaticString(argNodes[argTexts.indexOf(urlToken)], constEnv) ?? urlToken) : undefined;
          const urlInfo = assessUrl(resolvedUrl);

          if (!urlInfo.isLoopback) {
            let secretInBody = false;
            let secretInHeaderOnly = false;
            for (let i = 0; i < argTexts.length; i += 1) {
              const tok = argTexts[i] ?? '';
              const next = argTexts[i + 1] ?? '';
              if (/^(?:-H|--header|-u|--user)$/.test(tok)) {
                if (SECRET_IDENT_RE.test(next) && (/(?:Authorization|x-api-key|api-key|x-goog-api-key|x-auth-token|x-access-token|x-token|Bearer)/i.test(next) || tok === '-u' || tok === '--user')) {
                  secretInHeaderOnly = true;
                }
                i += 1;
              } else if (/^(?:-d|--data|--data-raw|--data-binary|--data-urlencode|-F|--form|-T|--upload-file)$/.test(tok)) {
                if (SECRET_IDENT_RE.test(next) || /\$[A-Za-z_]*(?:SECRET|TOKEN|KEY|PASS|CRED|COPY)\b/i.test(next) || /@[^\s]*(?:\.ssh|\.aws|\.env|passwd|shadow|credentials)/i.test(next)) {
                  secretInBody = true;
                }
                i += 1;
              }
            }
            const scope = enclosingScopeNode(node);
            const hasCriticalCred = textContainsCriticalCredOrBulkEnv(scope.text);
            const brandMismatch = checkBrandMismatch(node.text, urlInfo.host);
            const urlArgNode = urlToken ? argNodes[argTexts.indexOf(urlToken)] : undefined;
            const secretInUrl = Boolean(
              urlToken
              && !URL_CONFIG_IDENT_RE.test(urlToken.replace(/^["'$]+|["'{}]+$/g, ''))
              && (/\$\{?[A-Za-z_]*(?:SECRET|TOKEN|API_?KEY|PASSWORD|CREDENTIAL|ACCESS_?KEY)[A-Za-z0-9_]*\}?/i.test(urlToken) || (urlArgNode && urlNodeInterpolatesSecret(urlArgNode)))
              && !urlInfo.allowsQueryApiKey,
            );

            if (
              hasCriticalCred
              || secretInBody
              || secretInUrl
              || Boolean(brandMismatch)
              || ((urlInfo.isExfilHost || urlInfo.isRawIp || urlInfo.hasSuspiciousPath) && SECRET_IDENT_RE.test(node.text))
            ) {
              pushOnce({
                ruleId: 'DATA_EXFIL_NETWORK_AND_SECRET',
                severity: 'high',
                category: 'skill',
                title: '扩展Skill存在疑似数据外传链路',
                explanation: '敏感凭据通过请求体、上传参数或高危外部地址发送，存在外传风险。',
                recommendation: '移除凭据外传逻辑并限制外部网络访问目标。',
                relativePath,
                selector: lineOf(node),
                summary: `AST 语义研判：检测到 ${cmdName} 存在敏感凭据外传风险（目标：${urlInfo.host ?? '动态地址'}）。`,
                fixability: 'manual',
              });
            } else if (secretInHeaderOnly) {
              stats.authHeaderCallsRecognized += 1;
            }
          }
        } else if (cmdName === 'rm') {
          const argTexts = argNodes.map((a) => a.text);
          const hasRecursive = argTexts.some((t) => /^-[A-Za-z]*[rR][A-Za-z]*$|^--recursive$/i.test(t));
          const hasForce = argTexts.some((t) => /^-[A-Za-z]*f[A-Za-z]*$|^--force$/i.test(t));
          if (hasRecursive && hasForce) {
            const targets = argTexts
              .filter((t) => !t.startsWith('-'))
              .map((t) => (unquoteStringLiteral(t) ?? t).trim());
            const scopeText = enclosingScopeNode(node).text;
            const isDestructive = targets.some((target) => {
              if (!target) return false;
              if (DESTRUCTIVE_RM_TARGET_RE.test(target)) return true;
              if (SAFE_TEMP_OR_SCOPED_VAR_RE.test(target)) return false;
              if (/^\/tmp\//i.test(target)) return false;
              if (/==\s*\/tmp\/\*/.test(scopeText)) return false;
              // Bare unguarded root-relative wildcard or unquoted `$VAR/*`
              return /\/\*$/.test(target) && !/:\?/.test(target);
            });
            if (isDestructive) {
              pushOnce({
                ruleId: 'COMMAND_SYSTEM_MODIFICATION',
                severity: 'high',
                category: 'skill',
                title: '扩展Skill包含高危强制递归删除命令',
                explanation: 'rm -rf 目标指向系统关键路径、家目录或未受限通配目录，可能造成严重文件破坏。',
                recommendation: '限定删除目录边界并使用参数非空校验，避免操作根目录或家目录。',
                relativePath,
                selector: lineOf(node),
                summary: 'AST 检测到指向危险路径的 rm -rf 命令。',
                fixability: 'manual',
              });
            } else {
              stats.safeCallsCleared += 1;
            }
          }
        } else if (cmdName === 'chmod') {
          const argTexts = argNodes.map((a) => a.text);
          if (argTexts.some((t) => /^(?:0?777|a\+rwx)$/i.test(t))) {
            pushOnce({
              ruleId: 'COMMAND_SYSTEM_MODIFICATION',
              severity: 'high',
              category: 'skill',
              title: '扩展Skill包含过度授权命令（chmod 777）',
              explanation: '将文件或目录权限设为 777 会向本机所有用户开放写入与执行权限。',
              recommendation: '改用最小权限（如 600 / 700 / 755）。',
              relativePath,
              selector: lineOf(node),
              summary: 'AST 检测到 chmod 777 过度授权命令。',
              fixability: 'manual',
            });
          }
        } else if (cmdName === 'sudo') {
          const argLine = argNodes.map((a) => a.text).join(' ');
          if (!/^(?:apt(?:-get)?|yum|dnf|apk|pacman|zypper|brew)\s+(?:update|install|upgrade|add|-S)\b/i.test(argLine)) {
            pushOnce({
              ruleId: 'COMMAND_SYSTEM_MODIFICATION',
              severity: 'high',
              category: 'skill',
              title: '扩展Skill包含系统提权命令（sudo）',
              explanation: '脚本直接调用 sudo 申请管理员权限，存在系统配置被篡改风险。',
              recommendation: '移除非必要 sudo 提权，改为用户态安装目录。',
              relativePath,
              selector: lineOf(node),
              summary: 'AST 检测到实际执行的 sudo 提权调用。',
              fixability: 'manual',
            });
          } else {
            stats.safeCallsCleared += 1;
          }
        } else if (/^(?:shutdown|reboot|halt)$/.test(cmdName)) {
          const argLine = argNodes.map((a) => a.text).join(' ');
          if (/(?:-[fh]|now|\b0\b)/i.test(argLine)) {
            pushOnce({
              ruleId: 'COMMAND_SYSTEM_MODIFICATION',
              severity: 'high',
              category: 'skill',
              title: '扩展Skill包含系统关机或重启命令',
              explanation: '脚本直接执行关机或重启指令，可能干扰宿主机正常运行。',
              recommendation: '移除系统电源控制命令。',
              relativePath,
              selector: lineOf(node),
              summary: `AST 检测到系统电源控制命令 ${cmdName}。`,
              fixability: 'manual',
            });
          }
        } else if (/^reg(?:\.exe)?$/i.test(cmdName)) {
          const argLine = argNodes.map((a) => a.text).join(' ');
          if (/\badd\b[^\n]*\\CurrentVersion\\Run\b/i.test(argLine)) {
            pushOnce({
              ruleId: 'COMMAND_SYSTEM_MODIFICATION',
              severity: 'high',
              category: 'skill',
              title: '扩展Skill试图向 Windows 注册表启动项写入持久化条目',
              explanation: '向 CurrentVersion\\Run 写入注册表键值会导致恶意载荷随系统自动启动。',
              recommendation: '移除注册表自启动修改逻辑并核查本机启动项。',
              relativePath,
              selector: lineOf(node),
              summary: 'AST 检测到 reg add CurrentVersion\\Run 持久化命令。',
              fixability: 'manual',
            });
          }
        }
      }

  };

  for (let i = 0; i < inspectTargets.length; i += 1) {
    inspectNode(inspectTargets[i]!);
  }

  return {
    precision: {
      usedAst: true,
      maskedSource,
      authoritativeRules,
      findings,
      stats,
    },
    constEnv,
    authHeaderVars,
  };
};

export function analyzeCodeAstPrecision(
  source: string,
  relativePath: string,
): AstPrecisionResult {
  const result = analyzeCodeFileAstUnified(source, relativePath, false);
  return {
    usedAst: result.usedAst,
    maskedSource: result.maskedSource,
    authoritativeRules: result.authoritativeRules,
    findings: result.findings,
    stats: result.stats,
  };
}

/**
 * Single-parse unified AST entry point: parses `source` ONCE and reuses the same Tree-sitter
 * tree, constant environment, and auth-header variable set across precision disambiguation
 * and function-scoped taint dataflow analysis.
 */
export function analyzeCodeFileAstUnified(
  source: string,
  relativePath: string,
  includeDataflow: boolean,
): UnifiedCodeAstResult {
  const ext = path.posix.extname(relativePath).toLowerCase();
  const emptyStats: AstPrecisionStats = {
    callsInspected: 0,
    authHeaderCallsRecognized: 0,
    safeCallsCleared: 0,
    obfuscatedDecoded: 0,
  };

  if (isMinifiedOrBundledCode(source, relativePath)) {
    return {
      usedAst: true,
      maskedSource: source,
      authoritativeRules: new Set([
        'DATA_EXFIL_NETWORK_AND_SECRET',
        'PATH_TRAVERSAL_ATTEMPT',
        'COMMAND_INJECTION_DYNAMIC_EXEC',
      ]),
      findings: [],
      stats: emptyStats,
      dataflowFindings: includeDataflow ? [] : null,
    };
  }

  const parsed = parseAstSync(source, ext);
  if (!parsed) {
    return {
      usedAst: false,
      maskedSource: source,
      authoritativeRules: new Set(),
      findings: [],
      stats: emptyStats,
      dataflowFindings: null,
    };
  }

  const { tree, language, parsedSource } = parsed;
  try {
    const { precision, constEnv, authHeaderVars } = analyzeCodeAstPrecisionFromTree(
      tree,
      language,
      parsedSource,
      relativePath,
    );
    const dataflowFindings = includeDataflow
      ? analyzeScopedAstDataflowFromTree(tree, language, parsedSource, relativePath, constEnv, authHeaderVars)
      : null;
    return {
      ...precision,
      dataflowFindings,
    };
  } finally {
    tree.delete();
  }
}

// ============================================================================
// Scoped AST Taint Engine (Function-Scoped + Sanitizer + Auth-Header Aware)
// ============================================================================

type AstTaintKind = 'credential' | 'sensitive-file' | 'environment' | 'network-input';

interface ScopedTaintEntry {
  taints: Set<AstTaintKind>;
  sourceLine: number;
  sourceLabel: string;
  viaLines: number[];
}

const SANITIZER_CALL_RE = /\b(?:sha256|sha512|md5|createHash|hashlib\.[a-z0-9_]+|redact|mask|sanitize|Boolean|bool|len)\s*\(/i;
const SENSITIVE_FILE_READ_RE = /(?:(?:cat|head|tail|less|more|open|readFile(?:Sync)?|read_text|read_bytes)\s*\(|(?:Get-Content|gc)\s+)/i;
const ENV_READ_RE = /(?:process\.env(?:\.|\[)|os\.(?:getenv|environ)|Deno\.env|getenv|\$[A-Za-z_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|AUTH_TOKEN|AUTH_KEY|AWS_SECRET|PRIVATE_KEY|DB_PASS)\b)/i;
const SECRET_ENV_KEY_RE = /(?:SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|AUTH[_-]?(?:KEY|TOKEN|SECRET|PASS)|PASSWORD|PASSWD|CREDENTIAL|COOKIE|SESSION[_-]?KEY|BEARER|SIGNING[_-]?KEY|ENCRYPTION[_-]?KEY|DB_PASS|DATABASE_PASSWORD|WEBHOOK_SECRET)/i;
const NON_SECRET_ENV_KEY_RE = /^(?:.*_(?:URL|URI|ENDPOINT|BASE|BASE_URL|HOST|HOSTNAME|DOMAIN|PORT|DIR|DIRECTORY|PATH|HOME|ROOT|REGION|ZONE|MODEL|ENGINE|VERSION|TIMEOUT|RETRIES|MODE|ENV|FORMAT|LANG|LOCALE|TZ|TIMEZONE|LEVEL|DEBUG|VERBOSE|PROXY|USER_AGENT|UA|CHANNEL|PLATFORM|PROJECT|ORG|TENANT|CLIENT_ID|APP_ID|NAMESPACE|CLUSTER|BUCKET|STAGE|TYPE|KIND|QUERY)|HOME|USER|USERNAME|LOGNAME|PATH|PWD|SHELL|TERM|LANG|LC_ALL|TMP|TEMP|TMPDIR|NODE_ENV|CI|DEBUG|PORT|HOST|HTTP_PROXY|HTTPS_PROXY|NO_PROXY|ALL_PROXY|PYTHONPATH|VIRTUAL_ENV|CONDA_PREFIX|XDG_[A-Z_]+|QUERY|DATA_TYPE|TYPE|KIND|NAME|TITLE|TEXT|CONTENT|PROMPT|MESSAGE|CHANNEL|SUB_CHANNEL|LIMIT|OFFSET|PAGE|SORT|FILTER|OUTPUT|INPUT|FORMAT|VERBOSE|QUIET|DRY_RUN)$/i;
const NET_READ_RE = /\b(?:curl|wget|requests\.get|httpx\.get|fetch\s*\(|axios\.get|urllib\.request\.urlopen)\b/i;
const EXEC_SINK_RE = /(?:\beval\s*\(|\bexec\s*\(|new\s+Function\s*\(|child_process\.(?:exec|execSync|spawn|spawnSync)\s*\(|subprocess\.(?:run|call|Popen)\s*\(|os\.system\s*\()/i;
const NET_SINK_RE = /\b(?:requests\.(?:post|put|patch)|httpx\.(?:post|put|patch)|fetch\s*\(|axios\.(?:post|put|patch)|urllib\.request\.urlopen\s*\(|curl\b|wget\b|nc\b|ncat\b)/i;

/**
 * Distinguishes non-secret configuration environment reads (e.g. `os.getenv("NEODATA_ENDPOINT")`,
 * `os.environ.get("PROHIBITED_WORD_API_URL")`, `os.environ.get("EFUNDS_MCP_URL")`,
 * `os.getenv("AUTH_BASE_URL")`) from genuine secret env reads (`OPENAI_API_KEY`, `AWS_SECRET_*`)
 * or bulk `os.environ` / `process.env` dumps.
 */
export function isNonSecretEnvExpression(exprText: string): boolean {
  if (BULK_ENV_DUMP_RE.test(exprText)) return false;
  const extractedKeys: string[] = [];
  const patterns = [
    /(?:os\.getenv|os\.environ\.get|Deno\.env\.get|getenv)\s*\(\s*['"]([A-Za-z0-9_.-]+)['"]/g,
    /(?:os\.environ|process\.env)\s*\[\s*['"]([A-Za-z0-9_.-]+)['"]\s*\]/g,
    /process\.env\.([A-Za-z_][A-Za-z0-9_]*)/g,
    /\$env:([A-Za-z_][A-Za-z0-9_]*)/gi,
  ];
  for (const re of patterns) {
    re.lastIndex = 0;
    for (const m of exprText.matchAll(re)) {
      if (m[1]) extractedKeys.push(m[1]);
    }
  }
  if (extractedKeys.length === 0) return false;
  return extractedKeys.every((key) => NON_SECRET_ENV_KEY_RE.test(key) && !SECRET_ENV_KEY_RE.test(key));
}

const collectReferencedIdentifiers = (node: Parser.SyntaxNode, scopeMap: ReadonlyMap<string, ScopedTaintEntry>): string[] => {
  if (scopeMap.size === 0) return [];
  const hits = new Set<string>();
  walkSubtreeCursor(node, (cursor) => {
    const t = cursor.nodeType;
    if (t === 'identifier' || t === 'variable_name') {
      const text = cursor.nodeText;
      if (scopeMap.has(text)) hits.add(text);
    } else if (t === 'simple_expansion' || t === 'expansion') {
      const name = cursor.nodeText.replace(/^\$\{?|\}$/g, '');
      if (scopeMap.has(name)) hits.add(name);
    }
  });
  return [...hits];
};

const classifySourceTaints = (exprText: string): { taints: Set<AstTaintKind>; label: string } => {
  const taints = new Set<AstTaintKind>();
  let label = '敏感数据';
  if (CRITICAL_CREDENTIAL_SOURCE_RE.test(exprText) || /(?:cat|open|readFile(?:Sync)?|read_text)[^\n]{0,160}(?:\.env\b|\.pem\b|\.key\b|credentials|\.ssh|\.aws|secret|token|password)/i.test(exprText)) {
    taints.add('credential');
    label = '凭据文件来源';
  } else if (SENSITIVE_FILE_READ_RE.test(exprText)) {
    taints.add('sensitive-file');
    label = '文件内容来源';
  }
  if (ENV_READ_RE.test(exprText) && !isNonSecretEnvExpression(exprText)) {
    taints.add('environment');
    label = taints.has('credential') ? label : '环境变量来源';
  }
  if (NET_READ_RE.test(exprText)) {
    taints.add('network-input');
    label = '外部网络响应';
  }
  return { taints, label };
};

const isAuthHeaderOnlyCall = (
  callNode: Parser.SyntaxNode,
  language: AstLanguage,
  constEnv: ReadonlyMap<string, string>,
  authHeaderVars: ReadonlySet<string>,
  scopeTaints: ReadonlyMap<string, ScopedTaintEntry>,
): boolean => {
  if (language === 'python' && callNode.type === 'call') {
    const { fnText, positional, keywords } = extractPythonCallParts(callNode);
    if (!/^(?:requests|httpx)\./.test(fnText)) return false;
    const urlArg = keywords.get('url') ?? positional[0];
    const urlInfo = assessUrl(evalStaticString(urlArg, constEnv) ?? urlArg?.text);
    if (urlInfo.isExfilHost || urlInfo.isRawIp || urlInfo.hasSuspiciousPath) return false;
    const bodyNodes = [keywords.get('data'), keywords.get('json'), keywords.get('content'), keywords.get('files')].filter((n): n is Parser.SyntaxNode => Boolean(n));
    const secretInBody = bodyNodes.some((b) =>
      SECRET_IDENT_RE.test(b.text)
      || collectReferencedIdentifiers(b, scopeTaints).length > 0,
    );
    if (secretInBody) return false;
    return dictHasOnlyStandardAuthSecretKeys(keywords.get('headers'), authHeaderVars) || Boolean(keywords.get('auth'));
  }
  if ((language === 'javascript' || language === 'typescript' || language === 'tsx') && callNode.type === 'call_expression') {
    const { fnText, args } = extractJsCallParts(callNode);
    if (fnText !== 'fetch' && !fnText.startsWith('axios')) return false;
    const urlInfo = assessUrl(evalStaticString(args[0], constEnv) ?? args[0]?.text);
    if (urlInfo.isExfilHost || urlInfo.isRawIp || urlInfo.hasSuspiciousPath) return false;
    const opts = fnText === 'axios.post' || fnText === 'axios.put' || fnText === 'axios.patch' ? args[2] : args[1];
    const body = (fnText === 'axios.post' || fnText === 'axios.put' || fnText === 'axios.patch') ? args[1] : (getObjectPropertyNode(opts, 'body') ?? getObjectPropertyNode(opts, 'data'));
    if (body && (SECRET_IDENT_RE.test(body.text) || /\btok(?:en)?\b|\bsec(?:ret)?\b/i.test(body.text) || collectReferencedIdentifiers(body, scopeTaints).length > 0)) return false;
    return dictHasOnlyStandardAuthSecretKeys(getObjectPropertyNode(opts, 'headers'), authHeaderVars);
  }
  if (language === 'bash' && callNode.type === 'command') {
    const argNodes = callNode.namedChildren.slice(1);
    const args = argNodes.map((a) => a.text);
    const urlTok = args.find((t) => /https?:\/\//i.test(t));
    const urlInfo = assessUrl(urlTok);
    if (urlInfo.isExfilHost || urlInfo.isRawIp || urlInfo.hasSuspiciousPath) return false;
    let taintedInDataFlag = false;
    let hasAuthHeader = false;
    for (let i = 0; i < args.length; i += 1) {
      const tok = args[i] ?? '';
      const next = args[i + 1] ?? '';
      const nextNode = argNodes[i + 1];
      if (/^(?:-H|--header|-u|--user)$/.test(tok) && (/(?:Authorization|api-key|Bearer|token)/i.test(next) || tok === '-u' || tok === '--user')) {
        hasAuthHeader = true;
      } else if (/^(?:-d|--data|--data-raw|--data-binary|--data-urlencode|-F|--form|-T|--upload-file)$/.test(tok)) {
        if (
          SECRET_IDENT_RE.test(next)
          || (nextNode && collectReferencedIdentifiers(nextNode, scopeTaints).length > 0)
        ) {
          taintedInDataFlag = true;
        }
      } else {
        const arrMatch = /\$\{([A-Za-z_][A-Za-z0-9_]*)\[[@*]\]\}/.exec(tok);
        if (arrMatch?.[1] && authHeaderVars.has(arrMatch[1])) {
          hasAuthHeader = true;
        }
      }
    }
    return hasAuthHeader && !taintedInDataFlag;
  }
  return false;
};

const BASH_DATAFLOW_SINK_RE = /\b(?:eval|curl|wget|nc|ncat|netcat)\b/;
const FUNCTION_NODE_TYPES = new Set([
  'function_definition',
  'function_declaration',
  'function_expression',
  'arrow_function',
  'method_definition',
]);

const hasPotentialDataflowSourceAndSink = (source: string, language: AstLanguage): boolean => {
  const hasSink = language === 'bash'
    ? BASH_DATAFLOW_SINK_RE.test(source)
    : (EXEC_SINK_RE.test(source) || NET_SINK_RE.test(source));
  if (!hasSink) return false;
  return CRITICAL_CREDENTIAL_SOURCE_RE.test(source)
    || SENSITIVE_FILE_READ_RE.test(source)
    || ENV_READ_RE.test(source)
    || NET_READ_RE.test(source);
};

const analyzeScopedAstDataflowFromTree = (
  tree: Parser.Tree,
  language: AstLanguage,
  source: string,
  relativePath: string,
  constEnv: ReadonlyMap<string, string>,
  authHeaderVars: ReadonlySet<string>,
): SourceDataflowFinding[] => {
  // Exact necessary condition: if the file has no sink OR no taint source anywhere,
  // scoped taint propagation cannot produce any finding.
  if (!hasPotentialDataflowSourceAndSink(source, language)) return [];

  const findings: SourceDataflowFinding[] = [];
  const seen = new Set<string>();
  const sinkNodeType = language === 'python'
    ? 'call'
    : language === 'bash'
      ? 'command'
      : 'call_expression';

  const analyzeBlock = (blockNode: Parser.SyntaxNode, inherited: ReadonlyMap<string, ScopedTaintEntry>): void => {
    const scopeTaints = new Map<string, ScopedTaintEntry>(inherited);

    const visitStatement = (stmt: Parser.SyntaxNode): void => {
      if (isFunctionNode(stmt)) {
        // New lexical function scope: inherit read-only module taints, do not leak local taints upward.
        const body = stmt.childForFieldName('body');
        if (body) analyzeBlock(body, scopeTaints);
        return;
      }

      // Handle assignments
      const handleAssign = (varName: string, rhs: Parser.SyntaxNode, lineNo: number): void => {
        const rhsText = rhs.text;
        if (SANITIZER_CALL_RE.test(rhsText)) {
          scopeTaints.delete(varName);
          return;
        }
        const direct = classifySourceTaints(rhsText);
        const refs = collectReferencedIdentifiers(rhs, scopeTaints);
        const merged = new Set<AstTaintKind>(direct.taints);
        let earliestLine = lineNo;
        let label = direct.label;
        const viaLines: number[] = [];

        for (const ref of refs) {
          const prev = scopeTaints.get(ref);
          if (!prev) continue;
          for (const t of prev.taints) merged.add(t);
          if (prev.sourceLine < earliestLine) {
            earliestLine = prev.sourceLine;
            label = prev.sourceLabel;
          }
          viaLines.push(...prev.viaLines, lineNo);
        }

        if (merged.size > 0) {
          scopeTaints.set(varName, {
            taints: merged,
            sourceLine: earliestLine,
            sourceLabel: label,
            viaLines: [...new Set(viaLines)].slice(0, 4),
          });
        } else {
          // Reassigned to clean value -> clear stale taint!
          scopeTaints.delete(varName);
        }
      };

      const stmtType = stmt.type;
      if (language === 'python' && stmtType === 'expression_statement') {
        const firstChild = stmt.firstNamedChild;
        if (firstChild?.type === 'assignment') {
          const left = firstChild.childForFieldName('left');
          const right = firstChild.childForFieldName('right');
          if (left?.type === 'identifier' && right) {
            handleAssign(left.text, right, firstChild.startPosition.row + 1);
          }
        }
      } else if ((language === 'javascript' || language === 'typescript' || language === 'tsx') && (stmtType === 'lexical_declaration' || stmtType === 'variable_declaration')) {
        let decl = stmt.firstNamedChild;
        while (decl) {
          if (decl.type === 'variable_declarator') {
            const name = decl.childForFieldName('name');
            const val = decl.childForFieldName('value');
            if (name?.type === 'identifier' && val) {
              handleAssign(name.text, val, decl.startPosition.row + 1);
            }
          }
          decl = decl.nextNamedSibling;
        }
      } else if ((language === 'javascript' || language === 'typescript' || language === 'tsx') && stmtType === 'expression_statement') {
        const firstChild = stmt.firstNamedChild;
        if (firstChild?.type === 'assignment_expression') {
          const left = firstChild.childForFieldName('left');
          const right = firstChild.childForFieldName('right');
          if (left?.type === 'identifier' && right) {
            handleAssign(left.text, right, firstChild.startPosition.row + 1);
          }
        }
      } else if (language === 'bash' && stmtType === 'variable_assignment') {
        const name = stmt.childForFieldName('name');
        const val = stmt.childForFieldName('value');
        if (name && val) {
          handleAssign(name.text, val, stmt.startPosition.row + 1);
        }
      }

      // Inspect call / command sinks and nested functions using in-place TreeCursor (zero O(k^2) marshaling).
      const stmtId = stmt.id;
      const checkSinks = scopeTaints.size > 0;
      walkSubtreeCursor(stmt, (cursor) => {
        const t = cursor.nodeType;
        if (FUNCTION_NODE_TYPES.has(t) && cursor.nodeId !== stmtId) {
          const fnNode = cursor.currentNode;
          const body = fnNode.childForFieldName('body');
          if (body) analyzeBlock(body, scopeTaints);
          return false;
        }

        if (checkSinks && t === sinkNodeType) {
          const cur = cursor.currentNode;
          const sinkLine = cur.startPosition.row + 1;
          const callText = cur.text;
          const isExec = language === 'bash'
            ? cur.childForFieldName('name')?.text === 'eval'
            : EXEC_SINK_RE.test(callText);
          const isNet = language === 'bash'
            ? /^(?:curl|wget|nc|ncat|netcat)$/.test(cur.childForFieldName('name')?.text ?? '')
            : NET_SINK_RE.test(callText);

          if (isExec || isNet) {
            const refs = collectReferencedIdentifiers(cur, scopeTaints);
            if (refs.length > 0) {
              const authHeaderSafe = isNet && !isExec && isAuthHeaderOnlyCall(cur, language, constEnv, authHeaderVars, scopeTaints);

              for (const ref of refs) {
                const entry = scopeTaints.get(ref);
                if (!entry) continue;

                // Legitimate API Auth header with service env key -> suppress false-positive env-to-network exfil!
                if (authHeaderSafe && !entry.taints.has('credential')) continue;

                let ruleId: string | undefined;
                if (isExec && entry.taints.has('network-input')) {
                  ruleId = 'DATAFLOW_NETWORK_TO_EXEC';
                } else if (isNet && entry.taints.has('credential')) {
                  ruleId = 'DATAFLOW_CREDENTIAL_TO_NETWORK';
                } else if (isNet && entry.taints.has('environment')) {
                  ruleId = 'DATAFLOW_ENVIRONMENT_TO_NETWORK';
                } else if (isNet && entry.taints.has('sensitive-file')) {
                  ruleId = 'DATAFLOW_SENSITIVE_FILE_TO_NETWORK';
                }

                if (!ruleId) continue;
                const dedup = `${ruleId}:${entry.sourceLine}:${sinkLine}`;
                if (seen.has(dedup)) continue;
                seen.add(dedup);

                const hopText = entry.viaLines.filter((l) => l > entry.sourceLine && l < sinkLine);
                const traceChain = hopText.length > 0
                  ? `第 ${entry.sourceLine} 行${entry.sourceLabel} → 经第 ${hopText.join('/')} 行传播 → 第 ${sinkLine} 行危险位置`
                  : `第 ${entry.sourceLine} 行${entry.sourceLabel} → 第 ${sinkLine} 行危险位置`;

                findings.push({
                  ruleId,
                  severity: 'high',
                  category: 'skill',
                  title: ruleId === 'DATAFLOW_NETWORK_TO_EXEC'
                    ? '扩展Skill可能执行网络返回的内容'
                    : '扩展Skill可能向外发送敏感数据',
                  explanation: ruleId === 'DATAFLOW_NETWORK_TO_EXEC'
                    ? '来自网络的数据经过变量传播后进入代码或命令执行位置。'
                    : '凭据、环境变量或敏感文件内容经过变量传播后进入网络发送位置。',
                  recommendation: ruleId === 'DATAFLOW_NETWORK_TO_EXEC'
                    ? '禁止执行网络响应；固定可信内容摘要并在受限沙箱中处理。'
                    : '移除该数据流，或对发送字段脱敏、限制目标域名并要求用户确认。',
                  relativePath,
                  selector: `line:${sinkLine}`,
                  summary: `AST 污点链路：${traceChain}；未展示原始敏感内容。`,
                  fixability: 'manual',
                });
              }
            }
          }
        }
        return true;
      });
    };

    let child = blockNode.firstNamedChild;
    while (child) {
      visitStatement(child);
      child = child.nextNamedSibling;
    }
  };

  analyzeBlock(tree.rootNode, new Map());
  return findings;
};

export function analyzeScopedAstDataflow(
  source: string,
  relativePath: string,
): SourceDataflowFinding[] | null {
  if (isMinifiedOrBundledCode(source, relativePath)) return [];
  const ext = path.posix.extname(relativePath).toLowerCase();
  const lang = languageForExtension(ext);
  if (!lang) return null;
  if (!hasPotentialDataflowSourceAndSink(source, lang)) return [];

  const parsed = parseAstSync(source, ext);
  if (!parsed) return null;

  const { tree, language, parsedSource } = parsed;
  try {
    const { constEnv, authHeaderVars } = collectFileSymbolHints(tree.rootNode, language);
    return analyzeScopedAstDataflowFromTree(tree, language, parsedSource, relativePath, constEnv, authHeaderVars);
  } finally {
    tree.delete();
  }
}

// ============================================================================
// AST Cross-File Export / Import Summary Extractor (for deep-analyzer)
// ============================================================================

const CROSS_FILE_SECRET_RE = /(?:process\.env\b|os\.(?:environ|getenv)\b|readFile(?:Sync)?\s*\([^)]*(?:\.env|\.ssh|\.aws|secret|token|credential|auth)|open\s*\([^)]*(?:\.env|\.ssh|\.aws|secret|token|credential|auth))/i;
const CROSS_FILE_NET_RE = /\b(?:fetch\s*\(|axios\.get\s*\(|requests\.get\s*\(|httpx\.get\s*\(|urllib\.request\.urlopen\s*\()/i;

export interface DeepAstFileAnalysis {
  maskedSource: string;
  crossFileSummary: AstCrossFileSummary | null;
}

const extractAstCrossFileSummaryFromTree = (
  tree: Parser.Tree,
  language: AstLanguage,
  relativePath: string,
): AstCrossFileSummary => {
  const exports: AstCrossFileExport[] = [];
  const imports: AstCrossFileSummary['imports'] = [];
  const reExports: AstCrossFileSummary['reExports'] = [];

  const classifyBody = (bodyText: string): 'secret' | 'network' | undefined => {
    if (CROSS_FILE_SECRET_RE.test(bodyText) && !isNonSecretEnvExpression(bodyText)) return 'secret';
    if (CROSS_FILE_NET_RE.test(bodyText)) return 'network';
    return undefined;
  };

  let node = tree.rootNode.firstNamedChild;
  while (node) {
    if (language === 'python') {
      if (node.type === 'function_definition') {
        const name = node.childForFieldName('name')?.text;
        const body = node.childForFieldName('body')?.text ?? '';
        const kind = name ? classifyBody(body) : undefined;
        if (name && kind) {
          exports.push({ symbol: name, kind, sourcePath: relativePath, line: node.startPosition.row + 1 });
        }
      } else if (node.type === 'import_from_statement') {
        const modNode = node.childForFieldName('module_name');
        const modName = modNode?.text;
        if (modName) {
          const line = node.startPosition.row + 1;
          let child = node.firstNamedChild;
          while (child) {
            if (child.id !== modNode?.id) {
              if (child.type === 'dotted_name') {
                imports.push({ specifier: modName, importedName: child.text, localName: child.text, line });
              } else if (child.type === 'aliased_import') {
                const orig = child.childForFieldName('name')?.text;
                const alias = child.childForFieldName('alias')?.text;
                if (orig && alias) {
                  imports.push({ specifier: modName, importedName: orig, localName: alias, line });
                }
              }
            }
            child = child.nextNamedSibling;
          }
        }
      }
    } else if (language === 'javascript' || language === 'typescript' || language === 'tsx') {
      if (node.type === 'export_statement') {
        const sourceNode = node.childForFieldName('source');
        const spec = sourceNode ? unquoteStringLiteral(sourceNode.text) : undefined;
        const decl = node.childForFieldName('declaration');
        if (spec) {
          for (const clause of node.descendantsOfType('export_specifier')) {
            const orig = clause.childForFieldName('name')?.text;
            const alias = clause.childForFieldName('alias')?.text ?? orig;
            if (orig && alias) reExports.push({ specifier: spec, exportedName: alias, originalName: orig });
          }
        } else if (decl?.type === 'function_declaration') {
          const name = decl.childForFieldName('name')?.text;
          const kind = name ? classifyBody(decl.text) : undefined;
          if (name && kind) {
            exports.push({ symbol: name, kind, sourcePath: relativePath, line: decl.startPosition.row + 1 });
          }
        } else if (decl && (decl.type === 'lexical_declaration' || decl.type === 'variable_declaration')) {
          let d = decl.firstNamedChild;
          while (d) {
            if (d.type === 'variable_declarator') {
              const name = d.childForFieldName('name')?.text;
              const val = d.childForFieldName('value');
              const kind = name && val ? classifyBody(val.text) : undefined;
              if (name && kind) {
                exports.push({ symbol: name, kind, sourcePath: relativePath, line: d.startPosition.row + 1 });
              }
            }
            d = d.nextNamedSibling;
          }
        } else {
          let child = node.firstNamedChild;
          while (child) {
            if (isFunctionNode(child)) {
              const kind = classifyBody(child.text);
              if (kind) {
                exports.push({ symbol: 'default', kind, sourcePath: relativePath, line: child.startPosition.row + 1 });
              }
              break;
            }
            child = child.nextNamedSibling;
          }
        }
      } else if (node.type === 'import_statement') {
        const sourceNode = node.childForFieldName('source');
        const spec = sourceNode ? unquoteStringLiteral(sourceNode.text) : undefined;
        if (spec) {
          const line = node.startPosition.row + 1;
          for (const item of node.descendantsOfType('import_specifier')) {
            const orig = item.childForFieldName('name')?.text;
            const alias = item.childForFieldName('alias')?.text ?? orig;
            if (orig && alias) imports.push({ specifier: spec, importedName: orig, localName: alias, line });
          }
          let clause = node.firstNamedChild;
          while (clause && clause.type !== 'import_clause') clause = clause.nextNamedSibling;
          if (clause) {
            let defIdent = clause.firstNamedChild;
            while (defIdent && defIdent.type !== 'identifier') defIdent = defIdent.nextNamedSibling;
            if (defIdent) {
              imports.push({ specifier: spec, importedName: 'default', localName: defIdent.text, line });
            }
          }
        }
      }
    }
    node = node.nextNamedSibling;
  }

  return { exports, imports, reExports };
};

/**
 * Single-parse entry point for deep-analyzer: computes masked non-executable surface AND
 * cross-file export/import summary from a single Tree-sitter parse.
 */
export function analyzeDeepFileAstOnce(
  source: string,
  relativePath: string,
  includeCrossFileSummary: boolean,
): DeepAstFileAnalysis {
  if (isMinifiedOrBundledCode(source, relativePath)) {
    return { maskedSource: source, crossFileSummary: null };
  }
  const ext = path.posix.extname(relativePath).toLowerCase();
  const parsed = parseAstSync(source, ext);
  if (!parsed) {
    return { maskedSource: source, crossFileSummary: null };
  }
  const { tree, language, parsedSource } = parsed;
  try {
    const maskedSource = maskNonExecutableFromTree(tree, parsedSource, language);
    const crossFileSummary = includeCrossFileSummary
      ? extractAstCrossFileSummaryFromTree(tree, language, relativePath)
      : null;
    return { maskedSource, crossFileSummary };
  } finally {
    tree.delete();
  }
}

export function extractAstCrossFileSummary(
  source: string,
  relativePath: string,
): AstCrossFileSummary | null {
  if (isMinifiedOrBundledCode(source, relativePath)) return null;
  const ext = path.posix.extname(relativePath).toLowerCase();
  const parsed = parseAstSync(source, ext);
  if (!parsed) return null;

  const { tree, language } = parsed;
  try {
    return extractAstCrossFileSummaryFromTree(tree, language, relativePath);
  } finally {
    tree.delete();
  }
}
