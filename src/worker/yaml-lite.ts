export const MAX_YAML_BYTES = 512 * 1024;
export const MAX_YAML_DEPTH = 24;

type YamlObject = Record<string, unknown>;

class YamlSyntaxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'YamlSyntaxError';
  }
}

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const isRecord = (value: unknown): value is YamlObject =>
  value !== null && typeof value === 'object' && !Array.isArray(value);

const setSafeProperty = (target: YamlObject, key: string, value: unknown): void => {
  if (FORBIDDEN_KEYS.has(key)) return;
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    configurable: true,
    writable: true,
  });
};

const countLeadingSpaces = (line: string): number => {
  let count = 0;
  while (count < line.length && line[count] === ' ') {
    count += 1;
  }
  return count;
};

const stripInlineComment = (line: string): string => {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i] ?? '';
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        if (line[i + 1] === "'") {
          i += 1;
        } else {
          inSingle = false;
        }
      }
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '#' && (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t')) {
      return line.slice(0, i);
    }
  }
  return line;
};

const unescapeDoubleQuoted = (inner: string): string => {
  let out = '';
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i] ?? '';
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    i += 1;
    if (i >= inner.length) throw new YamlSyntaxError('Trailing escape in double-quoted string');
    const esc = inner[i] ?? '';
    switch (esc) {
      case '"': out += '"'; break;
      case '\\': out += '\\'; break;
      case '/': out += '/'; break;
      case '0': out += '\0'; break;
      case 'a': out += '\x07'; break;
      case 'b': out += '\b'; break;
      case 'f': out += '\f'; break;
      case 'n': out += '\n'; break;
      case 'r': out += '\r'; break;
      case 't': out += '\t'; break;
      case 'v': out += '\v'; break;
      case 'e': out += '\x1b'; break;
      case ' ': out += ' '; break;
      case 'x': {
        const hex = inner.slice(i + 1, i + 3);
        if (!/^[0-9a-fA-F]{2}$/.test(hex)) throw new YamlSyntaxError('Invalid \\x escape');
        out += String.fromCharCode(Number.parseInt(hex, 16));
        i += 2;
        break;
      }
      case 'u': {
        const hex = inner.slice(i + 1, i + 5);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new YamlSyntaxError('Invalid \\u escape');
        out += String.fromCharCode(Number.parseInt(hex, 16));
        i += 4;
        break;
      }
      case 'U': {
        const hex = inner.slice(i + 1, i + 9);
        if (!/^[0-9a-fA-F]{8}$/.test(hex)) throw new YamlSyntaxError('Invalid \\U escape');
        const cp = Number.parseInt(hex, 16);
        if (cp > 0x10ffff) throw new YamlSyntaxError('Invalid code point');
        out += String.fromCodePoint(cp);
        i += 8;
        break;
      }
      default:
        out += esc;
        break;
    }
  }
  return out;
};

const parseQuotedExact = (trimmed: string): string => {
  if (trimmed.startsWith('"')) {
    let escaped = false;
    for (let i = 1; i < trimmed.length; i += 1) {
      const ch = trimmed[i] ?? '';
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === '\\') {
        escaped = true;
        continue;
      }
      if (ch === '"') {
        if (i !== trimmed.length - 1) {
          throw new YamlSyntaxError('Unexpected trailing characters after double-quoted string');
        }
        return unescapeDoubleQuoted(trimmed.slice(1, -1));
      }
    }
    throw new YamlSyntaxError('Unclosed double-quoted string');
  }

  if (trimmed.startsWith("'")) {
    let out = '';
    for (let i = 1; i < trimmed.length; i += 1) {
      const ch = trimmed[i] ?? '';
      if (ch === "'") {
        if (trimmed[i + 1] === "'") {
          out += "'";
          i += 1;
          continue;
        }
        if (i !== trimmed.length - 1) {
          throw new YamlSyntaxError('Unexpected trailing characters after single-quoted string');
        }
        return out;
      }
      out += ch;
    }
    throw new YamlSyntaxError('Unclosed single-quoted string');
  }

  throw new YamlSyntaxError('Not a quoted string');
};

const splitTopLevelFlow = (inner: string, delimiter: ','): string[] => {
  const parts: string[] = [];
  let current = '';
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  let bracketDepth = 0;
  let braceDepth = 0;

  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i] ?? '';
    if (inDouble) {
      current += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      current += ch;
      if (ch === "'") {
        if (inner[i + 1] === "'") {
          current += "'";
          i += 1;
        } else {
          inSingle = false;
        }
      }
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      current += ch;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      current += ch;
      continue;
    }
    if (ch === '[') bracketDepth += 1;
    else if (ch === ']') bracketDepth -= 1;
    else if (ch === '{') braceDepth += 1;
    else if (ch === '}') braceDepth -= 1;

    if (bracketDepth < 0 || braceDepth < 0) {
      throw new YamlSyntaxError('Unbalanced brackets in flow collection');
    }

    if (ch === delimiter && bracketDepth === 0 && braceDepth === 0) {
      parts.push(current);
      current = '';
      continue;
    }
    current += ch;
  }

  if (inDouble || inSingle || bracketDepth !== 0 || braceDepth !== 0) {
    throw new YamlSyntaxError('Unclosed flow collection');
  }
  parts.push(current);
  return parts;
};

const splitKeyValue = (text: string, allowCompactColonAfterQuote = false): { key: string; rest: string } | undefined => {
  const trimmed = text.trim();
  if (!trimmed) return undefined;

  if (trimmed.startsWith('"')) {
    let escaped = false;
    for (let i = 1; i < trimmed.length; i += 1) {
      const ch = trimmed[i] ?? '';
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === '\\') {
        escaped = true;
        continue;
      }
      if (ch === '"') {
        const afterQuote = trimmed.slice(i + 1).trimStart();
        if (!afterQuote.startsWith(':')) return undefined;
        const afterColon = afterQuote.slice(1);
        if (!allowCompactColonAfterQuote && afterColon.length > 0 && afterColon[0] !== ' ' && afterColon[0] !== '\t') {
          return undefined;
        }
        return {
          key: unescapeDoubleQuoted(trimmed.slice(1, i)),
          rest: afterColon.trim(),
        };
      }
    }
    throw new YamlSyntaxError('Unclosed double quote in key');
  }

  if (trimmed.startsWith("'")) {
    let key = '';
    for (let i = 1; i < trimmed.length; i += 1) {
      const ch = trimmed[i] ?? '';
      if (ch === "'") {
        if (trimmed[i + 1] === "'") {
          key += "'";
          i += 1;
          continue;
        }
        const afterQuote = trimmed.slice(i + 1).trimStart();
        if (!afterQuote.startsWith(':')) return undefined;
        const afterColon = afterQuote.slice(1);
        if (!allowCompactColonAfterQuote && afterColon.length > 0 && afterColon[0] !== ' ' && afterColon[0] !== '\t') {
          return undefined;
        }
        return {
          key,
          rest: afterColon.trim(),
        };
      }
      key += ch;
    }
    throw new YamlSyntaxError('Unclosed single quote in key');
  }

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return undefined;
  }

  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i] ?? '';
    if (ch === '"' || ch === "'") {
      return undefined;
    }
    if (ch === ':') {
      const next = trimmed[i + 1];
      if (next === undefined || next === ' ' || next === '\t' || (allowCompactColonAfterQuote && next !== '/')) {
        const rawKey = trimmed.slice(0, i).trim();
        if (!rawKey) return undefined;
        return {
          key: rawKey,
          rest: trimmed.slice(i + 1).trim(),
        };
      }
    }
  }
  return undefined;
};

const checkFlowBalance = (expr: string): 'balanced' | 'open' | 'invalid' => {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  let brackets = 0;
  let braces = 0;

  for (let i = 0; i < expr.length; i += 1) {
    const ch = expr[i] ?? '';
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        if (expr[i + 1] === "'") i += 1;
        else inSingle = false;
      }
      continue;
    }
    if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === '[') brackets += 1;
    else if (ch === ']') brackets -= 1;
    else if (ch === '{') braces += 1;
    else if (ch === '}') braces -= 1;

    if (brackets < 0 || braces < 0) return 'invalid';
  }

  if (inDouble || inSingle) return 'open';
  if (brackets === 0 && braces === 0) return 'balanced';
  return 'open';
};

const parseScalarOrFlow = (raw: string, depth: number): unknown => {
  if (depth > MAX_YAML_DEPTH) {
    throw new YamlSyntaxError('Exceeded maximum YAML nesting depth');
  }
  const trimmed = raw.trim();
  if (!trimmed) return null;

  // Reject dangerous YAML custom code/object tags instead of executing or silently misparsing.
  if (/^!(?:![a-zA-Z0-9/_.-]+|<[^>]+>)/.test(trimmed)) {
    const tagMatch = /^!!(str|int|float|bool|null)(?:\s+(.*))?$/i.exec(trimmed);
    if (!tagMatch) {
      throw new YamlSyntaxError('Unsupported YAML tag');
    }
    const tagKind = (tagMatch[1] ?? '').toLowerCase();
    const payload = (tagMatch[2] ?? '').trim();
    if (tagKind === 'null') return null;
    if (tagKind === 'str') {
      return (payload.startsWith('"') || payload.startsWith("'")) ? parseQuotedExact(payload) : payload;
    }
    return parseScalarOrFlow(payload, depth + 1);
  }

  if (trimmed.startsWith('"') || trimmed.startsWith("'")) {
    return parseQuotedExact(trimmed);
  }

  if (trimmed.startsWith('[')) {
    if (!trimmed.endsWith(']')) throw new YamlSyntaxError('Unclosed flow sequence');
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    const rawItems = splitTopLevelFlow(inner, ',');
    const result: unknown[] = [];
    for (let i = 0; i < rawItems.length; i += 1) {
      const itemText = (rawItems[i] ?? '').trim();
      if (!itemText) {
        if (i === rawItems.length - 1 && rawItems.length > 1) continue;
        throw new YamlSyntaxError('Empty element in flow sequence');
      }
      result.push(parseScalarOrFlow(itemText, depth + 1));
    }
    return result;
  }

  if (trimmed.startsWith('{')) {
    if (!trimmed.endsWith('}')) throw new YamlSyntaxError('Unclosed flow mapping');
    const inner = trimmed.slice(1, -1).trim();
    const obj: YamlObject = {};
    if (!inner) return obj;
    const rawPairs = splitTopLevelFlow(inner, ',');
    for (let i = 0; i < rawPairs.length; i += 1) {
      const pairText = (rawPairs[i] ?? '').trim();
      if (!pairText) {
        if (i === rawPairs.length - 1 && rawPairs.length > 1) continue;
        throw new YamlSyntaxError('Empty entry in flow mapping');
      }
      const kv = splitKeyValue(pairText, true);
      if (!kv) throw new YamlSyntaxError('Invalid key-value entry in flow mapping');
      setSafeProperty(obj, kv.key, kv.rest ? parseScalarOrFlow(kv.rest, depth + 1) : null);
    }
    return obj;
  }

  if (trimmed.includes(']') || trimmed.includes('}')) {
    const balance = checkFlowBalance(trimmed);
    if (balance === 'invalid') throw new YamlSyntaxError('Unbalanced closing bracket');
  }

  if (trimmed === '~' || trimmed === 'null' || trimmed === 'Null' || trimmed === 'NULL') {
    return null;
  }
  if (trimmed === 'true' || trimmed === 'True' || trimmed === 'TRUE') {
    return true;
  }
  if (trimmed === 'false' || trimmed === 'False' || trimmed === 'FALSE') {
    return false;
  }

  if (/^[+-]?(?:0|[1-9]\d*)$/.test(trimmed)) {
    const num = Number(trimmed);
    if (Number.isSafeInteger(num)) return num;
  }
  if (/^0x[0-9a-fA-F]+$/i.test(trimmed)) {
    const num = Number.parseInt(trimmed.slice(2), 16);
    if (Number.isSafeInteger(num)) return num;
  }
  if (/^0o[0-7]+$/i.test(trimmed)) {
    const num = Number.parseInt(trimmed.slice(2), 8);
    if (Number.isSafeInteger(num)) return num;
  }
  if (/^[+-]?(?:0|[1-9]\d*)(?:\.\d+(?:[eE][+-]?\d+)?|[eE][+-]?\d+)$/.test(trimmed)) {
    const num = Number(trimmed);
    if (Number.isFinite(num)) return num;
  }

  return trimmed;
};

const isSequenceLine = (text: string): boolean =>
  text === '-' || text.startsWith('- ') || text.startsWith('-\t');

const BLOCK_SCALAR_HEADER_RE = /^([|>])([+-])?([1-9])?$/;

interface PeekedLine {
  lineIndex: number;
  indent: number;
  text: string;
}

/**
 * Zero-dependency, strictly bounded YAML subset parser for AI Agent & MCP configs
 * (.continue/config.yaml, Goose config.yaml, .aider.conf.yml, mcp.yaml).
 * Never throws: returns `undefined` on malformed input, non-object roots, > 512 KiB, or > 24 nesting depth.
 */
export function parseYamlLite(content: string): Record<string, unknown> | undefined {
  if (typeof content !== 'string') return undefined;
  if (content.length > MAX_YAML_BYTES || Buffer.byteLength(content, 'utf8') > MAX_YAML_BYTES) {
    return undefined;
  }
  if (content.includes('\u0000')) return undefined;

  const normalized = content.replace(/^\uFEFF/, '');
  const rawLines = normalized.split(/\r?\n/);
  let cursor = 0;
  let documentEnded = false;

  const peekLine = (): PeekedLine | undefined => {
    if (documentEnded) return undefined;
    while (cursor < rawLines.length) {
      const raw = rawLines[cursor] ?? '';
      const spaces = countLeadingSpaces(raw);
      const afterSpaces = raw.slice(spaces);
      if (!afterSpaces || afterSpaces.startsWith('#')) {
        cursor += 1;
        continue;
      }
      if (afterSpaces.startsWith('\t')) {
        throw new YamlSyntaxError('Tab indentation is not allowed in YAML');
      }
      const stripped = stripInlineComment(afterSpaces).trimEnd();
      if (!stripped) {
        cursor += 1;
        continue;
      }
      return {
        lineIndex: cursor,
        indent: spaces,
        text: stripped,
      };
    }
    return undefined;
  };

  const readFlowExpression = (initialRest: string, minContinuationIndent: number, depth: number): unknown => {
    let expr = initialRest.trim();
    const startsFlow = expr.startsWith('[') || expr.startsWith('{');
    if (!startsFlow) {
      return parseScalarOrFlow(expr, depth);
    }

    let balance = checkFlowBalance(expr);
    let linesJoined = 0;
    while (balance === 'open' && cursor < rawLines.length) {
      if (linesJoined >= 512) throw new YamlSyntaxError('Flow collection spans too many lines');
      const raw = rawLines[cursor] ?? '';
      cursor += 1;
      linesJoined += 1;
      const spaces = countLeadingSpaces(raw);
      const afterSpaces = raw.slice(spaces);
      if (!afterSpaces || afterSpaces.startsWith('#')) continue;
      if (afterSpaces.startsWith('\t') && spaces === 0) {
        throw new YamlSyntaxError('Tab indentation in multiline flow collection');
      }
      if (spaces < minContinuationIndent) {
        throw new YamlSyntaxError('Under-indented multiline flow collection');
      }
      const cleaned = stripInlineComment(afterSpaces).trim();
      if (!cleaned) continue;
      expr = `${expr} ${cleaned}`;
      balance = checkFlowBalance(expr);
    }

    if (balance !== 'balanced') {
      throw new YamlSyntaxError('Unbalanced flow collection');
    }
    return parseScalarOrFlow(expr, depth);
  };

  const readBlockScalar = (headerMatch: RegExpExecArray, parentIndent: number): string => {
    const style = headerMatch[1] as '|' | '>';
    const chomp = (headerMatch[2] ?? 'clip') as '+' | '-' | 'clip';
    const explicitIndent = headerMatch[3] ? Number.parseInt(headerMatch[3], 10) : undefined;

    let blockIndent: number | undefined = explicitIndent !== undefined ? parentIndent + explicitIndent : undefined;
    const collected: string[] = [];

    while (cursor < rawLines.length) {
      const raw = rawLines[cursor] ?? '';
      const spaces = countLeadingSpaces(raw);
      const isBlank = spaces === raw.length;

      if (isBlank) {
        collected.push('');
        cursor += 1;
        continue;
      }

      if (blockIndent === undefined) {
        if (spaces <= parentIndent) {
          break;
        }
        blockIndent = spaces;
      } else if (spaces < blockIndent) {
        if (spaces > parentIndent) {
          throw new YamlSyntaxError('Inconsistent indentation inside block scalar');
        }
        break;
      }

      collected.push(raw.slice(blockIndent));
      cursor += 1;
    }

    if (blockIndent === undefined) {
      return '';
    }

    let trailingEmpty = 0;
    while (collected.length > 0 && collected[collected.length - 1] === '') {
      collected.pop();
      trailingEmpty += 1;
    }

    let body: string;
    if (style === '|') {
      body = collected.join('\n');
    } else {
      const paragraphs: string[] = [];
      let currentFold: string[] = [];
      const flushFold = (): void => {
        if (currentFold.length > 0) {
          paragraphs.push(currentFold.join(' '));
          currentFold = [];
        }
      };
      for (const line of collected) {
        if (line === '') {
          flushFold();
          paragraphs.push('');
        } else if (line.startsWith(' ') || line.startsWith('\t')) {
          flushFold();
          paragraphs.push(line);
        } else {
          currentFold.push(line);
        }
      }
      flushFold();
      body = paragraphs.join('\n').replace(/\n\n+/g, (m) => '\n'.repeat(m.length - 1));
    }

    if (!body && trailingEmpty === 0) return '';
    if (chomp === '-') return body;
    if (chomp === '+') {
      const suffix = '\n'.repeat(1 + trailingEmpty);
      return body ? `${body}${suffix}` : '\n'.repeat(trailingEmpty);
    }
    return body ? `${body}\n` : '';
  };

  const resolveKeyValueRest = (rest: string, keyIndent: number, depth: number, allowSameIndentSequence: boolean): unknown => {
    if (rest !== '') {
      const scalarHeader = BLOCK_SCALAR_HEADER_RE.exec(rest);
      if (scalarHeader) {
        return readBlockScalar(scalarHeader, keyIndent);
      }
      return readFlowExpression(rest, keyIndent, depth);
    }

    const next = peekLine();
    if (!next || next.indent < keyIndent) return null;
    if (next.indent === keyIndent) {
      if (allowSameIndentSequence && isSequenceLine(next.text)) {
        return parseSequence(keyIndent, depth + 1);
      }
      return null;
    }

    if (isSequenceLine(next.text)) {
      return parseSequence(next.indent, depth + 1);
    }
    if (splitKeyValue(next.text)) {
      return parseMap(next.indent, depth + 1);
    }

    cursor = next.lineIndex + 1;
    return readFlowExpression(next.text, next.indent, depth + 1);
  };

  const parseSequence = (seqIndent: number, depth: number): unknown[] => {
    if (depth > MAX_YAML_DEPTH) {
      throw new YamlSyntaxError('Exceeded maximum YAML sequence depth');
    }
    const items: unknown[] = [];

    while (true) {
      const next = peekLine();
      if (!next || next.indent < seqIndent) break;
      if (next.indent === 0 && (next.text === '---' || next.text === '...')) {
        cursor = next.lineIndex + 1;
        documentEnded = true;
        break;
      }
      if (next.indent > seqIndent) {
        throw new YamlSyntaxError('Unexpected over-indentation in YAML sequence');
      }
      if (!isSequenceLine(next.text)) {
        break;
      }

      const rawLine = rawLines[next.lineIndex] ?? '';
      cursor = next.lineIndex + 1;

      const afterDashOffset = seqIndent + 1;
      const afterDashRaw = rawLine.slice(afterDashOffset);
      if (afterDashRaw.startsWith('\t')) {
        throw new YamlSyntaxError('Tab indentation after sequence dash is not allowed');
      }
      const extraSpaces = countLeadingSpaces(afterDashRaw);
      const itemIndent = afterDashOffset + extraSpaces;
      const restText = stripInlineComment(rawLine.slice(itemIndent)).trimEnd();

      if (!restText) {
        const child = peekLine();
        if (!child || child.indent <= seqIndent) {
          items.push(null);
          continue;
        }
        if (isSequenceLine(child.text)) {
          items.push(parseSequence(child.indent, depth + 1));
        } else if (splitKeyValue(child.text)) {
          items.push(parseMap(child.indent, depth + 1));
        } else {
          cursor = child.lineIndex + 1;
          items.push(readFlowExpression(child.text, child.indent, depth + 1));
        }
        continue;
      }

      const scalarHeader = BLOCK_SCALAR_HEADER_RE.exec(restText);
      if (scalarHeader) {
        items.push(readBlockScalar(scalarHeader, seqIndent));
        continue;
      }

      const kv = splitKeyValue(restText);
      if (kv) {
        if (depth + 1 > MAX_YAML_DEPTH) {
          throw new YamlSyntaxError('Exceeded maximum YAML depth in sequence map item');
        }
        const itemObj: YamlObject = {};
        const firstVal = resolveKeyValueRest(kv.rest, itemIndent, depth + 1, true);
        setSafeProperty(itemObj, kv.key, firstVal);

        const follow = peekLine();
        if (follow && follow.indent > seqIndent) {
          if (follow.indent !== itemIndent) {
            throw new YamlSyntaxError('Misaligned sibling keys in sequence map item');
          }
          parseMapInto(itemObj, itemIndent, depth + 1);
        }
        items.push(itemObj);
        continue;
      }

      items.push(readFlowExpression(restText, itemIndent, depth + 1));
    }

    return items;
  };

  const parseMapInto = (target: YamlObject, mapIndent: number, depth: number): void => {
    if (depth > MAX_YAML_DEPTH) {
      throw new YamlSyntaxError('Exceeded maximum YAML map depth');
    }

    while (true) {
      const next = peekLine();
      if (!next || next.indent < mapIndent) break;

      if (next.indent === 0 && (next.text === '---' || next.text === '...')) {
        cursor = next.lineIndex + 1;
        if (next.text === '...' || Object.keys(target).length > 0 || mapIndent > 0) {
          documentEnded = true;
          break;
        }
        continue;
      }

      if (next.indent > mapIndent) {
        throw new YamlSyntaxError('Unexpected indentation inside YAML mapping');
      }

      if (isSequenceLine(next.text)) {
        throw new YamlSyntaxError('Unexpected sequence entry inside YAML mapping');
      }

      const kv = splitKeyValue(next.text);
      if (!kv) {
        throw new YamlSyntaxError('Invalid YAML mapping entry');
      }

      cursor = next.lineIndex + 1;
      const value = resolveKeyValueRest(kv.rest, mapIndent, depth, true);
      setSafeProperty(target, kv.key, value);
    }
  };

  const parseMap = (mapIndent: number, depth: number): YamlObject => {
    const obj: YamlObject = {};
    parseMapInto(obj, mapIndent, depth);
    return obj;
  };

  try {
    while (true) {
      const first = peekLine();
      if (!first) return {};
      if (first.indent === 0 && first.text === '---') {
        cursor = first.lineIndex + 1;
        continue;
      }
      if (first.indent === 0 && first.text === '...') {
        return {};
      }
      if (first.text.startsWith('{')) {
        cursor = first.lineIndex + 1;
        const parsedFlow = readFlowExpression(first.text, first.indent, 0);
        const trailing = peekLine();
        if (trailing && !(trailing.indent === 0 && (trailing.text === '...' || trailing.text === '---'))) {
          return undefined;
        }
        return isRecord(parsedFlow) ? parsedFlow : undefined;
      }
      const rootMap = parseMap(first.indent, 0);
      if (!documentEnded) {
        const leftover = peekLine();
        if (leftover) return undefined;
      }
      return rootMap;
    }
  } catch {
    return undefined;
  }
}
