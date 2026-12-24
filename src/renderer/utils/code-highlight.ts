export type CodeTokenKind =
  | 'plain'
  | 'comment'
  | 'key'
  | 'string'
  | 'number'
  | 'keyword'
  | 'redacted';

export interface CodeToken {
  text: string;
  kind: CodeTokenKind;
}

const REDACTED_RE = /[A-Za-z0-9_-]{0,8}\*{2,4}\[已脱敏\]|\[已脱敏\]/;
const STRING_RE = /"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/;
const KEY_RE = /^(\s*)("?[A-Za-z0-9_.-]+"?)(\s*[:=])/;
const COMMENT_RE = /^\s*(?:#|\/\/|\/\*|\*\/)/;
const INLINE_COMMENT_RE = /\s(?:\/\/|#)\s.*$/;
const KEYWORD_RE = /\b(?:true|false|null|undefined|eval|exec|Function|spawn|execSync|child_process|subprocess|curl|wget|powershell|pwsh|bash|sh|sudo|chmod|rm|iex|Invoke-Expression|bypassPermissions|never|dangerously|Bearer|Authorization|mshta|regsvr32|rundll32|bitsadmin)\b/;
const NUMBER_RE = /\b\d+(?:\.\d+)?\b/;

const COMBINED_RE = new RegExp(
  `(${REDACTED_RE.source})|(${STRING_RE.source})|(${KEYWORD_RE.source})|(${NUMBER_RE.source})`,
  'g',
);

const tokenizeSegment = (segment: string, out: CodeToken[]): void => {
  if (!segment) return;
  COMBINED_RE.lastIndex = 0;
  let lastIdx = 0;
  let match: RegExpExecArray | null;
  while ((match = COMBINED_RE.exec(segment)) !== null) {
    if (match.index > lastIdx) {
      out.push({ text: segment.slice(lastIdx, match.index), kind: 'plain' });
    }
    const text = match[0];
    if (match[1] !== undefined) {
      out.push({ text, kind: 'redacted' });
    } else if (match[2] !== undefined) {
      // Split strings that contain redacted placeholders so the redaction badge stands out.
      const redMatch = REDACTED_RE.exec(text);
      if (redMatch && redMatch.index >= 0) {
        const before = text.slice(0, redMatch.index);
        const mid = redMatch[0];
        const after = text.slice(redMatch.index + mid.length);
        if (before) out.push({ text: before, kind: 'string' });
        out.push({ text: mid, kind: 'redacted' });
        if (after) out.push({ text: after, kind: 'string' });
      } else {
        out.push({ text, kind: 'string' });
      }
    } else if (match[3] !== undefined) {
      out.push({ text, kind: 'keyword' });
    } else {
      out.push({ text, kind: 'number' });
    }
    lastIdx = match.index + text.length;
  }
  if (lastIdx < segment.length) {
    out.push({ text: segment.slice(lastIdx), kind: 'plain' });
  }
};

/**
 * Lightweight, zero-dependency, XSS-safe tokenizer for read-only finding previews.
 * Renders via Vue text nodes (never v-html) and highlights redacted tokens, keys,
 * strings, comments, and security-relevant keywords.
 */
export function highlightCodeLine(rawLine: string): CodeToken[] {
  if (!rawLine) return [{ text: ' ', kind: 'plain' }];
  // Cap tokenizing work on unusually long minified lines to keep rendering instant.
  if (rawLine.length > 600) {
    const out: CodeToken[] = [];
    const parts = rawLine.split(/([A-Za-z0-9_-]{0,8}\*{2,4}\[已脱敏\]|\[已脱敏\])/);
    for (const part of parts) {
      if (!part) continue;
      out.push({ text: part, kind: REDACTED_RE.test(part) ? 'redacted' : 'plain' });
    }
    return out.length > 0 ? out : [{ text: rawLine, kind: 'plain' }];
  }

  if (COMMENT_RE.test(rawLine)) {
    return [{ text: rawLine, kind: 'comment' }];
  }

  const tokens: CodeToken[] = [];
  let rest = rawLine;

  // Separate trailing line comments unless inside a URL (`https://`) or quoted string.
  let trailingComment = '';
  const commentMatch = INLINE_COMMENT_RE.exec(rest);
  if (commentMatch && commentMatch.index > 0) {
    const before = rest.slice(0, commentMatch.index);
    const quoteCount = (before.match(/"/g)?.length ?? 0);
    if (quoteCount % 2 === 0 && !before.endsWith('http:') && !before.endsWith('https:')) {
      trailingComment = commentMatch[0];
      rest = before;
    }
  }

  // Detect leading JSON / YAML / TOML key assignment.
  const keyMatch = KEY_RE.exec(rest);
  if (keyMatch && keyMatch[2] && keyMatch[3]) {
    if (keyMatch[1]) tokens.push({ text: keyMatch[1], kind: 'plain' });
    tokens.push({ text: keyMatch[2], kind: 'key' });
    tokens.push({ text: keyMatch[3], kind: 'plain' });
    rest = rest.slice(keyMatch[0].length);
  }

  tokenizeSegment(rest, tokens);

  if (trailingComment) {
    tokens.push({ text: trailingComment, kind: 'comment' });
  }

  return tokens.length > 0 ? tokens : [{ text: ' ', kind: 'plain' }];
}
