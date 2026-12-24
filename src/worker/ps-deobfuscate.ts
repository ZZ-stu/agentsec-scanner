const PS_EXTENSIONS = new Set(['.ps1', '.psm1', '.psd1', 'ps1', 'psm1', 'psd1', 'powershell', 'pwsh']);
const BATCH_EXTENSIONS = new Set(['.bat', '.cmd', 'bat', 'cmd', 'batch']);

const EXPLICIT_POWERSHELL_HINT_RE = /\bp[`^]*o[`^]*w[`^]*e[`^]*r[`^]*s[`^]*h[`^]*e[`^]*l[`^]*l(?:\.exe)?\b|\bp[`^]*w[`^]*s[`^]*h(?:\.exe)?\b|\bi[`^]*n[`^]*v[`^]*o[`^]*k[`^]*e[`^]*-[`^]*(?:e[`^]*x[`^]*p[`^]*r[`^]*e[`^]*s[`^]*s[`^]*i[`^]*o[`^]*n|w[`^]*e[`^]*b[`^]*r[`^]*e[`^]*q[`^]*u[`^]*e[`^]*s[`^]*t|r[`^]*e[`^]*s[`^]*t[`^]*m[`^]*e[`^]*t[`^]*h[`^]*o[`^]*d)\b/i;
const EXPLICIT_CMD_HINT_RE = /\bc\^?m\^?d(?:\.exe)?\s+\/[ck]\b/i;

// Interior backticks strictly inside ASCII identifier/cmdlet/flag words (e.g. I`E`X, I`nvoke-E`xpression, c`u`r`l, -E`nc).
// Never matches Markdown inline code spans (`code`) or fenced blocks (```) because both sides must be ASCII identifier chars.
const PS_INTERIOR_BACKTICK_RE = /(?<=[A-Za-z0-9_]|(?<=[A-Za-z0-9])[-.])`(?=[A-Za-z0-9_])/g;

// Unmatched leading backtick before an identifier or flag token (e.g. `IEX or -`enc after interior stripping),
// explicitly excluding Markdown inline code spans where a closing backtick follows the token (`code`).
const PS_LEADING_TOKEN_BACKTICK_RE = /(?<=^|[\s;|&(-])`([A-Za-z][A-Za-z0-9_.-]*)(?![A-Za-z0-9_.-]|`)/g;

// Simple PowerShell single-quoted string joins: 'I' + 'EX' -> 'IEX' (never crosses newlines).
const PS_SINGLE_QUOTE_JOIN_RE = /'([^'\r\n]{1,120})'[ \t]*\+[ \t]*'([^'\r\n]{1,120})'/g;

// Simple PowerShell double-quoted string joins without variable interpolation: "I" + "EX" -> "IEX".
const PS_DOUBLE_QUOTE_JOIN_RE = /"([^"$`\r\n]{1,120})"[ \t]*\+[ \t]*"([^"$`\r\n]{1,120})"/g;

// Mixed single/double quote literal joins without interpolation: 'I' + "EX" or "I" + 'EX' -> 'IEX'.
const PS_MIXED_QUOTE_JOIN_RE = /(?:'([^'\r\n]{1,120})'[ \t]*\+[ \t]*"([^"$`\r\n]{1,120})"|"([^"$`\r\n]{1,120})"[ \t]*\+[ \t]*'([^'\r\n]{1,120})')/g;

// Unwrap parentheses directly enclosing a folded string literal when produced by ('I'+'EX') -> 'IEX'.
const PS_PAREN_FOLDED_LITERAL_RE = /\([ \t]*('[^'\r\n]{1,240}'|"[^"\r\n]{1,240}")[ \t]*\)/g;

const classifyHint = (extensionOrHint?: string): { isPs: boolean; isBatch: boolean } => {
  if (!extensionOrHint) return { isPs: false, isBatch: false };
  const trimmed = extensionOrHint.trim().toLowerCase();
  if (PS_EXTENSIONS.has(trimmed)) return { isPs: true, isBatch: false };
  if (BATCH_EXTENSIONS.has(trimmed)) return { isPs: false, isBatch: true };
  for (const ext of ['.ps1', '.psm1', '.psd1']) {
    if (trimmed.endsWith(ext)) return { isPs: true, isBatch: false };
  }
  for (const ext of ['.bat', '.cmd']) {
    if (trimmed.endsWith(ext)) return { isPs: false, isBatch: true };
  }
  return { isPs: false, isBatch: false };
};

const stripCmdCaretsOnLine = (line: string): string => {
  if (!line.includes('^')) return line;
  let out = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i] ?? '';
    if (ch === '"') {
      inQuotes = !inQuotes;
      out += ch;
      continue;
    }
    if (!inQuotes && ch === '^' && i + 1 < line.length) {
      out += line[i + 1] ?? '';
      i += 1;
      continue;
    }
    out += ch;
  }
  return out;
};

const stripPsBackticksOnLine = (line: string): string => {
  if (!line.includes('`')) return line;
  // Never alter Markdown triple-backtick fence header lines.
  if (/^\s*`{3,}/.test(line)) return line;

  let current = line;
  for (let pass = 0; pass < 4; pass += 1) {
    const next = current.replace(PS_INTERIOR_BACKTICK_RE, '');
    if (next === current) break;
    current = next;
  }
  current = current.replace(PS_LEADING_TOKEN_BACKTICK_RE, '$1');
  return current;
};

const foldPsStringJoinsOnLine = (line: string): string => {
  if (!line.includes('+')) return line;
  let current = line;
  let folded = false;

  for (let pass = 0; pass < 8; pass += 1) {
    let next = current
      .replace(PS_SINGLE_QUOTE_JOIN_RE, "'$1$2'")
      .replace(PS_DOUBLE_QUOTE_JOIN_RE, '"$1$2"')
      .replace(
        PS_MIXED_QUOTE_JOIN_RE,
        (_m, s1?: string, d1?: string, d2?: string, s2?: string) =>
          s1 !== undefined && d1 !== undefined ? `'${s1}${d1}'` : `'${d2 ?? ''}${s2 ?? ''}'`,
      );
    if (next === current) break;
    folded = true;
    current = next;
  }

  if (folded && current.includes('(')) {
    current = current.replace(PS_PAREN_FOLDED_LITERAL_RE, '$1');
  }
  return current;
};

/**
 * De-obfuscates PowerShell backtick identifier escapes, simple PowerShell string joins,
 * and Windows Batch/CMD caret (`^`) character escapes while preserving `\n` line count 1:1
 * so `line:N` finding selectors stay exact.
 */
export function normalizePowerShellAndBatchText(content: string, extensionOrHint?: string): string {
  if (!content || (!content.includes('`') && !content.includes('^') && !content.includes('+'))) {
    return content;
  }

  const { isPs, isBatch } = classifyHint(extensionOrHint);
  const rawLines = content.split('\n');
  let changed = false;

  const outLines = rawLines.map((rawLine) => {
    const hasCr = rawLine.endsWith('\r');
    const line = hasCr ? rawLine.slice(0, -1) : rawLine;
    if (!line) return rawLine;

    const lineHasExplicitCmd = !isPs && !isBatch && line.includes('^') && EXPLICIT_CMD_HINT_RE.test(line);
    const shouldStripCarets = isBatch || lineHasExplicitCmd;

    let normalized = shouldStripCarets ? stripCmdCaretsOnLine(line) : line;

    const lineHasExplicitPs = !isPs && !isBatch && (
      EXPLICIT_POWERSHELL_HINT_RE.test(normalized)
      || (shouldStripCarets && EXPLICIT_POWERSHELL_HINT_RE.test(line))
    );

    if (isPs || isBatch || lineHasExplicitPs) {
      normalized = stripPsBackticksOnLine(normalized);
      normalized = foldPsStringJoinsOnLine(normalized);
    }

    if (normalized === line) return rawLine;
    changed = true;
    return hasCr ? `${normalized}\r` : normalized;
  });

  return changed ? outLines.join('\n') : content;
}
