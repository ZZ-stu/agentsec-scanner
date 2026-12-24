export type AgentBrandGlyph =
  | 'claude'
  | 'openai'
  | 'copilot'
  | 'cursor'
  | 'vscode'
  | 'gemini'
  | 'windsurf'
  | 'workbuddy'
  | 'codebuddy'
  | 'ccswitch'
  | 'skills'
  | 'cherry'
  | 'openclaw'
  | 'ollama'
  | 'workspace';

export interface AgentBrandVisual {
  monogram: string;
  glyph?: AgentBrandGlyph;
  accent: string;
  tint: string;
  border: string;
}

interface BrandRule {
  match: RegExp;
  monogram: string;
  glyph?: AgentBrandGlyph;
  accent: string;
}

const BRAND_RULES: readonly BrandRule[] = [
  { match: /claude/i, monogram: 'CL', glyph: 'claude', accent: '#c2410c' },
  { match: /codex|openai/i, monogram: 'CX', glyph: 'openai', accent: '#059669' },
  { match: /copilot/i, monogram: 'CP', glyph: 'copilot', accent: '#334155' },
  { match: /cursor/i, monogram: 'CR', glyph: 'cursor', accent: '#2563eb' },
  { match: /windsurf/i, monogram: 'WS', glyph: 'windsurf', accent: '#0891b2' },
  { match: /gemini/i, monogram: 'GM', glyph: 'gemini', accent: '#4f46e5' },
  { match: /antigravity/i, monogram: 'AG', glyph: 'gemini', accent: '#6366f1' },
  { match: /workbuddy/i, monogram: 'WB', glyph: 'workbuddy', accent: '#7c3aed' },
  { match: /codebuddy/i, monogram: 'CB', glyph: 'codebuddy', accent: '#1d4ed8' },
  { match: /cherry/i, monogram: 'CS', glyph: 'cherry', accent: '#e11d48' },
  { match: /cc\s*switch/i, monogram: 'CC', glyph: 'ccswitch', accent: '#0284c7' },
  { match: /agent\s*skills|\.agents|skills?\s*manager/i, monogram: 'AS', glyph: 'skills', accent: '#d97706' },
  { match: /vs\s*code|vscode/i, monogram: 'VS', glyph: 'vscode', accent: '#0284c7' },
  { match: /openclaw/i, monogram: 'OC', glyph: 'openclaw', accent: '#dc2626' },
  { match: /hermes/i, monogram: 'HM', accent: '#0f766e' },
  { match: /trae/i, monogram: 'TR', accent: '#0f766e' },
  { match: /qoder/i, monogram: 'QD', accent: '#7c3aed' },
  { match: /cline|roo\s*code|kilo/i, monogram: 'CN', accent: '#059669' },
  { match: /opencode/i, monogram: 'OP', accent: '#475569' },
  { match: /qwen/i, monogram: 'QW', accent: '#4f46e5' },
  { match: /ollama|lm\s*studio|anythingllm/i, monogram: 'LM', glyph: 'ollama', accent: '#0891b2' },
  { match: /project\s*workspace|项目/i, monogram: 'PJ', glyph: 'workspace', accent: '#475569' },
  { match: /aider|goose|continue|kiro|zed|augment/i, monogram: 'AI', accent: '#0284c7' },
];

const FALLBACK_PALETTE = ['#1d4ed8', '#7c3aed', '#0891b2', '#059669', '#d97706', '#e11d48'];

const hashText = (value: string): number => {
  let hash = 0;
  for (let i = 0; i < value.length; i += 1) {
    hash = ((hash << 5) - hash + value.charCodeAt(i)) | 0;
  }
  return Math.abs(hash);
};

const extractMonogram = (name: string): string => {
  const cleaned = name.replace(/^项目\s*[·・-]\s*/u, '').trim();
  const asciiWords = cleaned.match(/[A-Za-z0-9]+/g);
  if (asciiWords && asciiWords.length >= 2) {
    return `${asciiWords[0]![0]}${asciiWords[1]![0]}`.toUpperCase();
  }
  if (asciiWords && asciiWords[0] && asciiWords[0].length >= 2) {
    return asciiWords[0].slice(0, 2).toUpperCase();
  }
  return cleaned.slice(0, 2).toUpperCase() || 'AI';
};

export function resolveAgentBrand(name: string, adapterId?: string): AgentBrandVisual {
  const probe = `${name} ${adapterId ?? ''}`;
  const matched = BRAND_RULES.find((rule) => rule.match.test(probe));
  const accent = matched?.accent ?? FALLBACK_PALETTE[hashText(name) % FALLBACK_PALETTE.length]!;
  const monogram = matched?.monogram ?? extractMonogram(name);

  return {
    monogram,
    ...(matched?.glyph ? { glyph: matched.glyph } : {}),
    accent,
    tint: `color-mix(in srgb, ${accent} 11%, transparent)`,
    border: `color-mix(in srgb, ${accent} 22%, transparent)`,
  };
}
