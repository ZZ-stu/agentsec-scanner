import { mkdir, mkdtemp, rm, writeFile, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { discoverDirectoryAssets, AssetRecognizer, IDENTIFICATION_LIMITS } from '../src/worker/asset-discovery';

const roots: string[] = [];
async function fixture(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(path.join(tmpdir(), 'agentsec-identify-'));
  roots.push(root);
  for (const [relative, text] of Object.entries(files)) {
    const file = path.join(root, relative);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, text);
  }
  return root;
}
afterEach(async () => { for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true }); });

describe('bounded local asset identification', () => {
  it('recognizes six supported agents in non-default nested locations without copying secrets', async () => {
    const secret = 'DO_NOT_EXPORT_PRIVATE_VALUE';
    const root = await fixture({
      'portable/openclaw.json': JSON.stringify({ gateway: { token: secret } }),
      'project/.claude/settings.json': JSON.stringify({ permissions: { defaultMode: 'default' } }),
      'AppData/Roaming/Claude/claude_desktop_config.json': JSON.stringify({ mcpServers: { test: { command: 'never-execute' } } }),
      'work/.cursor/mcp.json': JSON.stringify({ mcpServers: {} }),
      'portable-codex/config.toml': 'model = "example"\napproval_policy = "on-request"\n',
      'work/.gemini/settings.json': JSON.stringify({ model: { name: 'example' } }),
      'work/.codex/auth.json': secret,
      'work/.codex/sessions/history.jsonl': secret,
    });
    const result = await discoverDirectoryAssets(root);
    expect(result.traversal.status).toBe('completed');
    for (const agent of ['openclaw', 'claude-code', 'claude-desktop', 'cursor', 'codex', 'gemini-cli']) {
      expect(result.identification.assets.some((asset) => asset.agentId === agent && asset.identity === 'matched')).toBe(true);
    }
    expect(JSON.stringify(result)).not.toContain(secret);
    expect(result.identification.filesRead).toBe(6);
    expect(result.identification.assets.every((asset) => asset.evidence.length > 0)).toBe(true);
  });

  it('keeps same-name directories suspected and leaves unrelated folders alone', async () => {
    const root = await fixture({ '.codex/readme.txt': 'ordinary', 'Cursor/readme.txt': 'ordinary', 'plain/settings.json': '{}' });
    const { identification } = await discoverDirectoryAssets(root);
    expect(identification.assets).toHaveLength(1);
    expect(identification.assets[0]).toMatchObject({ agentId: 'codex', kind: 'agent-directory', confidence: 'low', identity: 'suspected' });
  });

  it('preserves sample, dependency and source provenance without declaring installation', async () => {
    const root = await fixture({
      'fixtures/demo/openclaw.json': '{"gateway":{}}',
      'node_modules/@openai/codex/package.json': '{"name":"@openai/codex"}',
      'source/package.json': '{"name":"@anthropic-ai/claude-code"}',
      'downloads/CursorSetup.exe': 'not executable',
      'ordinary/package.json': '{"name":"ordinary-project"}',
    });
    const { identification } = await discoverDirectoryAssets(root);
    expect(identification.assets.find((a) => a.relativePath.endsWith('openclaw.json'))?.origin).toBe('example');
    expect(identification.assets.find((a) => a.agentId === 'codex')?.origin).toBe('dependency-package');
    expect(identification.assets.find((a) => a.agentId === 'claude-code')?.origin).toBe('source-project');
    expect(identification.assets.find((a) => a.kind === 'archive')).toMatchObject({ identity: 'suspected', origin: 'archive' });
    expect(identification.assets.some((a) => a.relativePath.startsWith('ordinary/'))).toBe(false);
  });

  it('identifies instructions, skills, memory and dependencies but leaves AGENTS.md shared', async () => {
    const root = await fixture({
      'AGENTS.md': '# Project rules',
      '.claude/CLAUDE.md': '# Claude rules',
      '.gemini/GEMINI.md': '# Gemini rules',
      '.codex/CODEX.md': '# Codex rules',
      '.cursor/rules/review.mdc': '# Review rule',
      '.claude/skills/example/SKILL.md': '---\nname: example\ndescription: Local skill\n---\nDo work.',
      '.openclaw/MEMORY.md': '# Known facts',
      '.codex/requirements.txt': 'example==1.0',
    });
    const { identification } = await discoverDirectoryAssets(root);
    expect(identification.assets.find((a) => a.relativePath === 'AGENTS.md')).toMatchObject({ kind: 'instruction', agentId: null });
    expect(identification.assets.find((a) => a.kind === 'skill')).toMatchObject({ agentId: 'claude-code', confidence: 'medium' });
    expect(identification.assets.some((a) => a.kind === 'memory')).toBe(true);
    expect(identification.assets.some((a) => a.kind === 'dependency-manifest')).toBe(true);
    expect(identification.assets.find((a) => a.relativePath.endsWith('.mdc'))?.agentId).toBe('cursor');
  });

  it('accepts JSONC while preserving quoted URLs, commas and escaped characters', async () => {
    const root = await fixture({
      '.cursor/mcp.json': String.raw`{
        // local metadata
        "mcpServers": {"one": {"url": "https://example.invalid/a,}", "args": ["a\\\"b"],},},
      }`,
    });
    const { identification } = await discoverDirectoryAssets(root);
    expect(identification.issueCounts['invalid-format']).toBeUndefined();
    expect(identification.assets.find((a) => a.kind === 'mcp')).toMatchObject({ agentId: 'cursor', confidence: 'high' });
  });

  it('reports damaged and oversized configs without claiming successful identification', async () => {
    const root = await fixture({ '.claude/settings.json': '{ broken', '.codex/config.toml': 'x'.repeat(IDENTIFICATION_LIMITS.maxFileBytes + 1) });
    const { identification } = await discoverDirectoryAssets(root);
    expect(identification.status).toBe('partial');
    expect(identification.issueCounts['invalid-format']).toBe(1);
    expect(identification.issueCounts['too-large']).toBe(1);
    expect(identification.assets.filter((a) => a.kind === 'configuration').every((a) => a.identity === 'suspected')).toBe(true);
  });

  it('does not read excluded scopes, linked targets or non-feature secret files', async () => {
    const root = await fixture({ 'excluded/openclaw.json': '{"gateway":{}}', '.codex/auth.json': 'secret', 'ordinary.txt': 'secret' });
    const outside = await fixture({ 'openclaw.json': '{"gateway":{}}' });
    await symlink(outside, path.join(root, 'linked'), process.platform === 'win32' ? 'junction' : 'dir');
    const result = await discoverDirectoryAssets(root, { excludePaths: ['excluded'] });
    expect(result.identification.filesRead).toBe(0);
    expect(result.identification.assets.every((a) => a.kind === 'agent-directory')).toBe(true);
    expect(result.traversal.issueCounts.link).toBe(1);
    expect(result.identification.status).toBe('partial');
  });

  it('recognizes a selected agent root itself and keeps different instances distinct', async () => {
    const root = await fixture({ '.codex/config.toml': 'model="example"\nsandbox_mode="read-only"', 'second/.codex/config.toml': 'model="example"\nsandbox_mode="read-only"' });
    const result = await discoverDirectoryAssets(root);
    const configs = result.identification.assets.filter((a) => a.kind === 'configuration');
    expect(configs).toHaveLength(2);
    expect(new Set(configs.map((a) => a.instanceRoot)).size).toBe(2);
    const selected = await discoverDirectoryAssets(path.join(root, '.codex'));
    expect(selected.identification.assets.find((a) => a.kind === 'agent-directory')?.relativePath).toBe('.');
  });

  it('retains processed assets when cancelled and does not probe the root on pre-cancellation', async () => {
    const root = await fixture({ 'CLAUDE.md': '# Rules' });
    const controller = new AbortController();
    const result = await discoverDirectoryAssets(root, { signal: controller.signal, onAsset: () => { controller.abort(); } });
    expect(result.traversal.status).toBe('cancelled');
    expect(result.identification.assets).toHaveLength(1);
    const pre = await discoverDirectoryAssets(root, { signal: controller.signal });
    expect(pre.identification.filesRead).toBe(0);
    expect(pre.identification.assets).toEqual([]);
  });

  it('deduplicates repeated observations and rejects out-of-scope evidence', async () => {
    const root = await fixture({ 'CLAUDE.md': '# Rules' });
    const recognizer = new AssetRecognizer(root);
    const entry = { path: path.join(root, 'CLAUDE.md'), relativePath: 'CLAUDE.md', type: 'file' as const, depth: 1 };
    await recognizer.observe(entry); await recognizer.observe(entry);
    expect(recognizer.result().assets).toHaveLength(1);
    await recognizer.observe({ ...entry, path: path.join(root, '..', 'outside', 'CLAUDE.md') });
    expect(recognizer.result().issueCounts['outside-root']).toBe(1);
  });

  it('does not mistake inherited object keys for supported Agent identities', async () => {
    const root = await fixture({ '__proto__/readme.txt': 'ordinary', 'constructor/package.json': '{"name":"__proto__"}' });
    const { identification } = await discoverDirectoryAssets(root);
    expect(identification.assets).toEqual([]);
  });

  it('reports total read budget exhaustion and avoids exporting content', async () => {
    const files: Record<string, string> = {};
    for (let i = 0; i < 66; i++) files['project-' + i + '/CLAUDE.md'] = '#'.repeat(IDENTIFICATION_LIMITS.maxFileBytes);
    const root = await fixture(files);
    const { identification } = await discoverDirectoryAssets(root);
    expect(identification.bytesRead).toBe(IDENTIFICATION_LIMITS.maxTotalBytes);
    expect(identification.filesRead).toBe(64);
    expect(identification.issueCounts['read-budget']).toBe(2);
    expect(identification.status).toBe('partial');
    expect(JSON.stringify(identification)).not.toContain('#'.repeat(50));
  });

  it('records memory database metadata without reading it', async () => {
    const root = await fixture({ '.openclaw/memory/state.db': 'not a database, do not parse it' });
    const { identification } = await discoverDirectoryAssets(root);
    expect(identification.filesRead).toBe(0);
    expect(identification.assets.find((a) => a.kind === 'memory')).toMatchObject({ confidence: 'low', identity: 'suspected' });
  });

  it('retains empty instruction files as low-confidence metadata without marking recognition incomplete', async () => {
    const root = await fixture({ '.codex/AGENTS.md': '', '.codex/config.toml': 'model="example"\napproval_policy="on-request"' });
    const result = await discoverDirectoryAssets(path.join(root, '.codex'));
    expect(result.identification.status).toBe('completed');
    expect(result.identification.issueCounts['invalid-format']).toBeUndefined();
    const instruction = result.identification.assets.find((asset) => asset.kind === 'instruction');
    expect(instruction).toMatchObject({ identity: 'suspected', confidence: 'low', agentId: 'codex' });
    expect(instruction?.evidence.join('')).toContain('内容为空');
  });
});
