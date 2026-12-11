import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { assetUsage, summarizeAgentInstances } from '../src/worker/asset-discovery/instance-summary';
import { assetDisplayGroup, formatIdentificationSummary } from '../src/worker/asset-discovery/identification-summary';
import type { IdentifiedAsset, IdentificationSummary } from '../src/worker/asset-discovery/identification-types';

const asset = (relativePath: string, kind: IdentifiedAsset['kind'], overrides: Partial<IdentifiedAsset> = {}): IdentifiedAsset => ({
  id: relativePath + ':' + kind, path: path.resolve('test-home/.codex', relativePath), relativePath, kind, origin: 'configuration',
  agentId: 'codex', agentName: 'Codex', confidence: 'medium', identity: 'matched',
  instanceRoot: path.resolve('test-home/.codex'), evidence: ['文件特征匹配'], ...overrides,
});
const summary = (assets: IdentifiedAsset[]): IdentificationSummary => ({
  assets, status: 'completed', supportedAgents: ['codex'], ruleVersion: 'v1', filesRead: 1, bytesRead: 1,
  issues: 0, issueCounts: {}, issueExamples: [], issueExamplesOmitted: 0,
});
describe('configuration instance and usage summaries', () => {
  it('aggregates one configuration root without claiming hundreds of Agent installations', () => {
    const assets = [asset('.', 'agent-directory'), asset('config.toml', 'configuration'),
      asset('skills/my-skill/SKILL.md', 'skill'), asset('.tmp/marketplaces/plugins/one/.mcp.json', 'mcp'),
      asset('plugins/cache/one/SKILL.md', 'skill'), asset('plugins/marketplaces/two/SKILL.md', 'skill')];
    const before = JSON.stringify(assets);
    const instances = summarizeAgentInstances(assets);
    expect(instances).toHaveLength(1);
    expect(instances[0]).toMatchObject({ agentId: 'codex', assetCount: 6, candidateAssetCount: 2,
      installationStatus: 'unconfirmed', enabledStatus: 'unconfirmed', relativeRoot: '.',
      usageCounts: { primary: 2, 'user-assets': 1, temporary: 1, cache: 1, marketplace: 1 } });
    expect(JSON.stringify(assets)).toBe(before);
  });
  it('keeps separate roots and Agent identities distinct, with stable instance identifiers', () => {
    const root = path.resolve('second-home/.codex');
    const second = asset('config.toml', 'configuration', { path: path.join(root, 'config.toml'), instanceRoot: root, relativePath: 'second-home/.codex/config.toml', id: 'second' });
    const assets = [asset('config.toml', 'configuration'), second];
    const first = summarizeAgentInstances(assets);
    expect(first).toHaveLength(2);
    expect(new Set(first.map((instance) => instance.rootPath)).size).toBe(2);
    expect(summarizeAgentInstances([...assets].reverse()).map((instance) => instance.id).sort()).toEqual(first.map((instance) => instance.id).sort());
  });
  it('does not manufacture user instances from cached, sample or dependency configs', () => {
    const assets = [asset('.tmp/plugin/.mcp.json', 'mcp'), asset('plugins/cache/c/config.json', 'configuration'),
      asset('fixtures/demo/settings.json', 'configuration', { origin: 'example' }),
      asset('node_modules/pkg/settings.json', 'configuration', { origin: 'dependency-package' })];
    expect(summarizeAgentInstances(assets)).toEqual([]);
    expect(assetDisplayGroup(assets[0]!)).toBe('background');
    expect(assetDisplayGroup(assets[2]!)).toBe('example');
    expect(assetDisplayGroup(assets[3]!)).toBe('dependency');
  });
  it('gives primary and user assets precedence over many temporary plugin copies', () => {
    const assets = Array.from({ length: 20 }, (_, i) => asset('.tmp/plugins/p' + i + '/.mcp.json', 'mcp'));
    assets.push(asset('config.toml', 'configuration'), asset('skills/custom/SKILL.md', 'skill'));
    const output = formatIdentificationSummary(summary(assets)).join('\n');
    expect(output).toContain('【配置实例汇总】1 个候选实例');
    expect(output).toContain('临时／缓存／插件市场资产 20 项');
    expect(output).toContain('应用／配置候选 1 项');
    expect(output.indexOf('位置：config.toml')).toBeLessThan(output.indexOf('位置：.tmp/'));
    expect(output).toContain('位置：skills/custom/SKILL.md');
    expect(output).toContain('启用状态：未确认');
    expect(output).toContain('本组另有 15 项');
  });
  it('does not treat ordinary cache substrings as known cache directories', () => {
    expect(assetUsage(asset('skills/cache-helper/SKILL.md', 'skill'))).toBe('user-assets');
  });
});
