import { describe, expect, it } from 'vitest';
import { assetDisplayGroup, formatIdentificationSummary } from '../src/worker/asset-discovery/identification-summary';
import type { IdentifiedAsset, IdentificationSummary } from '../src/worker/asset-discovery/identification-types';

const asset = (kind: IdentifiedAsset['kind'], origin: IdentifiedAsset['origin'], id: string): IdentifiedAsset => ({
  id, kind, origin, agentId: 'claude-code', agentName: 'Claude Code', confidence: 'medium', identity: 'matched',
  path: '/local/' + id, relativePath: id, evidence: ['示例识别依据'],
});
const summary = (assets: IdentifiedAsset[]): IdentificationSummary => ({
  assets, ruleVersion: 'v1', status: 'completed', supportedAgents: ['claude-code'],
  filesRead: 3, bytesRead: 100, issues: 0, issueCounts: {}, issueExamples: [], issueExamplesOmitted: 0,
});
describe('grouped asset presentation', () => {
  it('prioritizes sample and dependency provenance even for matched configurations', () => {
    expect(assetDisplayGroup(asset('configuration', 'example', 'sample'))).toBe('example');
    expect(assetDisplayGroup(asset('configuration', 'dependency-package', 'package'))).toBe('dependency');
    expect(assetDisplayGroup(asset('instruction', 'configuration', 'CLAUDE.md'))).toBe('project');
    expect(assetDisplayGroup(asset('configuration', 'configuration', 'settings'))).toBe('candidate');
    expect(assetDisplayGroup(asset('archive', 'archive', 'download.zip'))).toBe('archive');
  });
  it('explains zero candidates when results contain only samples, dependencies and project instructions', () => {
    const input = summary([asset('skill', 'example', 'sample'), asset('configuration', 'dependency-package', 'dep'), asset('instruction', 'configuration', 'CLAUDE.md')]);
    const before = JSON.stringify(input);
    const output = formatIdentificationSummary(input).join('\n');
    expect(output).toContain('应用／配置候选 0 项');
    expect(output).toContain('资产数量不等于已安装 Agent 数量');
    expect(output).toContain('【测试／样例】1 项');
    expect(output).toContain('【依赖包资产】1 项');
    expect(output).toContain('【项目与关联资产】1 项');
    expect(output).toContain('依据：');
    expect(JSON.stringify(input)).toBe(before);
  });
  it('limits each group independently so many samples do not hide candidates or other groups', () => {
    const assets = Array.from({ length: 35 }, (_, i) => asset('skill', 'example', 'sample-' + i));
    assets.push(asset('configuration', 'configuration', 'real-config'), asset('archive', 'archive', 'download.zip'));
    const output = formatIdentificationSummary(summary(assets)).join('\n');
    expect(output).toContain('real-config');
    expect(output).toContain('download.zip');
    expect(output).toContain('本组另有 25 项');
    expect(output.match(/位置：sample-/g)).toHaveLength(10);
  });
  it('explains traversal-only gaps and shows bounded identification failure examples', () => {
    const input = summary([]);
    input.status = 'partial';
    expect(formatIdentificationSummary(input).join('\n')).toContain('具体范围见上方遍历统计');
    input.issues = 1;
    input.issueCounts = { 'too-large': 1 };
    input.issueExamples = [{ relativePath: '.codex/config.toml', reason: 'too-large' }];
    const output = formatIdentificationSummary(input).join('\n');
    expect(output).toContain('超出单文件读取预算：1');
    expect(output).toContain('.codex/config.toml');
  });
});
