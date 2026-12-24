import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import type { ScanResult } from '../src/shared/contracts';
import {
  classifyTargetGroup,
  hasExplicitGroupMapping,
  targetKindLabel,
} from '../src/renderer/utils/agent-taxonomy';
import { computeSecurityScore } from '../src/renderer/utils/score';
import { agentAdapterIds, registerTarget } from '../src/worker/discovery';
import { isSensitivePermissionPath, scanTarget } from '../src/worker/scanner';

const temporaryDirectories: string[] = [];

afterEach(async () => {
  await Promise.all(
    temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })),
  );
});

describe('agent taxonomy, classification, and naming audit', () => {
  it('assigns an explicit taxonomy group to every registered adapter id', () => {
    const unmapped = agentAdapterIds().filter((id) => !hasExplicitGroupMapping(id));
    expect(unmapped).toEqual([]);
  });

  it('recognizes .workbuddy-ai and .hermes while avoiding false matches on unrelated project folders', async () => {
    const parent = await mkdtemp(path.join(tmpdir(), 'agentsec-taxonomy-'));
    temporaryDirectories.push(parent);

    const workbuddyAi = path.join(parent, '.workbuddy-ai');
    await mkdir(workbuddyAi, { recursive: true });
    await writeFile(path.join(workbuddyAi, 'last-launch.json'), JSON.stringify({ version: '6.1.0' }), 'utf8');

    const hermesHome = path.join(parent, '.hermes');
    await mkdir(hermesHome, { recursive: true });
    await writeFile(path.join(hermesHome, 'SOUL.md'), '# Hermes\n', 'utf8');

    const unrelatedRepo = path.join(parent, 'workspace', 'hermes');
    await mkdir(unrelatedRepo, { recursive: true });
    await writeFile(path.join(unrelatedRepo, 'README.md'), '# JS Engine\n', 'utf8');

    const wbTarget = await registerTarget(workbuddyAi);
    expect(wbTarget.summary).toMatchObject({
      adapterId: 'workbuddy',
      name: 'WorkBuddy',
      kind: '桌面智能体',
      detectedVersion: '6.1.0',
    });
    expect(classifyTargetGroup(wbTarget.summary)).toBe('desktop');
    expect(targetKindLabel(wbTarget.summary)).toBe('桌面智能体');

    const hermesTarget = await registerTarget(hermesHome);
    expect(hermesTarget.summary).toMatchObject({
      adapterId: 'hermes',
      name: 'Hermes Agent',
      kind: '自主智能体',
    });
    expect(classifyTargetGroup(hermesTarget.summary)).toBe('desktop');
    expect(targetKindLabel(hermesTarget.summary)).toBe('自主智能体');

    const plainRepoTarget = await registerTarget(unrelatedRepo);
    expect(plainRepoTarget.summary.adapterId).toBe('generic');
    expect(classifyTargetGroup(plainRepoTarget.summary)).toBe('other');
    expect(targetKindLabel(plainRepoTarget.summary)).toBe('自定义智能体');
  });

  it('keeps Skill & MCP strictly scoped and prevents unknown agents from falling into ecosystem', () => {
    expect(classifyTargetGroup({ adapterId: 'vscode-agent-host', kind: 'IDE 智能体宿主' })).toBe('coding');
    expect(classifyTargetGroup({ adapterId: 'zed-agent', kind: 'IDE 智能体宿主' })).toBe('coding');
    expect(classifyTargetGroup({ adapterId: 'codex', kind: '编程智能体' })).toBe('coding');
    expect(classifyTargetGroup({ adapterId: 'gemini-cli', kind: '命令行智能体' })).toBe('coding');
    expect(classifyTargetGroup({ adapterId: 'openclaw', kind: 'OpenClaw Agent' })).toBe('desktop');
    expect(classifyTargetGroup({ adapterId: 'cherry-studio', kind: '桌面智能体与 MCP 客户端' })).toBe('desktop');
    expect(classifyTargetGroup({ adapterId: 'ollama', kind: '本地模型与 Skill 运行时' })).toBe('desktop');
    expect(classifyTargetGroup({ adapterId: 'agent-skills-hub', kind: '共享 Skill 仓库' })).toBe('ecosystem');
    expect(classifyTargetGroup({ adapterId: 'skills-manager', kind: 'Skill 与生态管理器' })).toBe('ecosystem');
    expect(classifyTargetGroup({ adapterId: 'cc-switch', kind: '智能体配置与 MCP 管理' })).toBe('ecosystem');
    expect(classifyTargetGroup({ adapterId: 'cloudbase-mcp', kind: 'MCP 工具服务' })).toBe('ecosystem');
    expect(classifyTargetGroup({ adapterId: 'project-workspace', kind: 'Project Workspace' })).toBe('project');
    expect(classifyTargetGroup({ adapterId: 'generic', kind: 'Local Agent' })).toBe('other');
    expect(classifyTargetGroup({ kind: 'Local Agent' })).toBe('other');

    expect(targetKindLabel({ adapterId: 'openclaw', kind: 'OpenClaw Agent' })).toBe('自主智能体');
    expect(targetKindLabel({ adapterId: 'workbuddy', kind: '桌面与编程智能体' })).toBe('桌面智能体');
    expect(targetKindLabel('Local Agent')).toBe('自定义智能体');
  });
});

describe('permission path scoping, empty structured configs, and 0-risk partial score', () => {
  it('excludes plugin/extension bundle JS files from sensitive permission checks while keeping real secrets', () => {
    expect(isSensitivePermissionPath('config.json')).toBe(true);
    expect(isSensitivePermissionPath('config/mcp_config.json')).toBe(true);
    expect(isSensitivePermissionPath('.codex/config.toml')).toBe(true);
    expect(isSensitivePermissionPath('credentials/api-keys.json')).toBe(true);
    expect(isSensitivePermissionPath('.auth/session')).toBe(true);
    expect(isSensitivePermissionPath('config/plugins/obsidian-prism/.env')).toBe(true);
    expect(isSensitivePermissionPath('config/plugins/obsidian-prism/cert.pem')).toBe(true);

    expect(isSensitivePermissionPath('config/plugins/obsidian-prism/index.js')).toBe(false);
    expect(isSensitivePermissionPath('config/plugins/obsidian-prism/package.json')).toBe(false);
    expect(isSensitivePermissionPath('config/plugins/obsidian-prism/config.json')).toBe(false);
    expect(isSensitivePermissionPath('skills/my-skill/config.js')).toBe(false);
    expect(isSensitivePermissionPath('config/README.md')).toBe(false);
  });

  it('treats empty structured MCP/config files as empty objects and avoids Windows ACL exhaustion on plugin JS files', async () => {
    const parent = await mkdtemp(path.join(tmpdir(), 'agentsec-gemini-clean-'));
    temporaryDirectories.push(parent);
    const geminiRoot = path.join(parent, '.gemini');
    const configDir = path.join(geminiRoot, 'config');
    const pluginDir = path.join(configDir, 'plugins', 'demo-plugin', 'lib');
    await mkdir(pluginDir, { recursive: true });

    // 0-byte mcp_config.json (common in fresh Gemini CLI installs) + BOM-only settings.json
    await writeFile(path.join(configDir, 'mcp_config.json'), '', 'utf8');
    await writeFile(path.join(configDir, 'settings.json'), '\uFEFF   \n', 'utf8');

    // 70 harmless plugin JS files under config/plugins/ (previously blew past the 60-file Windows ACL budget)
    for (let i = 0; i < 70; i += 1) {
      await writeFile(path.join(pluginDir, `module-${i}.js`), `export const value = ${i};\n`, 'utf8');
    }

    const target = await registerTarget(geminiRoot);
    const result = await scanTarget(target, () => undefined);

    const parseErrors = result.coverage.skipSummary.find((entry) => entry.reason === 'parse-error');
    expect(parseErrors).toBeUndefined();

    const mcpAnalyzer = result.coverage.analyzers.find((item) => item.id === 'mcp-structured');
    expect(mcpAnalyzer?.status).toBe('completed');

    const permAnalyzer = result.coverage.analyzers.find((item) => item.id === 'filesystem-permissions');
    expect(permAnalyzer?.status).toBe('completed');
    expect(permAnalyzer?.objectsScanned).toBeLessThan(10);

    const nonPermFindings = result.findings.filter((f) => f.ruleId !== 'PERM-001');
    expect(nonPermFindings).toHaveLength(0);

    const incompleteCore = result.coverage.analyzers.filter(
      (item) => item.status === 'degraded' || (item.status !== 'completed' && !['deep-yara-ast', 'supply-chain-osv', 'ollama-semantic-review', 'session-context-audit', 'installed-extension-code'].includes(item.id)),
    );
    expect(incompleteCore).toEqual([]);

    if (process.platform === 'win32') {
      const withDeepComplete: ScanResult = {
        ...result,
        coverage: {
          ...result.coverage,
          status: 'complete',
          analyzers: result.coverage.analyzers.map((item) =>
            item.id === 'deep-yara-ast' ? { ...item, status: 'completed' as const } : item,
          ),
        },
      };
      expect(computeSecurityScore(withDeepComplete)).toBe(100);
    }
  });

  it('keeps 0-risk minor partial coverage in the healthy green score band while keeping real risk penalties dominant', () => {
    const now = new Date().toISOString();
    const baseResult: ScanResult = {
      id: 'scan_partial_zero_risk',
      target: { id: 't1', name: 'WorkBuddy', kind: '桌面智能体', adapterId: 'workbuddy', status: 'ready' },
      startedAt: now,
      completedAt: now,
      durationMs: 120,
      filesScanned: 19,
      findings: [],
      counts: { high: 0, medium: 0, low: 0, total: 0, safelyFixable: 0 },
      coverage: {
        status: 'partial',
        profile: 'quick',
        rulePackVersion: 'agentsec.quick.test',
        filesDiscovered: 20,
        filesScanned: 19,
        filesSkipped: 1,
        skipSummary: [{ reason: 'too-large', count: 1, description: '超过大小限制' }],
        analyzers: [
          {
            id: 'deep-yara-ast',
            label: '深度分析',
            status: 'degraded',
            objectsDiscovered: 1,
            objectsScanned: 0,
            findings: 0,
            reason: '部分大文件超过预算',
          },
        ],
      },
    };

    const minorPartialScore = computeSecurityScore(baseResult);
    expect(minorPartialScore).toBeGreaterThanOrEqual(90);
    expect(minorPartialScore).toBeLessThan(100);

    const severePartialScore = computeSecurityScore({
      ...baseResult,
      coverage: {
        ...baseResult.coverage,
        analyzers: Array.from({ length: 8 }, (_, idx) => ({
          id: `core-${idx}`,
          label: `Core ${idx}`,
          status: 'degraded' as const,
          objectsDiscovered: 1,
          objectsScanned: 0,
          findings: 0,
          reason: 'degraded',
        })),
      },
    });
    expect(severePartialScore).toBe(82);
  });
});
