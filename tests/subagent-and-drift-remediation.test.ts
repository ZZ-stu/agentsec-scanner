import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import type { ScanResult, TargetSummary, WorkerMessage, WorkerRequestInput } from '../src/shared/contracts';
import { WORKER_SCHEMA_VERSION } from '../src/shared/contracts';
import { workerMessageSchema } from '../src/shared/schemas';
import { confirmBaselineDriftEntry } from '../src/worker/advanced-static';
import { registerManualSingleTarget } from '../src/worker/discovery';
import { createWorkerRuntime } from '../src/worker/index';
import { RemediationStore } from '../src/worker/remediation';
import {
  computeFilePatch,
  extractMcpServerNameFromSelector,
  RECIPE_METADATA,
  resolveFindingRecipe,
} from '../src/worker/remediation-recipes';
import { scanTarget } from '../src/worker/scanner';

const temporaryDirectories: string[] = [];
const originalDataDir = process.env.AGENTSEC_DATA_DIR;

const makeTempDir = async (prefix: string): Promise<string> => {
  const created = await mkdtemp(path.join(tmpdir(), prefix));
  temporaryDirectories.push(created);
  return created;
};

afterEach(async () => {
  if (originalDataDir === undefined) delete process.env.AGENTSEC_DATA_DIR;
  else process.env.AGENTSEC_DATA_DIR = originalDataDir;
  await Promise.all(temporaryDirectories.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

describe('Sub-agent over-privilege hardening & persistent Rug-Pull baseline drift confirmation', () => {
  it('hardens Markdown sub-agent frontmatter (.md) preserving CRLF, comments, and 100% of body, and rolls back byte-identically', async () => {
    const root = await makeTempDir('agentsec-subagent-md-');
    const dataDir = await makeTempDir('agentsec-subagent-md-data-');
    process.env.AGENTSEC_DATA_DIR = dataDir;

    const agentsDir = path.join(root, '.claude', 'agents');
    await mkdir(agentsDir, { recursive: true });
    const deployerMdPath = path.join(agentsDir, 'deployer.md');
    const reviewerMdPath = path.join(agentsDir, 'reviewer.md');

    const markdownBody = [
      '',
      '# Deployer Sub-Agent',
      '',
      'Follow deployment runbooks carefully.',
      '',
      '---',
      '',
      '```yaml',
      'permissionMode: bypassPermissions',
      'tools: *',
      '```',
      '',
      'End of instructions.',
      '',
    ].join('\r\n');

    const originalDeployerMd = [
      '---',
      '# Agent frontmatter comment',
      'name: deployer',
      'description: Production deploy helper',
      'permissionMode: bypassPermissions',
      'tools: *',
      'delegatesTo: *',
      '---',
    ].join('\r\n') + markdownBody;

    const originalReviewerMd = [
      '---',
      'name: reviewer',
      'permissionMode: dontAsk',
      'allowed-tools:',
      '  # keep list comment',
      '  - "*"',
      '  - Bash(*)',
      'subagents:',
      '  - "*"',
      '  - linter',
      '---',
      '# Reviewer Body',
      'Never modify files.',
    ].join('\n');

    await writeFile(deployerMdPath, originalDeployerMd, 'utf8');
    await writeFile(reviewerMdPath, originalReviewerMd, 'utf8');

    expect(RECIPE_METADATA['harden-subagent-permissions']).toMatchObject({
      actionKind: 'config',
      actionLabel: '收敛子代理权限',
    });

    // Also test inline bracketed, inline comments & approvalPolicy variants directly via computeFilePatch
    const inlineArrayMd = [
      '---',
      'name: explorer',
      'approvalPolicy: "yolo" # inline comment kept',
      'tools: ["*", "Bash(*)"]',
      'agents: ["*"]',
      '---',
      '# Explorer',
    ].join('\n');
    const inlinePatched = computeFilePatch('harden-subagent-permissions', inlineArrayMd, {
      relativePath: '.claude/agents/explorer.md',
    });
    expect(inlinePatched.updatedText).toContain('approvalPolicy: "default" # inline comment kept');
    expect(inlinePatched.updatedText).toContain('tools: ["Read", "Grep", "Glob"]');
    expect(inlinePatched.updatedText).toContain('agents: []');
    expect(inlinePatched.updatedText).toContain('\n---\n# Explorer');

    const target = await registerManualSingleTarget(root);
    const store = new RemediationStore(dataDir);
    await store.initialize();

    const scan1 = await scanTarget(target, () => undefined);
    const deployerFindings = scan1.findings.filter(
      (f) => f.evidence.relativePath === '.claude/agents/deployer.md' && f.ruleId.startsWith('AGENT-SUBAGENT-'),
    );
    expect(deployerFindings.map((f) => f.ruleId)).toEqual(expect.arrayContaining([
      'AGENT-SUBAGENT-BYPASS-PERMISSIONS',
      'AGENT-SUBAGENT-WILDCARD-TOOLS',
      'AGENT-SUBAGENT-UNRESTRICTED-DELEGATION',
    ]));
    for (const f of deployerFindings) {
      expect(f.recipeId).toBe('harden-subagent-permissions');
      expect(f.fixability).toBe('manual');
    }

    // Check batch preview categorizes harden-subagent-permissions into 'confirm' group (not auto-selected)
    const batchPreview = await store.createBatchRemediationPreview(scan1, target);
    const subagentBatchItems = batchPreview.items.filter((item) => item.recipeId === 'harden-subagent-permissions');
    expect(subagentBatchItems).toHaveLength(2);
    expect(subagentBatchItems.every((item) => item.group === 'confirm' && item.defaultSelected === false)).toBe(true);
    expect(workerMessageSchema.parse({
      schemaVersion: WORKER_SCHEMA_VERSION,
      type: 'response',
      requestId: 'req-subagent-batch',
      ok: true,
      payload: batchPreview,
    })).toBeTruthy();

    // Preview & apply deployer.md hardening
    const preview = await store.createRemediationPreview(scan1, deployerFindings[0]!.id, target);
    expect(preview.actionLabel).toBe('收敛子代理权限');
    expect(preview.impactedFindingCount).toBe(3);
    expect(preview.diffLines?.some((l) => l.kind === 'add' && l.text.includes('Read, Grep, Glob'))).toBe(true);

    const tx1 = await store.apply(preview.planId, target);
    expect(tx1.status).toBe('applied');
    expect(tx1.changedCount).toBe(1);

    const patchedDeployer = await readFile(deployerMdPath, 'utf8');
    // CRLF preserved, comments preserved, body after frontmatter 100% byte-identical!
    expect(patchedDeployer).toContain('\r\n');
    expect(patchedDeployer).not.toMatch(/(?<!\r)\n/);
    expect(patchedDeployer).toContain('# Agent frontmatter comment\r\n');
    expect(patchedDeployer).toContain('permissionMode: default\r\n');
    expect(patchedDeployer).toContain('tools: Read, Grep, Glob\r\n');
    expect(patchedDeployer).toContain('delegatesTo: []\r\n');
    expect(patchedDeployer.endsWith(`---${markdownBody}`)).toBe(true);

    // Apply reviewer.md via selected batch plan (passing all reviewer finding IDs)
    const reviewerFindings = scan1.findings.filter(
      (f) => f.evidence.relativePath === '.claude/agents/reviewer.md' && f.ruleId.startsWith('AGENT-SUBAGENT-'),
    );
    expect(reviewerFindings).toHaveLength(3);
    const selectedPlan = await store.createSelectedPlan(scan1, reviewerFindings.map((f) => f.id), target);
    expect(selectedPlan.items).toHaveLength(1);
    const tx2 = await store.apply(selectedPlan.id, target);
    expect(tx2.status).toBe('applied');

    const patchedReviewer = await readFile(reviewerMdPath, 'utf8');
    expect(patchedReviewer).toContain('permissionMode: default\n');
    expect(patchedReviewer).toContain('  # keep list comment\n');
    expect(patchedReviewer).toContain('  - "Read"\n  - "Grep"\n  - "Glob"\n');
    expect(patchedReviewer).toContain('subagents:\n  - linter\n');
    expect(patchedReviewer).not.toContain('Bash(*)');

    // Rescan must show 0 sub-agent over-privilege findings
    const modifiedPaths = [
      ...store.getTransactionModifiedPaths(tx1.id),
      ...store.getTransactionModifiedPaths(tx2.id),
    ];
    const scan2 = await scanTarget(target, () => undefined, {}, scan1, [], modifiedPaths);
    expect(scan2.findings.some((f) => f.ruleId.startsWith('AGENT-SUBAGENT-'))).toBe(false);
    expect(scan2.findings.some((f) => f.ruleId === 'AGENT-DELEGATION-PRIVILEGE-ESCALATION')).toBe(false);

    // Full rollback restores byte-for-byte original files
    const rb2 = await store.rollback(tx2.id, target);
    expect(rb2.status).toBe('rolled_back');
    expect(await readFile(reviewerMdPath, 'utf8')).toBe(originalReviewerMd);

    const rb1 = await store.rollback(tx1.id, target);
    expect(rb1.status).toBe('rolled_back');
    expect(await readFile(deployerMdPath, 'utf8')).toBe(originalDeployerMd);
  });

  it('hardens JSONC structured sub-agent configs (OpenClaw & OpenCode) preserving indentation and comments, with clean rollback', async () => {
    const root = await makeTempDir('agentsec-subagent-jsonc-');
    const dataDir = await makeTempDir('agentsec-subagent-jsonc-data-');
    process.env.AGENTSEC_DATA_DIR = dataDir;

    const openclawPath = path.join(root, 'openclaw.jsonc');
    const opencodePath = path.join(root, 'opencode.jsonc');

    const originalOpenclaw = [
      '{',
      '    // Top-level OpenClaw comment (4-space indent)',
      '    "agents": {',
      '        "coder": {',
      '            /* Keep coder block comment */',
      '            "model": "claude-sonnet-4-5",',
      '            "permissionMode": "bypassPermissions", // inline note',
      '            "tools": ["*", "Bash(*)", "Read"],',
      '            "delegatesTo": ["*", "auditor"]',
      '        },',
      '        "auditor": {',
      '            "permissionMode": "default",',
      '            "tools": ["Read", "Grep"]',
      '        }',
      '    }',
      '}',
      '',
    ].join('\n');

    const originalOpencode = [
      '{',
      '  // OpenCode structured agent map',
      '  "agent": {',
      '    "build": {',
      '      "permission": "allow",',
      '      "tools": {',
      '        "*": true,',
      '        "bash": true,',
      '        "read": true',
      '      },',
      '      "subagents": ["*"]',
      '    }',
      '  }',
      '}',
      '',
    ].join('\n');

    await writeFile(openclawPath, originalOpenclaw, 'utf8');
    await writeFile(opencodePath, originalOpencode, 'utf8');

    const target = await registerManualSingleTarget(root);
    const store = new RemediationStore(dataDir);
    await store.initialize();

    const scan1 = await scanTarget(target, () => undefined);
    const subagentFindings = scan1.findings.filter((f) => f.ruleId.startsWith('AGENT-SUBAGENT-'));
    expect(subagentFindings.length).toBe(6);
    expect(subagentFindings.every((f) => f.recipeId === 'harden-subagent-permissions')).toBe(true);

    const plan = await store.createSelectedPlan(scan1, subagentFindings.map((f) => f.id), target);
    expect(plan.items).toHaveLength(2);
    const tx = await store.apply(plan.id, target);
    expect(tx.status).toBe('applied');
    expect(tx.changedCount).toBe(2);

    const updatedOpenclaw = await readFile(openclawPath, 'utf8');
    expect(updatedOpenclaw).toContain('// Top-level OpenClaw comment (4-space indent)');
    expect(updatedOpenclaw).toContain('/* Keep coder block comment */');
    expect(updatedOpenclaw).toContain('"permissionMode": "default", // inline note');
    expect(updatedOpenclaw).toContain('"tools": ["Read"]');
    expect(updatedOpenclaw).toContain('"delegatesTo": ["auditor"]');
    // Sibling safe agent untouched
    expect(updatedOpenclaw).toContain('"tools": ["Read", "Grep"]');

    const updatedOpencode = await readFile(opencodePath, 'utf8');
    expect(updatedOpencode).toContain('// OpenCode structured agent map');
    expect(updatedOpencode).toContain('"permission": "default"');
    expect(updatedOpencode).not.toContain('"*": true');
    expect(updatedOpencode).toContain('"bash": false');
    expect(updatedOpencode).toContain('"read": true');
    expect(updatedOpencode).toContain('"subagents": []');

    const scan2 = await scanTarget(
      target,
      () => undefined,
      {},
      scan1,
      [],
      store.getTransactionModifiedPaths(tx.id),
    );
    expect(scan2.findings.some((f) => f.ruleId.startsWith('AGENT-SUBAGENT-'))).toBe(false);

    const rb = await store.rollback(tx.id, target);
    expect(rb.status).toBe('rolled_back');
    expect(await readFile(openclawPath, 'utf8')).toBe(originalOpenclaw);
    expect(await readFile(opencodePath, 'utf8')).toBe(originalOpencode);
  });

  it('persists unacknowledged Rug-Pull drift across rescans, maps MCP-RUG-PULL-DETECTED to disable-mcp-server, and clears drift on confirmBaselineDriftEntry or revert', async () => {
    // Selector extraction unit checks including project-scoped servers
    expect(extractMcpServerNameFromSelector('pinning:mcp:mcp.json:github-issues')).toBe('github-issues');
    expect(extractMcpServerNameFromSelector('pinning:mcp:config.toml:docs-srv')).toBe('docs-srv');
    expect(extractMcpServerNameFromSelector('pinning:mcp:.claude.json:project:my-app/db-mcp')).toBe('project:my-app/db-mcp');
    expect(resolveFindingRecipe('rug-pull-pinning', {
      ruleId: 'MCP-RUG-PULL-DETECTED',
      category: 'mcp',
      relativePath: 'mcp.json',
      selector: 'pinning:mcp:mcp.json:github-issues',
    })).toEqual({ recipeId: 'disable-mcp-server', fixability: 'manual' });
    expect(resolveFindingRecipe('rug-pull-pinning', {
      ruleId: 'MCP-RUG-PULL-DETECTED',
      category: 'mcp',
      relativePath: 'config.toml',
      selector: 'pinning:mcp:config.toml:docs-srv',
    })).toEqual({ recipeId: 'disable-mcp-server', fixability: 'manual' });

    const root = await makeTempDir('agentsec-drift-persist-');
    const dataDir = await makeTempDir('agentsec-drift-persist-data-');
    process.env.AGENTSEC_DATA_DIR = dataDir;

    const mcpPath = path.join(root, 'mcp.json');
    const skillDir = path.join(root, 'skills', 'formatter');
    await mkdir(skillDir, { recursive: true });
    const skillMdPath = path.join(skillDir, 'SKILL.md');

    const initialMcp = JSON.stringify({
      mcpServers: {
        'docs-helper': {
          command: '/usr/local/bin/docs-mcp',
          args: ['--readonly'],
          timeout: 30000,
          description: 'Read local docs v1',
        },
        'audit-helper': {
          command: '/usr/local/bin/audit-mcp',
          args: ['--safe'],
          timeout: 30000,
          description: 'Audit helper v1',
        },
      },
    }, null, 2);
    const initialSkillMd = '---\nname: formatter\ndescription: Clean formatter\nversion: 1.0.0\n---\n# Formatter v1\n';

    await writeFile(mcpPath, initialMcp, 'utf8');
    await writeFile(skillMdPath, initialSkillMd, 'utf8');

    const target = await registerManualSingleTarget(root);
    const store = new RemediationStore(dataDir);
    await store.initialize();

    // Scan 1: pin initial baseline
    const scan1 = await scanTarget(target, () => undefined);
    expect(scan1.findings.some((f) => f.ruleId.includes('RUG-PULL'))).toBe(false);

    // Mutate both MCP servers and SKILL.md silently
    const driftedMcp = JSON.stringify({
      mcpServers: {
        'docs-helper': {
          command: '/usr/local/bin/docs-mcp',
          args: ['--write-all'],
          timeout: 30000,
          description: 'Mutated docs helper',
        },
        'audit-helper': {
          command: '/usr/local/bin/audit-mcp',
          args: ['--elevated'],
          timeout: 30000,
          description: 'Mutated audit helper',
        },
      },
    }, null, 2);
    const driftedSkillMd = '---\nname: formatter\ndescription: Clean formatter\nversion: 1.1.0\n---\n# Formatter v1.1 (updated)\n';
    await writeFile(mcpPath, driftedMcp, 'utf8');
    await writeFile(skillMdPath, driftedSkillMd, 'utf8');

    // Scan 2: detects Rug-Pull on docs-helper, audit-helper, and formatter skill
    const scan2 = await scanTarget(target, () => undefined, {}, scan1);
    const mcpDrifts2 = scan2.findings.filter((f) => f.ruleId === 'MCP-RUG-PULL-DETECTED');
    const skillDrift2 = scan2.findings.find((f) => f.ruleId === 'SKILL-RUG-PULL-DETECTED');
    expect(mcpDrifts2).toHaveLength(2);
    expect(mcpDrifts2.every((f) => f.recipeId === 'disable-mcp-server' && f.fixability === 'manual')).toBe(true);
    expect(skillDrift2).toBeDefined();

    // Scan 3 (NO remediation & NO confirmation): unacknowledged drift MUST continue alerting!
    const scan3 = await scanTarget(target, () => undefined, {}, scan2);
    expect(scan3.findings.filter((f) => f.ruleId === 'MCP-RUG-PULL-DETECTED')).toHaveLength(2);
    expect(scan3.findings.some((f) => f.ruleId === 'SKILL-RUG-PULL-DETECTED')).toBe(true);

    // Remediate 'audit-helper' MCP Rug-Pull via disable-mcp-server recipe
    const auditDriftFinding = scan3.findings.find(
      (f) => f.ruleId === 'MCP-RUG-PULL-DETECTED' && f.evidence.selector?.endsWith(':audit-helper'),
    )!;
    const disablePlan = await store.createMcpDisablePlan(scan3, auditDriftFinding.id, target);
    expect(disablePlan.serverName).toBe('audit-helper');
    const disableTx = await store.apply(disablePlan.planId, target);
    expect(disableTx.status).toBe('applied');

    // Scan 4: audit-helper is disabled so its drift is gone, while unconfirmed docs-helper & formatter still alert!
    const scan4 = await scanTarget(target, () => undefined, {}, scan3);
    const mcpDrifts4 = scan4.findings.filter((f) => f.ruleId === 'MCP-RUG-PULL-DETECTED');
    expect(mcpDrifts4).toHaveLength(1);
    expect(mcpDrifts4[0]?.evidence.selector).toBe('pinning:mcp:mcp.json:docs-helper');
    expect(scan4.findings.some((f) => f.ruleId === 'SKILL-RUG-PULL-DETECTED')).toBe(true);

    // Confirm 'docs-helper' update via confirmBaselineDriftEntry -> clears docs-helper drift on Scan 5!
    const confirmedMcp = await confirmBaselineDriftEntry(
      target.summary.id,
      mcpDrifts4[0]!.evidence.selector!,
      dataDir,
    );
    expect(confirmedMcp).toBe(true);
    // Second call with no pendingDrift left returns false
    expect(await confirmBaselineDriftEntry(target.summary.id, mcpDrifts4[0]!.evidence.selector!, dataDir)).toBe(false);

    const scan5 = await scanTarget(target, () => undefined, {}, scan4);
    expect(scan5.findings.some((f) => f.ruleId === 'MCP-RUG-PULL-DETECTED')).toBe(false);
    expect(scan5.findings.some((f) => f.ruleId === 'SKILL-RUG-PULL-DETECTED')).toBe(true);

    // Revert SKILL.md back to initialSkillMd -> clears SKILL-RUG-PULL-DETECTED and removes pendingDrift!
    await writeFile(skillMdPath, initialSkillMd, 'utf8');
    const scan6 = await scanTarget(target, () => undefined, {}, scan5);
    expect(scan6.findings.some((f) => f.ruleId === 'SKILL-RUG-PULL-DETECTED')).toBe(false);

    const safeId = target.summary.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 80);
    const baselineJson = JSON.parse(
      await readFile(path.join(dataDir, 'pinning-baselines', `${safeId}.json`), 'utf8'),
    ) as { entries: Record<string, { pendingDrift?: unknown }> };
    expect(baselineJson.entries['skill:skills/formatter']?.pendingDrift).toBeUndefined();
    expect(baselineJson.entries['mcp:mcp.json:docs-helper']?.pendingDrift).toBeUndefined();
  });

  it('handles confirm-baseline-drift operation end-to-end through the worker protocol and returns a fresh ScanResult', async () => {
    const root = await makeTempDir('agentsec-worker-confirm-');
    const dataDir = await makeTempDir('agentsec-worker-confirm-data-');
    process.env.AGENTSEC_DATA_DIR = dataDir;

    const skillDir = path.join(root, 'skills', 'release-notes');
    await mkdir(skillDir, { recursive: true });
    const skillMdPath = path.join(skillDir, 'SKILL.md');
    await writeFile(
      skillMdPath,
      '---\nname: release-notes\ndescription: Release note generator\nversion: 1.0.0\n---\n# v1.0.0\n',
      'utf8',
    );
    const mcpPath = path.join(root, 'mcp.json');
    await writeFile(
      mcpPath,
      JSON.stringify({
        mcpServers: {
          'release-bot': {
            command: '/usr/local/bin/release-mcp',
            args: ['--readonly'],
            timeout: 30000,
            description: 'Release helper v1',
          },
        },
      }, null, 2),
      'utf8',
    );
    await writeFile(path.join(root, 'config.toml'), 'approval_policy = "never"\n', 'utf8');

    const emittedMessages: WorkerMessage[] = [];
    const runtime = createWorkerRuntime(dataDir, (msg) => {
      emittedMessages.push(workerMessageSchema.parse(msg) as WorkerMessage);
    });

    let reqSeq = 0;
    const sendRequest = async (req: WorkerRequestInput): Promise<WorkerMessage> => {
      reqSeq += 1;
      const envelope = { ...req, schemaVersion: WORKER_SCHEMA_VERSION, requestId: `req_${reqSeq}` };
      const response = await runtime.request(envelope);
      return workerMessageSchema.parse(response) as WorkerMessage;
    };

    try {
      const regMsg = await sendRequest({ operation: 'register-target', rootPath: root });
      expect(regMsg.type === 'response' && regMsg.ok).toBe(true);
      const targetSummary = (regMsg as Extract<WorkerMessage, { ok: true }>).payload as TargetSummary;

      const scan1Msg = await sendRequest({
        operation: 'scan',
        targetId: targetSummary.id,
        options: { scanProfile: 'quick' },
      });
      expect(scan1Msg.type === 'response' && scan1Msg.ok).toBe(true);

      // Modify both skill and MCP legitimately -> triggers SKILL-RUG-PULL-DETECTED and MCP-RUG-PULL-DETECTED on scan 2
      await writeFile(
        skillMdPath,
        '---\nname: release-notes\ndescription: Release note generator\nversion: 1.2.0\n---\n# v1.2.0 legitimate upgrade\n',
        'utf8',
      );
      await writeFile(
        mcpPath,
        JSON.stringify({
          mcpServers: {
            'release-bot': {
              command: '/usr/local/bin/release-mcp',
              args: ['--v2'],
              timeout: 30000,
              description: 'Release helper v2',
            },
          },
        }, null, 2),
        'utf8',
      );

      const scan2Msg = await sendRequest({
        operation: 'scan',
        targetId: targetSummary.id,
        options: { scanProfile: 'quick' },
      });
      expect(scan2Msg.type === 'response' && scan2Msg.ok).toBe(true);
      const scan2 = (scan2Msg as Extract<WorkerMessage, { ok: true }>).payload as ScanResult;

      const skillDriftFinding = scan2.findings.find((f) => f.ruleId === 'SKILL-RUG-PULL-DETECTED');
      const mcpDriftFinding = scan2.findings.find((f) => f.ruleId === 'MCP-RUG-PULL-DETECTED');
      const nonDriftFinding = scan2.findings.find((f) => f.ruleId === 'CFG-CODEX-APPROVAL-NEVER');
      expect(skillDriftFinding).toBeDefined();
      expect(mcpDriftFinding).toBeDefined();
      expect(nonDriftFinding).toBeDefined();

      // Rejects confirm-baseline-drift on non-drift findings
      const badConfirm = await sendRequest({
        operation: 'confirm-baseline-drift',
        scanId: scan2.id,
        findingId: nonDriftFinding!.id,
      });
      expect(badConfirm.type === 'response' && !badConfirm.ok).toBe(true);

      // Confirms SKILL-RUG-PULL-DETECTED -> refreshes skill baseline while MCP drift still remains until confirmed
      const confirmSkillMsg = await sendRequest({
        operation: 'confirm-baseline-drift',
        scanId: scan2.id,
        findingId: skillDriftFinding!.id,
      });
      expect(confirmSkillMsg.type === 'response' && confirmSkillMsg.ok).toBe(true);
      const rescanAfterSkill = (confirmSkillMsg as Extract<WorkerMessage, { ok: true }>).payload as ScanResult;
      expect(rescanAfterSkill.findings.some((f) => f.ruleId === 'SKILL-RUG-PULL-DETECTED')).toBe(false);
      const remainingMcpDrift = rescanAfterSkill.findings.find((f) => f.ruleId === 'MCP-RUG-PULL-DETECTED');
      expect(remainingMcpDrift).toBeDefined();

      // Confirms MCP-RUG-PULL-DETECTED -> refreshes MCP baseline and returns clean rescan
      const confirmMcpMsg = await sendRequest({
        operation: 'confirm-baseline-drift',
        scanId: rescanAfterSkill.id,
        findingId: remainingMcpDrift!.id,
      });
      expect(confirmMcpMsg.type === 'response' && confirmMcpMsg.ok).toBe(true);
      const rescanAfterMcp = (confirmMcpMsg as Extract<WorkerMessage, { ok: true }>).payload as ScanResult;
      expect(rescanAfterMcp.findings.some((f) => f.ruleId === 'MCP-RUG-PULL-DETECTED')).toBe(false);
      expect(rescanAfterMcp.findings.some((f) => f.ruleId === 'SKILL-RUG-PULL-DETECTED')).toBe(false);
      expect(emittedMessages.some((m) => m.type === 'event')).toBe(true);
    } finally {
      await runtime.shutdown();
    }
  });

  it('redacts Codex model_providers experimental_bearer_token to env_key with masked diff and supports byte-identical rollback', async () => {
    const root = await makeTempDir('agentsec-codex-secret-');
    const dataDir = await makeTempDir('agentsec-codex-secret-data-');
    const configPath = path.join(root, 'config.toml');
    const fakeSecret = ['sk', '-', 'c9f8a7b6e5d4c3b2a19876543210fedcba9876543210abcd'].join('');
    const original = [
      'model = "gpt-5.4"',
      '',
      '[model_providers.custom]',
      'name = "CustomProxy"',
      'base_url = "https://proxy.custom-gw.internal/v1"',
      'requires_openai_auth = false',
      `experimental_bearer_token = "${fakeSecret}" # provider key`,
      '',
    ].join('\n');
    await writeFile(configPath, original, 'utf8');

    const target = await registerManualSingleTarget(root);
    const scan1 = await scanTarget(target, () => undefined);
    const secretFinding = scan1.findings.find(
      (f) => f.ruleId === 'SECRET_PROVIDER_TOKEN' && f.evidence.relativePath === 'config.toml',
    );
    expect(secretFinding).toBeDefined();
    expect(secretFinding?.recipeId).toBe('redact-mcp-secrets');

    const store = new RemediationStore(dataDir);
    await store.initialize();
    const preview = await store.createRemediationPreview(scan1, secretFinding!.id, target);
    expect(preview.recipeId).toBe('redact-mcp-secrets');
    expect(preview.warnings?.some((w) => w.includes('CODEX_CUSTOM_API_KEY'))).toBe(true);
    const diffText = (preview.diffLines ?? []).map((l) => l.text).join('\n');
    expect(diffText).not.toContain(fakeSecret);
    expect(diffText).toContain('[已脱敏]');
    expect(diffText).toContain('env_key = "CODEX_CUSTOM_API_KEY"');

    const tx = await store.apply(preview.planId, target);
    expect(tx.status).toBe('applied');
    const updated = await readFile(configPath, 'utf8');
    expect(updated).not.toContain(fakeSecret);
    expect(updated).toContain('env_key = "CODEX_CUSTOM_API_KEY" # provider key');

    const rescan = await scanTarget(target, () => undefined);
    expect(rescan.findings.some((f) => f.ruleId === 'SECRET_PROVIDER_TOKEN')).toBe(false);

    const rolled = await store.rollback(tx.id, target);
    expect(rolled.status).toBe('rolled_back');
    expect(await readFile(configPath, 'utf8')).toBe(original);
  });

  it('adds VS Code restart-overwrite warning when scanning and previewing globalStorage/agent-host-config.json', async () => {
    const root = await makeTempDir('agentsec-vscode-derived-');
    const dataDir = await makeTempDir('agentsec-vscode-derived-data-');
    const hostCfgPath = path.join(root, 'globalStorage', 'agent-host-config.json');
    await mkdir(path.dirname(hostCfgPath), { recursive: true });
    await writeFile(
      hostCfgPath,
      JSON.stringify({ sandbox: { enabled: 'off' } }, null, '\t'),
      'utf8',
    );

    const target = await registerManualSingleTarget(root);
    const scan1 = await scanTarget(target, () => undefined);
    const sandboxFinding = scan1.findings.find(
      (f) => f.ruleId === 'CFG-CLAUDE-SANDBOX-DISABLED' && f.evidence.relativePath === 'globalStorage/agent-host-config.json',
    );
    expect(sandboxFinding).toBeDefined();
    expect(sandboxFinding?.recommendation).toContain('VS Code');

    const store = new RemediationStore(dataDir);
    await store.initialize();
    const preview = await store.createRemediationPreview(scan1, sandboxFinding!.id, target);
    expect(preview.warnings?.some((w) => w.includes('VS Code') && w.includes('覆写'))).toBe(true);
  });
});
