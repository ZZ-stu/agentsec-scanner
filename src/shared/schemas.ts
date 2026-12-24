import { z } from 'zod';

import { WORKER_SCHEMA_VERSION } from './contracts';

const idSchema = z.string().min(1).max(160);
const timestampSchema = z.string().min(1).max(80);

export const targetIdSchema = idSchema;
export const scanIdSchema = idSchema;
export const findingIdSchema = idSchema;
export const planIdSchema = idSchema;
export const transactionIdSchema = idSchema;
export const trustEntryIdSchema = idSchema;
export const trustScopeSchema = z.enum(['finding', 'file', 'skill']);
export const windowThemePreferenceSchema = z.enum(['light', 'dark', 'system']);
export const scanProfileModeSchema = z.enum(['quick', 'standard', 'deep']);
export const reportExportFormatSchema = z.enum(['html', 'markdown', 'sarif', 'json']);
export const reportExportOptionsSchema = z.object({
  format: reportExportFormatSchema,
  redactPaths: z.boolean(),
});
export const ollamaBaseUrlSchema = z.string().trim().min(1).max(200);
export const findingIdsSchema = z.array(findingIdSchema).min(1).max(2_000);

export const scanOptionsSchema = z.object({
  scanProfile: scanProfileModeSchema.optional(),
  maxFileBytes: z.number().int().min(64 * 1024).max(16 * 1024 * 1024).optional(),
  excludedPaths: z.array(z.string().trim().min(1).max(260)).max(200).optional(),
  disabledRuleIds: z.array(z.string().trim().min(1).max(160)).max(500).optional(),
  enableOsvSupplyChain: z.boolean().optional(),
  enableOllamaReview: z.boolean().optional(),
  ollamaBaseUrl: z.string().trim().max(200).optional(),
  ollamaModel: z.string().trim().max(120).optional(),
  includeSessionContext: z.boolean().optional(),
  probeLiveMcpState: z.boolean().optional(),
  includeInstalledExtensions: z.boolean().optional(),
});

const llmSemanticReviewSchema = z.object({
  verdict: z.enum(['confirmed', 'benign', 'uncertain']),
  model: z.string().min(1).max(120),
  rationale: z.string().min(1).max(1_000),
});

const versionEnvelope = { schemaVersion: z.literal(WORKER_SCHEMA_VERSION) } as const;

const targetSummarySchema = z.object({
  id: idSchema,
  name: z.string().min(1).max(240),
  kind: z.string().min(1).max(120),
  adapterId: z.string().min(1).max(80).optional(),
  detectedVersion: z.string().min(1).max(80).optional(),
  status: z.enum(['ready', 'unavailable']),
  lastScanAt: timestampSchema.optional(),
});

const findingSchema = z.object({
  id: idSchema,
  fingerprint: idSchema.optional(),
  analyzerId: idSchema.optional(),
  ruleId: idSchema,
  severity: z.enum(['high', 'medium', 'low']),
  category: z.enum(['configuration', 'skill', 'mcp', 'memory', 'secret']),
  title: z.string().min(1).max(240),
  explanation: z.string().min(1).max(2_000),
  recommendation: z.string().min(1).max(2_000),
  fixability: z.enum(['safe', 'manual', 'none']),
  recipeId: idSchema.optional(),
  standards: z.array(z.string().min(1).max(120)).max(12).optional(),
  llmReview: llmSemanticReviewSchema.optional(),
  evidence: z.object({
    relativePath: z.string().max(2_048),
    selector: z.string().max(512).optional(),
    summary: z.string().min(1).max(2_000),
  }),
});

const scanDiffItemSchema = z.object({
  fingerprint: idSchema,
  ruleId: idSchema,
  severity: z.enum(['high', 'medium', 'low']),
  category: z.enum(['configuration', 'skill', 'mcp', 'memory', 'secret']),
  title: z.string().min(1).max(240),
  relativePath: z.string().max(2_048),
  selector: z.string().max(512).optional(),
  status: z.enum(['new', 'persisting', 'resolved', 'unverified']),
  reason: z.string().max(500).optional(),
});

const scanDiffSummarySchema = z.object({
  previousScanId: scanIdSchema,
  previousCompletedAt: timestampSchema,
  counts: z.object({
    new: z.number().int().nonnegative(),
    persisting: z.number().int().nonnegative(),
    resolved: z.number().int().nonnegative(),
    unverified: z.number().int().nonnegative(),
  }),
  newFingerprints: z.array(idSchema).max(100_000),
  persistingFingerprints: z.array(idSchema).max(100_000),
  resolved: z.array(scanDiffItemSchema).max(100_000),
  unverified: z.array(scanDiffItemSchema).max(100_000),
});

const riskCountsSchema = z.object({
  high: z.number().int().nonnegative(),
  medium: z.number().int().nonnegative(),
  low: z.number().int().nonnegative(),
  total: z.number().int().nonnegative(),
  safelyFixable: z.number().int().nonnegative(),
});

const analyzerCoverageSchema = z.object({
  id: idSchema,
  label: z.string().min(1).max(160),
  status: z.enum(['completed', 'skipped', 'degraded']),
  objectsDiscovered: z.number().int().nonnegative(),
  objectsScanned: z.number().int().nonnegative(),
  findings: z.number().int().nonnegative(),
  reason: z.string().max(1_000).optional(),
});

const skipSummarySchema = z.object({
  reason: z.enum(['unsupported-type', 'too-large', 'unreadable', 'symlink', 'file-limit', 'parse-error']),
  count: z.number().int().positive(),
  description: z.string().min(1).max(500),
});

const subAgentAssetSchema = z.object({
  name: z.string().min(1).max(240),
  relativePath: z.string().max(2_048),
  hostFormat: z.enum(['claude-agent', 'opencode-agent', 'openclaw-agent', 'generic-agent']),
  model: z.string().max(160).optional(),
  permissionMode: z.string().max(120).optional(),
  tools: z.array(z.string().max(160)).max(200),
  disallowedTools: z.array(z.string().max(160)).max(200),
  delegatesTo: z.array(z.string().max(160)).max(100),
  riskFlags: z.array(z.string().max(160)).max(32),
  effectivePermissionMode: z.string().max(120).optional(),
  effectiveTools: z.array(z.string().max(160)).max(300).optional(),
  effectiveRiskFlags: z.array(z.string().max(160)).max(32).optional(),
  inheritanceChain: z.array(z.string().max(300)).max(50).optional(),
});

const extensionAssetSchema = z.object({
  kind: z.enum(['mcp', 'skill', 'plugin']),
  name: z.string().min(1).max(240),
  relativePath: z.string().max(2_048),
  discoveryOrigin: z.enum(['declared', 'disk']),
  auditStatus: z.enum(['scanned', 'partial', 'metadata-only', 'not-scanned']),
  notScannedReason: z.string().max(500).optional(),
  scannedFileCount: z.number().int().nonnegative().optional(),
  dependencyCount: z.number().int().nonnegative().optional(),
  version: z.string().max(120).optional(),
  source: z.string().max(512).optional(),
  pinned: z.boolean(),
  enabled: z.boolean(),
  declaredPermissions: z.array(z.string().max(160)).max(100),
});

const excludedExtensionAreaSchema = z.object({
  relativePath: z.string().max(2_048),
  category: z.enum(['extensions-dir', 'marketplace-cache']),
  itemCount: z.number().int().nonnegative(),
  reason: z.string().min(1).max(500),
});

const mcpDeclarationLayerSchema = z.object({
  relativePath: z.string().max(2_048),
  scope: z.enum(['project', 'user', 'host']),
  enabled: z.boolean(),
});

const mcpReconciliationItemSchema = z.object({
  serverName: z.string().min(1).max(240),
  status: z.enum(['matched', 'declared-only', 'undeclared-observed', 'disabled-but-observed', 'disabled', 'approval-only']),
  declaredIn: z.string().max(2_048).optional(),
  declarations: z.array(mcpDeclarationLayerSchema).max(32).optional(),
  observedIn: z.string().max(2_048).optional(),
  observedSource: z.enum(['host-snapshot', 'host-cli', 'approval-record']).optional(),
  probeScope: z.enum(['project-workspace', 'user-host', 'host-global']).optional(),
  observedTools: z.array(z.string().max(160)).max(200),
  toolMetadataInspectedCount: z.number().int().nonnegative().optional(),
  observedResourcesCount: z.number().int().nonnegative().optional(),
  observedPromptsCount: z.number().int().nonnegative().optional(),
  note: z.string().min(1).max(500),
});

const hookAssetSchema = z.object({
  event: z.string().min(1).max(160),
  matcher: z.string().max(240).optional(),
  command: z.string().max(1_000),
  relativePath: z.string().max(2_048),
  risky: z.boolean(),
});

const instructionAssetSchema = z.object({
  name: z.string().min(1).max(240),
  relativePath: z.string().max(2_048),
  format: z.enum([
    'claude-md',
    'agents-md',
    'gemini-md',
    'cursor-rules',
    'windsurf-rules',
    'cline-rules',
    'copilot-instructions',
    'other-instruction',
  ]),
  sizeBytes: z.number().int().nonnegative(),
  nonEmpty: z.boolean(),
});

const memoryAssetSchema = z.object({
  name: z.string().min(1).max(240),
  relativePath: z.string().max(2_048),
  kind: z.enum(['markdown-memory', 'sqlite-memory']),
  sizeBytes: z.number().int().nonnegative(),
  inspected: z.boolean(),
});

const assetExposureSummarySchema = z.object({
  tier1ExecutionCount: z.number().int().nonnegative(),
  tier2InstructionExtensionCount: z.number().int().nonnegative(),
  tier3DataSupplyChainCount: z.number().int().nonnegative(),
  recommendations: z.array(z.string().min(1).max(400)).max(20),
});

const assetInventorySchema = z.object({
  agents: z.array(subAgentAssetSchema).max(2_000),
  extensions: z.array(extensionAssetSchema).max(5_000),
  hooks: z.array(hookAssetSchema).max(2_000).optional(),
  instructions: z.array(instructionAssetSchema).max(2_000).optional(),
  memories: z.array(memoryAssetSchema).max(2_000).optional(),
  exposureSummary: assetExposureSummarySchema.optional(),
  excludedExtensionAreas: z.array(excludedExtensionAreaSchema).max(200).optional(),
  mcpReconciliation: z.array(mcpReconciliationItemSchema).max(1_000).optional(),
});

const scanResultSchema = z.object({
  id: scanIdSchema,
  target: targetSummarySchema,
  startedAt: timestampSchema,
  completedAt: timestampSchema,
  durationMs: z.number().nonnegative(),
  filesScanned: z.number().int().nonnegative(),
  coverage: z.object({
    status: z.enum(['complete', 'partial']),
    profile: z.literal('quick'),
    rulePackVersion: z.string().min(1).max(160),
    filesDiscovered: z.number().int().nonnegative(),
    filesScanned: z.number().int().nonnegative(),
    filesSkipped: z.number().int().nonnegative(),
    skipSummary: z.array(skipSummarySchema).max(20),
    analyzers: z.array(analyzerCoverageSchema).max(40),
  }),
  counts: riskCountsSchema,
  findings: z.array(findingSchema).max(100_000),
  trustedSuppressedCount: z.number().int().nonnegative().optional(),
  diff: scanDiffSummarySchema.optional(),
  inventory: assetInventorySchema.optional(),
});

const remediationActionKindSchema = z.enum(['chmod', 'config', 'sanitize', 'mcp-disable', 'quarantine', 'mixed']);

const remediationRecipeIdSchema = z.enum([
  'tighten-file-permissions',
  'disable-mcp-server',
  'add-mcp-timeout',
  'redact-mcp-secrets',
  'strip-unicode-poisoning',
  'harden-json-config',
  'harden-toml-config',
  'harden-subagent-permissions',
  'remove-dangerous-hook',
  'quarantine-skill',
  'quarantine-file',
]);

const remediationDiffLineSchema = z.object({
  kind: z.enum(['context', 'remove', 'add']),
  text: z.string().max(2_000),
});

const remediationQuarantineInfoSchema = z.object({
  kind: z.enum(['skill', 'file']),
  sourceRelativePath: z.string().min(1).max(2_048),
  fileCount: z.number().int().nonnegative(),
});

const remediationPreviewSchema = z.object({
  planId: planIdSchema,
  scanId: scanIdSchema,
  targetId: targetIdSchema,
  findingId: findingIdSchema,
  recipeId: remediationRecipeIdSchema,
  actionKind: remediationActionKindSchema,
  actionLabel: z.string().min(1).max(120),
  relativePath: z.string().max(2_048),
  summary: z.string().min(1).max(2_000),
  userImpact: z.string().min(1).max(2_000),
  impactedFindingCount: z.number().int().nonnegative(),
  impactedRules: z.array(idSchema).max(64),
  reversible: z.boolean(),
  warnings: z.array(z.string().min(1).max(500)).max(12).optional(),
  diffLines: z.array(remediationDiffLineSchema).max(300).optional(),
  quarantineInfo: remediationQuarantineInfoSchema.optional(),
});

const batchRemediationItemPreviewSchema = z.object({
  findingId: findingIdSchema,
  ruleId: idSchema,
  title: z.string().min(1).max(240),
  severity: z.enum(['high', 'medium', 'low']),
  recipeId: remediationRecipeIdSchema,
  actionKind: remediationActionKindSchema,
  actionLabel: z.string().min(1).max(120),
  relativePath: z.string().max(2_048),
  defaultSelected: z.boolean(),
  group: z.enum(['safe', 'confirm']),
  summary: z.string().min(1).max(2_000),
  userImpact: z.string().min(1).max(2_000),
  impactedFindingCount: z.number().int().nonnegative(),
  impactedRules: z.array(idSchema).max(64),
  diffLines: z.array(remediationDiffLineSchema).max(300).optional(),
  quarantineInfo: remediationQuarantineInfoSchema.optional(),
});

const batchRemediationPreviewSchema = z.object({
  scanId: scanIdSchema,
  targetId: targetIdSchema,
  items: z.array(batchRemediationItemPreviewSchema).max(1_000),
  safeCount: z.number().int().nonnegative(),
  confirmCount: z.number().int().nonnegative(),
});

const quarantineItemSchema = z.object({
  transactionId: transactionIdSchema,
  targetId: targetIdSchema,
  targetName: z.string().min(1).max(240),
  kind: z.enum(['skill', 'file']),
  sourceRelativePath: z.string().min(1).max(2_048),
  fileCount: z.number().int().nonnegative(),
  quarantinedAt: timestampSchema,
  reason: z.string().min(1).max(2_000),
  ruleIds: z.array(idSchema).max(64),
  status: z.enum(['quarantined', 'restored', 'purged']),
});

const trustEntrySchema = z.object({
  id: idSchema,
  targetId: targetIdSchema,
  targetName: z.string().min(1).max(240),
  scope: trustScopeSchema,
  relativePath: z.string().min(1).max(2_048),
  ruleId: idSchema.optional(),
  title: z.string().min(1).max(240),
  contentHash: z.string().min(8).max(128),
  createdAt: timestampSchema,
  status: z.enum(['active', 'tampered', 'stale']),
  statusNote: z.string().max(500).optional(),
});

const trustFindingOutcomeSchema = z.object({
  entry: trustEntrySchema,
  rescan: scanResultSchema,
});

const removeTrustOutcomeSchema = z.object({
  ok: z.literal(true),
  rescan: scanResultSchema.optional(),
});

const pruneTrustOutcomeSchema = z.object({
  removedCount: z.number().int().nonnegative(),
});

const okAckSchema = z.object({
  ok: z.literal(true),
});

const engineDiagnosticsSchema = z.object({
  rulePackVersion: z.string().min(1).max(160),
  dataDirectory: z.string().max(4_096),
  cacheFileCount: z.number().int().nonnegative(),
  cacheDeepCount: z.number().int().nonnegative(),
  cacheBytes: z.number().int().nonnegative(),
  deepPluginVerified: z.boolean(),
  deepPluginId: z.string().max(120).optional(),
  deepPluginVersion: z.string().max(80).optional(),
  deepPluginSha256: z.string().max(128).optional(),
  deepPluginError: z.string().max(1_000).optional(),
  onnxAvailable: z.boolean(),
  onnxModelName: z.string().max(160),
  onnxModelBytes: z.number().int().nonnegative(),
  treeSitterLanguages: z.array(z.string().max(40)).max(20),
});

const ollamaProbeResultSchema = z.object({
  reachable: z.boolean(),
  baseUrl: z.string().max(240),
  models: z.array(z.string().max(160)).max(200),
  selectedModel: z.string().max(160).optional(),
  error: z.string().max(1_000).optional(),
});

const clearCacheOutcomeSchema = z.object({
  clearedFiles: z.number().int().nonnegative(),
  clearedDeep: z.number().int().nonnegative(),
  freedBytes: z.number().int().nonnegative(),
});

const mcpDisablePreviewSchema = z.object({
  planId: planIdSchema,
  scanId: scanIdSchema,
  targetId: targetIdSchema,
  findingId: findingIdSchema,
  relativePath: z.string().max(2_048),
  serverName: z.string().min(1).max(240),
  commandOrUrl: z.string().max(512),
  impactedFindingCount: z.number().int().nonnegative(),
  impactedRules: z.array(idSchema).max(64),
  summary: z.string().min(1).max(2_000),
});

const findingPreviewSchema = z.object({
  findingId: findingIdSchema,
  relativePath: z.string().max(2_048),
  selector: z.string().max(512).optional(),
  startLine: z.number().int().positive(),
  endLine: z.number().int().positive(),
  totalLines: z.number().int().nonnegative(),
  truncated: z.boolean(),
  redacted: z.boolean(),
  lines: z.array(z.object({
    lineNumber: z.number().int().positive(),
    text: z.string().max(2_000),
    highlighted: z.boolean(),
  })).max(200),
});

const resolvedFindingPathSchema = z.object({
  absolutePath: z.string().min(1).max(4_096),
});

const sarifExportPayloadSchema = z.object({
  sarifJson: z.string().min(2).max(50 * 1024 * 1024),
  suggestedFileName: z.string().min(1).max(240),
});

const reportExportPayloadSchema = z.object({
  format: reportExportFormatSchema,
  content: z.string().min(2).max(50 * 1024 * 1024),
  suggestedFileName: z.string().min(1).max(240),
});

const ruleCatalogItemSchema = z.object({
  id: idSchema,
  title: z.string().min(1).max(240),
  category: z.enum(['configuration', 'skill', 'mcp', 'memory', 'secret']),
  severity: z.enum(['high', 'medium', 'low']),
  explanation: z.string().min(1).max(2_000),
  source: z.enum(['builtin', 'structured', 'deep']),
});

const remediationItemSchema = z.object({
  findingId: idSchema,
  title: z.string().min(1).max(240),
  relativePath: z.string().max(2_048),
  recipeId: idSchema,
  ruleId: idSchema.optional(),
  serverName: z.string().max(240).optional(),
  selector: z.string().max(512).optional(),
});

const remediationPlanSchema = z.object({
  id: planIdSchema,
  scanId: scanIdSchema,
  targetId: targetIdSchema,
  createdAt: timestampSchema,
  items: z.array(remediationItemSchema).max(100_000),
});

const remediationTransactionSchema = z.object({
  id: transactionIdSchema,
  planId: planIdSchema,
  targetId: targetIdSchema,
  createdAt: timestampSchema,
  status: z.enum(['applied', 'rolled_back', 'purged', 'failed']),
  actionKind: remediationActionKindSchema.optional(),
  changedCount: z.number().int().nonnegative(),
  message: z.string().min(1).max(2_000),
  rescan: scanResultSchema.optional(),
});

const progressEventSchema = z.object({
  type: z.literal('scan-progress'),
  scanId: z.string().max(160),
  phase: z.enum(['discovering', 'configuration', 'skills', 'mcp', 'memory', 'finalizing']),
  percent: z.number().min(0).max(100),
  message: z.string().min(1).max(500),
});

const workerPayloadSchema = z.union([
  targetSummarySchema,
  z.array(targetSummarySchema),
  scanResultSchema,
  z.array(scanResultSchema),
  sarifExportPayloadSchema,
  reportExportPayloadSchema,
  z.array(ruleCatalogItemSchema),
  remediationPreviewSchema,
  batchRemediationPreviewSchema,
  mcpDisablePreviewSchema,
  findingPreviewSchema,
  resolvedFindingPathSchema,
  remediationPlanSchema,
  remediationTransactionSchema,
  z.array(remediationTransactionSchema),
  z.array(quarantineItemSchema),
  z.array(trustEntrySchema),
  trustFindingOutcomeSchema,
  removeTrustOutcomeSchema,
  pruneTrustOutcomeSchema,
  engineDiagnosticsSchema,
  ollamaProbeResultSchema,
  clearCacheOutcomeSchema,
  okAckSchema,
]);

export const workerRequestSchema = z.discriminatedUnion('operation', [
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('discover') }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('register-target'), rootPath: z.string().min(1) }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('register-directory'), rootPath: z.string().min(1) }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('scan'),
    targetId: targetIdSchema,
    options: scanOptionsSchema.optional(),
  }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('export-sarif'), scanId: scanIdSchema }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('export-report'),
    scanId: scanIdSchema,
    format: reportExportFormatSchema,
    redactPaths: z.boolean(),
  }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('list-rules') }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('plan-fixes'), scanId: scanIdSchema }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('plan-mcp-disable'),
    scanId: scanIdSchema,
    findingId: findingIdSchema,
  }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('preview-remediation'),
    scanId: scanIdSchema,
    findingId: findingIdSchema,
  }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('preview-batch-remediation'),
    scanId: scanIdSchema,
  }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('plan-selected-fixes'),
    scanId: scanIdSchema,
    findingIds: findingIdsSchema,
  }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('preview-finding'),
    scanId: scanIdSchema,
    findingId: findingIdSchema,
  }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('resolve-finding-path'),
    scanId: scanIdSchema,
    findingId: findingIdSchema,
  }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('apply-fixes'), planId: planIdSchema }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('rollback'),
    transactionId: transactionIdSchema,
  }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('list-quarantine') }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('restore-quarantine'),
    transactionId: transactionIdSchema,
    alsoTrust: z.boolean().optional(),
    sourceRelativePath: z.string().min(1).max(2_048).optional(),
  }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('purge-quarantine'),
    transactionId: transactionIdSchema,
    sourceRelativePath: z.string().min(1).max(2_048).optional(),
  }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('list-trust') }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('trust-finding'),
    scanId: scanIdSchema,
    findingId: findingIdSchema,
    scope: trustScopeSchema,
  }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('remove-trust'),
    entryId: trustEntryIdSchema,
  }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('prune-trust') }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('confirm-baseline-drift'),
    scanId: scanIdSchema,
    findingId: findingIdSchema,
  }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('history') }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('scan-history'),
    targetId: targetIdSchema.optional(),
  }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('get-diagnostics') }),
  z.object({ ...versionEnvelope, requestId: idSchema, operation: z.literal('clear-scan-cache') }),
  z.object({
    ...versionEnvelope,
    requestId: idSchema,
    operation: z.literal('probe-ollama'),
    baseUrl: ollamaBaseUrlSchema.optional(),
  }),
]);

export const workerMessageSchema = z.union([
  z.object({ ...versionEnvelope, type: z.literal('event'), requestId: idSchema, event: progressEventSchema }),
  z.object({
    ...versionEnvelope,
    type: z.literal('response'),
    requestId: idSchema,
    ok: z.literal(true),
    payload: workerPayloadSchema,
  }),
  z.object({
    ...versionEnvelope,
    type: z.literal('response'),
    requestId: idSchema,
    ok: z.literal(false),
    error: z.string().min(1).max(4_000),
  }),
]);

export {
  analyzerCoverageSchema,
  findingSchema,
  remediationPlanSchema,
  remediationPreviewSchema,
  remediationTransactionSchema,
  sarifExportPayloadSchema,
  reportExportPayloadSchema,
  ruleCatalogItemSchema,
  scanResultSchema,
  targetSummarySchema,
};
