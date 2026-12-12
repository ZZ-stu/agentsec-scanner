export type Severity = 'high' | 'medium' | 'low';

export const WORKER_SCHEMA_VERSION = 'agentsec.worker.v1' as const;
export const QUICK_RULE_PACK_VERSION = 'agentsec.quick.2026.12.1' as const;

export type ScanCategory = 'configuration' | 'skill' | 'mcp' | 'memory' | 'secret';

export type Fixability = 'safe' | 'manual' | 'none';

export interface ScanOptions {
  enableOsvSupplyChain?: boolean | undefined;
  enableOllamaReview?: boolean | undefined;
  includeSessionContext?: boolean | undefined;
  probeLiveMcpState?: boolean | undefined;
  includeInstalledExtensions?: boolean | undefined;
}

export interface LlmSemanticReview {
  verdict: 'confirmed' | 'benign' | 'uncertain';
  model: string;
  rationale: string;
}

export interface RiskCounts {
  high: number;
  medium: number;
  low: number;
  total: number;
  safelyFixable: number;
}

export interface TargetSummary {
  id: string;
  name: string;
  kind: string;
  adapterId?: string;
  detectedVersion?: string;
  status: 'ready' | 'unavailable';
  lastScanAt?: string;
}

export interface Finding {
  id: string;
  fingerprint?: string;
  analyzerId?: string;
  ruleId: string;
  severity: Severity;
  category: ScanCategory;
  title: string;
  explanation: string;
  recommendation: string;
  fixability: Fixability;
  recipeId?: string;
  standards?: string[];
  llmReview?: LlmSemanticReview;
  evidence: {
    relativePath: string;
    selector?: string;
    summary: string;
  };
}

export type FindingDiffStatus = 'new' | 'persisting' | 'resolved' | 'unverified';

export interface ScanDiffItem {
  fingerprint: string;
  ruleId: string;
  severity: Severity;
  category: ScanCategory;
  title: string;
  relativePath: string;
  selector?: string;
  status: FindingDiffStatus;
  reason?: string;
}

export interface ScanDiffSummary {
  previousScanId: string;
  previousCompletedAt: string;
  counts: {
    new: number;
    persisting: number;
    resolved: number;
    unverified: number;
  };
  newFingerprints: string[];
  persistingFingerprints: string[];
  resolved: ScanDiffItem[];
  unverified: ScanDiffItem[];
}

export type AnalyzerStatus = 'completed' | 'skipped' | 'degraded';

export interface AnalyzerCoverage {
  id: string;
  label: string;
  status: AnalyzerStatus;
  objectsDiscovered: number;
  objectsScanned: number;
  findings: number;
  reason?: string;
}

export interface SkipSummary {
  reason: 'unsupported-type' | 'too-large' | 'unreadable' | 'symlink' | 'file-limit' | 'parse-error';
  count: number;
  description: string;
}

export interface ScanCoverage {
  status: 'complete' | 'partial';
  profile: 'quick';
  rulePackVersion: string;
  filesDiscovered: number;
  filesScanned: number;
  filesSkipped: number;
  skipSummary: SkipSummary[];
  analyzers: AnalyzerCoverage[];
}

export interface SubAgentAsset {
  name: string;
  relativePath: string;
  hostFormat: 'claude-agent' | 'opencode-agent' | 'openclaw-agent' | 'generic-agent';
  model?: string;
  permissionMode?: string;
  tools: string[];
  disallowedTools: string[];
  delegatesTo: string[];
  riskFlags: string[];
  effectivePermissionMode?: string;
  effectiveTools?: string[];
  effectiveRiskFlags?: string[];
  inheritanceChain?: string[];
}

export interface ExtensionAsset {
  kind: 'mcp' | 'skill' | 'plugin';
  name: string;
  relativePath: string;
  discoveryOrigin: 'declared' | 'disk';
  auditStatus: 'scanned' | 'partial' | 'metadata-only' | 'not-scanned';
  notScannedReason?: string;
  scannedFileCount?: number;
  dependencyCount?: number;
  version?: string;
  source?: string;
  pinned: boolean;
  enabled: boolean;
  declaredPermissions: string[];
}

export interface ExcludedExtensionArea {
  relativePath: string;
  category: 'extensions-dir' | 'marketplace-cache';
  itemCount: number;
  reason: string;
}

export interface McpDeclarationLayer {
  relativePath: string;
  scope: 'project' | 'user' | 'host';
  enabled: boolean;
}

export interface McpReconciliationItem {
  serverName: string;
  status: 'matched' | 'declared-only' | 'undeclared-observed' | 'disabled-but-observed' | 'disabled' | 'approval-only';
  declaredIn?: string;
  declarations?: McpDeclarationLayer[];
  observedIn?: string;
  observedSource?: 'host-snapshot' | 'host-cli' | 'approval-record';
  probeScope?: 'project-workspace' | 'user-host' | 'host-global';
  observedTools: string[];
  toolMetadataInspectedCount?: number;
  observedResourcesCount?: number;
  observedPromptsCount?: number;
  note: string;
}

export interface AssetInventory {
  agents: SubAgentAsset[];
  extensions: ExtensionAsset[];
  excludedExtensionAreas?: ExcludedExtensionArea[];
  mcpReconciliation?: McpReconciliationItem[];
}

export interface ScanResult {
  id: string;
  target: TargetSummary;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  filesScanned: number;
  coverage: ScanCoverage;
  counts: RiskCounts;
  findings: Finding[];
  trustedSuppressedCount?: number;
  diff?: ScanDiffSummary;
  inventory?: AssetInventory;
}

export type RemediationRecipeId =
  | 'tighten-file-permissions'
  | 'disable-mcp-server'
  | 'add-mcp-timeout'
  | 'strip-unicode-poisoning'
  | 'harden-json-config'
  | 'harden-toml-config'
  | 'remove-dangerous-hook'
  | 'quarantine-skill'
  | 'quarantine-file';

export type RemediationActionKind = 'chmod' | 'config' | 'sanitize' | 'mcp-disable' | 'quarantine';

export interface RemediationDiffLine {
  kind: 'context' | 'remove' | 'add';
  text: string;
}

export interface RemediationQuarantineInfo {
  kind: 'skill' | 'file';
  sourceRelativePath: string;
  fileCount: number;
}

export interface RemediationPreview {
  planId: string;
  scanId: string;
  targetId: string;
  findingId: string;
  recipeId: RemediationRecipeId;
  actionKind: RemediationActionKind;
  actionLabel: string;
  relativePath: string;
  summary: string;
  userImpact: string;
  impactedFindingCount: number;
  impactedRules: string[];
  reversible: boolean;
  warnings?: string[];
  diffLines?: RemediationDiffLine[];
  quarantineInfo?: RemediationQuarantineInfo;
}

export type TrustScope = 'finding' | 'file' | 'skill';

export type TrustEntryStatus = 'active' | 'tampered' | 'stale';

export interface TrustEntry {
  id: string;
  targetId: string;
  targetName: string;
  scope: TrustScope;
  relativePath: string;
  ruleId?: string;
  title: string;
  contentHash: string;
  createdAt: string;
  status: TrustEntryStatus;
  statusNote?: string;
}

export interface QuarantineItem {
  transactionId: string;
  targetId: string;
  targetName: string;
  kind: 'skill' | 'file';
  sourceRelativePath: string;
  fileCount: number;
  quarantinedAt: string;
  reason: string;
  ruleIds: string[];
  status: 'quarantined' | 'restored' | 'purged';
}

export interface BatchRemediationItemPreview {
  findingId: string;
  ruleId: string;
  title: string;
  severity: Severity;
  recipeId: RemediationRecipeId;
  actionKind: RemediationActionKind;
  actionLabel: string;
  relativePath: string;
  defaultSelected: boolean;
  group: 'safe' | 'confirm';
  summary: string;
  userImpact: string;
  impactedFindingCount: number;
  impactedRules: string[];
  diffLines?: RemediationDiffLine[];
  quarantineInfo?: RemediationQuarantineInfo;
}

export interface BatchRemediationPreview {
  scanId: string;
  targetId: string;
  items: BatchRemediationItemPreview[];
  safeCount: number;
  confirmCount: number;
}

export interface TrustFindingOutcome {
  entry: TrustEntry;
  rescan: ScanResult;
}

export interface RemoveTrustOutcome {
  ok: true;
  rescan?: ScanResult;
}

export interface PruneTrustOutcome {
  removedCount: number;
}

export interface McpDisablePreview {
  planId: string;
  scanId: string;
  targetId: string;
  findingId: string;
  relativePath: string;
  serverName: string;
  commandOrUrl: string;
  impactedFindingCount: number;
  impactedRules: string[];
  summary: string;
}

export interface SarifExportPayload {
  sarifJson: string;
  suggestedFileName: string;
}

export interface SarifExportOutcome {
  exported: boolean;
}

export interface RemediationItem {
  findingId: string;
  title: string;
  relativePath: string;
  recipeId: string;
  ruleId?: string;
  serverName?: string;
  selector?: string;
}

export interface RemediationPlan {
  id: string;
  scanId: string;
  targetId: string;
  createdAt: string;
  items: RemediationItem[];
}

export interface RemediationTransaction {
  id: string;
  planId: string;
  targetId: string;
  createdAt: string;
  status: 'applied' | 'rolled_back' | 'failed';
  actionKind?: RemediationActionKind;
  changedCount: number;
  message: string;
  rescan?: ScanResult;
}

export interface ScanProgressEvent {
  type: 'scan-progress';
  scanId: string;
  phase: 'discovering' | 'configuration' | 'skills' | 'mcp' | 'memory' | 'finalizing';
  percent: number;
  message: string;
}

export type DesktopEvent = ScanProgressEvent;

export interface FindingPreviewLine {
  lineNumber: number;
  text: string;
  highlighted: boolean;
}

export interface FindingPreview {
  findingId: string;
  relativePath: string;
  selector?: string;
  startLine: number;
  endLine: number;
  totalLines: number;
  truncated: boolean;
  redacted: boolean;
  lines: FindingPreviewLine[];
}

export interface ResolvedFindingPath {
  absolutePath: string;
}

export interface DesktopBridge {
  discoverTargets: () => Promise<TargetSummary[]>;
  chooseTarget: () => Promise<TargetSummary | null>;
  startScan: (targetId: string, options?: ScanOptions) => Promise<ScanResult>;
  exportSarif: (scanId: string) => Promise<SarifExportOutcome>;
  cancelActiveScan: () => Promise<void>;
  planSafeFixes: (scanId: string) => Promise<RemediationPlan>;
  planMcpDisable: (scanId: string, findingId: string) => Promise<McpDisablePreview>;
  previewRemediation: (scanId: string, findingId: string) => Promise<RemediationPreview>;
  previewBatchRemediation: (scanId: string) => Promise<BatchRemediationPreview>;
  planSelectedFixes: (scanId: string, findingIds: string[]) => Promise<RemediationPlan>;
  applySafeFixes: (planId: string) => Promise<RemediationTransaction>;
  rollback: (transactionId: string) => Promise<RemediationTransaction>;
  listQuarantine: () => Promise<QuarantineItem[]>;
  restoreQuarantine: (transactionId: string, alsoTrust?: boolean, sourceRelativePath?: string) => Promise<RemediationTransaction>;
  purgeQuarantine: (transactionId: string, sourceRelativePath?: string) => Promise<void>;
  listTrustEntries: () => Promise<TrustEntry[]>;
  trustFinding: (scanId: string, findingId: string, scope: TrustScope) => Promise<TrustFindingOutcome>;
  removeTrustEntry: (entryId: string) => Promise<RemoveTrustOutcome>;
  pruneStaleTrustEntries: () => Promise<PruneTrustOutcome>;
  listHistory: () => Promise<RemediationTransaction[]>;
  listScans: (targetId?: string) => Promise<ScanResult[]>;
  previewFinding: (scanId: string, findingId: string) => Promise<FindingPreview>;
  revealFindingInFolder: (scanId: string, findingId: string) => Promise<void>;
  onEvent: (listener: (event: DesktopEvent) => void) => () => void;
}

export type WorkerRequest =
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'discover' }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'register-target'; rootPath: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'scan'; targetId: string; options?: ScanOptions }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'export-sarif'; scanId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'plan-fixes'; scanId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'plan-mcp-disable'; scanId: string; findingId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'preview-remediation'; scanId: string; findingId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'preview-batch-remediation'; scanId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'plan-selected-fixes'; scanId: string; findingIds: string[] }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'preview-finding'; scanId: string; findingId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'resolve-finding-path'; scanId: string; findingId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'apply-fixes'; planId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'rollback'; transactionId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'list-quarantine' }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'restore-quarantine'; transactionId: string; alsoTrust?: boolean; sourceRelativePath?: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'purge-quarantine'; transactionId: string; sourceRelativePath?: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'list-trust' }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'trust-finding'; scanId: string; findingId: string; scope: TrustScope }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'remove-trust'; entryId: string }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'prune-trust' }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'history' }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; requestId: string; operation: 'scan-history'; targetId?: string };

export type WorkerRequestInput = WorkerRequest extends infer Request
  ? Request extends WorkerRequest
    ? Omit<Request, 'requestId' | 'schemaVersion'>
    : never
  : never;

export type WorkerPayload =
  | TargetSummary
  | TargetSummary[]
  | ScanResult
  | ScanResult[]
  | SarifExportPayload
  | RemediationPreview
  | BatchRemediationPreview
  | McpDisablePreview
  | FindingPreview
  | ResolvedFindingPath
  | RemediationPlan
  | RemediationTransaction
  | RemediationTransaction[]
  | QuarantineItem[]
  | TrustEntry[]
  | TrustFindingOutcome
  | RemoveTrustOutcome
  | PruneTrustOutcome
  | { ok: true };

export type WorkerMessage =
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; type: 'event'; requestId: string; event: DesktopEvent }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; type: 'response'; requestId: string; ok: true; payload: WorkerPayload }
  | { schemaVersion: typeof WORKER_SCHEMA_VERSION; type: 'response'; requestId: string; ok: false; error: string };

export type WorkerMessageInput = WorkerMessage extends infer Message
  ? Message extends WorkerMessage
    ? Omit<Message, 'schemaVersion'>
    : never
  : never;
