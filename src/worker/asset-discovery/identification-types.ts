import type { TraversalOptions, TraversalResult } from './traversal';

export type SupportedAgentId = 'openclaw' | 'claude-code' | 'claude-desktop' | 'cursor' | 'codex' | 'gemini-cli';
export type AssetKind = 'agent-directory' | 'configuration' | 'instruction' | 'skill' | 'mcp' | 'memory' | 'dependency-manifest' | 'application-entry' | 'archive';
export interface IdentifiedAsset {
  id: string;
  agentId: SupportedAgentId | null;
  agentName: string;
  kind: AssetKind;
  /** Local evidence confirms a file type, never installation, authenticity or safety. */
  confidence: 'high' | 'medium' | 'low';
  identity: 'matched' | 'suspected';
  origin: 'configuration' | 'source-project' | 'dependency-package' | 'example' | 'archive' | 'unknown';
  path: string;
  relativePath: string;
  instanceRoot?: string;
  evidence: string[];
}
export type IdentificationIssueReason = 'too-large' | 'read-budget' | 'unreadable' | 'invalid-format'
  | 'link' | 'outside-root' | 'asset-limit';
export interface IdentificationIssue {
  relativePath: string;
  reason: IdentificationIssueReason;
}
export interface IdentificationSummary {
  ruleVersion: string;
  status: 'completed' | 'partial';
  supportedAgents: SupportedAgentId[];
  assets: IdentifiedAsset[];
  filesRead: number;
  bytesRead: number;
  issues: number;
  issueCounts: Partial<Record<IdentificationIssueReason, number>>;
  issueExamples: IdentificationIssue[];
  issueExamplesOmitted: number;
}
export interface IdentificationOptions {
  signal?: AbortSignal;
  onAsset?: (asset: IdentifiedAsset) => void | Promise<void>;
  onIdentificationIssue?: (issue: IdentificationIssue) => void | Promise<void>;
}
export interface DirectoryDiscoveryOptions extends TraversalOptions, IdentificationOptions {}
export interface DirectoryDiscoveryResult {
  traversal: TraversalResult;
  identification: IdentificationSummary;
}
