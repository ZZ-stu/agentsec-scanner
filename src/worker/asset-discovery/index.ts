/** Offline metadata traversal and candidate recognition, separate from scanner discovery adapters. */
export { traverseDirectory, DEFAULT_TRAVERSAL_LIMITS } from './traversal';
export type { TraversalEntry, TraversalIssue, TraversalIssueReason, TraversalOptions, TraversalProgress, TraversalResult } from './traversal';

export { AssetRecognizer, IDENTIFICATION_LIMITS, SUPPORTED_AGENT_IDS } from './identification';
export { discoverDirectoryAssets } from './directory-discovery';
export { assetDisplayGroup, formatIdentificationSummary } from './identification-summary';
export { assetDisplayPriority, assetUsage, isBackgroundAsset, summarizeAgentInstances, usageLabels } from './instance-summary';
export { traversalStatusLabel } from './traversal-summary';
export type { SupportedAgentId, AssetKind, IdentifiedAsset, IdentificationIssueReason, IdentificationIssue, IdentificationSummary, IdentificationOptions, DirectoryDiscoveryOptions, DirectoryDiscoveryResult } from './identification-types';
export type { AgentInstanceSummary, AssetUsage } from './instance-summary';
