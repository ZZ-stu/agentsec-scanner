import type { AnalyzerCoverage, Finding, ScanResult } from '../../shared/contracts';

const OPTIONAL_ENHANCER_IDS = new Set([
  'supply-chain-osv',
  'ollama-semantic-review',
  'session-context-audit',
  'installed-extension-code',
]);

const SUBSTANTIVE_SKIP_REASONS = new Set(['too-large', 'unreadable', 'parse-error', 'file-limit']);

export const isPlatformNotApplicableDegradation = (analyzer: AnalyzerCoverage): boolean =>
  analyzer.id === 'filesystem-permissions'
  && analyzer.status === 'degraded'
  && Boolean(analyzer.reason?.includes('Windows ACL'));

export const getSubstantiveIncompleteAnalyzers = (result: ScanResult): AnalyzerCoverage[] =>
  result.coverage.analyzers.filter((item) => {
    if (isPlatformNotApplicableDegradation(item)) return false;
    return item.status === 'degraded' || (!OPTIONAL_ENHANCER_IDS.has(item.id) && item.status !== 'completed');
  });

export const getSubstantiveSkippedFileCount = (result: ScanResult): number =>
  result.coverage.skipSummary
    .filter((entry) => SUBSTANTIVE_SKIP_REASONS.has(entry.reason))
    .reduce((sum, entry) => sum + entry.count, 0);

export const hasSubstantiveCoverageGap = (result: ScanResult): boolean =>
  result.filesScanned > 0
  && result.coverage.status === 'partial'
  && (getSubstantiveIncompleteAnalyzers(result).length > 0 || getSubstantiveSkippedFileCount(result) > 0);

export const isHostPluginBinaryNotice = (
  finding: Finding,
  allFindings: readonly Finding[],
): boolean => {
  if (finding.ruleId !== 'BINARY_FILE_DETECTED' || finding.evidence.selector !== 'file.magic:host-plugin') {
    return false;
  }
  return !allFindings.some(
    (other) =>
      other.id !== finding.id
      && other.evidence.relativePath === finding.evidence.relativePath
      && other.severity === 'high',
  );
};

export const isStandaloneCapabilityNotice = (
  finding: Finding,
  allFindings: readonly Finding[],
): boolean => {
  if (isHostPluginBinaryNotice(finding, allFindings)) return true;
  if (finding.ruleId !== 'DATA_EXFIL_NETWORK_REQUESTS') return false;
  return !allFindings.some(
    (other) =>
      other.id !== finding.id
      && other.evidence.relativePath === finding.evidence.relativePath
      && other.severity === 'high',
  );
};

export const isFindingSuppressed = (
  targetId: string,
  findingId: string,
  suppressedIds: readonly string[],
): boolean =>
  suppressedIds.includes(`${targetId}::${findingId}`) || suppressedIds.includes(findingId);

export const summarizeEffectiveRisks = (
  result: ScanResult,
  suppressedIds: readonly string[] = [],
): { high: number; medium: number; low: number; total: number; notices: number } => {
  const active = result.findings.filter(
    (item) => !isFindingSuppressed(result.target.id, item.id, suppressedIds),
  );
  const riskFindings = active.filter((item) => !isStandaloneCapabilityNotice(item, active));
  return {
    high: riskFindings.filter((item) => item.severity === 'high').length,
    medium: riskFindings.filter((item) => item.severity === 'medium').length,
    low: riskFindings.filter((item) => item.severity === 'low').length,
    total: riskFindings.length,
    notices: active.length - riskFindings.length,
  };
};

export const computeSecurityScore = (
  result: ScanResult,
  suppressedIds: readonly string[] = [],
): number => {
  if (result.filesScanned === 0) return 0;
  const active = result.findings.filter(
    (item) => !isFindingSuppressed(result.target.id, item.id, suppressedIds),
  );
  const { high, medium, low, notices } = summarizeEffectiveRisks(result, suppressedIds);
  const nonScoringHostNotices = active.filter((item) => isHostPluginBinaryNotice(item, active)).length;
  const scoringNotices = Math.max(0, notices - nonScoringHostNotices);

  const riskPenalty = high * 12 + medium * 4 + low * 1 + Math.min(4, scoringNotices);
  const baseScore = Math.max(8, 100 - Math.min(92, riskPenalty));
  if (!hasSubstantiveCoverageGap(result)) return baseScore;

  const incompleteCoreCount = getSubstantiveIncompleteAnalyzers(result).length;
  const substantiveSkipped = getSubstantiveSkippedFileCount(result);
  const coveragePenalty = incompleteCoreCount * 2 + (substantiveSkipped > 0 ? 2 : 0);
  const partialCap = Math.max(82, 96 - coveragePenalty);
  return Math.min(baseScore, partialCap);
};
