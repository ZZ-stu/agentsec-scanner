import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue';

import type {
  BatchRemediationPreview,
  FindingPreview,
  McpDisablePreview,
  QuarantineItem,
  RemediationPreview,
  RemediationTransaction,
  ScanOptions,
  ScanProgressEvent,
  ScanResult,
  TargetSummary,
  TrustEntry,
  TrustScope,
} from '../../shared/contracts';
import { demoBridge } from '../demo-bridge';
import { computeSecurityScore, summarizeEffectiveRisks } from '../utils/score';

export type AppView = 'discovery' | 'scanning' | 'results' | 'history';
export type HistoryTab = 'quarantine' | 'trust' | 'remediations' | 'scans';
export type ThemeMode = 'dark' | 'light';

export interface FixClosureFeedback {
  transactionId: string;
  targetId: string;
  beforeScore: number;
  afterScore: number;
  resolvedCount: number;
  message: string;
  canUndo: boolean;
}

export interface BatchScanState {
  active: boolean;
  currentIndex: number;
  total: number;
  currentTargetName: string;
}

const MIN_SINGLE_SCAN_VISUAL_MS = 650;
const THEME_STORAGE_KEY = 'agentsec:theme';
const SUPPRESSED_STORAGE_KEY = 'agentsec:suppressed-findings';

const loadInitialTheme = (): ThemeMode => {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // Ignore storage errors in restricted environments.
  }
  return 'dark';
};

const loadSuppressedIds = (): string[] => {
  try {
    const raw = window.localStorage.getItem(SUPPRESSED_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === 'string') : [];
  } catch {
    return [];
  }
};

export function useScanner() {
  const bridge = window.agentsec ?? demoBridge;
  const view = ref<AppView>('discovery');
  const theme = ref<ThemeMode>(loadInitialTheme());
  const suppressedIds = ref<string[]>(loadSuppressedIds());
  const targets = ref<TargetSummary[]>([]);
  const selectedTargetId = ref('');
  const discoveryCompleted = ref(false);
  const scanResult = ref<ScanResult>();
  const resultsByTarget = reactive<Record<string, ScanResult>>({});
  const scanOptions = reactive<{
    enableOsvSupplyChain: boolean;
    enableOllamaReview: boolean;
    includeSessionContext: boolean;
    probeLiveMcpState: boolean;
    includeInstalledExtensions: boolean;
  }>({
    enableOsvSupplyChain: false,
    enableOllamaReview: false,
    includeSessionContext: false,
    probeLiveMcpState: false,
    includeInstalledExtensions: false,
  });
  const batchState = reactive<BatchScanState>({
    active: false,
    currentIndex: 0,
    total: 0,
    currentTargetName: '',
  });
  const progress = ref<ScanProgressEvent>({ type: 'scan-progress', scanId: '', phase: 'discovering', percent: 0, message: '准备开始' });
  const history = ref<RemediationTransaction[]>([]);
  const scanHistory = ref<ScanResult[]>([]);
  const quarantineItems = ref<QuarantineItem[]>([]);
  const trustEntries = ref<TrustEntry[]>([]);
  const historyInitialTab = ref<HistoryTab>('quarantine');
  const pendingMcpDisable = ref<McpDisablePreview | null>(null);
  const pendingRemediation = ref<RemediationPreview | null>(null);
  const pendingBatch = ref<BatchRemediationPreview | null>(null);
  const lastFixFeedback = ref<FixClosureFeedback | null>(null);
  const scanConfigOpen = ref(false);
  const viewingHistoricalSnapshot = ref(false);
  const busy = ref(false);
  const error = ref('');
  const notice = ref('');
  let noticeTimer: number | undefined;
  let batchCancelled = false;
  let unsubscribe: (() => void) | undefined;

  const showNotice = (message: string): void => {
    notice.value = message;
    if (noticeTimer !== undefined) window.clearTimeout(noticeTimer);
    if (message) {
      noticeTimer = window.setTimeout(() => {
        if (notice.value === message) notice.value = '';
        noticeTimer = undefined;
      }, 4500);
    }
  };

  const selectedTarget = computed(() => targets.value.find((item) => item.id === selectedTargetId.value));
  const isHistoricalSnapshot = computed(() => {
    const current = scanResult.value;
    if (!current) return false;
    const latest = resultsByTarget[current.target.id];
    if (latest) return latest.id !== current.id;
    return viewingHistoricalSnapshot.value;
  });

  const updateTargetTimestamp = (targetId: string, lastScanAt?: string): void => {
    if (!lastScanAt) return;
    const idx = targets.value.findIndex((item) => item.id === targetId);
    if (idx >= 0 && targets.value[idx]) {
      targets.value[idx] = { ...targets.value[idx]!, lastScanAt };
    }
  };

  const discoverAgents = async (): Promise<void> => {
    const feedbackStartedAt = Date.now();
    const completeVisualFeedback = async (): Promise<void> => {
      const remainingFeedback = 750 - (Date.now() - feedbackStartedAt);
      if (remainingFeedback > 0) await new Promise<void>((resolve) => window.setTimeout(resolve, remainingFeedback));
    };
    busy.value = true;
    error.value = '';
    notice.value = '';
    view.value = 'discovery';
    try {
      const discovered = await bridge.discoverTargets();
      await completeVisualFeedback();
      // WorkerStateStore is the single source of truth for merging valid manual targets
      // and pruning deleted directories; do not re-inject stale session targets here.
      const merged = new Map(discovered.map((item) => [item.id, {
        ...item,
        ...(resultsByTarget[item.id]?.target.lastScanAt ? { lastScanAt: resultsByTarget[item.id]!.target.lastScanAt } : {}),
      }]));
      targets.value = [...merged.values()];
      for (const cachedId of Object.keys(resultsByTarget)) {
        if (!merged.has(cachedId)) delete resultsByTarget[cachedId];
      }
      if (!targets.value.some((item) => item.id === selectedTargetId.value)) {
        selectedTargetId.value = targets.value[0]?.id ?? '';
      }
      discoveryCompleted.value = true;
    } catch (reason) {
      await completeVisualFeedback();
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const chooseTarget = async (): Promise<void> => {
    error.value = '';
    try {
      const chosen = await bridge.chooseTarget();
      if (!chosen) return;
      if (!targets.value.some((item) => item.id === chosen.id)) targets.value.push(chosen);
      selectedTargetId.value = chosen.id;
      discoveryCompleted.value = true;
      view.value = 'discovery';
      showNotice(`已添加 ${chosen.name}。`);
    } catch (reason) {
      error.value = toMessage(reason);
    }
  };

  const showDiscovery = (): void => {
    error.value = '';
    showNotice('');
    view.value = 'discovery';
  };

  const showSecurity = (targetId?: string): void => {
    error.value = '';
    showNotice('');
    viewingHistoricalSnapshot.value = false;
    if (targetId) {
      selectedTargetId.value = targetId;
      if (lastFixFeedback.value && lastFixFeedback.value.targetId !== targetId) {
        lastFixFeedback.value = null;
      }
      scanResult.value = resultsByTarget[targetId];
      view.value = 'results';
      return;
    }

    if (selectedTargetId.value && resultsByTarget[selectedTargetId.value]) {
      scanResult.value = resultsByTarget[selectedTargetId.value];
      view.value = 'results';
      return;
    }

    const scannedCandidates = Object.values(resultsByTarget).sort((a, b) => {
      const effA = summarizeEffectiveRisks(a, suppressedIds.value);
      const effB = summarizeEffectiveRisks(b, suppressedIds.value);
      return (effB.high - effA.high) || (effB.total - effA.total);
    });
    const best = scannedCandidates[0];
    if (best) {
      selectedTargetId.value = best.target.id;
      if (lastFixFeedback.value && lastFixFeedback.value.targetId !== best.target.id) {
        lastFixFeedback.value = null;
      }
      scanResult.value = best;
    } else {
      scanResult.value = undefined;
    }
    view.value = 'results';
  };

  const openScanConfig = (): void => {
    scanConfigOpen.value = true;
  };

  const closeScanConfig = (): void => {
    scanConfigOpen.value = false;
  };

  const startScan = async (overrideTargetId?: string): Promise<void> => {
    const activeId = overrideTargetId ?? selectedTargetId.value;
    if (!activeId) return;
    selectedTargetId.value = activeId;
    const startedAt = Date.now();
    busy.value = true;
    error.value = '';
    notice.value = '';
    lastFixFeedback.value = null;
    viewingHistoricalSnapshot.value = false;
    batchState.active = false;
    progress.value = { type: 'scan-progress', scanId: '', phase: 'discovering', percent: 4, message: '正在初始化本地隔离扫描进程' };
    view.value = 'scanning';
    try {
      const result = await bridge.startScan(activeId, {
        enableOsvSupplyChain: scanOptions.enableOsvSupplyChain,
        enableOllamaReview: scanOptions.enableOllamaReview,
        includeSessionContext: scanOptions.includeSessionContext,
        probeLiveMcpState: scanOptions.probeLiveMcpState,
        includeInstalledExtensions: scanOptions.includeInstalledExtensions,
      });
      const elapsed = Date.now() - startedAt;
      if (elapsed < MIN_SINGLE_SCAN_VISUAL_MS) {
        progress.value = { type: 'scan-progress', scanId: result.id, phase: 'finalizing', percent: 100, message: '已完成全部 21 项静态与深度分析校验' };
        await new Promise<void>((resolve) => window.setTimeout(resolve, MIN_SINGLE_SCAN_VISUAL_MS - elapsed));
      }
      resultsByTarget[activeId] = result;
      updateTargetTimestamp(activeId, result.target.lastScanAt);
      scanResult.value = result;
      view.value = 'results';
    } catch (reason) {
      const message = toMessage(reason);
      if (message.includes('取消')) showNotice('扫描已取消。');
      else error.value = message;
      view.value = 'discovery';
    } finally {
      busy.value = false;
    }
  };

  const scanAllTargets = async (): Promise<void> => {
    if (targets.value.length === 0 || busy.value) return;
    busy.value = true;
    batchCancelled = false;
    error.value = '';
    notice.value = '';
    batchState.active = true;
    batchState.total = targets.value.length;
    batchState.currentIndex = 0;
    view.value = 'scanning';

    let scannedTargets = 0;
    let totalFindings = 0;
    let totalHigh = 0;

    try {
      for (const [idx, target] of targets.value.entries()) {
        if (batchCancelled) break;
        batchState.currentIndex = idx + 1;
        batchState.currentTargetName = target.name;
        selectedTargetId.value = target.id;
        progress.value = {
          type: 'scan-progress',
          scanId: '',
          phase: 'discovering',
          percent: Math.max(5, Math.round((idx / targets.value.length) * 100)),
          message: `正在体检 (${idx + 1}/${targets.value.length})：${target.name}`,
        };
        const result = await bridge.startScan(target.id, {
          enableOsvSupplyChain: scanOptions.enableOsvSupplyChain,
          enableOllamaReview: scanOptions.enableOllamaReview,
          includeSessionContext: scanOptions.includeSessionContext,
        probeLiveMcpState: scanOptions.probeLiveMcpState,
        includeInstalledExtensions: scanOptions.includeInstalledExtensions,
        });
        resultsByTarget[target.id] = result;
        updateTargetTimestamp(target.id, result.target.lastScanAt);
        scanResult.value = result;
        scannedTargets += 1;
        totalFindings += result.counts.total;
        totalHigh += result.counts.high;
      }
      if (!batchCancelled) {
        showNotice(`全机体检完成：已扫描 ${scannedTargets} 个智能体，累计发现 ${totalFindings} 项问题（高风险 ${totalHigh} 项）。`);
        view.value = 'discovery';
      }
    } catch (reason) {
      const message = toMessage(reason);
      if (batchCancelled || message.includes('取消')) showNotice(`批量体检已中止（已完成 ${scannedTargets} 个智能体）。`);
      else error.value = message;
      view.value = 'discovery';
    } finally {
      batchState.active = false;
      busy.value = false;
    }
  };

  const exportSarif = async (): Promise<void> => {
    if (!scanResult.value) return;
    error.value = '';
    try {
      const outcome = await bridge.exportSarif(scanResult.value.id);
      if (outcome.exported) showNotice('已导出 SARIF 2.1.0 标准扫描报告。');
    } catch (reason) {
      error.value = toMessage(reason);
    }
  };

  const recordFixOutcome = (beforeScore: number, transaction: RemediationTransaction): void => {
    const resolvedCount = transaction.rescan?.diff?.counts.resolved ?? transaction.changedCount;
    if (transaction.rescan) {
      const afterScore = computeSecurityScore(transaction.rescan, suppressedIds.value);
      scanResult.value = transaction.rescan;
      resultsByTarget[transaction.rescan.target.id] = transaction.rescan;
      updateTargetTimestamp(transaction.rescan.target.id, transaction.rescan.target.lastScanAt);
      lastFixFeedback.value = {
        transactionId: transaction.id,
        targetId: transaction.rescan.target.id,
        beforeScore,
        afterScore,
        resolvedCount,
        message: transaction.message,
        canUndo: transaction.status === 'applied',
      };
      showNotice('');
    } else {
      showNotice(`${transaction.message}${resolvedCount > 0 ? ` 复扫已确认解决 ${resolvedCount} 项风险。` : ''}`);
    }
  };

  const applySafeFixes = async (): Promise<void> => {
    if (!scanResult.value) return;
    const beforeScore = computeSecurityScore(scanResult.value, suppressedIds.value);
    busy.value = true;
    error.value = '';
    try {
      const plan = await bridge.planSafeFixes(scanResult.value.id);
      const transaction = await bridge.applySafeFixes(plan.id);
      recordFixOutcome(beforeScore, transaction);
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const openBatchWizard = async (): Promise<void> => {
    if (!scanResult.value || busy.value) return;
    error.value = '';
    try {
      pendingBatch.value = await bridge.previewBatchRemediation(scanResult.value.id);
    } catch (reason) {
      error.value = toMessage(reason);
    }
  };

  const closeBatchWizard = (): void => {
    pendingBatch.value = null;
  };

  const applyBatchSelection = async (findingIds: string[]): Promise<void> => {
    if (!scanResult.value || busy.value || findingIds.length === 0) return;
    const beforeScore = computeSecurityScore(scanResult.value, suppressedIds.value);
    busy.value = true;
    error.value = '';
    try {
      const plan = await bridge.planSelectedFixes(scanResult.value.id, findingIds);
      const transaction = await bridge.applySafeFixes(plan.id);
      pendingBatch.value = null;
      recordFixOutcome(beforeScore, transaction);
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const dismissFixFeedback = (): void => {
    lastFixFeedback.value = null;
  };

  const undoLastFix = async (): Promise<void> => {
    const feedback = lastFixFeedback.value;
    if (!feedback || !feedback.canUndo || busy.value) return;
    await rollback(feedback.transactionId);
    lastFixFeedback.value = null;
  };

  const requestMcpDisable = async (findingId: string): Promise<void> => {
    if (!scanResult.value || busy.value) return;
    error.value = '';
    try {
      pendingMcpDisable.value = await bridge.planMcpDisable(scanResult.value.id, findingId);
    } catch (reason) {
      error.value = toMessage(reason);
    }
  };

  const cancelMcpDisable = (): void => {
    pendingMcpDisable.value = null;
  };

  const confirmMcpDisable = async (): Promise<void> => {
    const preview = pendingMcpDisable.value;
    if (!preview || busy.value) return;
    busy.value = true;
    error.value = '';
    try {
      const transaction = await bridge.applySafeFixes(preview.planId);
      pendingMcpDisable.value = null;
      const resolvedCount = transaction.rescan?.diff?.counts.resolved ?? 0;
      showNotice(`${transaction.message}${resolvedCount > 0 ? ` 复扫已确认解决 ${resolvedCount} 项关联风险。` : ''}`);
      if (transaction.rescan) {
        scanResult.value = transaction.rescan;
        resultsByTarget[transaction.rescan.target.id] = transaction.rescan;
        updateTargetTimestamp(transaction.rescan.target.id, transaction.rescan.target.lastScanAt);
      }
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const requestRemediation = async (findingId: string): Promise<void> => {
    if (!scanResult.value || busy.value) return;
    error.value = '';
    try {
      pendingRemediation.value = await bridge.previewRemediation(scanResult.value.id, findingId);
    } catch (reason) {
      error.value = toMessage(reason);
    }
  };

  const cancelRemediation = (): void => {
    pendingRemediation.value = null;
  };

  const confirmRemediation = async (): Promise<void> => {
    const preview = pendingRemediation.value;
    if (!preview || !scanResult.value || busy.value) return;
    const beforeScore = computeSecurityScore(scanResult.value, suppressedIds.value);
    busy.value = true;
    error.value = '';
    try {
      const transaction = await bridge.applySafeFixes(preview.planId);
      pendingRemediation.value = null;
      recordFixOutcome(beforeScore, transaction);
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const trustFinding = async (findingId: string, scope: TrustScope): Promise<void> => {
    if (!scanResult.value || busy.value) return;
    busy.value = true;
    error.value = '';
    try {
      const outcome = await bridge.trustFinding(scanResult.value.id, findingId, scope);
      scanResult.value = outcome.rescan;
      resultsByTarget[outcome.rescan.target.id] = outcome.rescan;
      updateTargetTimestamp(outcome.rescan.target.id, outcome.rescan.target.lastScanAt);
      lastFixFeedback.value = null;
      trustEntries.value = await bridge.listTrustEntries();
      showNotice(scope === 'skill'
        ? '已按整个技能目录 SHA-256 指纹加入信任区（后续若文件被篡改将自动失效并重新检测）。'
        : '已按当前文件 SHA-256 指纹加入信任区（后续若文件被篡改将自动失效并重新检测）。');
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const openHistoricalScan = (result: ScanResult): void => {
    selectedTargetId.value = result.target.id;
    lastFixFeedback.value = null;
    const latest = resultsByTarget[result.target.id];
    viewingHistoricalSnapshot.value = !latest || latest.id !== result.id;
    scanResult.value = result;
    view.value = 'results';
  };

  const returnToLatestScan = (): void => {
    const current = scanResult.value;
    if (!current) return;
    const latest = resultsByTarget[current.target.id];
    viewingHistoricalSnapshot.value = false;
    if (latest) {
      scanResult.value = latest;
    } else {
      scanResult.value = undefined;
      view.value = 'discovery';
    }
  };

  const previewFinding = async (findingId: string): Promise<FindingPreview | null> => {
    if (!scanResult.value) return null;
    error.value = '';
    try {
      return await bridge.previewFinding(scanResult.value.id, findingId);
    } catch (reason) {
      error.value = toMessage(reason);
      return null;
    }
  };

  const revealFindingInFolder = async (findingId: string): Promise<void> => {
    if (!scanResult.value) return;
    error.value = '';
    try {
      await bridge.revealFindingInFolder(scanResult.value.id, findingId);
      showNotice('已在系统文件管理器中定位该文档。');
    } catch (reason) {
      error.value = toMessage(reason);
    }
  };

  const cancelScan = async (): Promise<void> => {
    if (view.value !== 'scanning') return;
    batchCancelled = true;
    try {
      await bridge.cancelActiveScan();
      showNotice('扫描已取消。');
      view.value = 'discovery';
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      batchState.active = false;
      busy.value = false;
    }
  };

  const refreshSecurityCenter = async (): Promise<void> => {
    const [txList, scansList, qList, tList] = await Promise.all([
      bridge.listHistory(),
      bridge.listScans(),
      bridge.listQuarantine(),
      bridge.listTrustEntries(),
    ]);
    history.value = txList;
    scanHistory.value = scansList;
    quarantineItems.value = qList;
    trustEntries.value = tList;
  };

  const showHistory = async (initialTab?: HistoryTab): Promise<void> => {
    error.value = '';
    showNotice('');
    try {
      await refreshSecurityCenter();
      if (initialTab) {
        historyInitialTab.value = initialTab;
      } else {
        const hasActiveQuarantine = quarantineItems.value.some((item) => item.status === 'quarantined');
        historyInitialTab.value = hasActiveQuarantine ? 'quarantine' : 'remediations';
      }
      view.value = 'history';
    } catch (reason) {
      error.value = toMessage(reason);
    }
  };

  const rollback = async (transactionId: string): Promise<void> => {
    busy.value = true;
    error.value = '';
    try {
      const rolledBack = await bridge.rollback(transactionId);
      await refreshSecurityCenter();
      lastFixFeedback.value = null;
      if (rolledBack.rescan) {
        resultsByTarget[rolledBack.rescan.target.id] = rolledBack.rescan;
        if (scanResult.value?.target.id === rolledBack.rescan.target.id) {
          scanResult.value = rolledBack.rescan;
        }
      }
      showNotice(`${rolledBack.message}${rolledBack.rescan ? ' 已自动复扫确认状态。' : ''}`);
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const restoreQuarantine = async (transactionId: string, alsoTrust = false, sourceRelativePath?: string): Promise<void> => {
    busy.value = true;
    error.value = '';
    try {
      const restored = await bridge.restoreQuarantine(transactionId, alsoTrust, sourceRelativePath);
      await refreshSecurityCenter();
      lastFixFeedback.value = null;
      if (restored.rescan) {
        resultsByTarget[restored.rescan.target.id] = restored.rescan;
        if (scanResult.value?.target.id === restored.rescan.target.id) {
          scanResult.value = restored.rescan;
        }
      }
      showNotice(restored.message);
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const purgeQuarantine = async (transactionId: string, sourceRelativePath?: string): Promise<void> => {
    busy.value = true;
    error.value = '';
    try {
      await bridge.purgeQuarantine(transactionId, sourceRelativePath);
      await refreshSecurityCenter();
      showNotice('已从隔离区彻底清理该样本并释放空间。');
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const removeTrustEntry = async (entryId: string): Promise<void> => {
    busy.value = true;
    error.value = '';
    try {
      const outcome = await bridge.removeTrustEntry(entryId);
      await refreshSecurityCenter();
      lastFixFeedback.value = null;
      if (outcome.rescan) {
        resultsByTarget[outcome.rescan.target.id] = outcome.rescan;
        updateTargetTimestamp(outcome.rescan.target.id, outcome.rescan.target.lastScanAt);
        if (scanResult.value?.target.id === outcome.rescan.target.id) {
          scanResult.value = outcome.rescan;
        }
      }
      showNotice('已移除该条信任规则，并已自动刷新安全状态。');
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const pruneStaleTrustEntries = async (): Promise<void> => {
    busy.value = true;
    error.value = '';
    try {
      const outcome = await bridge.pruneStaleTrustEntries();
      await refreshSecurityCenter();
      showNotice(outcome.removedCount > 0
        ? `已清理 ${outcome.removedCount} 条失效的信任规则。`
        : '当前没有失效的信任项。');
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const applyThemeToDom = (mode: ThemeMode): void => {
    document.documentElement.dataset.theme = mode;
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, mode);
    } catch {
      // Ignore storage failure.
    }
  };

  const toggleTheme = (): void => {
    theme.value = theme.value === 'dark' ? 'light' : 'dark';
    applyThemeToDom(theme.value);
  };

  const toggleSuppressFinding = (findingId: string): void => {
    const activeTargetId = scanResult.value?.target.id ?? selectedTargetId.value;
    const scopedKey = activeTargetId ? `${activeTargetId}::${findingId}` : findingId;
    const exists = suppressedIds.value.includes(scopedKey) || suppressedIds.value.includes(findingId);
    suppressedIds.value = exists
      ? suppressedIds.value.filter((id) => id !== scopedKey && id !== findingId)
      : [...suppressedIds.value.slice(-1999), scopedKey];
    try {
      window.localStorage.setItem(SUPPRESSED_STORAGE_KEY, JSON.stringify(suppressedIds.value));
    } catch {
      // Ignore storage failure.
    }
    showNotice(exists ? '已恢复对该风险项的关注。' : '已将该项标记为当前智能体临时隐藏（可随时恢复）。');
  };

  onMounted(() => {
    applyThemeToDom(theme.value);
    unsubscribe = bridge.onEvent((event) => {
      if (event.type === 'scan-progress') {
        if (batchState.active) {
          const base = ((batchState.currentIndex - 1) / Math.max(batchState.total, 1)) * 100;
          const slice = event.percent / Math.max(batchState.total, 1);
          progress.value = {
            ...event,
            percent: Math.min(99, Math.round(base + slice)),
            message: `[${batchState.currentIndex}/${batchState.total} ${batchState.currentTargetName}] ${event.message}`,
          };
        } else {
          progress.value = event;
        }
      }
    });
  });
  onBeforeUnmount(() => {
    if (noticeTimer !== undefined) window.clearTimeout(noticeTimer);
    unsubscribe?.();
  });

  return {
    view,
    theme,
    suppressedIds,
    targets,
    selectedTargetId,
    selectedTarget,
    isHistoricalSnapshot,
    discoveryCompleted,
    scanResult,
    resultsByTarget,
    scanOptions,
    batchState,
    progress,
    history,
    scanHistory,
    quarantineItems,
    trustEntries,
    historyInitialTab,
    pendingMcpDisable,
    pendingRemediation,
    pendingBatch,
    lastFixFeedback,
    scanConfigOpen,
    busy,
    error,
    notice,
    toggleTheme,
    toggleSuppressFinding,
    discoverAgents,
    chooseTarget,
    showDiscovery,
    showSecurity,
    openScanConfig,
    closeScanConfig,
    startScan,
    scanAllTargets,
    exportSarif,
    cancelScan,
    applySafeFixes,
    openBatchWizard,
    closeBatchWizard,
    applyBatchSelection,
    dismissFixFeedback,
    undoLastFix,
    requestMcpDisable,
    cancelMcpDisable,
    confirmMcpDisable,
    requestRemediation,
    cancelRemediation,
    confirmRemediation,
    trustFinding,
    openHistoricalScan,
    returnToLatestScan,
    previewFinding,
    revealFindingInFolder,
    showHistory,
    rollback,
    restoreQuarantine,
    purgeQuarantine,
    removeTrustEntry,
    pruneStaleTrustEntries,
  };
}

const toMessage = (reason: unknown): string => reason instanceof Error ? reason.message : '操作未完成，请稍后重试。';
