import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue';

import type {
  BatchRemediationPreview,
  EngineDiagnostics,
  FindingPreview,
  McpDisablePreview,
  OllamaProbeResult,
  QuarantineItem,
  RemediationPreview,
  RemediationTransaction,
  ReportExportFormat,
  RuleCatalogItem,
  ScanOptions,
  ScanProfileMode,
  ScanProgressEvent,
  ScanResult,
  TargetSummary,
  TrustEntry,
  TrustScope,
} from '../../shared/contracts';
import { demoBridge } from '../demo-bridge';
import { computeSecurityScore, summarizeEffectiveRisks } from '../utils/score';

export type AppView = 'discovery' | 'scanning' | 'results' | 'history' | 'settings';
export type HistoryTab = 'quarantine' | 'trust' | 'remediations' | 'scans';
export type SettingsSection = 'general' | 'engine' | 'rules' | 'storage' | 'about';
export type ThemeMode = 'light' | 'dark' | 'system';
export type ResolvedTheme = 'light' | 'dark';
export type UiDensity = 'comfortable' | 'compact';
export type BatchConcurrencyMode = 'auto' | 'eco' | 'fast';

export interface UiPreferences {
  density: UiDensity;
  autoDiscoverOnLaunch: boolean;
  autoExpandPreview: boolean;
  hideLowByDefault: boolean;
  rememberScanOptions: boolean;
  batchConcurrency: BatchConcurrencyMode;
  reportFormat: ReportExportFormat;
  redactExportPaths: boolean;
}

export interface FixClosureFeedback {
  transactionId: string;
  targetId: string;
  beforeScore: number;
  afterScore: number;
  resolvedCount: number;
  message: string;
  canUndo: boolean;
}

export interface BatchScanQueueItem {
  targetId: string;
  targetName: string;
  status: 'pending' | 'scanning' | 'done';
  highCount?: number;
  totalCount?: number;
}

export interface BatchScanState {
  active: boolean;
  currentIndex: number;
  total: number;
  currentTargetName: string;
  items: BatchScanQueueItem[];
}

const MIN_SINGLE_SCAN_VISUAL_MS = 650;
const THEME_STORAGE_KEY = 'agentsec:theme';
const SUPPRESSED_STORAGE_KEY = 'agentsec:suppressed-findings';
const UI_PREFS_STORAGE_KEY = 'agentsec:ui-prefs';
const SCAN_OPTIONS_STORAGE_KEY = 'agentsec:scan-options';
const DEFAULT_OLLAMA_URL = 'http://127.0.0.1:11434';

const DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024;

const DEFAULT_UI_PREFS: UiPreferences = {
  density: 'comfortable',
  autoDiscoverOnLaunch: false,
  autoExpandPreview: true,
  hideLowByDefault: false,
  rememberScanOptions: true,
  batchConcurrency: 'auto',
  reportFormat: 'html',
  redactExportPaths: true,
};

const loadUiPrefs = (): UiPreferences => {
  try {
    const raw = window.localStorage.getItem(UI_PREFS_STORAGE_KEY);
    if (!raw) return { ...DEFAULT_UI_PREFS };
    const parsed = JSON.parse(raw) as Partial<UiPreferences>;
    return {
      density: parsed.density === 'compact' ? 'compact' : 'comfortable',
      autoDiscoverOnLaunch: parsed.autoDiscoverOnLaunch === true,
      autoExpandPreview: parsed.autoExpandPreview !== false,
      hideLowByDefault: parsed.hideLowByDefault === true,
      rememberScanOptions: parsed.rememberScanOptions !== false,
      batchConcurrency: parsed.batchConcurrency === 'eco' || parsed.batchConcurrency === 'fast'
        ? parsed.batchConcurrency
        : 'auto',
      reportFormat: parsed.reportFormat === 'markdown' || parsed.reportFormat === 'sarif' || parsed.reportFormat === 'json'
        ? parsed.reportFormat
        : 'html',
      redactExportPaths: parsed.redactExportPaths !== false,
    };
  } catch {
    return { ...DEFAULT_UI_PREFS };
  }
};

export interface EditableScanOptions {
  scanProfile: ScanProfileMode;
  maxFileBytes: number;
  excludedPaths: string[];
  excludedTargetIds: string[];
  disabledRuleIds: string[];
  enableOsvSupplyChain: boolean;
  enableOllamaReview: boolean;
  ollamaBaseUrl: string;
  ollamaModel: string;
  includeSessionContext: boolean;
  probeLiveMcpState: boolean;
  includeInstalledExtensions: boolean;
}

const DEFAULT_SCAN_OPTIONS: EditableScanOptions = {
  scanProfile: 'standard',
  maxFileBytes: DEFAULT_MAX_FILE_BYTES,
  excludedPaths: [],
  excludedTargetIds: [],
  disabledRuleIds: [],
  enableOsvSupplyChain: false,
  enableOllamaReview: false,
  ollamaBaseUrl: DEFAULT_OLLAMA_URL,
  ollamaModel: '',
  includeSessionContext: false,
  probeLiveMcpState: false,
  includeInstalledExtensions: false,
};

const sanitizeStringArray = (value: unknown, max: number): string[] => {
  if (!Array.isArray(value)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of value) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
    if (out.length >= max) break;
  }
  return out;
};

const loadScanOptions = (remember: boolean): EditableScanOptions => {
  if (!remember) return { ...DEFAULT_SCAN_OPTIONS, excludedPaths: [], excludedTargetIds: [], disabledRuleIds: [] };
  try {
    const raw = window.localStorage.getItem(SCAN_OPTIONS_STORAGE_KEY);
    if (!raw) return { ...DEFAULT_SCAN_OPTIONS, excludedPaths: [], excludedTargetIds: [], disabledRuleIds: [] };
    const parsed = JSON.parse(raw) as Partial<EditableScanOptions>;
    const maxBytes = typeof parsed.maxFileBytes === 'number'
      && [512 * 1024, 2 * 1024 * 1024, 4 * 1024 * 1024].includes(parsed.maxFileBytes)
      ? parsed.maxFileBytes
      : DEFAULT_MAX_FILE_BYTES;
    return {
      scanProfile: parsed.scanProfile === 'quick' || parsed.scanProfile === 'deep' ? parsed.scanProfile : 'standard',
      maxFileBytes: maxBytes,
      excludedPaths: sanitizeStringArray(parsed.excludedPaths, 200),
      excludedTargetIds: sanitizeStringArray(parsed.excludedTargetIds, 200),
      disabledRuleIds: sanitizeStringArray(parsed.disabledRuleIds, 500),
      enableOsvSupplyChain: parsed.enableOsvSupplyChain === true,
      enableOllamaReview: parsed.enableOllamaReview === true,
      ollamaBaseUrl: typeof parsed.ollamaBaseUrl === 'string' && parsed.ollamaBaseUrl.trim()
        ? parsed.ollamaBaseUrl.trim()
        : DEFAULT_OLLAMA_URL,
      ollamaModel: typeof parsed.ollamaModel === 'string' ? parsed.ollamaModel.trim() : '',
      includeSessionContext: parsed.includeSessionContext === true,
      probeLiveMcpState: parsed.probeLiveMcpState === true,
      includeInstalledExtensions: parsed.includeInstalledExtensions === true,
    };
  } catch {
    return { ...DEFAULT_SCAN_OPTIONS, excludedPaths: [], excludedTargetIds: [], disabledRuleIds: [] };
  }
};

const loadInitialTheme = (): ThemeMode => {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'light' || saved === 'dark' || saved === 'system') return saved;
  } catch {
    // Ignore storage errors in restricted environments.
  }
  return 'light';
};

const detectSystemDark = (): boolean => {
  try {
    return typeof window.matchMedia === 'function'
      && window.matchMedia('(prefers-color-scheme: dark)').matches;
  } catch {
    return false;
  }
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
  const systemDark = ref<boolean>(detectSystemDark());
  const resolvedTheme = computed<ResolvedTheme>(() =>
    theme.value === 'system' ? (systemDark.value ? 'dark' : 'light') : theme.value,
  );
  const suppressedIds = ref<string[]>(loadSuppressedIds());
  const targets = ref<TargetSummary[]>([]);
  const selectedTargetId = ref('');
  const discoveryCompleted = ref(false);
  const scanResult = ref<ScanResult>();
  const resultsByTarget = reactive<Record<string, ScanResult>>({});
  const initialPrefs = loadUiPrefs();
  const uiPrefs = reactive<UiPreferences>(initialPrefs);
  const scanOptions = reactive<EditableScanOptions>(loadScanOptions(initialPrefs.rememberScanOptions));
  const settingsSection = ref<SettingsSection>('general');
  const diagnostics = ref<EngineDiagnostics | null>(null);
  const diagnosticsLoading = ref(false);
  const ruleCatalog = ref<RuleCatalogItem[]>([]);
  const ollamaProbe = ref<OllamaProbeResult | null>(null);
  const ollamaProbing = ref(false);
  const batchState = reactive<BatchScanState>({
    active: false,
    currentIndex: 0,
    total: 0,
    currentTargetName: '',
    items: [],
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
  let mediaQuery: MediaQueryList | undefined;
  let handleSystemThemeChange: ((event: MediaQueryListEvent) => void) | undefined;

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
      void bridge.listQuarantine().then((items) => { quarantineItems.value = items; }).catch(() => undefined);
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
      const chosenRaw = await bridge.chooseTarget();
      if (!chosenRaw) return;
      const chosenList = Array.isArray(chosenRaw) ? chosenRaw : [chosenRaw];
      if (chosenList.length === 0) return;

      const addedTargets: TargetSummary[] = [];
      for (const item of chosenList) {
        const existingIdx = targets.value.findIndex((existing) => existing.id === item.id);
        if (existingIdx >= 0) {
          targets.value[existingIdx] = item;
        } else {
          targets.value.push(item);
          addedTargets.push(item);
        }
      }

      const first = chosenList[0]!;
      selectedTargetId.value = first.id;
      discoveryCompleted.value = true;
      view.value = 'discovery';

      if (chosenList.length > 1) {
        const previewNames = chosenList.slice(0, 3).map((item) => item.name).join('、');
        const more = chosenList.length > 3 ? ` 等 ${chosenList.length} 项` : '';
        showNotice(`已在所选目录中自动发现并添加 ${chosenList.length} 个智能体实例（${previewNames}${more}）。`);
      } else if (addedTargets.length === 0) {
        showNotice(`「${first.name}」已在应用列表中。`);
      } else {
        showNotice(`已添加 ${first.name}。`);
      }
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

  const loadDiagnostics = async (): Promise<void> => {
    if (!bridge.getDiagnostics) return;
    diagnosticsLoading.value = true;
    try {
      diagnostics.value = await bridge.getDiagnostics();
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      diagnosticsLoading.value = false;
    }
  };

  const loadRuleCatalog = async (): Promise<void> => {
    if (!bridge.listRules || ruleCatalog.value.length > 0) return;
    try {
      ruleCatalog.value = await bridge.listRules();
    } catch {
      // Keep non-blocking if worker is busy.
    }
  };

  const showSettings = (section?: SettingsSection): void => {
    if (section) settingsSection.value = section;
    view.value = 'settings';
    void loadDiagnostics();
    void loadRuleCatalog();
  };

  const openScanConfig = (): void => {
    showSettings('engine');
  };

  const closeScanConfig = (): void => {
    scanConfigOpen.value = false;
  };

  const applyScanProfile = (profile: ScanProfileMode): void => {
    scanOptions.scanProfile = profile;
    if (profile === 'deep') {
      scanOptions.probeLiveMcpState = true;
      scanOptions.includeInstalledExtensions = true;
    } else if (profile === 'quick') {
      scanOptions.probeLiveMcpState = false;
      scanOptions.includeInstalledExtensions = false;
      scanOptions.includeSessionContext = false;
    }
  };

  const addExclusionPath = (rawPattern: string): void => {
    const cleaned = rawPattern.trim();
    if (!cleaned) return;
    if (scanOptions.excludedPaths.includes(cleaned)) {
      showNotice(`排除项「${cleaned}」已在列表中。`);
      return;
    }
    scanOptions.excludedPaths = [...scanOptions.excludedPaths, cleaned];
    showNotice(`已加入扫描排除项：${cleaned}`);
  };

  const removeExclusionPath = (pattern: string): void => {
    scanOptions.excludedPaths = scanOptions.excludedPaths.filter((item) => item !== pattern);
  };

  const pickExclusionDirectory = async (): Promise<void> => {
    if (!bridge.chooseExclusionDirectory) return;
    error.value = '';
    try {
      const chosen = await bridge.chooseExclusionDirectory();
      if (chosen) addExclusionPath(chosen);
    } catch (reason) {
      error.value = toMessage(reason);
    }
  };

  const toggleExcludedTarget = (targetId: string): void => {
    if (scanOptions.excludedTargetIds.includes(targetId)) {
      scanOptions.excludedTargetIds = scanOptions.excludedTargetIds.filter((id) => id !== targetId);
    } else {
      scanOptions.excludedTargetIds = [...scanOptions.excludedTargetIds, targetId];
    }
  };

  const toggleRuleDisabled = (ruleId: string): void => {
    if (scanOptions.disabledRuleIds.includes(ruleId)) {
      scanOptions.disabledRuleIds = scanOptions.disabledRuleIds.filter((id) => id !== ruleId);
    } else {
      scanOptions.disabledRuleIds = [...scanOptions.disabledRuleIds, ruleId];
    }
  };

  const resetAllRules = (): void => {
    scanOptions.disabledRuleIds = [];
    showNotice('已恢复启用全部内置安全规则。');
  };

  const buildScanOptionsPayload = (): ScanOptions => {
    const trimmedUrl = scanOptions.ollamaBaseUrl.trim();
    const trimmedModel = scanOptions.ollamaModel.trim();
    return {
      scanProfile: scanOptions.scanProfile,
      maxFileBytes: scanOptions.maxFileBytes,
      ...(scanOptions.excludedPaths.length > 0 ? { excludedPaths: [...scanOptions.excludedPaths] } : {}),
      ...(scanOptions.disabledRuleIds.length > 0 ? { disabledRuleIds: [...scanOptions.disabledRuleIds] } : {}),
      enableOsvSupplyChain: scanOptions.enableOsvSupplyChain,
      enableOllamaReview: scanOptions.enableOllamaReview,
      ...(trimmedUrl ? { ollamaBaseUrl: trimmedUrl } : {}),
      ...(trimmedModel ? { ollamaModel: trimmedModel } : {}),
      includeSessionContext: scanOptions.includeSessionContext,
      probeLiveMcpState: scanOptions.probeLiveMcpState,
      includeInstalledExtensions: scanOptions.includeInstalledExtensions,
    };
  };

  const resetScanOptionsToOffline = (): void => {
    scanOptions.scanProfile = 'standard';
    scanOptions.maxFileBytes = DEFAULT_MAX_FILE_BYTES;
    scanOptions.enableOsvSupplyChain = false;
    scanOptions.enableOllamaReview = false;
    scanOptions.includeSessionContext = false;
    scanOptions.probeLiveMcpState = false;
    scanOptions.includeInstalledExtensions = false;
    showNotice('已恢复默认标准扫描设置。');
  };

  const probeOllama = async (): Promise<void> => {
    if (!bridge.probeOllama) return;
    ollamaProbing.value = true;
    error.value = '';
    try {
      const result = await bridge.probeOllama(scanOptions.ollamaBaseUrl.trim() || DEFAULT_OLLAMA_URL);
      ollamaProbe.value = result;
      if (result.reachable && result.models.length > 0) {
        if (!scanOptions.ollamaModel || !result.models.includes(scanOptions.ollamaModel)) {
          scanOptions.ollamaModel = result.selectedModel ?? result.models[0] ?? '';
        }
        showNotice(`已连接本机 Ollama，检测到 ${result.models.length} 个可用模型。`);
      } else if (result.error) {
        error.value = result.error;
      }
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      ollamaProbing.value = false;
    }
  };

  const clearScanCache = async (): Promise<void> => {
    if (!bridge.clearScanCache || busy.value) return;
    busy.value = true;
    error.value = '';
    try {
      const outcome = await bridge.clearScanCache();
      await loadDiagnostics();
      const freedKb = Math.max(0, Math.round(outcome.freedBytes / 1024));
      showNotice(
        outcome.clearedFiles > 0 || outcome.clearedDeep > 0
          ? `已清理 ${outcome.clearedFiles.toLocaleString()} 条文件缓存（释放约 ${freedKb} KB），下次扫描将执行全量复检。`
          : '当前增量扫描缓存为空，无需清理。',
      );
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const openDataDirectory = async (): Promise<void> => {
    if (!bridge.openDataDirectory) return;
    error.value = '';
    try {
      await bridge.openDataDirectory();
    } catch (reason) {
      error.value = toMessage(reason);
    }
  };

  const clearAllSuppressedFindings = (): void => {
    const prevCount = suppressedIds.value.length;
    suppressedIds.value = [];
    try {
      window.localStorage.removeItem(SUPPRESSED_STORAGE_KEY);
    } catch {
      // Ignore storage errors.
    }
    showNotice(prevCount > 0 ? `已恢复全部 ${prevCount} 条临时隐藏告警。` : '当前没有临时隐藏项。');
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
    progress.value = { type: 'scan-progress', scanId: '', phase: 'discovering', percent: 4, message: '正在初始化本地安全扫描' };
    view.value = 'scanning';
    try {
      const result = await bridge.startScan(activeId, buildScanOptionsPayload());
      const elapsed = Date.now() - startedAt;
      if (elapsed < MIN_SINGLE_SCAN_VISUAL_MS) {
        progress.value = { type: 'scan-progress', scanId: result.id, phase: 'finalizing', percent: 100, message: '安全检测已完成，正在生成报告' };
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

  const HEAVY_TARGET_HINTS = ['workbuddy', 'agent-skills', 'agents', 'gemini', 'cc-switch', 'qoder', 'trae', 'cherry-studio'];
  const BATCH_SCAN_CONCURRENCY = 6;
  const activeBatchScanPercents = new Map<string, number>();

  const targetWeight = (t: TargetSummary): number => {
    const prev = resultsByTarget[t.id];
    if (prev) return prev.durationMs + prev.filesScanned * 10;
    const key = `${t.adapterId} ${t.name}`.toLowerCase();
    const hintIdx = HEAVY_TARGET_HINTS.findIndex((h) => key.includes(h));
    return hintIdx >= 0 ? (HEAVY_TARGET_HINTS.length - hintIdx) * 10_000 : 1_000;
  };

  const runBatchScan = async (targetList: readonly TargetSummary[], label: string): Promise<void> => {
    if (targetList.length === 0 || busy.value) return;
    busy.value = true;
    batchCancelled = false;
    error.value = '';
    notice.value = '';
    activeBatchScanPercents.clear();
    batchState.active = true;
    batchState.total = targetList.length;
    batchState.currentIndex = 0;
    batchState.items = targetList.map((t) => ({
      targetId: t.id,
      targetName: t.name,
      status: 'pending',
    }));
    view.value = 'scanning';

    let scannedTargets = 0;
    let totalFindings = 0;
    let totalHigh = 0;
    let firstError: unknown = null;

    // LPT (Longest Processing Time First) order so heaviest targets start immediately on parallel threads.
    const orderedWork = targetList
      .map((target, displayIdx) => ({ target, displayIdx, weight: targetWeight(target) }))
      .sort((a, b) => b.weight - a.weight);

    let nextWorkCursor = 0;
    const scanOptsSnapshot: ScanOptions = buildScanOptionsPayload();

    const refreshBatchProgress = (): void => {
      const runningNames = batchState.items
        .filter((i) => i.status === 'scanning')
        .map((i) => i.targetName);
      batchState.currentIndex = Math.min(targetList.length, scannedTargets + (runningNames.length > 0 ? 1 : 0));
      batchState.currentTargetName = runningNames.length > 1
        ? `${runningNames[0]} 等 ${runningNames.length} 个应用`
        : (runningNames[0] ?? batchState.currentTargetName);
      const basePct = (scannedTargets / Math.max(targetList.length, 1)) * 100;
      let activeSlice = 0;
      for (const p of activeBatchScanPercents.values()) {
        activeSlice += p / Math.max(targetList.length, 1);
      }
      const nextPercent = Math.max(
        progress.value.percent,
        Math.min(99, Math.max(4, Math.round(basePct + activeSlice))),
      );
      progress.value = {
        ...progress.value,
        percent: scannedTargets >= targetList.length ? 100 : nextPercent,
        message: runningNames.length > 0
          ? `正在扫描 (${scannedTargets}/${targetList.length})：${runningNames.slice(0, 3).join('、')}`
          : `已完成 ${scannedTargets}/${targetList.length} 个应用扫描`,
      };
    };

    const workerLoop = async (): Promise<void> => {
      while (!batchCancelled && firstError === null) {
        const workIndex = nextWorkCursor;
        if (workIndex >= orderedWork.length) break;
        nextWorkCursor += 1;
        const { target, displayIdx } = orderedWork[workIndex]!;
        const queueItem = batchState.items[displayIdx];
        if (queueItem) queueItem.status = 'scanning';
        selectedTargetId.value = target.id;
        refreshBatchProgress();
        try {
          const result = await bridge.startScan(target.id, scanOptsSnapshot);
          activeBatchScanPercents.delete(result.id);
          resultsByTarget[target.id] = result;
          updateTargetTimestamp(target.id, result.target.lastScanAt);
          scanResult.value = result;
          const effective = summarizeEffectiveRisks(result, suppressedIds.value);
          if (queueItem) {
            queueItem.status = 'done';
            queueItem.highCount = effective.high;
            queueItem.totalCount = effective.total;
          }
          scannedTargets += 1;
          totalFindings += effective.total;
          totalHigh += effective.high;
          refreshBatchProgress();
        } catch (err) {
          if (firstError === null) firstError = err;
          break;
        }
      }
    };

    try {
      const configuredLimit = uiPrefs.batchConcurrency === 'eco'
        ? 2
        : uiPrefs.batchConcurrency === 'fast'
          ? 6
          : Math.min(BATCH_SCAN_CONCURRENCY, Math.max(2, Math.floor((navigator.hardwareConcurrency || 8) / 2)));
      const concurrency = Math.min(configuredLimit, orderedWork.length);
      await Promise.all(Array.from({ length: concurrency }, () => workerLoop()));
      if (firstError !== null) throw firstError;
      if (!batchCancelled) {
        showNotice(`${label}完成：共扫描 ${scannedTargets} 个应用，发现 ${totalFindings} 项风险（高风险 ${totalHigh} 项）。`);
        view.value = 'discovery';
      }
    } catch (reason) {
      const message = toMessage(reason);
      if (batchCancelled || message.includes('取消')) showNotice(`批量扫描已停止（已完成 ${scannedTargets} 个应用）。`);
      else error.value = message;
      view.value = 'discovery';
    } finally {
      activeBatchScanPercents.clear();
      batchState.active = false;
      busy.value = false;
    }
  };

  const scanAllTargets = async (): Promise<void> => {
    const excluded = new Set(scanOptions.excludedTargetIds);
    const eligible = targets.value.filter((t) => !excluded.has(t.id));
    if (eligible.length === 0) {
      showNotice('所有已识别应用均在排除列表中，请在「设置 → 排除与规则」调整后再扫描。');
      return;
    }
    await runBatchScan(eligible, '全部扫描');
  };

  const scanUnscannedTargets = async (): Promise<void> => {
    const excluded = new Set(scanOptions.excludedTargetIds);
    const unscanned = targets.value.filter((t) => !resultsByTarget[t.id] && !excluded.has(t.id));
    if (unscanned.length === 0) {
      showNotice('没有需要扫描的未检应用。');
      return;
    }
    await runBatchScan(unscanned, '未检项扫描');
  };

  const exportSarif = async (): Promise<void> => {
    if (!scanResult.value) return;
    error.value = '';
    try {
      const format = uiPrefs.reportFormat;
      const redactPaths = uiPrefs.redactExportPaths;
      const outcome = bridge.exportReport
        ? await bridge.exportReport(scanResult.value.id, { format, redactPaths })
        : await bridge.exportSarif(scanResult.value.id);
      if (outcome.exported) {
        const formatLabel: Record<ReportExportFormat, string> = {
          html: 'HTML 可视化',
          markdown: 'Markdown 摘要',
          sarif: 'SARIF 2.1.0',
          json: 'JSON 结构化',
        };
        showNotice(`已导出 ${formatLabel[format]} 安全报告${redactPaths ? '（已自动隐藏本机路径）' : ''}。`);
      }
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
      void bridge.listQuarantine().then((items) => { quarantineItems.value = items; }).catch(() => undefined);
      void bridge.listHistory().then((items) => { history.value = items; }).catch(() => undefined);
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
        ? '已将该技能目录加入信任名单（如文件内容后续发生变化，将自动重新检查）。'
        : '已将该项加入信任名单（如文件内容后续发生变化，将自动重新检查）。');
    } catch (reason) {
      error.value = toMessage(reason);
    } finally {
      busy.value = false;
    }
  };

  const confirmBaselineDrift = async (findingId: string): Promise<void> => {
    if (!scanResult.value || busy.value || !bridge.confirmBaselineDrift) return;
    busy.value = true;
    error.value = '';
    try {
      const updated = await bridge.confirmBaselineDrift(scanResult.value.id, findingId);
      scanResult.value = updated;
      resultsByTarget[updated.target.id] = updated;
      updateTargetTimestamp(updated.target.id, updated.target.lastScanAt);
      lastFixFeedback.value = null;
      showNotice('已确认为正常更新，后续不再就此项重复提醒。');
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
    try {
      return await bridge.previewFinding(scanResult.value.id, findingId);
    } catch {
      // Non-text, virtual, or oversized files cannot render inline text preview;
      // fail quietly without triggering an alarming global error toast.
      return null;
    }
  };

  const revealFindingInFolder = async (findingId: string): Promise<void> => {
    if (!scanResult.value) return;
    error.value = '';
    try {
      await bridge.revealFindingInFolder(scanResult.value.id, findingId);
      showNotice('已在文件夹中打开所在位置。');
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
      showNotice('已从隔离区彻底删除该文件。');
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
    const effective: ResolvedTheme = mode === 'system' ? (systemDark.value ? 'dark' : 'light') : mode;
    document.documentElement.dataset.theme = effective;
    document.documentElement.dataset.themePref = mode;
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, mode);
    } catch {
      // Ignore storage failure.
    }
    void bridge.setWindowTheme?.(mode).catch(() => undefined);
  };

  const setTheme = (mode: ThemeMode): void => {
    theme.value = mode;
    applyThemeToDom(mode);
  };

  const toggleTheme = (): void => {
    const next: ThemeMode = theme.value === 'light' ? 'dark' : theme.value === 'dark' ? 'system' : 'light';
    setTheme(next);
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
    showNotice(exists ? '已取消隐藏，恢复显示该风险项。' : '已将该项标记为当前智能体临时隐藏（可随时恢复）。');
  };

  const applyDensityToDom = (density: UiDensity): void => {
    document.documentElement.dataset.density = density;
  };

  watch(
    () => ({ ...uiPrefs }),
    (next) => {
      applyDensityToDom(next.density);
      try {
        window.localStorage.setItem(UI_PREFS_STORAGE_KEY, JSON.stringify(next));
        if (!next.rememberScanOptions) {
          window.localStorage.removeItem(SCAN_OPTIONS_STORAGE_KEY);
        } else {
          window.localStorage.setItem(SCAN_OPTIONS_STORAGE_KEY, JSON.stringify({ ...scanOptions }));
        }
      } catch {
        // Ignore storage failure.
      }
    },
    { deep: true },
  );

  watch(
    () => ({ ...scanOptions }),
    (next) => {
      if (!uiPrefs.rememberScanOptions) return;
      try {
        window.localStorage.setItem(SCAN_OPTIONS_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage failure.
      }
    },
    { deep: true },
  );

  onMounted(() => {
    applyDensityToDom(uiPrefs.density);
    if (typeof window.matchMedia === 'function') {
      mediaQuery = window.matchMedia('(prefers-color-scheme: dark)');
      systemDark.value = mediaQuery.matches;
      handleSystemThemeChange = (event: MediaQueryListEvent): void => {
        systemDark.value = event.matches;
        if (theme.value === 'system') {
          document.documentElement.dataset.theme = event.matches ? 'dark' : 'light';
        }
      };
      mediaQuery.addEventListener?.('change', handleSystemThemeChange);
    }
    applyThemeToDom(theme.value);
    void bridge.listQuarantine().then((items) => { quarantineItems.value = items; }).catch(() => undefined);
    if (uiPrefs.autoDiscoverOnLaunch && !discoveryCompleted.value && !busy.value) {
      void discoverAgents();
    }
    unsubscribe = bridge.onEvent((event) => {
      if (event.type === 'scan-progress') {
        if (batchState.active) {
          if (event.scanId) activeBatchScanPercents.set(event.scanId, event.percent);
          const doneCount = batchState.items.filter((i) => i.status === 'done').length;
          const base = (doneCount / Math.max(batchState.total, 1)) * 100;
          let activeSlice = 0;
          for (const p of activeBatchScanPercents.values()) {
            activeSlice += p / Math.max(batchState.total, 1);
          }
          const nextPct = Math.max(progress.value.percent, Math.min(99, Math.round(base + activeSlice)));
          progress.value = {
            ...event,
            percent: nextPct,
            message: `[${doneCount}/${batchState.total} 已完成 · ${batchState.currentTargetName}] ${event.message}`,
          };
        } else {
          progress.value = event;
        }
      }
    });
  });
  onBeforeUnmount(() => {
    if (noticeTimer !== undefined) window.clearTimeout(noticeTimer);
    if (mediaQuery && handleSystemThemeChange) {
      mediaQuery.removeEventListener?.('change', handleSystemThemeChange);
    }
    unsubscribe?.();
  });

  return {
    view,
    theme,
    resolvedTheme,
    suppressedIds,
    targets,
    selectedTargetId,
    selectedTarget,
    isHistoricalSnapshot,
    discoveryCompleted,
    scanResult,
    resultsByTarget,
    uiPrefs,
    scanOptions,
    settingsSection,
    diagnostics,
    diagnosticsLoading,
    ruleCatalog,
    ollamaProbe,
    ollamaProbing,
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
    setTheme,
    toggleTheme,
    toggleSuppressFinding,
    clearAllSuppressedFindings,
    discoverAgents,
    chooseTarget,
    showDiscovery,
    showSecurity,
    showSettings,
    openScanConfig,
    closeScanConfig,
    applyScanProfile,
    addExclusionPath,
    removeExclusionPath,
    pickExclusionDirectory,
    toggleExcludedTarget,
    toggleRuleDisabled,
    resetAllRules,
    resetScanOptionsToOffline,
    loadDiagnostics,
    loadRuleCatalog,
    clearScanCache,
    probeOllama,
    openDataDirectory,
    startScan,
    scanAllTargets,
    scanUnscannedTargets,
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
    confirmBaselineDrift,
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

const toMessage = (reason: unknown): string => {
  if (!(reason instanceof Error)) return '操作未完成，请稍后重试。';
  return reason.message.replace(/^Error invoking remote method '[^']+':\s*(?:Error:\s*)?/i, '').trim() || '操作未完成，请稍后重试。';
};
