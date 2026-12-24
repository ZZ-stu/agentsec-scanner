<script setup lang="ts">
import {
  AlertTriangle,
  BarChart3,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ChevronsDownUp,
  ChevronsUpDown,
  CircleAlert,
  Copy,
  CornerUpLeft,
  Cpu,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  Fingerprint,
  FolderOpen,
  Info,
  Layers,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  X,
} from '@lucide/vue';
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import type {
  AnalyzerStatus,
  Finding,
  FindingPreview,
  InstructionAsset,
  LlmSemanticReview,
  ReportExportFormat,
  ScanCategory,
  ScanResult,
  TrustScope,
} from '../../shared/contracts';
import type { FixClosureFeedback, HistoryTab } from '../composables/use-scanner';
import {
  computeSecurityScore,
  getSubstantiveIncompleteAnalyzers,
  getSubstantiveSkippedFileCount,
  hasSubstantiveCoverageGap,
  isFindingSuppressed,
  isPlatformNotApplicableDegradation,
  isStandaloneCapabilityNotice,
} from '../utils/score';
import { highlightCodeLine } from '../utils/code-highlight';
import { useAnimatedNumber } from '../utils/use-animated-number';
import AgentAvatar from './AgentAvatar.vue';

const props = defineProps<{
  result: ScanResult;
  suppressedIds: readonly string[];
  isHistoricalSnapshot?: boolean;
  autoExpandPreview?: boolean;
  hideLowByDefault?: boolean;
  reportFormat?: ReportExportFormat;
  modalOpen?: boolean;
  busy: boolean;
  query: string;
  lastFixFeedback: FixClosureFeedback | null;
  loadPreview: (findingId: string) => Promise<FindingPreview | null>;
}>();

const exportFormatLabel = computed(() => {
  const fmt = props.reportFormat ?? 'html';
  return fmt === 'markdown' ? 'MD' : fmt.toUpperCase();
});

const emit = defineEmits<{
  fix: [];
  'open-batch-wizard': [];
  'undo-last-fix': [];
  'dismiss-feedback': [];
  'return-latest': [];
  'open-security-center': [tab: HistoryTab];
  'export-sarif': [];
  'toggle-suppress': [findingId: string];
  'trust-finding': [findingId: string, scope: TrustScope];
  'confirm-drift': [findingId: string];
  'disable-mcp': [findingId: string];
  'remediate-finding': [findingId: string];
  'reveal-finding': [findingId: string];
}>();

const severityLabel: Record<Finding['severity'], string> = { high: '高风险', medium: '中风险', low: '低风险' };
const categoryLabel: Record<ScanCategory, string> = { configuration: '配置', skill: '技能', mcp: 'MCP', memory: '记忆', secret: '密钥' };
const recipeActionLabels: Record<string, string> = {
  'tighten-file-permissions': '收紧权限',
  'strip-unicode-poisoning': '清除隐写字符',
  'add-mcp-timeout': '补全超时保护',
  'redact-mcp-secrets': '改用环境变量',
  'harden-json-config': '加固配置',
  'harden-toml-config': '加固配置',
  'harden-subagent-permissions': '收敛子代理权限',
  'remove-dangerous-hook': '移除危险 Hook',
  'disable-mcp-server': '停用此 MCP',
  'quarantine-skill': '隔离此技能',
  'quarantine-file': '隔离此文件',
};
const recipeButtonLabel = (recipeId: string | undefined): string =>
  (recipeId ? recipeActionLabels[recipeId] : undefined) ?? '预览修复';
const isRugPullFinding = (finding: Finding): boolean =>
  finding.ruleId === 'SKILL-RUG-PULL-DETECTED' || finding.ruleId === 'MCP-RUG-PULL-DETECTED';
const analyzerStatusLabel: Record<AnalyzerStatus, string> = { completed: '已完成', degraded: '部分检查', skipped: '未启用' };
const verdictLabel: Record<LlmSemanticReview['verdict'], string> = {
  confirmed: '本地模型复核：高置信真实风险',
  benign: '本地模型复核：可能是正常安全说明（疑似误报）',
  uncertain: '本地模型复核：建议人工核实',
};

const activeTab = ref<'findings' | 'diff' | 'inventory' | 'owasp' | 'engines'>('findings');
const inventoryAgents = computed(() => props.result.inventory?.agents ?? []);
const inventoryExtensions = computed(() => props.result.inventory?.extensions ?? []);
const inventoryHooks = computed(() => props.result.inventory?.hooks ?? []);
const inventoryInstructions = computed(() => props.result.inventory?.instructions ?? []);
const inventoryMemories = computed(() => props.result.inventory?.memories ?? []);
const exposureSummary = computed(() => {
  if (props.result.inventory?.exposureSummary) return props.result.inventory.exposureSummary;
  const enabledMcps = inventoryExtensions.value.filter((ext) => ext.kind === 'mcp' && ext.enabled).length;
  const skillsAndPlugins = inventoryExtensions.value.filter((ext) => ext.kind !== 'mcp').length;
  return {
    tier1ExecutionCount: enabledMcps + inventoryHooks.value.length + inventoryAgents.value.length,
    tier2InstructionExtensionCount: skillsAndPlugins + inventoryInstructions.value.length,
    tier3DataSupplyChainCount: inventoryMemories.value.length,
    recommendations: [],
  };
});
const inventoryDeclaredExtensions = computed(() =>
  inventoryExtensions.value.filter((ext) => ext.discoveryOrigin === 'declared'),
);
const inventoryDiskExtensions = computed(() =>
  inventoryExtensions.value.filter((ext) => ext.discoveryOrigin === 'disk'),
);
const excludedExtensionAreas = computed(() => props.result.inventory?.excludedExtensionAreas ?? []);
const mcpReconciliation = computed(() => props.result.inventory?.mcpReconciliation ?? []);
const inventoryTotal = computed(
  () =>
    inventoryAgents.value.length
    + inventoryExtensions.value.length
    + inventoryHooks.value.length
    + inventoryInstructions.value.length
    + inventoryMemories.value.length,
);
const hasInventoryArtifacts = computed(
  () => inventoryTotal.value > 0 || mcpReconciliation.value.length > 0 || excludedExtensionAreas.value.length > 0,
);
const hasDiffChanges = computed(() =>
  Boolean(
    props.result.diff
      && (props.result.diff.counts.new > 0
        || props.result.diff.counts.resolved > 0
        || props.result.diff.counts.unverified > 0),
  ),
);
const mcpReconcileLabel: Record<'matched' | 'declared-only' | 'undeclared-observed' | 'disabled-but-observed' | 'disabled' | 'approval-only', string> = {
  matched: '正常运行',
  'declared-only': '仅写入配置',
  'undeclared-observed': '未配置却在运行',
  'disabled-but-observed': '已停用但仍在运行',
  disabled: '已停用',
  'approval-only': '历史授权残留',
};
const mcpReconcileTone: Record<'matched' | 'declared-only' | 'undeclared-observed' | 'disabled-but-observed' | 'disabled' | 'approval-only', string> = {
  matched: 'clean',
  'declared-only': 'medium',
  'undeclared-observed': 'medium',
  'disabled-but-observed': 'high',
  disabled: 'neutral',
  'approval-only': 'neutral',
};
const mcpSourceLabel: Record<'host-snapshot' | 'host-cli' | 'approval-record', string> = {
  'host-snapshot': '运行记录',
  'host-cli': '命令行核验',
  'approval-record': '历史授权记录',
};
const mcpScopeLabel: Record<'project-workspace' | 'user-host' | 'host-global', string> = {
  'project-workspace': '项目目录',
  'user-host': '当前用户',
  'host-global': '全局环境',
};
const extensionKindLabel: Record<'mcp' | 'skill' | 'plugin', string> = {
  mcp: 'MCP 服务',
  skill: 'Skill 扩展',
  plugin: '插件',
};
const auditStatusLabel: Record<'scanned' | 'partial' | 'metadata-only' | 'not-scanned', string> = {
  scanned: '已全面检查',
  partial: '部分已检查',
  'metadata-only': '仅核查配置',
  'not-scanned': '未检查源码',
};
const instructionFormatLabel: Record<InstructionAsset['format'], string> = {
  'claude-md': 'Claude 指令 (CLAUDE.md)',
  'agents-md': '代理规范 (AGENTS.md)',
  'gemini-md': 'Gemini 指令 (GEMINI.md)',
  'cursor-rules': 'Cursor 规则',
  'windsurf-rules': 'Windsurf 规则',
  'cline-rules': 'Cline 规则',
  'copilot-instructions': 'Copilot 指令',
  'other-instruction': '自定义规则指令',
};
const formatByteSize = (bytes: number): string => {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
};
const newFingerprintSet = computed(() => new Set(props.result.diff?.newFingerprints ?? []));
const isNewFinding = (finding: Finding): boolean =>
  Boolean(finding.fingerprint && newFingerprintSet.value.has(finding.fingerprint));
const severityFilter = ref<'all' | Finding['severity'] | 'fixable' | 'notices' | 'suppressed'>('all');
const categoryFilter = ref<'all' | ScanCategory>('all');
const owaspFilter = ref<string>('');
const inventorySubTab = ref<'all' | 'agents' | 'hooks' | 'mcp' | 'extensions' | 'instructions' | 'memories' | 'excluded'>('all');
const engineFilter = ref<'all' | 'findings' | 'incomplete'>('all');
const selectedFindingId = ref<string>('');
const expandedGroups = ref<Record<string, boolean>>({});
const activePreview = ref<FindingPreview | null>(null);
const previewCollapsed = ref(props.autoExpandPreview === false);
const previewLoading = ref(false);

watch(
  () => props.autoExpandPreview,
  (next) => {
    if (next === false) {
      previewCollapsed.value = true;
    } else if (next === true) {
      previewCollapsed.value = false;
      if (selectedFindingId.value && activePreview.value?.findingId !== selectedFindingId.value) {
        void loadFindingPreview(selectedFindingId.value);
      }
    }
  },
);
const copiedField = ref<string>('');
const trustMenuOpen = ref(false);
const trustMenuWrap = ref<HTMLElement | null>(null);
let previewRequestToken = 0;
let copyTimer: number | undefined;

const loadFindingPreview = async (findingId: string): Promise<void> => {
  const token = ++previewRequestToken;
  previewLoading.value = true;
  try {
    const preview = await props.loadPreview(findingId);
    if (token === previewRequestToken) {
      activePreview.value = preview;
    }
  } finally {
    if (token === previewRequestToken) {
      previewLoading.value = false;
    }
  }
};

watch(selectedFindingId, (nextId) => {
  activePreview.value = null;
  trustMenuOpen.value = false;
  if (nextId && !previewCollapsed.value && activeTab.value === 'findings') {
    void loadFindingPreview(nextId);
  }
});

const copyText = async (field: string, value: string): Promise<void> => {
  try {
    await navigator.clipboard.writeText(value);
    copiedField.value = field;
    if (copyTimer !== undefined) window.clearTimeout(copyTimer);
    copyTimer = window.setTimeout(() => {
      if (copiedField.value === field) copiedField.value = '';
    }, 1600);
  } catch {
    // Ignore clipboard failure in restricted contexts.
  }
};

const handleOutsidePointerDown = (event: PointerEvent): void => {
  if (!trustMenuOpen.value) return;
  const target = event.target as Node | null;
  if (target && trustMenuWrap.value && !trustMenuWrap.value.contains(target)) {
    trustMenuOpen.value = false;
  }
};

const handleTriageKeydown = (event: KeyboardEvent): void => {
  if (props.modalOpen) return;
  if (event.key === 'Escape' && trustMenuOpen.value) {
    trustMenuOpen.value = false;
    return;
  }
  if (activeTab.value !== 'findings' || filteredFindings.value.length === 0) return;
  const tag = (event.target as HTMLElement | null)?.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
  if (event.metaKey || event.ctrlKey || event.altKey) return;

  if (event.key === 'ArrowDown' || event.key === 'j') {
    event.preventDefault();
    const list = flatNavigableFindings.value;
    const idx = list.findIndex((f) => f.id === selectedFinding.value?.id);
    const next = list[(idx + 1) % list.length];
    if (next) {
      selectedFindingId.value = next.id;
      ensureGroupExpandedForFinding(next);
    }
  } else if (event.key === 'ArrowUp' || event.key === 'k') {
    event.preventDefault();
    const list = flatNavigableFindings.value;
    const idx = list.findIndex((f) => f.id === selectedFinding.value?.id);
    const prev = list[(idx - 1 + list.length) % list.length];
    if (prev) {
      selectedFindingId.value = prev.id;
      ensureGroupExpandedForFinding(prev);
    }
  }
};

onMounted(() => {
  window.addEventListener('pointerdown', handleOutsidePointerDown);
  window.addEventListener('keydown', handleTriageKeydown);
});

onBeforeUnmount(() => {
  window.removeEventListener('pointerdown', handleOutsidePointerDown);
  window.removeEventListener('keydown', handleTriageKeydown);
  if (copyTimer !== undefined) window.clearTimeout(copyTimer);
});

const toggleCodePreview = async (findingId: string): Promise<void> => {
  if (activePreview.value?.findingId === findingId && !previewCollapsed.value) {
    previewCollapsed.value = true;
    return;
  }
  previewCollapsed.value = false;
  if (activePreview.value?.findingId !== findingId) {
    await loadFindingPreview(findingId);
  }
};

const drillDownOwasp = (tag: string): void => {
  owaspFilter.value = tag;
  severityFilter.value = 'all';
  categoryFilter.value = 'all';
  activeTab.value = 'findings';
};

const OPTIONAL_ENHANCER_IDS = new Set([
  'supply-chain-osv',
  'ollama-semantic-review',
  'session-context-audit',
  'installed-extension-code',
]);

const isSuppressed = (findingId: string): boolean =>
  isFindingSuppressed(props.result.target.id, findingId, props.suppressedIds);
const isEmptyScan = computed(() => props.result.filesScanned === 0);
const coreAnalyzers = computed(() =>
  props.result.coverage.analyzers.filter(
    (item) => !OPTIONAL_ENHANCER_IDS.has(item.id) && !isPlatformNotApplicableDegradation(item),
  ),
);
const completedCoreAnalyzers = computed(() => coreAnalyzers.value.filter((item) => item.status === 'completed'));
const incompleteCoreAnalyzers = computed(() => getSubstantiveIncompleteAnalyzers(props.result));
const optionalSkippedAnalyzers = computed(() =>
  props.result.coverage.analyzers.filter((item) => OPTIONAL_ENHANCER_IDS.has(item.id) && item.status === 'skipped'),
);
const substantiveSkippedCount = computed(() => getSubstantiveSkippedFileCount(props.result));
const isPartialCoverage = computed(() => hasSubstantiveCoverageGap(props.result));

const activeFindings = computed(() =>
  props.result.findings.filter((f) => !isSuppressed(f.id)),
);
const capabilityNotices = computed(() =>
  activeFindings.value.filter((f) => isStandaloneCapabilityNotice(f, activeFindings.value)),
);
const riskFindings = computed(() =>
  activeFindings.value.filter((f) => !isStandaloneCapabilityNotice(f, activeFindings.value)),
);
const suppressedFindingsCount = computed(() =>
  props.result.findings.length - activeFindings.value.length,
);

const activeCounts = computed(() => ({
  high: riskFindings.value.filter((f) => f.severity === 'high').length,
  medium: riskFindings.value.filter((f) => f.severity === 'medium').length,
  low: riskFindings.value.filter((f) => f.severity === 'low').length,
  total: riskFindings.value.length,
  notices: capabilityNotices.value.length,
  safelyFixable: riskFindings.value.filter((f) => f.fixability === 'safe').length,
  actionable: riskFindings.value.filter((f) => Boolean(f.recipeId)).length,
}));

const stripRootTag = (relativePath: string): string =>
  relativePath.replace(/^\[[^\]]+\]\//, '');

const isSkillScopedPath = (relativePath: string): boolean => {
  const inner = stripRootTag(relativePath);
  if (/(?:^|\/)(?:skills\/\.system|builtin\/skills)\//i.test(inner)) return false;
  return /(?:^|\/)(?:skills?|skill-src|buddy-skill-store)\/(?:\.[^/]+\/[^/]+|[^/.][^/]*)(?:\/|$)/i.test(inner);
};

const canFingerprintTrust = (finding: Finding): boolean => {
  const rel = finding.evidence.relativePath?.trim() ?? '';
  if (!rel) return false;
  if (rel.startsWith('[')) {
    return /^\[[^\]]+\]\/.+$/.test(rel);
  }
  return true;
};

const securityScore = computed(() => computeSecurityScore(props.result, props.suppressedIds));

const scoreTone = computed<'clean' | 'medium' | 'high' | 'empty'>(() => {
  if (isEmptyScan.value) return 'empty';
  if (isPartialCoverage.value && (incompleteCoreAnalyzers.value.length > 0 || substantiveSkippedCount.value > 0)) {
    return securityScore.value < 60 ? 'high' : 'medium';
  }
  if (securityScore.value >= 85) return 'clean';
  if (securityScore.value >= 60) return 'medium';
  return 'high';
});

const heroBannerTone = computed<'tone-idle' | 'tone-high' | 'tone-medium' | 'tone-clean'>(() => {
  if (isEmptyScan.value) return 'tone-idle';
  if (activeCounts.value.high > 0) return 'tone-high';
  if (activeCounts.value.total > 0) return 'tone-medium';
  return 'tone-clean';
});

const animatedScore = useAnimatedNumber(
  () => (isEmptyScan.value ? null : securityScore.value),
  { duration: 480, startFromZero: true },
);

const scoreDashOffset = computed(() => {
  const circumference = 2 * Math.PI * 20;
  const val = animatedScore.value ?? 0;
  return circumference * (1 - Math.max(0, Math.min(100, val)) / 100);
});

const headerTitle = computed(() => {
  if (isEmptyScan.value) return '未检测到可扫描的配置文件';
  if (activeCounts.value.total > 0) return `发现 ${activeCounts.value.total} 项安全风险`;
  if (activeCounts.value.notices > 0) return '未发现高危隐患';
  if (suppressedFindingsCount.value > 0 || (props.result.trustedSuppressedCount ?? 0) > 0) return '所有风险项均已处理或加入信任';
  return isPartialCoverage.value ? '已检查范围内未发现安全问题' : '本次扫描未发现安全问题';
});

const categoryCounts = computed(() => {
  const counts: Record<ScanCategory, number> = { configuration: 0, skill: 0, mcp: 0, memory: 0, secret: 0 };
  for (const f of riskFindings.value) counts[f.category] += 1;
  return counts;
});

const visibleCategories = computed(() =>
  (Object.entries(categoryLabel) as Array<[ScanCategory, string]>).filter(
    ([key]) => categoryCounts.value[key] > 0 || categoryFilter.value === key,
  ),
);

const filteredFindings = computed(() => {
  const query = props.query.trim().toLocaleLowerCase('zh-CN');
  const pool = severityFilter.value === 'suppressed'
    ? props.result.findings.filter((f) => isSuppressed(f.id))
    : severityFilter.value === 'notices'
      ? capabilityNotices.value
      : riskFindings.value;

  return pool.filter((finding) => {
    if (severityFilter.value === 'fixable' && !finding.recipeId) return false;
    if (props.hideLowByDefault && severityFilter.value === 'all' && finding.severity === 'low') return false;
    if (['high', 'medium', 'low'].includes(severityFilter.value) && finding.severity !== severityFilter.value) return false;
    if (categoryFilter.value !== 'all' && finding.category !== categoryFilter.value) return false;
    if (owaspFilter.value && !(finding.standards ?? ['未映射标准']).includes(owaspFilter.value)) return false;
    if (!query) return true;
    return [
      finding.title,
      finding.explanation,
      finding.recommendation,
      finding.ruleId,
      finding.evidence.relativePath,
      finding.evidence.summary,
      ...(finding.standards ?? []),
      finding.llmReview?.rationale ?? '',
      severityLabel[finding.severity],
      categoryLabel[finding.category],
    ].some((value) => value.toLocaleLowerCase('zh-CN').includes(query));
  });
});

interface FindingGroup {
  key: string;
  label: string;
  subtitle: string;
  severity: Finding['severity'];
  hasFixable: boolean;
  hasNew: boolean;
  items: Finding[];
}

interface SeveritySection {
  severity: Finding['severity'];
  label: string;
  totalItems: number;
  groups: FindingGroup[];
}

const severityRank: Record<Finding['severity'], number> = { high: 3, medium: 2, low: 1 };

const buildGroupSubtitle = (items: readonly Finding[]): string => {
  if (items.length === 1 && items[0]) {
    const f = items[0];
    return f.evidence.selector ? `${f.evidence.relativePath} · ${f.evidence.selector}` : f.evidence.relativePath;
  }
  const uniquePaths = [...new Set(items.map((item) => item.evidence.relativePath).filter(Boolean))];
  if (uniquePaths.length === 1 && uniquePaths[0]) {
    return `${uniquePaths[0]} · ${items.length} 处`;
  }
  const firstPath = uniquePaths[0] ?? '';
  const shortName = firstPath.split('/').slice(-2).join('/');
  return shortName
    ? `${shortName} 等 ${uniquePaths.length} 个文件`
    : `涉及 ${items.length} 处位置`;
};

const groupedFindings = computed<FindingGroup[]>(() => {
  const map = new Map<string, Finding[]>();
  for (const f of filteredFindings.value) {
    const list = map.get(f.ruleId);
    if (list) list.push(f);
    else map.set(f.ruleId, [f]);
  }
  const groups: FindingGroup[] = [];
  for (const [key, items] of map.entries()) {
    const sortedItems = [...items].sort((a, b) => severityRank[b.severity] - severityRank[a.severity]);
    const lead = sortedItems[0]!;
    groups.push({
      key,
      label: lead.title,
      subtitle: buildGroupSubtitle(sortedItems),
      severity: lead.severity,
      hasFixable: sortedItems.some((item) => Boolean(item.recipeId)),
      hasNew: sortedItems.some((item) => isNewFinding(item)),
      items: sortedItems,
    });
  }
  return groups.sort((a, b) =>
    (severityRank[b.severity] - severityRank[a.severity])
    || (Number(b.hasFixable) - Number(a.hasFixable))
    || (b.items.length - a.items.length),
  );
});

const severitySections = computed<SeveritySection[]>(() => {
  const order: Finding['severity'][] = ['high', 'medium', 'low'];
  const sections: SeveritySection[] = [];
  for (const sev of order) {
    const groups = groupedFindings.value.filter((g) => g.severity === sev);
    if (groups.length === 0) continue;
    sections.push({
      severity: sev,
      label: severityLabel[sev],
      totalItems: groups.reduce((acc, g) => acc + g.items.length, 0),
      groups,
    });
  }
  return sections;
});

const collapsibleGroups = computed(() =>
  groupedFindings.value.filter((g) => g.items.length > 1),
);

const flatNavigableFindings = computed(() =>
  groupedFindings.value.flatMap((g) => g.items),
);

const ensureGroupExpandedForFinding = (finding: Finding): void => {
  const isMulti = collapsibleGroups.value.some((g) => g.key === finding.ruleId);
  if (isMulti && !expandedGroups.value[finding.ruleId]) {
    expandedGroups.value = { ...expandedGroups.value, [finding.ruleId]: true };
  }
};

const allGroupsExpanded = computed(() =>
  collapsibleGroups.value.length > 0
  && collapsibleGroups.value.every((g) => Boolean(expandedGroups.value[g.key])),
);

const toggleAllGroups = (): void => {
  const expand = !allGroupsExpanded.value;
  const next: Record<string, boolean> = { ...expandedGroups.value };
  for (const g of collapsibleGroups.value) next[g.key] = expand;
  expandedGroups.value = next;
};

const filteredAnalyzers = computed(() => {
  const list = props.result.coverage.analyzers;
  if (engineFilter.value === 'findings') return list.filter((a) => a.findings > 0);
  if (engineFilter.value === 'incomplete') return list.filter((a) => a.status !== 'completed');
  return list;
});

const selectedFinding = computed(() =>
  flatNavigableFindings.value.find((f) => f.id === selectedFindingId.value) ?? flatNavigableFindings.value[0],
);

watch([() => props.result.id, flatNavigableFindings], () => {
  if (!flatNavigableFindings.value.some((f) => f.id === selectedFindingId.value)) {
    const first = flatNavigableFindings.value[0];
    selectedFindingId.value = first?.id ?? '';
    if (first) ensureGroupExpandedForFinding(first);
  }
}, { immediate: true });

const toggleGroupCollapse = (group: FindingGroup): void => {
  const willExpand = !expandedGroups.value[group.key];
  expandedGroups.value = { ...expandedGroups.value, [group.key]: willExpand };
  if (willExpand && !group.items.some((item) => item.id === selectedFinding.value?.id) && group.items[0]) {
    selectedFindingId.value = group.items[0].id;
  }
};

const owaspBreakdown = computed(() => {
  const counts = new Map<string, { tag: string; high: number; medium: number; low: number; total: number }>();
  for (const f of activeFindings.value) {
    for (const tag of f.standards ?? ['未映射标准']) {
      const entry = counts.get(tag) ?? { tag, high: 0, medium: 0, low: 0, total: 0 };
      entry[f.severity] += 1;
      entry.total += 1;
      counts.set(tag, entry);
    }
  }
  const list = [...counts.values()].sort((a, b) => b.total - a.total);
  const max = Math.max(1, ...list.map((i) => i.total));
    return list.map((item) => ({
      ...item,
      highPct: (item.high / max) * 100,
      mediumPct: (item.medium / max) * 100,
      lowPct: (item.low / max) * 100,
    }));
  });

watch(
  [hasDiffChanges, hasInventoryArtifacts, () => owaspBreakdown.value.length],
  ([diffOk, invOk, owaspLen]) => {
    if (activeTab.value === 'diff' && !diffOk) activeTab.value = 'findings';
    if (activeTab.value === 'inventory' && !invOk) activeTab.value = 'findings';
    if (activeTab.value === 'owasp' && owaspLen === 0) activeTab.value = 'findings';
  },
);
</script>

<template>
  <section class="results-view">
    <header class="results-hero compact" :class="heroBannerTone">
      <div class="hero-score-block">
        <div class="score-ring-wrap compact" :class="scoreTone" :aria-label="`安全评分 ${securityScore}`">
          <svg viewBox="0 0 48 48" class="score-ring-svg">
            <circle class="score-ring-bg" cx="24" cy="24" r="20" />
            <circle
              class="score-ring-fg"
              cx="24"
              cy="24"
              r="20"
              :stroke-dasharray="2 * Math.PI * 20"
              :stroke-dashoffset="scoreDashOffset"
            />
          </svg>
          <span class="score-ring-num">{{ isEmptyScan ? '—' : (animatedScore ?? securityScore) }}</span>
        </div>
        <div class="hero-copy-stack">
          <div class="hero-title-row">
            <AgentAvatar :name="result.target.name" :adapter-id="result.target.adapterId" size="md" />
            <span class="hero-target-name">{{ result.target.name }}</span>
            <span class="hero-sep">/</span>
            <h1>{{ headerTitle }}</h1>
          </div>
          <p class="hero-subtitle">
            <span>已检查 {{ result.filesScanned.toLocaleString() }} 文件</span>
            <template v-if="activeCounts.total > 0">
              <span class="sub-dot">·</span>
              <span v-if="activeCounts.high > 0" class="hero-sev-inline high">{{ activeCounts.high }} 高</span>
              <span v-if="activeCounts.medium > 0" class="hero-sev-inline medium">{{ activeCounts.medium }} 中</span>
              <span v-if="activeCounts.low > 0" class="hero-sev-inline low">{{ activeCounts.low }} 低</span>
            </template>
            <template v-if="isPartialCoverage && !isEmptyScan"><span class="sub-dot">·</span><button type="button" class="inline-coverage-chip" @click="activeTab = activeTab === 'engines' ? 'findings' : 'engines'"><CircleAlert :size="12" />部分扫描（跳过 {{ result.coverage.filesSkipped }} 文件）</button></template>
            <template v-if="activeCounts.notices > 0"><span class="sub-dot">·</span><button type="button" class="inline-link-btn" @click="activeTab = 'findings'; severityFilter = 'notices'">{{ activeCounts.notices }} 项能力提示</button></template>
            <template v-if="(result.trustedSuppressedCount ?? 0) > 0"><span class="sub-dot">·</span><button type="button" class="inline-link-btn" @click="emit('open-security-center', 'trust')">已信任 {{ result.trustedSuppressedCount }} 项</button></template>
          </p>
        </div>
      </div>
      <div class="page-actions">
        <button
          v-if="isHistoricalSnapshot"
          class="primary-action"
          type="button"
          :disabled="busy"
          @click="emit('return-latest')"
        >
          <RotateCcw :size="14" />返回最新报告
        </button>
        <button
          v-else-if="activeCounts.actionable > 0"
          class="primary-action"
          type="button"
          title="打开批量修复向导：安全修复默认勾选，涉及权限变更或隔离的操作需手动确认"
          :disabled="busy"
          @click="emit('open-batch-wizard')"
        >
          <Wrench :size="14" />一键修复向导 ({{ activeCounts.actionable }})
        </button>
        <button class="secondary-action" type="button" :disabled="busy" @click="emit('export-sarif')">
          <Download :size="14" />导出报告 ({{ exportFormatLabel }})
        </button>
      </div>
    </header>

    <div v-if="isHistoricalSnapshot" class="coverage-notice compact">
      <Info :size="15" />
      <span><b>历史快照（只读）</b> · 为防止基于过期报告误改当前配置，已隐藏修改与信任操作。</span>
      <button type="button" class="link-btn" @click="emit('return-latest')">返回最新报告</button>
    </div>

    <div v-if="lastFixFeedback && lastFixFeedback.targetId === result.target.id && !isHistoricalSnapshot" class="closure-banner" role="status">
      <ShieldCheck :size="18" />
      <div class="closure-banner-body">
        <b>
          修复完成并已重新扫描
          <span class="score-jump-pill">
            评分 {{ lastFixFeedback.beforeScore }} → {{ lastFixFeedback.afterScore }}
            <template v-if="lastFixFeedback.afterScore > lastFixFeedback.beforeScore"> (+{{ lastFixFeedback.afterScore - lastFixFeedback.beforeScore }})</template>
          </span>
        </b>
        <span>{{ lastFixFeedback.message }}<template v-if="lastFixFeedback.resolvedCount > 0"> 已解决 {{ lastFixFeedback.resolvedCount }} 项风险。</template></span>
      </div>
      <div class="closure-banner-actions">
        <button
          v-if="lastFixFeedback.canUndo"
          type="button"
          class="secondary-action compact-action"
          :disabled="busy"
          @click="emit('undo-last-fix')"
        >
          <CornerUpLeft :size="13" />撤回
        </button>
        <button
          type="button"
          class="link-btn"
          @click="emit('open-security-center', 'quarantine')"
        >
          隔离与信任
        </button>
        <button type="button" class="icon-ghost-btn" aria-label="关闭提示" @click="emit('dismiss-feedback')">
          <X :size="14" />
        </button>
      </div>
    </div>

    <div v-if="isEmptyScan" class="coverage-notice empty-scan-alert compact">
      <AlertTriangle :size="15" />
      <span><b>未发现可检查的配置文件（0 文件）</b> · 目录为空或仅含缓存文件，暂无法评估安全状态。</span>
    </div>

    <div class="result-tabs-bar unified">
      <div class="result-tabs" role="tablist">
        <button type="button" class="result-tab" :class="{ active: activeTab === 'findings' }" @click="activeTab = 'findings'">
          <ShieldAlert :size="14" />风险清单 <span>{{ activeCounts.total }}</span>
        </button>
        <button v-if="hasDiffChanges && result.diff" type="button" class="result-tab" :class="{ active: activeTab === 'diff' }" @click="activeTab = 'diff'">
          <CheckCircle2 :size="14" />变化 <span>+{{ result.diff.counts.new }}/-{{ result.diff.counts.resolved }}</span>
        </button>
        <button v-if="hasInventoryArtifacts" type="button" class="result-tab" :class="{ active: activeTab === 'inventory' }" @click="activeTab = 'inventory'">
          <Layers :size="14" />资产与权限 <span>{{ inventoryTotal }}</span>
        </button>
        <button v-if="owaspBreakdown.length > 0" type="button" class="result-tab" :class="{ active: activeTab === 'owasp' }" @click="activeTab = 'owasp'">
          <BarChart3 :size="14" />风险分类 <span>{{ owaspBreakdown.length }}</span>
        </button>
        <button type="button" class="result-tab" :class="{ active: activeTab === 'engines' }" @click="activeTab = 'engines'">
          <Cpu :size="14" />检查明细 <span>{{ result.coverage.analyzers.length }}</span>
        </button>
      </div>

      <div v-if="activeTab === 'findings'" class="triage-controls">
        <div class="sev-inline-bar" role="group" aria-label="按风险等级筛选">
          <button
            v-if="activeCounts.high > 0 || severityFilter === 'high'"
            type="button"
            class="sev-filter-pill high"
            :class="{ active: severityFilter === 'high' }"
            @click="severityFilter = severityFilter === 'high' ? 'all' : 'high'"
          >
            <span class="risk-dot high" />高 <b>{{ activeCounts.high }}</b>
          </button>
          <button
            v-if="activeCounts.medium > 0 || severityFilter === 'medium'"
            type="button"
            class="sev-filter-pill medium"
            :class="{ active: severityFilter === 'medium' }"
            @click="severityFilter = severityFilter === 'medium' ? 'all' : 'medium'"
          >
            <span class="risk-dot medium" />中 <b>{{ activeCounts.medium }}</b>
          </button>
          <button
            v-if="activeCounts.low > 0 || severityFilter === 'low'"
            type="button"
            class="sev-filter-pill low"
            :class="{ active: severityFilter === 'low' }"
            @click="severityFilter = severityFilter === 'low' ? 'all' : 'low'"
          >
            <span class="risk-dot low" />低 <b>{{ activeCounts.low }}</b>
          </button>
          <button
            v-if="suppressedFindingsCount + (result.trustedSuppressedCount ?? 0) > 0 || severityFilter === 'suppressed'"
            type="button"
            class="sev-filter-pill muted"
            :class="{ active: severityFilter === 'suppressed' }"
            @click="suppressedFindingsCount === 0 && (result.trustedSuppressedCount ?? 0) > 0 ? emit('open-security-center', 'trust') : (severityFilter = severityFilter === 'suppressed' ? 'all' : 'suppressed')"
          >
            <EyeOff :size="11" />忽略 <b>{{ suppressedFindingsCount + (result.trustedSuppressedCount ?? 0) }}</b>
          </button>
        </div>

        <span
          v-if="activeCounts.actionable > 0 || activeCounts.notices > 0 || owaspFilter || visibleCategories.length > 1"
          class="toolbar-v-sep"
          aria-hidden="true"
        />

        <div
          v-if="activeCounts.actionable > 0 || activeCounts.notices > 0 || owaspFilter || visibleCategories.length > 1"
          class="chip-bar compact"
        >
          <button type="button" class="filter-chip" :class="{ active: categoryFilter === 'all' && severityFilter === 'all' && !owaspFilter }" @click="categoryFilter = 'all'; severityFilter = 'all'; owaspFilter = ''">全部</button>
          <button
            v-if="activeCounts.actionable > 0"
            type="button"
            class="filter-chip"
            :class="{ active: severityFilter === 'fixable' }"
            @click="severityFilter = severityFilter === 'fixable' ? 'all' : 'fixable'"
          >
            可修复 ({{ activeCounts.actionable }})
          </button>
          <button
            v-if="activeCounts.notices > 0"
            type="button"
            class="filter-chip notice-chip"
            :class="{ active: severityFilter === 'notices' }"
            @click="severityFilter = severityFilter === 'notices' ? 'all' : 'notices'"
          >
            <Info :size="12" />能力提示 ({{ activeCounts.notices }})
          </button>
          <button
            v-if="owaspFilter"
            type="button"
            class="owasp-active-chip"
            title="点击清除 OWASP 标准筛选"
            @click="owaspFilter = ''"
          >
            {{ owaspFilter }} <X :size="12" />
          </button>
          <template v-if="visibleCategories.length > 1">
            <button
              v-for="[key, label] in visibleCategories"
              :key="key"
              type="button"
              class="filter-chip"
              :class="{ active: categoryFilter === key }"
              @click="categoryFilter = categoryFilter === key ? 'all' : key"
            >
              {{ label }} ({{ categoryCounts[key] }})
            </button>
          </template>
        </div>
      </div>
    </div>

    <!-- Tab 1: Master-Detail Split Triage Console -->
    <Transition name="panel-fade" mode="out-in">
    <div v-if="activeTab === 'findings'" key="tab-findings" class="triage-split-layout">
      <div class="triage-master-pane">
        <div class="triage-pane-head">
          <span>
            {{
              severityFilter === 'suppressed'
                ? '已隐藏列表'
                : severityFilter === 'notices'
                  ? '常规能力提示'
                  : '待处理风险'
            }}（{{ filteredFindings.length }}）
          </span>
          <div class="triage-pane-actions">
            <button
              v-if="collapsibleGroups.length >= 2"
              type="button"
              class="pane-ghost-btn"
              :title="allGroupsExpanded ? '收起全部合并告警分组' : `展开全部 ${collapsibleGroups.length} 个合并告警分组`"
              @click="toggleAllGroups"
            >
              <ChevronsDownUp v-if="allGroupsExpanded" :size="13" />
              <ChevronsUpDown v-else :size="13" />
              <span>{{ allGroupsExpanded ? '收起分组' : '展开分组' }}</span>
            </button>
            <button
              v-if="severityFilter !== 'all' || categoryFilter !== 'all' || owaspFilter"
              type="button"
              class="pane-ghost-btn accent"
              title="清除当前筛选条件"
              @click="severityFilter = 'all'; categoryFilter = 'all'; owaspFilter = ''"
            >
              <RotateCcw :size="12" />
              <span>重置筛选</span>
            </button>
          </div>
        </div>

        <div v-if="filteredFindings.length === 0" class="triage-empty-pane">
          <AlertTriangle v-if="isEmptyScan" :size="26" />
          <CheckCircle2 v-else :size="26" />
          <b>{{ isEmptyScan ? '未检查到任何有效文件' : severityFilter === 'suppressed' ? '暂无已隐藏的风险项' : '当前筛选下无匹配风险' }}</b>
          <span>{{ isEmptyScan ? '目标目录为空或仅含临时缓存文件。' : '可切换上方筛选条件，或在「检查明细」中查看完整检查项目。' }}</span>
        </div>

        <div v-else class="triage-group-list">
          <div v-for="section in severitySections" :key="section.severity" class="triage-severity-section">
            <div class="triage-section-head">
              <span class="risk-dot" :class="section.severity" />
              <span>{{ section.label }}</span>
              <span class="triage-section-count">{{ section.totalItems }}</span>
            </div>

            <div v-for="group in section.groups" :key="group.key" class="triage-group">
              <template v-if="group.items.length === 1 && group.items[0]">
                <button
                  type="button"
                  class="triage-item standalone"
                  :class="{ selected: selectedFinding?.id === group.items[0].id }"
                  @click="selectedFindingId = group.items[0].id"
                >
                  <span class="triage-item-body">
                    <b>{{ group.items[0].title }}</b>
                    <small>{{ group.subtitle }}</small>
                  </span>
                  <span class="triage-item-badges">
                    <span v-if="isNewFinding(group.items[0])" class="triage-new-dot">新</span>
                    <span v-if="group.items[0].recipeId" class="triage-fix-pill" title="支持一键修复（可撤回）"><Wrench :size="11" />可修复</span>
                  </span>
                </button>
              </template>
              <template v-else>
                <button
                  type="button"
                  class="triage-group-header"
                  :class="{
                    expanded: Boolean(expandedGroups[group.key]),
                    'has-selected': !expandedGroups[group.key] && group.items.some((item) => item.id === selectedFinding?.id),
                  }"
                  @click="toggleGroupCollapse(group)"
                >
                  <span class="triage-item-body">
                    <b>{{ group.label }}</b>
                    <small>{{ group.subtitle }}</small>
                  </span>
                  <span class="triage-item-badges">
                    <span v-if="group.hasNew" class="triage-new-dot">新</span>
                    <span v-if="group.hasFixable" class="triage-fix-badge" title="含可一键修复项"><Wrench :size="11" /></span>
                    <span class="group-count-pill">
                      {{ group.items.length }} 处
                      <ChevronRight class="chevron-twist" :size="13" />
                    </span>
                  </span>
                </button>
                <Transition name="accordion-slide">
                <div v-if="expandedGroups[group.key]" class="triage-group-items">
                  <button
                    v-for="finding in group.items"
                    :key="finding.id"
                    type="button"
                    class="triage-item nested"
                    :class="{ selected: selectedFinding?.id === finding.id }"
                    @click="selectedFindingId = finding.id"
                  >
                    <FileCode2 :size="13" class="nested-file-icon" />
                    <span class="triage-item-body">
                      <b>{{ finding.evidence.relativePath }}</b>
                      <small v-if="finding.evidence.selector">{{ finding.evidence.selector }}</small>
                    </span>
                    <span class="triage-item-badges">
                      <span v-if="isNewFinding(finding)" class="triage-new-dot">新</span>
                      <span v-if="finding.recipeId" class="triage-fix-badge" title="支持一键修复（可撤回）"><Wrench :size="11" /></span>
                    </span>
                  </button>
                </div>
                </Transition>
              </template>
            </div>
          </div>
        </div>
      </div>

      <aside class="triage-detail-pane">
        <Transition name="detail-fade" mode="out-in">
          <div v-if="selectedFinding" :key="selectedFinding.id" class="inspector-card">
            <div class="inspector-top">
              <div class="inspector-badges">
                <span class="severity-label" :class="selectedFinding.severity">{{ severityLabel[selectedFinding.severity] }}</span>
                <span class="kind-tag">{{ categoryLabel[selectedFinding.category] }}</span>
                <span v-if="isNewFinding(selectedFinding)" class="kind-tag diff-new-tag">新增</span>
                <button
                  type="button"
                  class="rule-copy-chip"
                  :class="{ copied: copiedField === 'ruleId' }"
                  title="点击复制规则编号"
                  @click="copyText('ruleId', selectedFinding.ruleId)"
                >
                  <code>{{ selectedFinding.ruleId }}</code>
                  <Check v-if="copiedField === 'ruleId'" :size="11" />
                  <Copy v-else :size="11" />
                </button>
              </div>
              <div v-if="!isHistoricalSnapshot" class="inspector-actions">
                <button
                  v-if="isSuppressed(selectedFinding.id)"
                  type="button"
                  class="suppress-btn restored"
                  @click="emit('toggle-suppress', selectedFinding.id)"
                >
                  <Eye :size="13" />恢复关注
                </button>

                <div v-else ref="trustMenuWrap" class="trust-dropdown-wrap">
                  <button
                    type="button"
                    class="trust-menu-trigger"
                    :aria-expanded="trustMenuOpen"
                    aria-haspopup="menu"
                    :disabled="busy"
                    @click="trustMenuOpen = !trustMenuOpen"
                  >
                    <ShieldCheck :size="13" />信任 / 忽略 <ChevronDown :size="12" />
                  </button>
                  <Transition name="dropdown-pop">
                  <div v-if="trustMenuOpen" class="trust-dropdown-menu" role="menu">
                    <button
                      v-if="canFingerprintTrust(selectedFinding)"
                      type="button"
                      class="trust-dropdown-item"
                      role="menuitem"
                      @click="trustMenuOpen = false; emit('trust-finding', selectedFinding.id, 'finding')"
                    >
                      <Fingerprint :size="15" />
                      <span>
                        <b>信任此风险项</b>
                        <small>文件内容未改动前不再提醒，变化后自动重新检查</small>
                      </span>
                    </button>
                    <button
                      v-if="canFingerprintTrust(selectedFinding) && isSkillScopedPath(selectedFinding.evidence.relativePath)"
                      type="button"
                      class="trust-dropdown-item"
                      role="menuitem"
                      @click="trustMenuOpen = false; emit('trust-finding', selectedFinding.id, 'skill')"
                    >
                      <ShieldCheck :size="15" />
                      <span>
                        <b>信任整个技能</b>
                        <small>该技能未改动前不再提醒，更新或变动后自动重检</small>
                      </span>
                    </button>
                    <button
                      type="button"
                      class="trust-dropdown-item muted-item"
                      role="menuitem"
                      @click="trustMenuOpen = false; emit('toggle-suppress', selectedFinding.id)"
                    >
                      <EyeOff :size="15" />
                      <span>
                        <b>仅临时隐藏</b>
                        <small>仅在当前页面收起，可随时在“已信任/忽略”恢复</small>
                      </span>
                    </button>
                  </div>
                  </Transition>
                </div>
              </div>
            </div>

            <h2 class="inspector-title">{{ selectedFinding.title }}</h2>
            <p class="inspector-explain">{{ selectedFinding.explanation }}</p>

            <div
              class="inspector-advice-callout"
              :class="{
                fixable: Boolean(
                  (selectedFinding.recipeId || isRugPullFinding(selectedFinding))
                  && !isSuppressed(selectedFinding.id)
                  && !isHistoricalSnapshot,
                ),
              }"
            >
              <div class="inspector-advice-body">
                <span class="inspector-label">修复建议</span>
                <p class="inspector-rec">{{ selectedFinding.recommendation }}</p>
              </div>
              <div
                v-if="!isHistoricalSnapshot && !isSuppressed(selectedFinding.id) && (selectedFinding.recipeId || isRugPullFinding(selectedFinding))"
                class="inspector-advice-cta aibom-advice-cta"
              >
                <button
                  v-if="isRugPullFinding(selectedFinding)"
                  type="button"
                  class="secondary-action advice-action-btn confirm-drift-btn"
                  title="确认为本人主动升级或修改，刷新记录并重新检查"
                  :disabled="busy"
                  @click="emit('confirm-drift', selectedFinding.id)"
                >
                  <CheckCircle2 :size="14" />确认为正常更新
                </button>
                <button
                  v-if="selectedFinding.recipeId"
                  type="button"
                  class="primary-action advice-action-btn"
                  :disabled="busy"
                  @click="emit('remediate-finding', selectedFinding.id)"
                >
                  <Wrench :size="14" />{{ recipeButtonLabel(selectedFinding.recipeId) }}
                </button>
              </div>
            </div>

            <div class="inspector-section">
              <div class="inspector-location-bar">
                <div class="location-path-main">
                  <FileCode2 :size="14" class="location-icon" />
                  <span class="location-path-text" :title="selectedFinding.evidence.relativePath">{{ selectedFinding.evidence.relativePath }}</span>
                  <span v-if="selectedFinding.evidence.selector" class="location-selector-chip">{{ selectedFinding.evidence.selector }}</span>
                </div>
                <div class="evidence-tools">
                  <button
                    type="button"
                    class="evidence-tool-btn"
                    :class="{ copied: copiedField === 'path' }"
                    title="复制文件路径"
                    @click="copyText('path', selectedFinding.evidence.relativePath)"
                  >
                    <Check v-if="copiedField === 'path'" :size="12" />
                    <Copy v-else :size="12" />
                    {{ copiedField === 'path' ? '已复制' : '复制' }}
                  </button>
                  <button
                    type="button"
                    class="evidence-tool-btn"
                    title="在系统文件夹中打开"
                    @click="emit('reveal-finding', selectedFinding.id)"
                  >
                    <FolderOpen :size="12" />定位
                  </button>
                  <button
                    type="button"
                    class="evidence-tool-btn"
                    :disabled="previewLoading"
                    @click="toggleCodePreview(selectedFinding.id)"
                  >
                    {{ previewLoading ? '读取中…' : (!previewCollapsed && activePreview?.findingId === selectedFinding.id) ? '收起原文' : '查看原文' }}
                  </button>
                </div>
              </div>
              <p class="evidence-summary-line">{{ selectedFinding.evidence.summary }}</p>

              <div v-if="!previewCollapsed && activePreview && activePreview.findingId === selectedFinding.id" class="code-preview-box">
                <div class="code-preview-head">
                  <span>第 {{ activePreview.startLine }}–{{ activePreview.endLine }} 行 / 共 {{ activePreview.totalLines }} 行</span>
                  <span v-if="activePreview.redacted" class="kind-tag">敏感信息已隐藏</span>
                </div>
                <div class="code-preview-lines" role="region" aria-label="告警原文上下文">
                  <div
                    v-for="line in activePreview.lines"
                    :key="line.lineNumber"
                    class="code-preview-line"
                    :class="{ highlighted: line.highlighted }"
                  >
                    <span class="code-line-no">{{ line.lineNumber }}</span>
                    <code class="code-line-text"><span
                      v-for="(tok, tokIdx) in highlightCodeLine(line.text)"
                      :key="tokIdx"
                      :class="tok.kind === 'plain' ? undefined : `tok-${tok.kind}`"
                    >{{ tok.text }}</span></code>
                  </div>
                </div>
              </div>
            </div>

            <div v-if="selectedFinding.standards?.length" class="inspector-standards-bar">
              <span class="inspector-label">对应安全标准</span>
              <div class="standard-tags">
                <span v-for="tag in selectedFinding.standards" :key="tag" class="standard-pill">{{ tag }}</span>
              </div>
            </div>

            <div v-if="selectedFinding.llmReview" class="llm-review-box" :class="selectedFinding.llmReview.verdict">
              <b>{{ verdictLabel[selectedFinding.llmReview.verdict] }}（{{ selectedFinding.llmReview.model }}）</b>
              <span>{{ selectedFinding.llmReview.rationale }}</span>
            </div>
          </div>

          <div v-else key="empty-detail" class="inspector-empty">
            <CheckCircle2 :size="28" />
            <b>选择左侧任意风险项查看详情</b>
            <span>右侧面板将展示具体文件位置、修复建议及一键处理操作。</span>
          </div>
        </Transition>
      </aside>
    </div>

    <!-- Tab 1.5: Baseline 4-State Diff View -->
    <div v-else-if="activeTab === 'diff' && result.diff" key="tab-diff" class="engine-matrix-panel">
      <div class="section-toolbar">
        <div>
          <h2>较上次扫描变化</h2>
          <span>新增 {{ result.diff.counts.new }} · 持续存在 {{ result.diff.counts.persisting }} · 已解决 {{ result.diff.counts.resolved }} · 未覆盖 {{ result.diff.counts.unverified }}</span>
        </div>
        <span class="mono-cell">对比基准：{{ new Intl.DateTimeFormat('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }).format(new Date(result.diff.previousCompletedAt)) }}</span>
      </div>

      <div v-if="result.diff.resolved.length === 0 && result.diff.unverified.length === 0" class="table-empty">
        <CheckCircle2 :size="22" />
        <span><b>本次扫描无已消失的历史告警</b><small>新增 {{ result.diff.counts.new }} 项，持续存在 {{ result.diff.counts.persisting }} 项。</small></span>
      </div>

      <template v-else>
        <div v-if="result.diff.resolved.length > 0" class="diff-section-block">
          <h3 class="diff-section-title resolved">已确认解决（{{ result.diff.resolved.length }}）</h3>
          <div v-for="item in result.diff.resolved" :key="item.fingerprint" class="diff-item-row">
            <span class="posture-badge clean">已解决</span>
            <span class="diff-item-main">
              <b>{{ item.title }}</b>
              <small>{{ item.relativePath }}<template v-if="item.selector"> · {{ item.selector }}</template></small>
            </span>
            <code class="rule-inline-code">{{ item.ruleId }}</code>
          </div>
        </div>

        <div v-if="result.diff.unverified.length > 0" class="diff-section-block">
          <h3 class="diff-section-title unverified">本次未覆盖（{{ result.diff.unverified.length }} · 不计入已修复）</h3>
          <div v-for="item in result.diff.unverified" :key="item.fingerprint" class="diff-item-row">
            <span class="posture-badge medium">未覆盖</span>
            <span class="diff-item-main">
              <b>{{ item.title }}</b>
              <small>{{ item.relativePath }} · {{ item.reason ?? '本次扫描未完整覆盖原告警范围。' }}</small>
            </span>
            <code class="rule-inline-code">{{ item.ruleId }}</code>
          </div>
        </div>
      </template>
    </div>

    <!-- Tab 1.8: AI-BOM Sub-Agent & Extension Asset Inventory -->
    <div v-else-if="activeTab === 'inventory'" key="tab-inventory" class="engine-matrix-panel">
      <div class="section-toolbar">
        <div>
          <h2>应用组件与权限清册</h2>
          <span>
            子代理 {{ inventoryAgents.length }} · 钩子 {{ inventoryHooks.length }} · MCP {{ mcpReconciliation.length }} · 扩展 {{ inventoryExtensions.length }} · 指令 {{ inventoryInstructions.length }} · 记忆数据 {{ inventoryMemories.length }}
          </span>
        </div>
        <span class="mono-cell">自动区分配置声明与本机已查组件</span>
      </div>

      <div class="aibom-exposure-overview">
        <div class="aibom-exposure-head">
          <b>核心权限与组件概览</b>
          <span>按执行权限、提示指令与数据依赖三个层级汇总风险影响范围</span>
        </div>
        <div class="aibom-tier-grid">
          <div class="aibom-tier-card tier-1">
            <div class="aibom-tier-top">
              <span class="posture-badge high">高权限执行组件</span>
              <strong>{{ exposureSummary.tier1ExecutionCount }}</strong>
            </div>
            <p>已启用的 MCP 服务、自动触发脚本（Hook）与子代理定义，可直接调用系统命令或外部工具。</p>
          </div>
          <div class="aibom-tier-card tier-2">
            <div class="aibom-tier-top">
              <span class="posture-badge medium">指令与扩展组件</span>
              <strong>{{ exposureSummary.tier2InstructionExtensionCount }}</strong>
            </div>
            <p>扩展 Skill、插件与规则提示词文件（如 CLAUDE.md / .cursorrules），直接影响智能体的行为决策。</p>
          </div>
          <div class="aibom-tier-card tier-3">
            <div class="aibom-tier-top">
              <span class="posture-badge clean">记忆与依赖组件</span>
              <strong>{{ exposureSummary.tier3DataSupplyChainCount }}</strong>
            </div>
            <p>长期记忆文档、本地记忆数据库与第三方依赖清单，涉及上下文持久留存与外部组件安全。</p>
          </div>
        </div>
        <div v-if="exposureSummary.recommendations.length > 0" class="aibom-rec-box">
          <div class="aibom-rec-title">
            <AlertTriangle :size="14" />
            <b>安全优化建议（{{ exposureSummary.recommendations.length }}）</b>
          </div>
          <ul class="aibom-rec-list">
            <li v-for="(rec, idx) in exposureSummary.recommendations" :key="idx">{{ rec }}</li>
          </ul>
        </div>
      </div>

      <div class="inventory-subtabs" role="tablist" aria-label="台账子分类">
        <button type="button" class="filter-chip" :class="{ active: inventorySubTab === 'all' }" @click="inventorySubTab = 'all'">
          全部 ({{ inventoryTotal + mcpReconciliation.length + excludedExtensionAreas.length }})
        </button>
        <button v-if="inventoryAgents.length > 0" type="button" class="filter-chip" :class="{ active: inventorySubTab === 'agents' }" @click="inventorySubTab = 'agents'">
          子代理权限 ({{ inventoryAgents.length }})
        </button>
        <button v-if="inventoryHooks.length > 0" type="button" class="filter-chip" :class="{ active: inventorySubTab === 'hooks' }" @click="inventorySubTab = 'hooks'">
          自动触发脚本 ({{ inventoryHooks.length }})
        </button>
        <button v-if="mcpReconciliation.length > 0" type="button" class="filter-chip" :class="{ active: inventorySubTab === 'mcp' }" @click="inventorySubTab = 'mcp'">
          MCP 服务核验 ({{ mcpReconciliation.length }})
        </button>
        <button v-if="inventoryExtensions.length > 0" type="button" class="filter-chip" :class="{ active: inventorySubTab === 'extensions' }" @click="inventorySubTab = 'extensions'">
          扩展与 Skill ({{ inventoryExtensions.length }})
        </button>
        <button v-if="inventoryInstructions.length > 0" type="button" class="filter-chip" :class="{ active: inventorySubTab === 'instructions' }" @click="inventorySubTab = 'instructions'">
          规则与提示词 ({{ inventoryInstructions.length }})
        </button>
        <button v-if="inventoryMemories.length > 0" type="button" class="filter-chip" :class="{ active: inventorySubTab === 'memories' }" @click="inventorySubTab = 'memories'">
          记忆与历史数据 ({{ inventoryMemories.length }})
        </button>
        <button v-if="excludedExtensionAreas.length > 0" type="button" class="filter-chip" :class="{ active: inventorySubTab === 'excluded' }" @click="inventorySubTab = 'excluded'">
          未扫区域 ({{ excludedExtensionAreas.length }})
        </button>
      </div>

      <div v-if="(inventorySubTab === 'all' || inventorySubTab === 'agents') && inventoryAgents.length > 0" class="diff-section-block">
        <h3 class="diff-section-title">子代理身份、工具与委托权限（{{ inventoryAgents.length }}）</h3>
        <div class="inventory-card-grid">
          <article v-for="agent in inventoryAgents" :key="`${agent.relativePath}:${agent.name}`" class="inventory-card">
            <div class="inventory-card-head">
              <div class="inventory-card-title">
                <b>{{ agent.name }}</b>
                <span class="kind-tag">{{ agent.hostFormat }}</span>
              </div>
              <span class="posture-badge" :class="(agent.effectiveRiskFlags?.length ?? agent.riskFlags.length) > 0 ? 'high' : 'clean'">
                {{ (agent.effectiveRiskFlags?.length ? agent.effectiveRiskFlags : agent.riskFlags).length > 0 ? (agent.effectiveRiskFlags?.length ? agent.effectiveRiskFlags : agent.riskFlags).join(' · ') : '权限正常' }}
              </span>
            </div>
            <span class="inventory-card-path">{{ agent.relativePath }}</span>
            <div class="inventory-pill-row">
              <span v-if="agent.model" class="mono-pill">{{ agent.model }}</span>
              <span class="kind-tag">权限模式：{{ agent.effectivePermissionMode ?? agent.permissionMode ?? '默认' }}</span>
              <span class="kind-tag">{{ (agent.effectiveTools?.length ?? agent.tools.length) }} 个可用工具</span>
              <span v-if="agent.delegatesTo.length > 0" class="kind-tag">委托 → {{ agent.delegatesTo.join(', ') }}</span>
            </div>
            <p v-if="(agent.effectiveTools?.length ? agent.effectiveTools : agent.tools).length > 0" class="inventory-note">
              可用工具：{{ (agent.effectiveTools?.length ? agent.effectiveTools : agent.tools).join(', ') }}
            </p>
            <p v-if="agent.inheritanceChain && agent.inheritanceChain.length > 0" class="inventory-note">
              权限来源：{{ agent.inheritanceChain.join('；') }}
            </p>
          </article>
        </div>
      </div>

      <div v-if="(inventorySubTab === 'all' || inventorySubTab === 'hooks') && inventoryHooks.length > 0" class="diff-section-block">
        <h3 class="diff-section-title">自动触发脚本（Hook）（{{ inventoryHooks.length }}）</h3>
        <div class="inventory-card-grid">
          <article v-for="(hook, idx) in inventoryHooks" :key="`hook:${hook.relativePath}:${hook.event}:${idx}`" class="inventory-card">
            <div class="inventory-card-head">
              <div class="inventory-card-title">
                <b>{{ hook.event }}</b>
                <span v-if="hook.matcher" class="mono-pill">{{ hook.matcher }}</span>
              </div>
              <span class="posture-badge" :class="hook.risky ? 'high' : 'clean'">
                {{ hook.risky ? '高危命令特征' : '常规自动触发' }}
              </span>
            </div>
            <span class="inventory-card-path">{{ hook.relativePath }}</span>
            <code class="aibom-cmd-code">{{ hook.command }}</code>
          </article>
        </div>
      </div>

      <div v-if="(inventorySubTab === 'all' || inventorySubTab === 'mcp') && mcpReconciliation.length > 0" class="diff-section-block">
        <h3 class="diff-section-title">MCP 配置与实际运行对比（{{ mcpReconciliation.length }}）</h3>
        <div class="inventory-card-grid">
          <article v-for="item in mcpReconciliation" :key="`reconcile:${item.serverName}`" class="inventory-card">
            <div class="inventory-card-head">
              <div class="inventory-card-title">
                <b>{{ item.serverName }}</b>
                <span class="kind-tag">{{ item.observedSource ? mcpSourceLabel[item.observedSource] : '静态配置' }}</span>
              </div>
              <span class="posture-badge" :class="mcpReconcileTone[item.status]">
                {{ mcpReconcileLabel[item.status] }}
              </span>
            </div>
            <span v-if="item.declaredIn || item.observedIn" class="inventory-card-path">
              <template v-if="item.declarations && item.declarations.length > 1">{{ item.declarations.map((d) => `${d.relativePath}[${d.scope}/${d.enabled ? '启用' : '停用'}]`).join(' | ') }}</template>
              <template v-else-if="item.declaredIn">声明：{{ item.declaredIn }}</template>
              <template v-if="item.observedIn"> · 观测：{{ item.observedIn }}</template>
            </span>
            <div class="inventory-pill-row">
              <span v-if="item.probeScope" class="kind-tag">{{ mcpScopeLabel[item.probeScope] }}</span>
              <span v-if="item.observedTools.length > 0" class="mono-pill">{{ item.observedTools.length }} 个工具</span>
              <span v-if="item.observedResourcesCount" class="kind-tag">{{ item.observedResourcesCount }} 项资源</span>
              <span v-if="item.observedPromptsCount" class="kind-tag">{{ item.observedPromptsCount }} 个提示词</span>
            </div>
            <p class="inventory-note">{{ item.note }}</p>
          </article>
        </div>
      </div>

      <div v-if="(inventorySubTab === 'all' || inventorySubTab === 'extensions') && inventoryDeclaredExtensions.length > 0" class="diff-section-block">
        <h3 class="diff-section-title">配置与清单声明的扩展（{{ inventoryDeclaredExtensions.length }}）</h3>
        <div class="inventory-card-grid">
          <article v-for="ext in inventoryDeclaredExtensions" :key="`declared:${ext.kind}:${ext.relativePath}:${ext.name}`" class="inventory-card">
            <div class="inventory-card-head">
              <div class="inventory-card-title">
                <b>{{ ext.name }}</b>
                <span v-if="ext.version" class="mono-cell">v{{ ext.version }}</span>
              </div>
              <span class="posture-badge" :class="!ext.enabled ? 'neutral' : ext.pinned ? 'clean' : 'medium'">
                {{ !ext.enabled ? '已停用' : ext.pinned ? '来源已锁定' : '未锁定版本' }}
              </span>
            </div>
            <span class="inventory-card-path">{{ ext.relativePath }}</span>
            <div class="inventory-pill-row">
              <span class="kind-tag">{{ extensionKindLabel[ext.kind] }}</span>
              <span class="kind-tag">{{ auditStatusLabel[ext.auditStatus] }}</span>
              <span v-if="ext.source" class="kind-tag">{{ ext.source }}</span>
            </div>
            <p v-if="ext.declaredPermissions.length > 0 || ext.notScannedReason" class="inventory-note">
              <template v-if="ext.declaredPermissions.length > 0">声明权限：{{ ext.declaredPermissions.join(', ') }}</template>
              <template v-if="ext.notScannedReason">{{ ext.declaredPermissions.length > 0 ? ' · ' : '' }}{{ ext.notScannedReason }}</template>
            </p>
          </article>
        </div>
      </div>

      <div v-if="(inventorySubTab === 'all' || inventorySubTab === 'extensions') && inventoryDiskExtensions.length > 0" class="diff-section-block">
        <h3 class="diff-section-title">磁盘上发现的扩展资产（{{ inventoryDiskExtensions.length }}）</h3>
        <div class="inventory-card-grid">
          <article v-for="ext in inventoryDiskExtensions" :key="`disk:${ext.kind}:${ext.relativePath}:${ext.name}`" class="inventory-card">
            <div class="inventory-card-head">
              <div class="inventory-card-title">
                <b>{{ ext.name }}</b>
                <span v-if="ext.version" class="mono-cell">v{{ ext.version }}</span>
              </div>
              <span class="posture-badge" :class="ext.auditStatus === 'scanned' ? 'clean' : 'medium'">
                {{ auditStatusLabel[ext.auditStatus] }}
              </span>
            </div>
            <span class="inventory-card-path">{{ ext.relativePath }}</span>
            <div class="inventory-pill-row">
              <span class="kind-tag">{{ extensionKindLabel[ext.kind] }}</span>
              <span class="kind-tag">{{ ext.pinned ? '版本已锁定' : '未锁定版本' }}</span>
              <span v-if="ext.scannedFileCount !== undefined" class="mono-pill">已扫 {{ ext.scannedFileCount }} 文件</span>
              <span v-if="ext.dependencyCount !== undefined" class="kind-tag">{{ ext.dependencyCount }} 依赖</span>
            </div>
            <p v-if="ext.notScannedReason" class="inventory-note">{{ ext.notScannedReason }}</p>
          </article>
        </div>
      </div>

      <div v-if="(inventorySubTab === 'all' || inventorySubTab === 'instructions') && inventoryInstructions.length > 0" class="diff-section-block">
        <h3 class="diff-section-title">规则与提示词文件（{{ inventoryInstructions.length }}）</h3>
        <div class="inventory-card-grid">
          <article v-for="inst in inventoryInstructions" :key="`inst:${inst.relativePath}`" class="inventory-card">
            <div class="inventory-card-head">
              <div class="inventory-card-title">
                <b>{{ inst.name }}</b>
              </div>
              <span class="posture-badge" :class="inst.nonEmpty ? 'clean' : 'neutral'">
                {{ inst.nonEmpty ? '已生效' : '空文件' }}
              </span>
            </div>
            <span class="inventory-card-path">{{ inst.relativePath }}</span>
            <div class="inventory-pill-row">
              <span class="kind-tag">{{ instructionFormatLabel[inst.format] }}</span>
              <span class="mono-pill">{{ formatByteSize(inst.sizeBytes) }}</span>
            </div>
          </article>
        </div>
      </div>

      <div v-if="(inventorySubTab === 'all' || inventorySubTab === 'memories') && inventoryMemories.length > 0" class="diff-section-block">
        <h3 class="diff-section-title">记忆与历史数据（{{ inventoryMemories.length }}）</h3>
        <div class="inventory-card-grid">
          <article v-for="mem in inventoryMemories" :key="`mem:${mem.relativePath}`" class="inventory-card">
            <div class="inventory-card-head">
              <div class="inventory-card-title">
                <b>{{ mem.name }}</b>
              </div>
              <span class="posture-badge" :class="mem.inspected ? 'clean' : 'medium'">
                {{ mem.inspected ? '已安全检查' : '未解析内容' }}
              </span>
            </div>
            <span class="inventory-card-path">{{ mem.relativePath }}</span>
            <div class="inventory-pill-row">
              <span class="kind-tag">{{ mem.kind === 'sqlite-memory' ? 'SQLite 记忆库' : 'Markdown 记忆文档' }}</span>
              <span class="mono-pill">{{ formatByteSize(mem.sizeBytes) }}</span>
            </div>
          </article>
        </div>
      </div>

      <div v-if="(inventorySubTab === 'all' || inventorySubTab === 'excluded') && excludedExtensionAreas.length > 0" class="diff-section-block">
        <h3 class="diff-section-title">未扫描的扩展与市场缓存目录（{{ excludedExtensionAreas.length }}）</h3>
        <div v-for="area in excludedExtensionAreas" :key="area.relativePath" class="diff-item-row">
          <span class="posture-badge" :class="area.category === 'extensions-dir' ? 'medium' : 'neutral'">
            {{ area.category === 'extensions-dir' ? '已识别（未检查源码）' : '市场缓存已跳过' }}
          </span>
          <span class="diff-item-main">
            <b>{{ area.relativePath }} <small>({{ area.itemCount }} 项)</small></b>
            <small>{{ area.reason }}</small>
          </span>
          <span class="kind-tag">{{ area.category === 'extensions-dir' ? '插件目录' : '缓存目录' }}</span>
        </div>
      </div>
    </div>

    <!-- Tab 2: OWASP Top 10 Distribution Chart -->
    <div v-else-if="activeTab === 'owasp'" key="tab-owasp" class="chart-card owasp-chart-panel">
      <div class="chart-card-head">
        <div>
          <h2><BarChart3 :size="15" />风险类型分布</h2>
          <span>参考 OWASP 安全分类标准，点击任意条目即可回到「风险清单」筛选对应风险</span>
        </div>
        <div class="chart-legend">
          <span><i class="legend-dot high" />高风险</span>
          <span><i class="legend-dot medium" />中风险</span>
          <span><i class="legend-dot low" />低风险</span>
        </div>
      </div>

      <div v-if="owaspBreakdown.length === 0" class="table-empty">
        <CheckCircle2 :size="22" />
        <span><b>当前无命中的 OWASP 风险类别</b><small>所有已检查范围未发现高/中/低危标准违规。</small></span>
      </div>

      <div v-else class="stacked-bar-list">
        <button
          v-for="(row, rowIdx) in owaspBreakdown"
          :key="row.tag"
          type="button"
          class="stacked-bar-row"
          :title="`点击筛选 ${row.tag} 相关告警`"
          @click="drillDownOwasp(row.tag)"
        >
          <span class="stacked-bar-label wide">{{ row.tag }}</span>
          <span class="stacked-bar-track">
            <span v-if="row.high > 0" class="bar-seg high" :style="{ width: `${row.highPct}%`, '--bar-delay': `${Math.min(rowIdx * 45, 360)}ms` }" />
            <span v-if="row.medium > 0" class="bar-seg medium" :style="{ width: `${row.mediumPct}%`, '--bar-delay': `${Math.min(rowIdx * 45 + 35, 395)}ms` }" />
            <span v-if="row.low > 0" class="bar-seg low" :style="{ width: `${row.lowPct}%`, '--bar-delay': `${Math.min(rowIdx * 45 + 70, 430)}ms` }" />
          </span>
          <span class="stacked-bar-value"><b>{{ row.total }}</b><span class="owasp-drill-hint">筛选 →</span></span>
        </button>
      </div>
    </div>

    <!-- Tab 3: 27-Analyzer Transparency Matrix -->
    <div v-else key="tab-engines" class="engine-matrix-panel">
      <div class="section-toolbar">
        <div>
          <h2>检测项明细</h2>
          <span>常规检测已完成 {{ completedCoreAnalyzers.length }}/{{ coreAnalyzers.length }} 项 · 未完整 {{ incompleteCoreAnalyzers.length }} 项 · 未启用高级项 {{ optionalSkippedAnalyzers.length }} 项</span>
        </div>
        <div class="engine-filter-bar">
          <div class="chip-bar compact">
            <button type="button" class="filter-chip" :class="{ active: engineFilter === 'all' }" @click="engineFilter = 'all'">
              全部 ({{ result.coverage.analyzers.length }})
            </button>
            <button type="button" class="filter-chip" :class="{ active: engineFilter === 'findings' }" @click="engineFilter = 'findings'">
              有检出 ({{ result.coverage.analyzers.filter((a) => a.findings > 0).length }})
            </button>
            <button type="button" class="filter-chip" :class="{ active: engineFilter === 'incomplete' }" @click="engineFilter = 'incomplete'">
              未完整/未启用 ({{ result.coverage.analyzers.filter((a) => a.status !== 'completed').length }})
            </button>
          </div>
        </div>
      </div>
      <div class="engine-table-head">
        <span>检测项目</span>
        <span>状态</span>
        <span>已检查 / 总计</span>
        <span>检出风险</span>
        <span>执行说明</span>
      </div>
      <div v-if="filteredAnalyzers.length === 0" class="table-empty">
        <CheckCircle2 :size="20" />
        <span><b>当前筛选下无匹配检测项</b><small>点击“全部”可查看全部检测项状态。</small></span>
      </div>
      <div v-for="analyzer in filteredAnalyzers" :key="analyzer.id" class="engine-table-row">
        <span class="engine-name-cell"><b>{{ analyzer.label }}</b></span>
        <span><span class="analyzer-state-pill" :class="analyzer.status">{{ analyzerStatusLabel[analyzer.status] }}</span></span>
        <span class="mono-cell">{{ analyzer.objectsScanned }} / {{ analyzer.objectsDiscovered }}</span>
        <span class="mono-cell">{{ analyzer.findings }}</span>
        <span class="engine-reason-cell">{{ analyzer.reason ?? '已完整执行' }}</span>
      </div>

      <div v-if="result.coverage.skipSummary.length > 0" class="skip-summary-block">
        <h3>跳过文件分类统计（共 {{ result.coverage.filesSkipped }} 项）</h3>
        <div class="skip-chips">
          <div v-for="item in result.coverage.skipSummary" :key="item.reason" class="skip-chip">
            <b>{{ item.count }} 项</b>
            <span>{{ item.description }}</span>
          </div>
        </div>
      </div>
    </div>
    </Transition>
  </section>
</template>

<style scoped>
.aibom-advice-cta {
  gap: 8px;
  flex-wrap: wrap;
}

.confirm-drift-btn {
  border-color: color-mix(in srgb, var(--success) 38%, var(--line-strong));
  color: var(--success);
}
.confirm-drift-btn:hover:not(:disabled) {
  background: var(--success-bg);
  border-color: var(--success);
  color: var(--success);
}

.aibom-exposure-overview {
  display: grid;
  gap: 12px;
  padding: 16px;
  background: var(--card);
  border-bottom: 1px solid var(--line);
}

.aibom-exposure-head {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
}

.aibom-exposure-head b {
  color: var(--text-strong);
  font-size: 13.5px;
  font-weight: 700;
}

.aibom-exposure-head span {
  color: var(--muted);
  font-size: 11.5px;
}

.aibom-tier-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

@media (max-width: 960px) {
  .aibom-tier-grid {
    grid-template-columns: 1fr;
  }
}

.aibom-tier-card {
  display: grid;
  gap: 8px;
  padding: 13px 15px;
  background: var(--card-elevated);
  border: 1px solid var(--line);
  border-radius: 10px;
}

.aibom-tier-card.tier-1 {
  border-top: 2px solid var(--danger);
}
.aibom-tier-card.tier-2 {
  border-top: 2px solid var(--warning);
}
.aibom-tier-card.tier-3 {
  border-top: 2px solid var(--success);
}

.aibom-tier-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.aibom-tier-top strong {
  color: var(--text-strong);
  font-size: 22px;
  font-weight: 760;
  line-height: 1;
  font-variant-numeric: tabular-nums;
}

.aibom-tier-card p {
  margin: 0;
  color: var(--muted);
  font-size: 11.5px;
  line-height: 1.5;
}

.aibom-rec-box {
  display: grid;
  gap: 7px;
  padding: 11px 14px;
  background: var(--warning-bg);
  border: 1px solid color-mix(in srgb, var(--warning) 35%, transparent);
  border-radius: 9px;
}

.aibom-rec-title {
  display: flex;
  align-items: center;
  gap: 6px;
  color: var(--warning);
  font-size: 12px;
}

.aibom-rec-title b {
  color: var(--text-strong);
}

.aibom-rec-list {
  margin: 0;
  padding-left: 18px;
  display: grid;
  gap: 4px;
  color: var(--text);
  font-size: 12px;
  line-height: 1.5;
}

.aibom-cmd-code {
  display: block;
  padding: 6px 9px;
  color: var(--text-strong);
  font: 500 11.5px/1.45 var(--font-mono);
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 7px;
  word-break: break-all;
}
</style>
