<script setup lang="ts">
import {
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  CircleAlert,
  CornerUpLeft,
  Cpu,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  Fingerprint,
  FolderOpen,
  FolderTree,
  Info,
  Layers,
  ListFilter,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  X,
} from '@lucide/vue';
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import type { AnalyzerStatus, Finding, FindingPreview, LlmSemanticReview, ScanCategory, ScanResult, TrustScope } from '../../shared/contracts';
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

const props = defineProps<{
  result: ScanResult;
  suppressedIds: readonly string[];
  isHistoricalSnapshot?: boolean;
  busy: boolean;
  query: string;
  lastFixFeedback: FixClosureFeedback | null;
  loadPreview: (findingId: string) => Promise<FindingPreview | null>;
}>();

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
  'harden-json-config': '加固配置',
  'harden-toml-config': '加固配置',
  'remove-dangerous-hook': '移除危险 Hook',
  'disable-mcp-server': '停用此 MCP',
  'quarantine-skill': '隔离此技能',
  'quarantine-file': '隔离此文件',
};
const recipeButtonLabel = (recipeId: string | undefined): string =>
  (recipeId ? recipeActionLabels[recipeId] : undefined) ?? '预览修复';
const findingFixabilityLabel = (finding: Finding): string => {
  if (finding.fixability === 'safe') return '可安全修复';
  if (finding.recipeId) return '支持预览修复';
  return finding.fixability === 'manual' ? '需手工核查' : '查看建议';
};
const analyzerStatusLabel: Record<AnalyzerStatus, string> = { completed: '已完成', degraded: '已降级', skipped: '按策略跳过' };
const verdictLabel: Record<LlmSemanticReview['verdict'], string> = {
  confirmed: '本地模型判定：高置信真实风险',
  benign: '本地模型判定：疑似良性/防御性描述',
  uncertain: '本地模型判定：需人工复核',
};

const activeTab = ref<'findings' | 'diff' | 'inventory' | 'owasp' | 'engines'>('findings');
const inventoryAgents = computed(() => props.result.inventory?.agents ?? []);
const inventoryExtensions = computed(() => props.result.inventory?.extensions ?? []);
const inventoryDeclaredExtensions = computed(() =>
  inventoryExtensions.value.filter((ext) => ext.discoveryOrigin === 'declared'),
);
const inventoryDiskExtensions = computed(() =>
  inventoryExtensions.value.filter((ext) => ext.discoveryOrigin === 'disk'),
);
const excludedExtensionAreas = computed(() => props.result.inventory?.excludedExtensionAreas ?? []);
const mcpReconciliation = computed(() => props.result.inventory?.mcpReconciliation ?? []);
const inventoryTotal = computed(() => inventoryAgents.value.length + inventoryExtensions.value.length);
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
  matched: '声明与运行态一致',
  'declared-only': '仅静态声明',
  'undeclared-observed': '未声明却加载',
  'disabled-but-observed': '停用但仍生效',
  disabled: '已停用',
  'approval-only': '仅审批残留',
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
  'host-snapshot': '运行态快照',
  'host-cli': '宿主只读 CLI',
  'approval-record': '历史审批记录',
};
const mcpScopeLabel: Record<'project-workspace' | 'user-host' | 'host-global', string> = {
  'project-workspace': '项目工作区视角',
  'user-host': '用户级宿主视角',
  'host-global': '宿主全局视角',
};
const extensionKindLabel: Record<'mcp' | 'skill' | 'plugin', string> = {
  mcp: 'MCP 服务',
  skill: '扩展Skill',
  plugin: '插件',
};
const auditStatusLabel: Record<'scanned' | 'partial' | 'metadata-only' | 'not-scanned', string> = {
  scanned: '已扫描包体',
  partial: '部分已扫描',
  'metadata-only': '仅配置声明',
  'not-scanned': '未扫描包体',
};
const newFingerprintSet = computed(() => new Set(props.result.diff?.newFingerprints ?? []));
const isNewFinding = (finding: Finding): boolean =>
  Boolean(finding.fingerprint && newFingerprintSet.value.has(finding.fingerprint));
const groupMode = ref<'rule' | 'file' | 'flat'>('rule');
const severityFilter = ref<'all' | Finding['severity'] | 'fixable' | 'notices' | 'suppressed'>('all');
const categoryFilter = ref<'all' | ScanCategory>('all');
const selectedFindingId = ref<string>('');
const collapsedGroups = ref<Record<string, boolean>>({});
const activePreview = ref<FindingPreview | null>(null);
const previewLoading = ref(false);
const trustMenuOpen = ref(false);
const trustMenuWrap = ref<HTMLElement | null>(null);

watch(selectedFindingId, () => {
  activePreview.value = null;
  trustMenuOpen.value = false;
});

const handleOutsidePointerDown = (event: PointerEvent): void => {
  if (!trustMenuOpen.value) return;
  const target = event.target as Node | null;
  if (target && trustMenuWrap.value && !trustMenuWrap.value.contains(target)) {
    trustMenuOpen.value = false;
  }
};

const handleMenuEscape = (event: KeyboardEvent): void => {
  if (event.key === 'Escape' && trustMenuOpen.value) {
    trustMenuOpen.value = false;
  }
};

onMounted(() => {
  window.addEventListener('pointerdown', handleOutsidePointerDown);
  window.addEventListener('keydown', handleMenuEscape);
});

onBeforeUnmount(() => {
  window.removeEventListener('pointerdown', handleOutsidePointerDown);
  window.removeEventListener('keydown', handleMenuEscape);
});

const toggleCodePreview = async (findingId: string): Promise<void> => {
  if (activePreview.value?.findingId === findingId) {
    activePreview.value = null;
    return;
  }
  previewLoading.value = true;
  try {
    activePreview.value = await props.loadPreview(findingId);
  } finally {
    previewLoading.value = false;
  }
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

const isSkillScopedPath = (relativePath: string): boolean =>
  /(?:^|\/)(?:skills?|skill-src|buddy-skill-store)\/(?:\.[^/]+\/[^/]+|[^/.][^/]*)(?:\/|$)/i.test(relativePath);

const canFingerprintTrust = (finding: Finding): boolean =>
  Boolean(finding.evidence.relativePath) && !finding.evidence.relativePath.startsWith('[');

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

const scoreDashOffset = computed(() => {
  const circumference = 2 * Math.PI * 26;
  return circumference * (1 - securityScore.value / 100);
});

const durationLabel = computed(() =>
  props.result.durationMs < 1000
    ? `${props.result.durationMs} ms`
    : `${(props.result.durationMs / 1000).toFixed(2)} 秒`,
);

const headerTitle = computed(() => {
  if (isEmptyScan.value) return '未检测到可扫描的有效资产文件';
  if (activeCounts.value.total > 0) {
    return activeCounts.value.notices > 0
      ? `发现 ${activeCounts.value.total} 项待关注风险（另有 ${activeCounts.value.notices} 项联网能力知情）`
      : `发现 ${activeCounts.value.total} 项待关注风险`;
  }
  if (activeCounts.value.notices > 0) return `核心风险已清零（另有 ${activeCounts.value.notices} 项常规联网能力知情）`;
  if (suppressedFindingsCount.value > 0 || (props.result.trustedSuppressedCount ?? 0) > 0) return '所有风险项均已处理或按指纹信任';
  return isPartialCoverage.value ? '已覆盖范围内未发现安全问题（部分覆盖）' : '本次完整扫描未发现安全问题';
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
    if (['high', 'medium', 'low'].includes(severityFilter.value) && finding.severity !== severityFilter.value) return false;
    if (categoryFilter.value !== 'all' && finding.category !== categoryFilter.value) return false;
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
  items: Finding[];
}

const severityRank: Record<Finding['severity'], number> = { high: 3, medium: 2, low: 1 };

const groupedFindings = computed<FindingGroup[]>(() => {
  if (groupMode.value === 'flat') return [];
  const map = new Map<string, FindingGroup>();
  for (const f of filteredFindings.value) {
    const key = groupMode.value === 'rule' ? f.ruleId : f.evidence.relativePath;
    const existing = map.get(key);
    if (existing) {
      existing.items.push(f);
      if (severityRank[f.severity] > severityRank[existing.severity]) existing.severity = f.severity;
    } else {
      map.set(key, {
        key,
        label: groupMode.value === 'rule' ? f.title : f.evidence.relativePath,
        subtitle: groupMode.value === 'rule' ? f.ruleId : `${categoryLabel[f.category]} · ${f.ruleId}`,
        severity: f.severity,
        items: [f],
      });
    }
  }
  return [...map.values()].sort((a, b) =>
    (severityRank[b.severity] - severityRank[a.severity]) || (b.items.length - a.items.length),
  );
});

const selectedFinding = computed(() =>
  filteredFindings.value.find((f) => f.id === selectedFindingId.value) ?? filteredFindings.value[0],
);

watch([() => props.result.id, filteredFindings], () => {
  if (!filteredFindings.value.some((f) => f.id === selectedFindingId.value)) {
    selectedFindingId.value = filteredFindings.value[0]?.id ?? '';
  }
}, { immediate: true });

const toggleGroupCollapse = (key: string): void => {
  collapsedGroups.value = { ...collapsedGroups.value, [key]: !collapsedGroups.value[key] };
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
    <header class="results-hero">
      <div class="hero-score-block">
        <div class="score-ring-wrap" :class="scoreTone" :aria-label="`安全评分 ${securityScore}`">
          <svg viewBox="0 0 64 64" class="score-ring-svg">
            <circle class="score-ring-bg" cx="32" cy="32" r="26" />
            <circle
              class="score-ring-fg"
              cx="32"
              cy="32"
              r="26"
              :stroke-dasharray="2 * Math.PI * 26"
              :stroke-dashoffset="scoreDashOffset"
            />
          </svg>
          <span class="score-ring-num">{{ isEmptyScan ? '—' : securityScore }}</span>
        </div>
        <div>
          <div class="hero-title-row">
            <h1>{{ headerTitle }}</h1>
            <span class="mono-pill">{{ result.target.name }}</span>
            <span v-if="isPartialCoverage" class="mono-pill">部分覆盖 · 评分上限封顶</span>
          </div>
          <p class="hero-subtitle">
            已检查 {{ result.filesScanned }} / {{ result.coverage.filesDiscovered }} 个文件 · 耗时 {{ durationLabel }} · 核心引擎 {{ completedCoreAnalyzers.length }}/{{ coreAnalyzers.length }}<template v-if="optionalSkippedAnalyzers.length > 0">（另有 {{ optionalSkippedAnalyzers.length }} 项可选增强按策略关闭）</template><template v-if="(result.trustedSuppressedCount ?? 0) > 0"> · <button type="button" class="inline-link-btn" @click="emit('open-security-center', 'trust')">已按指纹信任放行 {{ result.trustedSuppressedCount }} 项</button></template>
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
          <RotateCcw :size="15" />返回最新报告
        </button>
        <button
          v-else-if="activeCounts.actionable > 0"
          class="primary-action glow-btn"
          type="button"
          title="打开一键修复勾选向导：无感修复默认勾选，策略变更与隔离由您按需决定"
          :disabled="busy"
          @click="emit('open-batch-wizard')"
        >
          <Wrench :size="15" />一键修复向导 ({{ activeCounts.actionable }})
        </button>
        <button class="secondary-action" type="button" :disabled="busy" @click="emit('export-sarif')">
          <Download :size="15" />导出报告
        </button>
      </div>
    </header>

    <div v-if="isHistoricalSnapshot" class="coverage-notice">
      <Info :size="17" />
      <div>
        <b>当前正在浏览历史扫描快照（只读模式）</b>
        <span>为防止基于过期报告误改当前配置，历史快照已隐藏直接修改与信任按钮；如需执行修复请先返回最新报告或重新扫描。</span>
      </div>
      <button type="button" class="link-btn" @click="emit('return-latest')">返回最新报告</button>
    </div>

    <div v-if="lastFixFeedback && lastFixFeedback.targetId === result.target.id && !isHistoricalSnapshot" class="closure-banner" role="status">
      <ShieldCheck :size="19" />
      <div class="closure-banner-body">
        <b>
          修复完成并已自动复扫
          <span class="score-jump-pill">
            安全评分 {{ lastFixFeedback.beforeScore }} → {{ lastFixFeedback.afterScore }}
            <template v-if="lastFixFeedback.afterScore > lastFixFeedback.beforeScore"> (+{{ lastFixFeedback.afterScore - lastFixFeedback.beforeScore }})</template>
          </span>
        </b>
        <span>{{ lastFixFeedback.message }}<template v-if="lastFixFeedback.resolvedCount > 0"> 本次已确认消除 {{ lastFixFeedback.resolvedCount }} 项风险。</template></span>
      </div>
      <div class="closure-banner-actions">
        <button
          v-if="lastFixFeedback.canUndo"
          type="button"
          class="secondary-action compact-action"
          :disabled="busy"
          @click="emit('undo-last-fix')"
        >
          <CornerUpLeft :size="14" />一键撤回
        </button>
        <button
          type="button"
          class="link-btn"
          @click="emit('open-security-center', 'quarantine')"
        >
          查看隔离/信任区
        </button>
        <button type="button" class="icon-ghost-btn" aria-label="关闭提示" @click="emit('dismiss-feedback')">
          <X :size="14" />
        </button>
      </div>
    </div>

    <div v-if="isEmptyScan" class="coverage-notice empty-scan-alert">
      <AlertTriangle :size="17" />
      <div>
        <b>空目录或无有效配置/代码文件（0 个文件被检查）</b>
        <span>该目录未发现可供静态审计的配置文件、扩展Skill、MCP 清单或记忆库，不能据此判定安全。</span>
      </div>
    </div>

    <div v-else-if="isPartialCoverage" class="coverage-notice">
      <CircleAlert :size="17" />
      <div>
        <b>
          部分覆盖说明：核心引擎完成 {{ completedCoreAnalyzers.length }}/{{ coreAnalyzers.length }} 项<template v-if="incompleteCoreAnalyzers.length > 0">（{{ incompleteCoreAnalyzers.length }} 项降级或跳过）</template>，跳过 {{ result.coverage.filesSkipped }} 项文件
        </b>
        <span>存在未完整覆盖项时，安全评分自动封顶且不给 100 分；点击“分析引擎透视”可逐项核验原因与扫描对象数。</span>
      </div>
      <button type="button" class="link-btn" @click="activeTab = activeTab === 'engines' ? 'findings' : 'engines'">
        {{ activeTab === 'engines' ? '返回研判台' : `查看 ${result.coverage.analyzers.length} 项引擎` }}
      </button>
    </div>

    <div class="risk-strip four-col">
      <button type="button" class="risk-metric-btn" :class="{ active: severityFilter === 'high' && activeTab === 'findings' }" @click="activeTab = 'findings'; severityFilter = severityFilter === 'high' ? 'all' : 'high'">
        <span class="risk-dot high" /><span>高风险</span><b>{{ activeCounts.high }}</b>
      </button>
      <button type="button" class="risk-metric-btn" :class="{ active: severityFilter === 'medium' && activeTab === 'findings' }" @click="activeTab = 'findings'; severityFilter = severityFilter === 'medium' ? 'all' : 'medium'">
        <span class="risk-dot medium" /><span>中风险</span><b>{{ activeCounts.medium }}</b>
      </button>
      <button type="button" class="risk-metric-btn" :class="{ active: severityFilter === 'low' && activeTab === 'findings' }" @click="activeTab = 'findings'; severityFilter = severityFilter === 'low' ? 'all' : 'low'">
        <span class="risk-dot low" /><span>低风险</span><b>{{ activeCounts.low }}</b>
      </button>
      <button
        type="button"
        class="risk-metric-btn"
        :class="{ active: severityFilter === 'suppressed' && activeTab === 'findings' }"
        @click="suppressedFindingsCount === 0 && (result.trustedSuppressedCount ?? 0) > 0 ? emit('open-security-center', 'trust') : (activeTab = 'findings', severityFilter = severityFilter === 'suppressed' ? 'all' : 'suppressed')"
      >
        <EyeOff :size="15" /><span>已信任/忽略</span><b>{{ suppressedFindingsCount + (result.trustedSuppressedCount ?? 0) }}</b>
      </button>
    </div>

    <div class="result-tabs-bar">
      <div class="result-tabs" role="tablist">
        <button type="button" class="result-tab" :class="{ active: activeTab === 'findings' }" @click="activeTab = 'findings'">
          <ShieldAlert :size="14" />风险处置台 <span>{{ activeCounts.total }}</span>
        </button>
        <button v-if="hasDiffChanges && result.diff" type="button" class="result-tab" :class="{ active: activeTab === 'diff' }" @click="activeTab = 'diff'">
          <CheckCircle2 :size="14" />变化对比 <span>+{{ result.diff.counts.new }} / -{{ result.diff.counts.resolved }}</span>
        </button>
        <button v-if="hasInventoryArtifacts" type="button" class="result-tab" :class="{ active: activeTab === 'inventory' }" @click="activeTab = 'inventory'">
          <Layers :size="14" />资产与权限台账 <span>{{ inventoryTotal }}</span>
        </button>
        <button v-if="owaspBreakdown.length > 0" type="button" class="result-tab" :class="{ active: activeTab === 'owasp' }" @click="activeTab = 'owasp'">
          <BarChart3 :size="14" />OWASP Top 10 分布 <span>{{ owaspBreakdown.length }}</span>
        </button>
        <button type="button" class="result-tab" :class="{ active: activeTab === 'engines' }" @click="activeTab = 'engines'">
          <Cpu :size="14" />分析引擎透视 <span>{{ result.coverage.analyzers.length }}</span>
        </button>
      </div>

      <div v-if="activeTab === 'findings'" class="triage-controls">
        <div class="segmented-control" role="group" aria-label="聚合视图">
          <button type="button" :class="{ active: groupMode === 'rule' }" @click="groupMode = 'rule'"><Layers :size="12" />按规则</button>
          <button type="button" :class="{ active: groupMode === 'file' }" @click="groupMode = 'file'"><FolderTree :size="12" />按文件</button>
          <button type="button" :class="{ active: groupMode === 'flat' }" @click="groupMode = 'flat'"><ListFilter :size="12" />平铺</button>
        </div>
        <div class="chip-bar compact">
          <button type="button" class="filter-chip" :class="{ active: categoryFilter === 'all' && severityFilter !== 'fixable' && severityFilter !== 'notices' }" @click="categoryFilter = 'all'; if (severityFilter === 'fixable' || severityFilter === 'notices') severityFilter = 'all'">全部</button>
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
            <Info :size="12" />能力知情 ({{ activeCounts.notices }})
          </button>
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
        </div>
      </div>
    </div>

    <!-- Tab 1: Master-Detail Split Triage Console -->
    <div v-if="activeTab === 'findings'" class="triage-split-layout">
      <div class="triage-master-pane">
        <div class="triage-pane-head">
          <span>
            {{
              severityFilter === 'suppressed'
                ? '临时忽略列表'
                : severityFilter === 'notices'
                  ? '常规联网能力知情提示'
                  : '待研判风险项'
            }}（{{ filteredFindings.length }}）
          </span>
          <button
            v-if="severityFilter !== 'all' || categoryFilter !== 'all'"
            type="button"
            class="link-btn"
            @click="severityFilter = 'all'; categoryFilter = 'all'"
          >
            重置筛选
          </button>
        </div>

        <div v-if="filteredFindings.length === 0" class="triage-empty-pane">
          <AlertTriangle v-if="isEmptyScan" :size="26" />
          <CheckCircle2 v-else :size="26" />
          <b>{{ isEmptyScan ? '未检查到任何有效文件' : severityFilter === 'suppressed' ? '暂无已忽略的风险项' : '当前范围内未发现匹配风险' }}</b>
          <span>{{ isEmptyScan ? '目标目录为空或仅含运行期缓存文件。' : '可切换上方筛选维度或前往“分析引擎透视”查看完整覆盖明细。' }}</span>
        </div>

        <div v-else-if="groupMode === 'flat'" class="triage-list">
          <button
            v-for="finding in filteredFindings"
            :key="finding.id"
            type="button"
            class="triage-item"
            :class="{ selected: selectedFinding?.id === finding.id }"
            @click="selectedFindingId = finding.id"
          >
            <span class="risk-dot" :class="finding.severity" />
            <span class="triage-item-body">
              <b>{{ finding.title }}</b>
              <small>{{ finding.evidence.relativePath }}</small>
            </span>
            <span class="severity-label" :class="finding.severity">{{ severityLabel[finding.severity] }}</span>
          </button>
        </div>

        <div v-else class="triage-group-list">
          <div v-for="group in groupedFindings" :key="group.key" class="triage-group">
            <button type="button" class="triage-group-header" @click="toggleGroupCollapse(group.key)">
              <ChevronRight v-if="collapsedGroups[group.key]" :size="14" />
              <ChevronDown v-else :size="14" />
              <span class="risk-dot" :class="group.severity" />
              <span class="triage-group-title">
                <b>{{ group.label }}</b>
                <small>{{ group.subtitle }}</small>
              </span>
              <span class="group-count-badge">{{ group.items.length }}</span>
            </button>
            <div v-if="!collapsedGroups[group.key]" class="triage-group-items">
              <button
                v-for="finding in group.items"
                :key="finding.id"
                type="button"
                class="triage-item nested"
                :class="{ selected: selectedFinding?.id === finding.id }"
                @click="selectedFindingId = finding.id"
              >
                <FileCode2 :size="13" />
                <span class="triage-item-body">
                  <b>{{ groupMode === 'rule' ? finding.evidence.relativePath : finding.title }}</b>
                  <small>{{ finding.evidence.selector ?? finding.ruleId }}</small>
                </span>
                <span class="severity-label" :class="finding.severity">{{ severityLabel[finding.severity] }}</span>
              </button>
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
                <span v-if="isNewFinding(selectedFinding)" class="kind-tag diff-new-tag">本次新增</span>
                <span class="kind-tag">{{ categoryLabel[selectedFinding.category] }}</span>
                <span class="kind-tag" :class="{ 'remediation-ready-tag': Boolean(selectedFinding.recipeId) }">{{ findingFixabilityLabel(selectedFinding) }}</span>
                <code class="rule-inline-code">{{ selectedFinding.ruleId }}</code>
              </div>
              <div v-if="!isHistoricalSnapshot" class="inspector-actions">
                <button
                  v-if="selectedFinding.recipeId && !isSuppressed(selectedFinding.id)"
                  type="button"
                  class="primary-action compact-action"
                  :disabled="busy"
                  @click="emit('remediate-finding', selectedFinding.id)"
                >
                  <Wrench :size="14" />{{ recipeButtonLabel(selectedFinding.recipeId) }}
                </button>

                <button
                  v-if="isSuppressed(selectedFinding.id)"
                  type="button"
                  class="suppress-btn restored"
                  @click="emit('toggle-suppress', selectedFinding.id)"
                >
                  <Eye :size="14" />恢复关注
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
                    <ShieldCheck :size="14" />信任 / 忽略 <ChevronDown :size="13" />
                  </button>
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
                        <b>按指纹信任此项</b>
                        <small>文件未变更前不再提醒，被篡改自动恢复检查</small>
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
                        <b>信任整个技能目录</b>
                        <small>整包指纹放行，上游更新或改动后自动重检</small>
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
                </div>
              </div>
            </div>

            <h2 class="inspector-title">{{ selectedFinding.title }}</h2>
            <p class="inspector-explain">{{ selectedFinding.explanation }}</p>

            <div class="inspector-section">
              <div class="inspector-section-head">
                <span class="inspector-label">检测证据与定位</span>
                <div class="evidence-tools">
                  <button
                    type="button"
                    class="evidence-tool-btn"
                    :disabled="previewLoading"
                    @click="toggleCodePreview(selectedFinding.id)"
                  >
                    <FileCode2 :size="13" />
                    {{ previewLoading ? '读取中…' : activePreview?.findingId === selectedFinding.id ? '收起原文上下文' : '查看原文上下文' }}
                  </button>
                  <button
                    type="button"
                    class="evidence-tool-btn"
                    @click="emit('reveal-finding', selectedFinding.id)"
                  >
                    <FolderOpen :size="13" />在文件夹中定位
                  </button>
                </div>
              </div>
              <dl class="inspector-meta-grid">
                <dt>相对路径</dt><dd>{{ selectedFinding.evidence.relativePath }}</dd>
                <dt v-if="selectedFinding.evidence.selector">代码定位</dt><dd v-if="selectedFinding.evidence.selector">{{ selectedFinding.evidence.selector }}</dd>
                <dt>脱敏摘要</dt><dd>{{ selectedFinding.evidence.summary }}</dd>
              </dl>

              <div v-if="activePreview && activePreview.findingId === selectedFinding.id" class="code-preview-box">
                <div class="code-preview-head">
                  <span>只读原文上下文（第 {{ activePreview.startLine }}–{{ activePreview.endLine }} 行 / 共 {{ activePreview.totalLines }} 行）</span>
                  <span v-if="activePreview.redacted" class="kind-tag">敏感凭据已自动脱敏</span>
                </div>
                <div class="code-preview-lines" role="region" aria-label="告警原文上下文">
                  <div
                    v-for="line in activePreview.lines"
                    :key="line.lineNumber"
                    class="code-preview-line"
                    :class="{ highlighted: line.highlighted }"
                  >
                    <span class="code-line-no">{{ line.lineNumber }}</span>
                    <code class="code-line-text">{{ line.text || ' ' }}</code>
                  </div>
                </div>
              </div>
            </div>

            <div class="inspector-section">
              <span class="inspector-label">处置建议</span>
              <p class="inspector-rec">{{ selectedFinding.recommendation }}</p>
            </div>

            <div v-if="selectedFinding.standards?.length" class="inspector-section">
              <span class="inspector-label">OWASP 合规标准映射</span>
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
            <b>选择左侧任意风险项查看深度证据</b>
            <span>右侧常驻研判面板将展示脱敏定位、OWASP 映射与一键忽略操作。</span>
          </div>
        </Transition>
      </aside>
    </div>

    <!-- Tab 1.5: Baseline 4-State Diff View -->
    <div v-else-if="activeTab === 'diff' && result.diff" class="engine-matrix-panel">
      <div class="section-toolbar">
        <div>
          <h2>较上次扫描风险变化（四态基线对比）</h2>
          <span>新增 {{ result.diff.counts.new }} · 仍在 {{ result.diff.counts.persisting }} · 已解决 {{ result.diff.counts.resolved }} · 本次未覆盖 {{ result.diff.counts.unverified }}</span>
        </div>
        <span class="mono-cell">基线：{{ new Intl.DateTimeFormat('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }).format(new Date(result.diff.previousCompletedAt)) }}</span>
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

    <!-- Tab 1.8: Sub-Agent & Extension Asset Inventory -->
    <div v-else-if="activeTab === 'inventory'" class="engine-matrix-panel">
      <div class="section-toolbar">
        <div>
          <h2>子代理定义与扩展资产台账</h2>
          <span>子代理 {{ inventoryAgents.length }} 项 · 配置声明扩展 {{ inventoryDeclaredExtensions.length }} 项 · 磁盘发现扩展 {{ inventoryDiskExtensions.length }} 项</span>
        </div>
        <span class="mono-cell">明确区分配置声明、磁盘已扫与未扫包体</span>
      </div>

      <div class="diff-section-block">
        <h3 class="diff-section-title">子代理身份、工具与委托权限（{{ inventoryAgents.length }}）</h3>
        <div v-if="inventoryAgents.length === 0" class="table-empty">
          <span><b>未发现独立子代理定义文件</b><small>支持解析 .claude/agents/*.md、agents/*.md、opencode.json 与 openclaw.json 多代理配置。</small></span>
        </div>
        <div v-for="agent in inventoryAgents" :key="`${agent.relativePath}:${agent.name}`" class="diff-item-row">
          <span class="posture-badge" :class="(agent.effectiveRiskFlags?.length ?? agent.riskFlags.length) > 0 ? 'high' : 'clean'">
            {{ (agent.effectiveRiskFlags?.length ? agent.effectiveRiskFlags : agent.riskFlags).length > 0 ? (agent.effectiveRiskFlags?.length ? agent.effectiveRiskFlags : agent.riskFlags).join(' · ') : '权限正常' }}
          </span>
          <span class="diff-item-main">
            <b>{{ agent.name }} <small>({{ agent.hostFormat }}<template v-if="agent.model"> · {{ agent.model }}</template>)</small></b>
            <small>
              路径：{{ agent.relativePath }}
              · 声明/有效模式：{{ agent.permissionMode ?? '默认' }} → <b>{{ agent.effectivePermissionMode ?? agent.permissionMode ?? '默认' }}</b>
              · 有效工具：{{ (agent.effectiveTools?.length ? agent.effectiveTools : agent.tools).length > 0 ? (agent.effectiveTools?.length ? agent.effectiveTools : agent.tools).join(', ') : '未显式限制' }}
              <template v-if="agent.delegatesTo.length > 0"> · 委托目标：{{ agent.delegatesTo.join(', ') }}</template>
              <template v-if="agent.inheritanceChain && agent.inheritanceChain.length > 0"> · 权限组合链：{{ agent.inheritanceChain.join('；') }}</template>
            </small>
          </span>
          <span class="kind-tag">{{ (agent.effectiveTools?.length ?? agent.tools.length) }} 有效工具</span>
        </div>
      </div>

      <div class="diff-section-block">
        <h3 class="diff-section-title">配置与清单声明的扩展（{{ inventoryDeclaredExtensions.length }}）</h3>
        <div v-if="inventoryDeclaredExtensions.length === 0" class="table-empty">
          <span><b>未发现配置文件中声明的 MCP 或插件清单</b><small>支持提取 mcp.json、openclaw.json、opencode.json 及 installed_plugins.json 声明项。</small></span>
        </div>
        <div v-for="ext in inventoryDeclaredExtensions" :key="`declared:${ext.kind}:${ext.relativePath}:${ext.name}`" class="diff-item-row">
          <span class="posture-badge" :class="!ext.enabled ? 'neutral' : ext.pinned ? 'clean' : 'medium'">
            {{ !ext.enabled ? '已停用' : ext.pinned ? '来源已锁定' : '未锁定版本' }}
          </span>
          <span class="diff-item-main">
            <b>{{ ext.name }} <small v-if="ext.version">v{{ ext.version }}</small></b>
            <small>
              {{ extensionKindLabel[ext.kind] }} · {{ ext.relativePath }}
              <template v-if="ext.source"> · 来源：{{ ext.source }}</template>
              <template v-if="ext.declaredPermissions.length > 0"> · 声明权限：{{ ext.declaredPermissions.join(', ') }}</template>
              <template v-if="ext.notScannedReason"> · 说明：{{ ext.notScannedReason }}</template>
            </small>
          </span>
          <span class="kind-tag">{{ auditStatusLabel[ext.auditStatus] }}</span>
        </div>
      </div>

      <div class="diff-section-block">
        <h3 class="diff-section-title">磁盘上发现的扩展资产（{{ inventoryDiskExtensions.length }}）</h3>
        <div v-if="inventoryDiskExtensions.length === 0" class="table-empty">
          <span><b>未在磁盘目录中发现 SKILL.md 或宿主 extensions/ 子目录</b><small>磁盘上的 SKILL.md 会进入完整静态扫描；宿主 extensions/ 目录仅盘点清单并标明未扫包体原因。</small></span>
        </div>
        <div v-for="ext in inventoryDiskExtensions" :key="`disk:${ext.kind}:${ext.relativePath}:${ext.name}`" class="diff-item-row">
          <span class="posture-badge" :class="ext.auditStatus === 'scanned' ? 'clean' : 'medium'">
            {{ auditStatusLabel[ext.auditStatus] }}
          </span>
          <span class="diff-item-main">
            <b>{{ ext.name }} <small v-if="ext.version">v{{ ext.version }}</small></b>
            <small>
              {{ extensionKindLabel[ext.kind] }} · {{ ext.relativePath }}
              <template v-if="ext.source"> · 来源：{{ ext.source }}</template>
              <template v-if="ext.scannedFileCount !== undefined"> · 已扫 {{ ext.scannedFileCount }} 文件</template>
              <template v-if="ext.dependencyCount !== undefined"> · {{ ext.dependencyCount }} 个依赖</template>
              <template v-if="ext.notScannedReason"> · 说明：{{ ext.notScannedReason }}</template>
            </small>
          </span>
          <span class="kind-tag">{{ ext.pinned ? '版本已锁定' : '未锁定版本' }}</span>
        </div>
      </div>

      <div v-if="mcpReconciliation.length > 0" class="diff-section-block">
        <h3 class="diff-section-title">MCP 静态声明 vs 实际加载核验（{{ mcpReconciliation.length }}）</h3>
        <div v-for="item in mcpReconciliation" :key="`reconcile:${item.serverName}`" class="diff-item-row">
          <span class="posture-badge" :class="mcpReconcileTone[item.status]">
            {{ mcpReconcileLabel[item.status] }}
          </span>
          <span class="diff-item-main">
            <b>{{ item.serverName }}</b>
            <small>
              <template v-if="item.declarations && item.declarations.length > 1">多层声明：{{ item.declarations.map((d) => `${d.relativePath}[${d.scope}/${d.enabled ? '启用' : '停用'}]`).join(' | ') }}</template>
              <template v-else-if="item.declaredIn">声明于：{{ item.declaredIn }}</template>
              <template v-if="item.observedIn"><template v-if="item.declaredIn || (item.declarations && item.declarations.length > 1)"> · </template>观测于：{{ item.observedIn }}</template>
              <template v-if="item.probeScope"> · 作用域：{{ mcpScopeLabel[item.probeScope] }}</template>
              <template v-if="item.observedTools.length > 0"> · 工具 ({{ item.observedTools.length }}<template v-if="item.toolMetadataInspectedCount">, 已审元数据 {{ item.toolMetadataInspectedCount }}</template>)：{{ item.observedTools.slice(0, 8).join(', ') }}<template v-if="item.observedTools.length > 8">…</template></template>
              <template v-if="item.observedResourcesCount"> · Resources: {{ item.observedResourcesCount }}</template>
              <template v-if="item.observedPromptsCount"> · Prompts: {{ item.observedPromptsCount }}</template>
              · {{ item.note }}
            </small>
          </span>
          <span class="kind-tag">{{ item.observedSource ? mcpSourceLabel[item.observedSource] : '静态配置' }}</span>
        </div>
      </div>

      <div v-if="excludedExtensionAreas.length > 0" class="diff-section-block">
        <h3 class="diff-section-title">未扫描的扩展与市场缓存目录（{{ excludedExtensionAreas.length }}）</h3>
        <div v-for="area in excludedExtensionAreas" :key="area.relativePath" class="diff-item-row">
          <span class="posture-badge" :class="area.category === 'extensions-dir' ? 'medium' : 'neutral'">
            {{ area.category === 'extensions-dir' ? '仅盘点未扫源码' : '市场缓存已跳过' }}
          </span>
          <span class="diff-item-main">
            <b>{{ area.relativePath }} <small>({{ area.itemCount }} 项)</small></b>
            <small>{{ area.reason }}</small>
          </span>
          <span class="kind-tag">{{ area.category === 'extensions-dir' ? '宿主扩展目录' : '缓存目录' }}</span>
        </div>
      </div>
    </div>

    <!-- Tab 2: OWASP Top 10 Distribution Chart -->
    <div v-else-if="activeTab === 'owasp'" class="chart-card owasp-chart-panel">
      <div class="chart-card-head">
        <div>
          <h2><BarChart3 :size="15" />OWASP MCP Top 10 与 SKILL Top 10 风险分布</h2>
          <span>按国际智能体安全标准归类当前所有未忽略风险项</span>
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
        <div v-for="row in owaspBreakdown" :key="row.tag" class="stacked-bar-row static">
          <span class="stacked-bar-label wide">{{ row.tag }}</span>
          <span class="stacked-bar-track">
            <span v-if="row.high > 0" class="bar-seg high" :style="{ width: `${row.highPct}%` }" />
            <span v-if="row.medium > 0" class="bar-seg medium" :style="{ width: `${row.mediumPct}%` }" />
            <span v-if="row.low > 0" class="bar-seg low" :style="{ width: `${row.lowPct}%` }" />
          </span>
          <span class="stacked-bar-value"><b>{{ row.total }}</b></span>
        </div>
      </div>
    </div>

    <!-- Tab 3: 21-Analyzer Transparency Matrix -->
    <div v-else class="engine-matrix-panel">
      <div class="section-toolbar">
        <div>
          <h2>分析引擎执行明细</h2>
          <span>核心完成 {{ completedCoreAnalyzers.length }}/{{ coreAnalyzers.length }} 项 · 核心降级/跳过 {{ incompleteCoreAnalyzers.length }} 项 · 可选增强关闭 {{ optionalSkippedAnalyzers.length }} 项</span>
        </div>
        <span class="mono-cell">总耗时 {{ durationLabel }}</span>
      </div>
      <div class="engine-table-head">
        <span>分析引擎</span>
        <span>状态</span>
        <span>已检 / 发现对象</span>
        <span>检出风险</span>
        <span>执行说明</span>
      </div>
      <div v-for="analyzer in result.coverage.analyzers" :key="analyzer.id" class="engine-table-row">
        <span class="engine-name-cell"><b>{{ analyzer.label }}</b><small>{{ analyzer.id }}</small></span>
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
  </section>
</template>
