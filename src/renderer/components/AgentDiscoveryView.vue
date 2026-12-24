<script setup lang="ts">
import {
  ArrowRight,
  ArrowUpDown,
  BotOff,
  CheckCircle2,
  FolderPlus,
  Layers,
  RefreshCw,
  ScanLine,
  ScanSearch,
} from '@lucide/vue';
import { computed, ref } from 'vue';
import type { ScanResult, TargetSummary } from '../../shared/contracts';
import {
  AGENT_GROUP_DEFS,
  classifyTargetGroup,
  targetKindLabel,
  type AgentGroupKey,
} from '../utils/agent-taxonomy';
import { computeSecurityScore, hasSubstantiveCoverageGap, summarizeEffectiveRisks } from '../utils/score';
import { useAnimatedNumber } from '../utils/use-animated-number';
import AgentAvatar from './AgentAvatar.vue';

const props = defineProps<{
  targets: TargetSummary[];
  resultsByTarget: Readonly<Record<string, ScanResult>>;
  suppressedIds?: readonly string[];
  busy: boolean;
  completed: boolean;
  query: string;
}>();

const emit = defineEmits<{
  scan: [];
  'scan-all': [];
  'scan-unscanned': [];
  choose: [];
  'quick-scan': [targetId: string];
  'view-report': [targetId: string];
}>();

const SUPPORTED_HOSTS_PREVIEW = [
  'Claude Code',
  'Cursor',
  'OpenAI Codex',
  'OpenClaw',
  'Windsurf',
  'Antigravity',
  'Gemini CLI',
  'MCP Servers',
];

type GroupFilter = 'all' | 'risky' | AgentGroupKey;
type SortField = 'risk' | 'name' | 'files';
const activeGroup = ref<GroupFilter>('all');
const sortField = ref<SortField>('risk');
const sortDesc = ref(true);

const toggleSort = (field: SortField): void => {
  if (sortField.value === field) {
    sortDesc.value = !sortDesc.value;
  } else {
    sortField.value = field;
    sortDesc.value = field !== 'name';
  }
};

const groupCounts = computed(() => {
  const counts: Record<AgentGroupKey, number> = {
    coding: 0,
    desktop: 0,
    ecosystem: 0,
    project: 0,
    other: 0,
  };
  for (const target of props.targets) {
    counts[classifyTargetGroup(target)] += 1;
  }
  return counts;
});

const effectiveForTarget = (targetId: string) => {
  const res = props.resultsByTarget[targetId];
  return res ? summarizeEffectiveRisks(res, props.suppressedIds ?? []) : undefined;
};

const scoreForTarget = (targetId: string): number | undefined => {
  const res = props.resultsByTarget[targetId];
  if (!res || res.filesScanned === 0) return undefined;
  return computeSecurityScore(res, props.suppressedIds ?? []);
};

const scoreToneFor = (score: number): 'clean' | 'medium' | 'high' =>
  score >= 85 ? 'clean' : score >= 60 ? 'medium' : 'high';

const filteredTargets = computed(() => {
  const q = props.query.trim().toLocaleLowerCase('zh-CN');
  const list = props.targets.filter((target) => {
    const label = targetKindLabel(target);
    if (activeGroup.value === 'risky') {
      const effective = effectiveForTarget(target.id);
      if (!effective || effective.total === 0) return false;
    } else if (activeGroup.value !== 'all' && classifyTargetGroup(target) !== activeGroup.value) {
      return false;
    }
    if (!q) return true;
    return [target.name, label, target.adapterId ?? '', target.detectedVersion ?? '']
      .some((v) => v.toLocaleLowerCase('zh-CN').includes(q));
  });

  const dir = sortDesc.value ? -1 : 1;
  return [...list].sort((a, b) => {
    if (sortField.value === 'name') {
      return a.name.localeCompare(b.name, 'zh-CN') * dir;
    }
    if (sortField.value === 'files') {
      const filesA = props.resultsByTarget[a.id]?.filesScanned ?? -1;
      const filesB = props.resultsByTarget[b.id]?.filesScanned ?? -1;
      return (filesA - filesB) * dir;
    }
    const effA = effectiveForTarget(a.id);
    const effB = effectiveForTarget(b.id);
    const highDiff = (effA?.high ?? -1) - (effB?.high ?? -1);
    if (highDiff !== 0) return highDiff * dir;
    const totalDiff = (effA?.total ?? -1) - (effB?.total ?? -1);
    if (totalDiff !== 0) return totalDiff * dir;
    return a.name.localeCompare(b.name, 'zh-CN');
  });
});

const postureStats = computed(() => {
  let scanned = 0;
  let riskyAgents = 0;
  let highFindings = 0;
  let mediumFindings = 0;
  let lowFindings = 0;
  let totalFindings = 0;
  let actionableFixes = 0;
  let scoreSum = 0;
  let scoredCount = 0;
  let topRiskTargetId = '';
  let topRiskHigh = -1;
  let topRiskTotal = -1;
  for (const t of props.targets) {
    const res = props.resultsByTarget[t.id];
    if (!res) continue;
    scanned += 1;
    const effective = summarizeEffectiveRisks(res, props.suppressedIds ?? []);
    if (effective.total > 0) riskyAgents += 1;
    if (effective.total > 0 && (effective.high > topRiskHigh || (effective.high === topRiskHigh && effective.total > topRiskTotal))) {
      topRiskHigh = effective.high;
      topRiskTotal = effective.total;
      topRiskTargetId = t.id;
    }
    highFindings += effective.high;
    mediumFindings += effective.medium;
    lowFindings += effective.low;
    totalFindings += effective.total;
    actionableFixes += res.findings.filter((f) => Boolean(f.recipeId)).length;
    if (res.filesScanned > 0) {
      scoreSum += computeSecurityScore(res, props.suppressedIds ?? []);
      scoredCount += 1;
    }
  }
  const rawAvgScore = scoredCount > 0 ? Math.round(scoreSum / scoredCount) : null;
  const avgScore = rawAvgScore === null
    ? null
    : highFindings > 0
      ? Math.min(rawAvgScore, Math.max(25, 78 - highFindings * 2))
      : rawAvgScore;
  const unscannedCount = Math.max(0, props.targets.length - scanned);
  return {
    scanned,
    unscannedCount,
    riskyAgents,
    highFindings,
    mediumFindings,
    lowFindings,
    totalFindings,
    actionableFixes,
    avgScore,
    topRiskTargetId,
  };
});

const heroTone = computed<'idle' | 'high' | 'medium' | 'clean'>(() => {
  const s = postureStats.value;
  if (s.scanned === 0) return 'idle';
  if (s.highFindings > 0) return 'high';
  if (s.totalFindings > 0) return 'medium';
  return 'clean';
});

const HERO_RING_CIRCUMFERENCE = 2 * Math.PI * 26;
const animatedAvgScore = useAnimatedNumber(() => postureStats.value.avgScore, { duration: 480, startFromZero: true });
const animatedHighFindings = useAnimatedNumber(() => postureStats.value.highFindings, { duration: 380, startFromZero: true });
const animatedActionableFixes = useAnimatedNumber(() => postureStats.value.actionableFixes, { duration: 380, startFromZero: true });
const animatedScanned = useAnimatedNumber(() => postureStats.value.scanned, { duration: 340, startFromZero: true });

const heroGaugeOffset = computed(() => {
  const score = animatedAvgScore.value ?? 0;
  return HERO_RING_CIRCUMFERENCE * (1 - Math.max(0, Math.min(100, score)) / 100);
});

const riskBarPct = (count: number, total: number): string =>
  `${Math.max(8, Math.round((count / Math.max(1, total)) * 100))}%`;

const heroHeadline = computed(() => {
  const s = postureStats.value;
  if (s.scanned === 0) return `已识别 ${props.targets.length} 个本机 AI 应用，随时开始体检`;
  if (s.highFindings > 0) return `发现 ${s.highFindings} 项高危待处置，建议优先处理`;
  if (s.totalFindings > 0) return `未发现高危隐患，另有 ${s.totalFindings} 项中低风险提示`;
  return '本机智能体整体安全态势良好';
});

const heroSubline = computed(() => {
  const s = postureStats.value;
  if (s.scanned === 0) {
    return '点击右侧「一键全面体检」，即可快速检查本机 AI 应用的配置、扩展与权限安全。';
  }
  const fixPart = s.actionableFixes > 0
    ? `，其中 ${s.actionableFixes} 项支持一键修复（可撤回）`
    : '';
  return `已检查 ${s.scanned} / ${props.targets.length} 个本机 AI 应用，发现 ${s.totalFindings} 项风险（涉及 ${s.riskyAgents} 个应用）${fixPart}。`;
});

const visibleGroupChips = computed(() =>
  AGENT_GROUP_DEFS
    .map((group) => ({ ...group, count: groupCounts.value[group.key] }))
    .filter((item) => item.count > 0 || activeGroup.value === item.key),
);
</script>

<template>
  <section class="discovery-view">
    <header class="page-header discovery-page-header">
      <div class="discovery-header-copy">
        <h1>本机 AI 智能体总览</h1>
        <p>自动识别本机安装的 AI 应用、Skill 扩展与 MCP 服务，点击任意条目查看证据并安全修复。</p>
      </div>
      <div class="page-actions discovery-header-actions">
        <button class="secondary-action header-accent-action" type="button" :disabled="busy" @click="emit('choose')">
          <FolderPlus :size="15" />添加目录
        </button>
        <button v-if="completed && !busy" class="secondary-action header-outline-action" type="button" @click="emit('scan')">
          <RefreshCw :size="15" />重新识别
        </button>
      </div>
    </header>

    <section v-if="busy || !completed" class="discovery-radar-stage" :class="{ active: busy }" aria-label="智能体扫描">
      <div class="radar-ambient" aria-hidden="true" />
      <div class="radar-wrap" aria-hidden="true">
        <div class="radar-surface" :class="{ active: busy }">
          <span class="radar-axis horizontal" />
          <span class="radar-axis vertical" />
          <span class="radar-sweep" />
          <span class="radar-ping ping-one" />
          <span class="radar-ping ping-two" />
          <span class="radar-ping ping-three" />
          <span class="radar-origin"><ScanSearch :size="24" /></span>
        </div>
        <span v-if="busy" class="radar-orbit orbit-one" />
        <span v-if="busy" class="radar-orbit orbit-two" />
      </div>

      <div class="radar-copy" :role="busy ? 'status' : undefined" aria-live="polite">
        <h2>{{ busy ? '正在识别本机已安装的 AI 应用' : '发现本机已安装的 AI 智能体' }}</h2>
        <p>{{ busy ? '正在检查常见 AI 编程工具、桌面客户端、Skill 扩展与 MCP 服务目录…' : '自动识别本机 AI 工具的配置、Skill 扩展与 MCP 服务，所有检查均在您的电脑上完成，不读取聊天记录与个人密钥。' }}</p>
      </div>

      <button v-if="!busy" class="primary-action radar-action" type="button" @click="emit('scan')">
        <ScanSearch :size="16" />识别本机 AI 应用
      </button>

      <div class="radar-host-chips" aria-label="支持自动识别的典型智能体">
        <span v-for="host in SUPPORTED_HOSTS_PREVIEW" :key="host" class="radar-host-chip">{{ host }}</span>
      </div>

      <div class="radar-privacy"><CheckCircle2 :size="14" /><span>全部检测均在本地完成，不上传任何隐私数据</span></div>
    </section>

    <template v-else>
      <!-- Adaptive Security Posture Hero Banner -->
      <section class="command-hero-banner" :class="`tone-${heroTone}`" aria-label="综合安全态势">
        <div class="command-hero-main">
          <div
            class="hero-gauge-wrap"
            :class="postureStats.avgScore === null ? 'tone-neutral' : `tone-${heroTone}`"
          >
            <svg class="hero-gauge-svg" viewBox="0 0 64 64" aria-hidden="true">
              <circle cx="32" cy="32" r="26" class="hero-gauge-bg" />
              <circle
                v-if="postureStats.avgScore !== null"
                cx="32"
                cy="32"
                r="26"
                class="hero-gauge-fg"
                :stroke-dasharray="HERO_RING_CIRCUMFERENCE"
                :stroke-dashoffset="heroGaugeOffset"
              />
            </svg>
            <div class="hero-gauge-center">
              <strong>{{ animatedAvgScore === null ? '—' : animatedAvgScore }}</strong>
              <small>{{ animatedAvgScore === null ? '待检' : '分' }}</small>
            </div>
          </div>

          <div class="command-hero-copy">
            <h2>{{ heroHeadline }}</h2>
            <p>{{ heroSubline }}</p>

            <div class="command-hero-tiles">
              <button
                type="button"
                class="hero-metric-tile kpi-danger interactive"
                :class="{ active: activeGroup === 'risky', danger: postureStats.highFindings > 0 }"
                title="点击筛选存在风险的应用"
                @click="activeGroup = activeGroup === 'risky' ? 'all' : 'risky'"
              >
                <span>高危待办</span>
                <strong>{{ animatedHighFindings ?? 0 }}<small> 项</small></strong>
              </button>
              <div class="hero-metric-tile kpi-clean" :class="{ clean: postureStats.actionableFixes > 0 }">
                <span>可一键修复</span>
                <strong>{{ animatedActionableFixes ?? 0 }}<small> 项</small></strong>
              </div>
              <div class="hero-metric-tile kpi-primary">
                <span>已体检</span>
                <strong>{{ animatedScanned ?? 0 }}<small>/{{ targets.length }}</small></strong>
              </div>
            </div>
          </div>
        </div>

        <div v-if="targets.length > 0" class="command-hero-cta">
          <button
            v-if="postureStats.scanned === 0"
            class="primary-action hero-primary-cta"
            type="button"
            :disabled="busy"
            @click="emit('scan-all')"
          >
            <Layers :size="15" />一键全面体检 ({{ targets.length }})
          </button>
          <button
            v-else-if="postureStats.highFindings > 0 && postureStats.topRiskTargetId"
            class="primary-action hero-primary-cta danger-cta"
            type="button"
            :disabled="busy"
            @click="emit('view-report', postureStats.topRiskTargetId)"
          >
            立即处理 {{ postureStats.highFindings }} 项高危<ArrowRight :size="15" />
          </button>
          <button
            v-else-if="postureStats.totalFindings > 0 && postureStats.topRiskTargetId"
            class="primary-action hero-primary-cta"
            type="button"
            :disabled="busy"
            @click="emit('view-report', postureStats.topRiskTargetId)"
          >
            查看风险报告<ArrowRight :size="15" />
          </button>
          <button
            v-else-if="postureStats.unscannedCount > 0"
            class="primary-action hero-primary-cta"
            type="button"
            :disabled="busy"
            @click="emit('scan-unscanned')"
          >
            <ScanLine :size="15" />扫描未检应用 ({{ postureStats.unscannedCount }})
          </button>
          <button
            v-else
            class="primary-action hero-primary-cta"
            type="button"
            :disabled="busy"
            @click="emit('scan-all')"
          >
            <RefreshCw :size="15" />再次全面体检
          </button>

          <div v-if="postureStats.scanned > 0" class="hero-secondary-links">
            <button
              v-if="postureStats.unscannedCount > 0 && postureStats.totalFindings > 0"
              class="hero-link-btn"
              type="button"
              :disabled="busy"
              @click="emit('scan-unscanned')"
            >
              <ScanLine :size="13" />扫描未检 ({{ postureStats.unscannedCount }})
            </button>
            <button
              v-if="postureStats.totalFindings > 0 || postureStats.unscannedCount > 0"
              class="hero-link-btn"
              type="button"
              :disabled="busy"
              @click="emit('scan-all')"
            >
              <RefreshCw :size="13" />全部重新扫描 ({{ targets.length }})
            </button>
          </div>
        </div>
      </section>

      <section class="discovery-results-panel" aria-label="智能体发现结果">
        <div v-if="targets.length > 1 || activeGroup !== 'all'" class="discovery-toolbar">
          <div class="chip-bar" role="tablist" aria-label="资产分类筛选">
            <button type="button" class="filter-chip" :class="{ active: activeGroup === 'all' }" @click="activeGroup = 'all'">
              全部 ({{ targets.length }})
            </button>
            <button v-if="postureStats.riskyAgents > 0" type="button" class="filter-chip danger" :class="{ active: activeGroup === 'risky' }" @click="activeGroup = 'risky'">
              存在风险 ({{ postureStats.riskyAgents }})
            </button>
            <button
              v-for="chip in visibleGroupChips"
              :key="chip.key"
              type="button"
              class="filter-chip"
              :class="{ active: activeGroup === chip.key }"
              @click="activeGroup = chip.key"
            >
              {{ chip.label }} ({{ chip.count }})
            </button>
          </div>
          <span class="toolbar-meta">{{ filteredTargets.length }} 个应用</span>
        </div>

        <div v-if="targets.length === 0" class="discovery-state empty-result">
          <span class="discovery-state-icon"><BotOff :size="26" /></span>
          <div><b>未自动发现已安装的 AI 应用</b><span>您可以点击「添加目录」手动选择项目或智能体配置目录进行扫描。</span></div>
          <button class="secondary-action" type="button" @click="emit('choose')">添加目录</button>
        </div>

        <div v-else-if="filteredTargets.length === 0" class="table-empty">
          <span><b>当前筛选条件下暂无匹配应用</b><small>请切换上方分类标签或清空搜索关键词。</small></span>
        </div>

        <div v-else class="discovery-table" role="table" aria-label="已发现智能体">
          <div class="discovery-table-head upgraded" role="row">
            <button type="button" class="sort-header-btn" :class="{ active: sortField === 'name' }" @click="toggleSort('name')">
              应用 <ArrowUpDown :size="12" />
            </button>
            <button type="button" class="sort-header-btn" :class="{ active: sortField === 'risk' }" @click="toggleSort('risk')">
              安全评分 <ArrowUpDown :size="12" />
            </button>
            <span>风险分布</span>
            <button type="button" class="sort-header-btn" :class="{ active: sortField === 'files' }" @click="toggleSort('files')">
              已检文件 <ArrowUpDown :size="12" />
            </button>
            <span class="align-right">操作</span>
          </div>
          <div
            v-for="target in filteredTargets"
            :key="target.id"
            class="discovery-table-row upgraded"
            :class="{ clickable: Boolean(resultsByTarget[target.id]) }"
            role="row"
            @click="resultsByTarget[target.id] && emit('view-report', target.id)"
          >
            <span class="asset-name">
              <AgentAvatar :name="target.name" :adapter-id="target.adapterId" size="md" />
              <span class="asset-name-stack">
                <b>{{ target.name }}</b>
                <small>{{ targetKindLabel(target) }}<template v-if="target.detectedVersion"> · v{{ target.detectedVersion }}</template></small>
              </span>
            </span>

            <span>
              <template v-if="resultsByTarget[target.id]">
                <span v-if="resultsByTarget[target.id]!.filesScanned === 0" class="posture-badge neutral">无文件</span>
                <span v-else-if="scoreForTarget(target.id) !== undefined" class="score-mini-badge" :class="scoreToneFor(scoreForTarget(target.id)!)">
                  {{ scoreForTarget(target.id) }} 分
                </span>
                <span v-else class="posture-badge clean"><CheckCircle2 :size="12" />正常</span>
              </template>
              <span v-else class="asset-state"><span class="status-dot" />未扫描</span>
            </span>

            <span class="risk-dist-cell">
              <template v-if="resultsByTarget[target.id] && effectiveForTarget(target.id)">
                <template v-if="effectiveForTarget(target.id)!.total > 0">
                  <div class="sev-mini-pills">
                    <span v-if="effectiveForTarget(target.id)!.high > 0" class="sev-mini-pill high">{{ effectiveForTarget(target.id)!.high }} 高</span>
                    <span v-if="effectiveForTarget(target.id)!.medium > 0" class="sev-mini-pill medium">{{ effectiveForTarget(target.id)!.medium }} 中</span>
                    <span v-if="effectiveForTarget(target.id)!.low > 0" class="sev-mini-pill low">{{ effectiveForTarget(target.id)!.low }} 低</span>
                  </div>
                  <div class="risk-mini-bar" aria-hidden="true">
                    <span
                      v-if="effectiveForTarget(target.id)!.high > 0"
                      class="risk-mini-seg high"
                      :style="{ width: riskBarPct(effectiveForTarget(target.id)!.high, effectiveForTarget(target.id)!.total) }"
                    />
                    <span
                      v-if="effectiveForTarget(target.id)!.medium > 0"
                      class="risk-mini-seg medium"
                      :style="{ width: riskBarPct(effectiveForTarget(target.id)!.medium, effectiveForTarget(target.id)!.total) }"
                    />
                    <span
                      v-if="effectiveForTarget(target.id)!.low > 0"
                      class="risk-mini-seg low"
                      :style="{ width: riskBarPct(effectiveForTarget(target.id)!.low, effectiveForTarget(target.id)!.total) }"
                    />
                  </div>
                </template>
                <span v-else-if="hasSubstantiveCoverageGap(resultsByTarget[target.id]!)" class="posture-badge medium">部分覆盖</span>
                <span v-else-if="resultsByTarget[target.id]!.filesScanned === 0" class="mono-cell">—</span>
                <span v-else class="posture-badge clean"><CheckCircle2 :size="12" />安全</span>
              </template>
              <span v-else class="mono-cell">—</span>
            </span>

            <span class="mono-cell">
              <template v-if="resultsByTarget[target.id]">
                {{ resultsByTarget[target.id]!.filesScanned.toLocaleString() }} 文件
              </template>
              <template v-else>—</template>
            </span>

            <span class="row-actions-group" @click.stop>
              <template v-if="resultsByTarget[target.id]">
                <button
                  class="row-outline-action"
                  :class="{ risky: (effectiveForTarget(target.id)?.high ?? 0) > 0 }"
                  type="button"
                  @click="emit('view-report', target.id)"
                >
                  {{ (effectiveForTarget(target.id)?.total ?? 0) > 0 ? '查看风险' : '查看报告' }}
                  <ArrowRight :size="13" />
                </button>
                <button
                  class="icon-ghost-btn"
                  type="button"
                  :title="`重新扫描 ${target.name}`"
                  :aria-label="`重新扫描 ${target.name}`"
                  @click="emit('quick-scan', target.id)"
                >
                  <RefreshCw :size="13" />
                </button>
              </template>
              <button
                v-else
                class="secondary-action compact-action"
                type="button"
                :aria-label="`开始扫描 ${target.name}`"
                @click="emit('quick-scan', target.id)"
              >
                <ScanLine :size="13" />扫描
              </button>
            </span>
          </div>
        </div>
      </section>
    </template>
  </section>
</template>
