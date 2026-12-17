<script setup lang="ts">
import { Check, Clock3, LayoutGrid, Settings, ShieldAlert, ShieldCheck, SlidersHorizontal } from '@lucide/vue';
import { computed, ref } from 'vue';
import { QUICK_RULE_PACK_VERSION, type ScanResult, type TargetSummary } from '../../shared/contracts';
import { hasSubstantiveCoverageGap, summarizeEffectiveRisks } from '../utils/score';
import AgentAvatar from './AgentAvatar.vue';

const props = defineProps<{
  targets: TargetSummary[];
  resultsByTarget: Readonly<Record<string, ScanResult>>;
  suppressedIds?: readonly string[];
  selectedTargetId: string;
  activeView: string;
  quarantineCount?: number;
  busy?: boolean;
  scannedCount?: number;
  enabledOptionCount?: number;
}>();

const emit = defineEmits<{
  select: [targetId: string];
  discover: [];
  security: [];
  history: [];
  settings: [];
  'open-config': [];
}>();

const KIND_LABELS: Record<string, string> = {
  'OpenClaw Agent': 'OpenClaw 智能体',
  'Claude Desktop Agent': '桌面智能体',
  'Claude Code Agent': '编程智能体',
  'Cursor Agent': '编程智能体',
  'Project Workspace': '项目工作区',
  'Generic Agent': '通用智能体',
  'Local Agent': '通用智能体',
};
const targetKindLabel = (kind: string): string => KIND_LABELS[kind] ?? kind;

const onlyRisky = ref(false);

const scannedTargets = computed(() =>
  props.targets
    .filter((t) => Boolean(props.resultsByTarget[t.id]))
    .sort((a, b) => {
      const effA = summarizeEffectiveRisks(props.resultsByTarget[a.id]!, props.suppressedIds ?? []);
      const effB = summarizeEffectiveRisks(props.resultsByTarget[b.id]!, props.suppressedIds ?? []);
      return (effB.high - effA.high) || (effB.total - effA.total) || a.name.localeCompare(b.name, 'zh-CN');
    }),
);

const riskyScannedCount = computed(() =>
  scannedTargets.value.filter((t) => {
    const res = props.resultsByTarget[t.id];
    return Boolean(res && summarizeEffectiveRisks(res, props.suppressedIds ?? []).total > 0);
  }).length,
);

const displayedScannedTargets = computed(() => {
  if (!onlyRisky.value) return scannedTargets.value;
  return scannedTargets.value.filter((t) => {
    const res = props.resultsByTarget[t.id];
    return Boolean(res && summarizeEffectiveRisks(res, props.suppressedIds ?? []).total > 0);
  });
});

const totalPendingRisks = computed(() => {
  let sum = 0;
  for (const t of scannedTargets.value) {
    const res = props.resultsByTarget[t.id];
    if (res) sum += summarizeEffectiveRisks(res, props.suppressedIds ?? []).total;
  }
  return sum;
});

const totalHighRisks = computed(() => {
  let sum = 0;
  for (const t of scannedTargets.value) {
    const res = props.resultsByTarget[t.id];
    if (res) sum += summarizeEffectiveRisks(res, props.suppressedIds ?? []).high;
  }
  return sum;
});

const rulePackShort = computed(() => QUICK_RULE_PACK_VERSION.replace('agentsec.quick.', 'v'));

const badgeForTarget = (targetId: string): { text: string; tone: 'high' | 'medium' | 'clean' | 'empty' } | undefined => {
  const res = props.resultsByTarget[targetId];
  if (!res) return undefined;
  if (res.filesScanned === 0) return { text: '空', tone: 'empty' };
  const effective = summarizeEffectiveRisks(res, props.suppressedIds ?? []);
  if (effective.high > 0) return { text: `${effective.high} 高`, tone: 'high' };
  if (effective.total > 0) return { text: `${effective.total}`, tone: 'medium' };
  if (hasSubstantiveCoverageGap(res)) return { text: '部分', tone: 'empty' };
  return { text: '', tone: 'clean' };
};
</script>

<template>
  <aside class="status-rail">
    <div class="rail-brand-bar">
      <button class="rail-brand-btn" type="button" aria-label="AgentSec Scanner 首页" @click="emit('discover')">
        <span class="top-brand-mark"><ShieldCheck :size="17" stroke-width="2.3" /></span>
        <span class="rail-brand-copy">
          <b>AgentSec</b>
          <small>本地安全工作台</small>
        </span>
      </button>
    </div>

    <div class="rail-body">
      <nav class="primary-nav" aria-label="主要导航">
        <button class="nav-row" :class="{ active: ['discovery', 'scanning'].includes(activeView) }" type="button" @click="emit('discover')">
          <LayoutGrid :size="16" /><span>总览与扫描</span>
        </button>
        <button class="nav-row" :class="{ active: activeView === 'results' }" type="button" @click="emit('security')">
          <ShieldAlert :size="16" />
          <span>风险与修复</span>
          <small v-if="totalPendingRisks > 0" class="nav-count-badge" :class="{ muted: totalHighRisks === 0 }">
            {{ totalHighRisks > 0 ? `${totalHighRisks} 高` : totalPendingRisks }}
          </small>
        </button>
        <button class="nav-row" :class="{ active: activeView === 'history' }" type="button" @click="emit('history')">
          <Clock3 :size="16" />
          <span>隔离与恢复</span>
          <small v-if="(quarantineCount ?? 0) > 0" class="nav-count-badge warn">{{ quarantineCount }}</small>
        </button>
      </nav>

      <!-- On Results View: Focused App Switcher for rapid risk triage -->
      <template v-if="activeView === 'results' && scannedTargets.length > 0">
        <div class="rail-divider" />
        <div class="rail-section-head">
          <p class="rail-label">风险应用切换 <span class="rail-label-num">{{ displayedScannedTargets.length }}</span></p>
          <button
            v-if="riskyScannedCount > 0 && riskyScannedCount < scannedTargets.length"
            type="button"
            class="rail-filter-toggle"
            :class="{ active: onlyRisky }"
            :aria-pressed="onlyRisky"
            :title="onlyRisky ? '当前仅显示存在风险的应用，点击查看全部' : '点击仅筛选存在风险的应用'"
            @click="onlyRisky = !onlyRisky"
          >
            仅风险 ({{ riskyScannedCount }})
          </button>
        </div>

        <nav class="target-nav" aria-label="已扫描应用切换器">
          <button
            v-for="target in displayedScannedTargets"
            :key="target.id"
            class="target-row"
            :class="{ active: target.id === selectedTargetId && activeView === 'results' }"
            type="button"
            @click="emit('select', target.id)"
          >
            <AgentAvatar :name="target.name" :adapter-id="target.adapterId" size="xs" />
            <span class="target-row-text">
              <b>{{ target.name }}</b>
              <small>{{ targetKindLabel(target.kind) }}</small>
            </span>
            <span v-if="badgeForTarget(target.id)?.tone === 'clean'" class="rail-clean-dot" title="未见安全风险">
              <Check :size="12" />
            </span>
            <span v-else-if="badgeForTarget(target.id)" class="rail-risk-pill" :class="badgeForTarget(target.id)!.tone">
              {{ badgeForTarget(target.id)!.text }}
            </span>
          </button>
        </nav>
      </template>

      <!-- On Overview / Scanning / History: Clean Protection Status Panel (No duplicate 21-app list!) -->
      <template v-else>
        <div class="rail-divider" />
        <div class="rail-status-section">
          <p class="rail-label">防护状态</p>
          <div class="rail-guard-card">
            <div class="rail-guard-head">
              <span class="status-dot" :class="{ busy }" />
              <b>{{ busy ? '正在执行安全检查…' : '本地安全引擎就绪' }}</b>
            </div>
            <p class="rail-guard-desc">
              纯离线本地检测，仅检查配置与扩展文件，不上传任何隐私数据。
            </p>
            <div v-if="targets.length > 0" class="rail-guard-metric">
              <span>已覆盖应用</span>
              <b>{{ scannedCount ?? 0 }} / {{ targets.length }}</b>
            </div>
            <div class="rail-guard-foot">
              <span>规则库 {{ rulePackShort }}</span>
              <button type="button" class="rail-config-link" @click="emit('open-config')">
                <SlidersHorizontal :size="11" />
                {{ (enabledOptionCount ?? 0) > 0 ? `高级检测 (${enabledOptionCount})` : '扫描设置' }}
              </button>
            </div>
          </div>
        </div>
      </template>
    </div>

    <div class="rail-settings-area">
      <button
        class="nav-row rail-settings-btn"
        :class="{ active: activeView === 'settings' }"
        type="button"
        @click="emit('settings')"
      >
        <Settings :size="16" />
        <span>设置</span>
      </button>
    </div>
  </aside>
</template>
