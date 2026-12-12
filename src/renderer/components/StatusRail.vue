<script setup lang="ts">
import { Bot, Clock3, HardDrive, ScanSearch, Wrench } from '@lucide/vue';
import { computed } from 'vue';
import type { ScanResult, TargetSummary } from '../../shared/contracts';
import { hasSubstantiveCoverageGap, summarizeEffectiveRisks } from '../utils/score';

const props = defineProps<{
  targets: TargetSummary[];
  resultsByTarget: Readonly<Record<string, ScanResult>>;
  suppressedIds?: readonly string[];
  selectedTargetId: string;
  activeView: string;
}>();

const emit = defineEmits<{
  select: [targetId: string];
  discover: [];
  security: [];
  history: [];
}>();

const KIND_LABELS: Record<string, string> = {
  'OpenClaw Agent': 'OpenClaw 智能体',
  'Claude Desktop Agent': '桌面智能体',
  'Claude Code Agent': '编程智能体',
  'Cursor Agent': '编程智能体',
  'Generic Agent': '通用智能体',
  'Local Agent': '通用智能体',
};
const targetKindLabel = (kind: string): string => KIND_LABELS[kind] ?? kind;

const scannedTargets = computed(() =>
  props.targets.filter((t) => Boolean(props.resultsByTarget[t.id])),
);

const totalPendingRisks = computed(() => {
  let sum = 0;
  for (const t of scannedTargets.value) {
    const res = props.resultsByTarget[t.id];
    if (res) sum += summarizeEffectiveRisks(res, props.suppressedIds ?? []).total;
  }
  return sum;
});

const badgeForTarget = (targetId: string): { text: string; tone: 'high' | 'medium' | 'clean' | 'empty' } | undefined => {
  const res = props.resultsByTarget[targetId];
  if (!res) return undefined;
  if (res.filesScanned === 0) return { text: '0文件', tone: 'empty' };
  const effective = summarizeEffectiveRisks(res, props.suppressedIds ?? []);
  if (effective.high > 0) return { text: `${effective.high}高危`, tone: 'high' };
  if (effective.total > 0) return { text: `${effective.total}风险`, tone: 'medium' };
  if (hasSubstantiveCoverageGap(res)) return { text: '部分覆盖', tone: 'medium' };
  return { text: '安全', tone: 'clean' };
};
</script>

<template>
  <aside class="status-rail">
    <div class="rail-profile">
      <span class="profile-icon"><Bot :size="19" /></span>
      <b>本机安全中心</b>
      <span class="beta-pill">离线隔离</span>
    </div>

    <nav class="primary-nav" aria-label="主要导航">
      <button class="nav-row" :class="{ active: ['discovery', 'scanning'].includes(activeView) }" type="button" @click="emit('discover')">
        <ScanSearch :size="18" /><span>扫描智能体</span>
      </button>
      <button class="nav-row" :class="{ active: activeView === 'results' }" type="button" @click="emit('security')">
        <Wrench :size="18" />
        <span>风险与修复</span>
        <small v-if="totalPendingRisks > 0" class="nav-count-badge">{{ totalPendingRisks }}</small>
      </button>
      <button class="nav-row" :class="{ active: activeView === 'history' }" type="button" @click="emit('history')">
        <Clock3 :size="18" /><span>隔离与恢复</span>
      </button>
    </nav>

    <template v-if="scannedTargets.length > 0">
      <div class="rail-section-head">
        <p class="rail-label">已检智能体产物</p>
        <span class="rail-counter">{{ scannedTargets.length }} 个</span>
      </div>

      <nav class="target-nav" aria-label="已检智能体列表">
        <button
          v-for="target in scannedTargets"
          :key="target.id"
          class="target-row"
          :class="{ active: target.id === selectedTargetId && activeView === 'results' }"
          type="button"
          @click="emit('select', target.id)"
        >
          <HardDrive :size="16" />
          <span>
            <b>{{ target.name }}</b>
            <small>{{ targetKindLabel(target.kind) }}</small>
          </span>
          <span v-if="badgeForTarget(target.id)" class="rail-risk-pill" :class="badgeForTarget(target.id)!.tone">
            {{ badgeForTarget(target.id)!.text }}
          </span>
        </button>
      </nav>
    </template>
  </aside>
</template>
