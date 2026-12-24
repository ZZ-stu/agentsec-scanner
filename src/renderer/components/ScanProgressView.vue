<script setup lang="ts">
import { CheckCircle2, Clock3, Cpu, Database, FileCheck2, FolderSearch, LockKeyhole, Network, Settings2 } from '@lucide/vue';
import type { ScanProgressEvent, TargetSummary } from '../../shared/contracts';
import type { BatchScanState } from '../composables/use-scanner';
import { useAnimatedNumber } from '../utils/use-animated-number';
import AgentAvatar from './AgentAvatar.vue';

const props = defineProps<{
  progress: ScanProgressEvent;
  target: TargetSummary | undefined;
  batch?: BatchScanState;
}>();
const emit = defineEmits<{ cancel: [] }>();
const animatedPercent = useAnimatedNumber(() => props.progress.percent, { duration: 240, startFromZero: true });

const stages = [
  { label: '目录与文件清点', detail: '扫描相关目录、识别配置文件与依赖清单', icon: FolderSearch, threshold: 15 },
  { label: '配置与权限检查', detail: '审查沙箱设置、命令执行权限与自动审批策略', icon: Settings2, threshold: 40 },
  { label: '技能与脚本审计', detail: '检测恶意指令、越权操作与隐私外传风险', icon: Cpu, threshold: 68 },
  { label: 'MCP 与记忆库核验', detail: '核查 MCP 服务配置、完整性变更与本地存储风险', icon: Network, threshold: 88 },
  { label: '综合风险评估', detail: '综合评估安全风险并生成修复建议', icon: FileCheck2, threshold: 100 },
];

const stageState = (percent: number, index: number): 'done' | 'active' | 'pending' => {
  const threshold = stages[index]?.threshold ?? 100;
  const previous = index === 0 ? 0 : stages[index - 1]?.threshold ?? 0;
  if (percent >= threshold) return 'done';
  if (percent >= previous) return 'active';
  return 'pending';
};
</script>

<template>
  <section class="scan-view">
    <header class="page-header scan-header">
      <div class="scan-header-title">
        <span class="scan-avatar-aura">
          <AgentAvatar :name="batch?.currentTargetName || target?.name || 'AI'" :adapter-id="target?.adapterId" size="lg" />
        </span>
        <div>
          <h1>{{ batch?.active ? '正在批量扫描本机应用' : '正在进行安全体检' }}</h1>
          <p>
            <template v-if="batch?.active">
              进度 {{ batch.currentIndex }} / {{ batch.total }} · 当前：{{ batch.currentTargetName || target?.name || '智能体' }}
            </template>
            <template v-else>
              {{ target?.name ?? '智能体' }} · 正在全面检查配置与扩展安全
            </template>
          </p>
        </div>
      </div>
      <div class="page-actions">
        <span class="running-pill"><span class="status-dot busy" />{{ batch?.active ? `${batch.currentIndex} / ${batch.total}` : '运行中' }}</span>
        <button class="secondary-action" type="button" @click="emit('cancel')">取消</button>
      </div>
    </header>

    <div class="scan-summary">
      <div class="progress-number"><span>总体进度</span><p><b>{{ animatedPercent ?? progress.percent }}</b><small>%</small></p></div>
      <div class="progress-status">
        <span>当前步骤</span>
        <b>{{ progress.message }}</b>
        <small>正在安全检查，不会影响您正常使用 AI 应用。</small>
      </div>
    </div>

    <div class="progress-track" role="progressbar" :aria-label="`扫描进度 ${progress.percent}%`" :aria-valuenow="progress.percent" aria-valuemin="0" aria-valuemax="100">
      <span :style="{ width: `${progress.percent}%` }" />
    </div>

    <div class="scan-task-panel">
      <div class="scan-task-head"><span>检测阶段</span><span>检查内容</span><span>状态</span></div>
      <div v-for="(stage, index) in stages" :key="stage.label" class="scan-task-row" :class="stageState(progress.percent, index)">
        <span class="task-name"><component :is="stage.icon" :size="17" /><b>{{ stage.label }}</b></span>
        <span>{{ stage.detail }}</span>
        <span class="task-state">
          <CheckCircle2 v-if="stageState(progress.percent, index) === 'done'" class="stage-check-pop" :size="16" />
          <span v-else-if="stageState(progress.percent, index) === 'active'" class="status-dot busy" />
          <Clock3 v-else :size="15" />
          {{ stageState(progress.percent, index) === 'done' ? '已完成' : stageState(progress.percent, index) === 'active' ? '进行中' : '等待' }}
        </span>
      </div>
    </div>

    <div v-if="batch?.active && batch.items.length > 1" class="batch-queue-panel" aria-label="批量扫描任务队列">
      <div class="batch-queue-head">
        <b>批量扫描队列</b>
        <span>已完成 {{ batch.items.filter((i) => i.status === 'done').length }} / {{ batch.items.length }}</span>
      </div>
      <div class="batch-queue-grid">
        <div
          v-for="item in batch.items"
          :key="item.targetId"
          class="batch-queue-item"
          :class="item.status"
        >
          <span class="batch-queue-name">
            <AgentAvatar :name="item.targetName" size="xs" />
            <span class="batch-queue-label">{{ item.targetName }}</span>
          </span>
          <span v-if="item.status === 'done'" class="posture-badge" :class="(item.highCount ?? 0) > 0 ? 'high' : (item.totalCount ?? 0) > 0 ? 'medium' : 'clean'">
            {{ (item.highCount ?? 0) > 0 ? `${item.highCount}高` : (item.totalCount ?? 0) > 0 ? `${item.totalCount}项` : '安全' }}
          </span>
          <span v-else-if="item.status === 'scanning'" class="mono-cell" style="color: var(--cyan);">扫描中</span>
          <span v-else class="mono-cell">排队</span>
        </div>
      </div>
    </div>

    <div class="local-lock">
      <LockKeyhole :size="17" />
      <span>
        <b>隐私安全保障 · 数据不离开本机</b>
        <small>所有检查均在您的电脑上完成，涉及敏感凭据的内容仅展示打码后的片段与位置。</small>
      </span>
      <span class="lock-badge"><Database :size="13" />隐私保护</span>
    </div>
  </section>
</template>
