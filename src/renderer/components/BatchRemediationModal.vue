<script setup lang="ts">
import {
  CheckSquare,
  ChevronDown,
  ChevronRight,
  Info,
  PackageX,
  ShieldCheck,
  Square,
  Wrench,
  X,
} from '@lucide/vue';
import { computed, ref, watch } from 'vue';
import type { BatchRemediationItemPreview, BatchRemediationPreview, Finding } from '../../shared/contracts';

const props = defineProps<{
  preview: BatchRemediationPreview;
  busy: boolean;
}>();

const emit = defineEmits<{
  close: [];
  confirm: [findingIds: string[]];
}>();

const selectedIds = ref<Set<string>>(new Set());
const expandedIds = ref<Set<string>>(new Set());

watch(
  () => props.preview,
  (next) => {
    selectedIds.value = new Set(next.items.filter((item) => item.defaultSelected).map((item) => item.findingId));
    expandedIds.value = new Set();
  },
  { immediate: true },
);

const safeItems = computed(() => props.preview.items.filter((item) => item.group === 'safe'));
const confirmItems = computed(() => props.preview.items.filter((item) => item.group === 'confirm'));
const selectedCount = computed(() => selectedIds.value.size);

const severityLabel: Record<Finding['severity'], string> = {
  high: '高风险',
  medium: '中风险',
  low: '低风险',
};

const toggleSelect = (findingId: string): void => {
  const next = new Set(selectedIds.value);
  if (next.has(findingId)) next.delete(findingId);
  else next.add(findingId);
  selectedIds.value = next;
};

const toggleGroup = (items: readonly BatchRemediationItemPreview[]): void => {
  const allChecked = items.every((item) => selectedIds.value.has(item.findingId));
  const next = new Set(selectedIds.value);
  for (const item of items) {
    if (allChecked) next.delete(item.findingId);
    else next.add(item.findingId);
  }
  selectedIds.value = next;
};

const toggleExpand = (findingId: string): void => {
  const next = new Set(expandedIds.value);
  if (next.has(findingId)) next.delete(findingId);
  else next.add(findingId);
  expandedIds.value = next;
};

const handleConfirm = (): void => {
  if (selectedCount.value === 0 || props.busy) return;
  emit('confirm', [...selectedIds.value]);
};
</script>

<template>
  <div class="modal-backdrop" role="dialog" aria-modal="true" aria-label="一键安全修复向导" @click.self="() => { if (!busy) emit('close'); }">
    <div class="modal-card wizard-card">
      <div class="modal-head">
        <div class="wizard-title-group">
          <h2><Wrench :size="18" />一键安全修复向导</h2>
          <p class="modal-summary">无感项默认勾选，涉及权限策略变更或隔离的项默认不勾选，决定权完全由您掌握。</p>
        </div>
        <button type="button" class="icon-ghost-btn" aria-label="关闭" @click="emit('close')"><X :size="16" /></button>
      </div>

      <div v-if="preview.items.length === 0" class="table-empty">
        <ShieldCheck :size="24" />
        <span><b>当前没有需要自动处理的风险项</b><small>其余提示项可按需查看说明或按指纹加入信任区。</small></span>
      </div>

      <div v-else class="wizard-scroll-body">
        <section v-if="safeItems.length > 0" class="wizard-group">
          <div class="wizard-group-head">
            <div>
              <span class="wizard-group-pill safe">推荐 · 无感安全修复（{{ safeItems.length }}）</span>
              <small>不影响您现有的交互习惯与正常功能，默认勾选</small>
            </div>
            <button type="button" class="link-btn" @click="toggleGroup(safeItems)">
              {{ safeItems.every((i) => selectedIds.has(i.findingId)) ? '取消全选' : '全选本组' }}
            </button>
          </div>

          <div
            v-for="item in safeItems"
            :key="item.findingId"
            class="wizard-item"
            :class="{ checked: selectedIds.has(item.findingId) }"
          >
            <div class="wizard-item-row">
              <button
                type="button"
                class="wizard-check-btn"
                :aria-checked="selectedIds.has(item.findingId)"
                role="checkbox"
                @click="toggleSelect(item.findingId)"
              >
                <CheckSquare v-if="selectedIds.has(item.findingId)" :size="17" class="check-on" />
                <Square v-else :size="17" class="check-off" />
              </button>
              <div class="wizard-item-main" @click="toggleSelect(item.findingId)">
                <div class="wizard-item-top">
                  <b>{{ item.actionLabel }}</b>
                  <span class="severity-label" :class="item.severity">{{ severityLabel[item.severity] }}</span>
                  <code class="rule-inline-code">{{ item.relativePath }}</code>
                </div>
                <p class="wizard-impact"><Info :size="13" />{{ item.userImpact }}</p>
              </div>
              <button
                v-if="item.diffLines?.length"
                type="button"
                class="evidence-tool-btn"
                @click="toggleExpand(item.findingId)"
              >
                <ChevronDown v-if="expandedIds.has(item.findingId)" :size="13" />
                <ChevronRight v-else :size="13" />
                Diff
              </button>
            </div>
            <div v-if="expandedIds.has(item.findingId) && item.diffLines?.length" class="wizard-inline-preview">
              <div class="diff-preview-lines compact">
                <div v-for="(line, idx) in item.diffLines" :key="idx" class="diff-line" :class="line.kind">
                  <code>{{ line.text }}</code>
                </div>
              </div>
            </div>
          </div>
        </section>

        <section v-if="confirmItems.length > 0" class="wizard-group">
          <div class="wizard-group-head">
            <div>
              <span class="wizard-group-pill confirm">按需勾选 · 策略加固与隔离（{{ confirmItems.length }}）</span>
              <small>可能改变审批弹窗频率或暂停可疑组件，请先看清影响再勾选</small>
            </div>
            <button type="button" class="link-btn" @click="toggleGroup(confirmItems)">
              {{ confirmItems.every((i) => selectedIds.has(i.findingId)) ? '取消全选' : '全选本组' }}
            </button>
          </div>

          <div
            v-for="item in confirmItems"
            :key="item.findingId"
            class="wizard-item"
            :class="{ checked: selectedIds.has(item.findingId) }"
          >
            <div class="wizard-item-row">
              <button
                type="button"
                class="wizard-check-btn"
                :aria-checked="selectedIds.has(item.findingId)"
                role="checkbox"
                @click="toggleSelect(item.findingId)"
              >
                <CheckSquare v-if="selectedIds.has(item.findingId)" :size="17" class="check-on" />
                <Square v-else :size="17" class="check-off" />
              </button>
              <div class="wizard-item-main" @click="toggleSelect(item.findingId)">
                <div class="wizard-item-top">
                  <b>{{ item.actionLabel }}</b>
                  <span class="severity-label" :class="item.severity">{{ severityLabel[item.severity] }}</span>
                  <span class="kind-tag">消除 {{ item.impactedFindingCount }} 项</span>
                  <code class="rule-inline-code">{{ item.relativePath }}</code>
                </div>
                <p class="wizard-item-sub">{{ item.summary }}</p>
                <p class="wizard-impact"><Info :size="13" />{{ item.userImpact }}</p>
              </div>
              <button
                v-if="item.diffLines?.length || item.quarantineInfo"
                type="button"
                class="evidence-tool-btn"
                @click="toggleExpand(item.findingId)"
              >
                <ChevronDown v-if="expandedIds.has(item.findingId)" :size="13" />
                <ChevronRight v-else :size="13" />
                {{ item.quarantineInfo ? '范围' : 'Diff' }}
              </button>
            </div>

            <div v-if="expandedIds.has(item.findingId)" class="wizard-inline-preview">
              <div v-if="item.diffLines?.length" class="diff-preview-lines compact">
                <div v-for="(line, idx) in item.diffLines" :key="idx" class="diff-line" :class="line.kind">
                  <code>{{ line.text }}</code>
                </div>
              </div>
              <div v-else-if="item.quarantineInfo" class="quarantine-preview-box compact">
                <PackageX :size="16" />
                <span>
                  将 <code>{{ item.quarantineInfo.sourceRelativePath }}</code>（共 {{ item.quarantineInfo.fileCount }} 个文件）移至本地隔离区（不永久删除，支持在「隔离区」一键还原）。
                </span>
              </div>
            </div>
          </div>
        </section>
      </div>

      <div class="wizard-footer">
        <span class="wizard-guarantee">
          <ShieldCheck :size="15" />
          所有变更先自动备份（隔离不删文件），完成后自动复扫，随时支持一键回滚。
        </span>
        <div class="modal-actions">
          <button type="button" class="secondary-action" :disabled="busy" @click="emit('close')">取消</button>
          <button
            type="button"
            class="primary-action"
            :disabled="busy || selectedCount === 0"
            @click="handleConfirm"
          >
            {{ busy ? '正在批量应用并复扫…' : `应用所选 ${selectedCount} 项并自动复扫` }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
