<script setup lang="ts">
import { AlertCircle, CheckCircle2, Info, PackageX, ScanSearch, ShieldCheck, X } from '@lucide/vue';
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import AgentDiscoveryView from './components/AgentDiscoveryView.vue';
import BatchRemediationModal from './components/BatchRemediationModal.vue';
import BottomStatusBar from './components/BottomStatusBar.vue';
import HistoryView from './components/HistoryView.vue';
import ResultsView from './components/ResultsView.vue';
import ScanProgressView from './components/ScanProgressView.vue';
import StatusRail from './components/StatusRail.vue';
import TopBar from './components/TopBar.vue';
import { useScanner } from './composables/use-scanner';

const scanner = useScanner();
const searchQuery = ref('');
const searchEnabled = computed(() =>
  ['discovery', 'history'].includes(scanner.view.value)
  || (scanner.view.value === 'results' && Boolean(scanner.scanResult.value)),
);
const searchPlaceholder = computed(() => scanner.view.value === 'results'
  ? '搜索风险标题、规则 ID、OWASP 标签或路径…'
  : scanner.view.value === 'history'
    ? '搜索隔离样本、信任指纹或修复记录…'
    : scanner.view.value === 'discovery'
      ? '筛选本机智能体名称或类型…'
      : '扫描完成后可搜索检测产物');

watch(scanner.view, () => { searchQuery.value = ''; });

const handleGlobalKeydown = (event: KeyboardEvent): void => {
  if (event.key !== 'Escape' || scanner.busy.value) return;
  if (scanner.pendingBatch.value) scanner.closeBatchWizard();
  else if (scanner.pendingRemediation.value) scanner.cancelRemediation();
  else if (scanner.pendingMcpDisable.value) scanner.cancelMcpDisable();
  else if (scanner.scanConfigOpen.value) scanner.closeScanConfig();
};

onMounted(() => window.addEventListener('keydown', handleGlobalKeydown));
onBeforeUnmount(() => window.removeEventListener('keydown', handleGlobalKeydown));
</script>

<template>
  <div class="app-shell">
    <TopBar
      v-model="searchQuery"
      :search-enabled="searchEnabled"
      :search-placeholder="searchPlaceholder"
      :theme="scanner.theme.value"
      @home="scanner.showDiscovery"
      @toggle-theme="scanner.toggleTheme"
    />
    <StatusRail
      :targets="scanner.targets.value"
      :results-by-target="scanner.resultsByTarget"
      :suppressed-ids="scanner.suppressedIds.value"
      :selected-target-id="scanner.selectedTargetId.value"
      :active-view="scanner.view.value"
      @select="(id) => scanner.showSecurity(id)"
      @discover="scanner.showDiscovery"
      @security="() => scanner.showSecurity()"
      @history="() => scanner.showHistory()"
    />
    <main class="workspace">
      <Transition name="toast-slide">
        <div v-if="scanner.error.value" class="toast error" role="alert">
          <AlertCircle :size="17" />
          <span>{{ scanner.error.value }}</span>
          <button aria-label="关闭错误提示" @click="scanner.error.value = ''"><X :size="15" /></button>
        </div>
      </Transition>
      <Transition name="toast-slide">
        <div v-if="scanner.notice.value" class="toast success" role="status">
          <CheckCircle2 :size="17" />
          <span>{{ scanner.notice.value }}</span>
          <button aria-label="关闭成功提示" @click="scanner.notice.value = ''"><X :size="15" /></button>
        </div>
      </Transition>

      <Transition name="view-fade" mode="out-in">
        <AgentDiscoveryView
          v-if="scanner.view.value === 'discovery'"
          key="discovery"
          :targets="scanner.targets.value"
          :results-by-target="scanner.resultsByTarget"
          :suppressed-ids="scanner.suppressedIds.value"
          :options="scanner.scanOptions"
          :config-open="scanner.scanConfigOpen.value"
          :busy="scanner.busy.value"
          :completed="scanner.discoveryCompleted.value"
          :query="searchQuery"
          @scan="scanner.discoverAgents"
          @scan-all="scanner.scanAllTargets"
          @choose="scanner.chooseTarget"
          @open-config="scanner.openScanConfig"
          @close-config="scanner.closeScanConfig"
          @update-option="(key, val) => { scanner.scanOptions[key] = val; }"
          @quick-scan="(id) => scanner.startScan(id)"
          @view-report="(id) => scanner.showSecurity(id)"
        />
        <ScanProgressView
          v-else-if="scanner.view.value === 'scanning'"
          key="scanning"
          :progress="scanner.progress.value"
          :target="scanner.selectedTarget.value"
          :batch="scanner.batchState"
          @cancel="scanner.cancelScan"
        />
        <ResultsView
          v-else-if="scanner.view.value === 'results' && scanner.scanResult.value"
          :key="`results-${scanner.scanResult.value.id}`"
          :result="scanner.scanResult.value"
          :suppressed-ids="scanner.suppressedIds.value"
          :is-historical-snapshot="scanner.isHistoricalSnapshot.value"
          :busy="scanner.busy.value"
          :query="searchQuery"
          :last-fix-feedback="scanner.lastFixFeedback.value"
          :load-preview="scanner.previewFinding"
          @fix="scanner.applySafeFixes"
          @open-batch-wizard="scanner.openBatchWizard"
          @undo-last-fix="scanner.undoLastFix"
          @dismiss-feedback="scanner.dismissFixFeedback"
          @return-latest="scanner.returnToLatestScan"
          @open-security-center="(tab) => scanner.showHistory(tab)"
          @export-sarif="scanner.exportSarif"
          @toggle-suppress="scanner.toggleSuppressFinding"
          @trust-finding="scanner.trustFinding"
          @disable-mcp="scanner.requestMcpDisable"
          @remediate-finding="scanner.requestRemediation"
          @reveal-finding="scanner.revealFindingInFolder"
        />
        <section
          v-else-if="scanner.view.value === 'results'"
          key="results-empty"
          class="empty-results-stage"
        >
          <div class="empty-results-card">
            <span class="empty-results-icon"><ShieldCheck :size="28" /></span>
            <h1>暂无待处置的扫描产物</h1>
            <p>本页仅展示已扫描智能体的风险清单与可逆修复方案。请先前往「扫描智能体」选择目标完成体检。</p>
            <button type="button" class="primary-action glow-btn" @click="scanner.showDiscovery">
              <ScanSearch :size="16" />前往扫描智能体
            </button>
          </div>
        </section>
        <HistoryView
          v-else-if="scanner.view.value === 'history'"
          key="history"
          :history="scanner.history.value"
          :scan-history="scanner.scanHistory.value"
          :quarantine-items="scanner.quarantineItems.value"
          :trust-entries="scanner.trustEntries.value"
          :initial-tab="scanner.historyInitialTab.value"
          :busy="scanner.busy.value"
          :query="searchQuery"
          @rollback="scanner.rollback"
          @restore-quarantine="scanner.restoreQuarantine"
          @purge-quarantine="scanner.purgeQuarantine"
          @remove-trust="scanner.removeTrustEntry"
          @prune-trust="scanner.pruneStaleTrustEntries"
          @open-scan="scanner.openHistoricalScan"
        />
      </Transition>

      <BatchRemediationModal
        v-if="scanner.pendingBatch.value"
        :preview="scanner.pendingBatch.value"
        :busy="scanner.busy.value"
        @close="scanner.closeBatchWizard"
        @confirm="scanner.applyBatchSelection"
      />

      <div
        v-if="scanner.pendingRemediation.value"
        class="modal-backdrop"
        role="dialog"
        aria-modal="true"
        :aria-label="`确认${scanner.pendingRemediation.value.actionLabel}`"
        @click.self="() => { if (!scanner.busy.value) scanner.cancelRemediation(); }"
      >
        <div class="modal-card wide">
          <div class="modal-head">
            <h2>确认{{ scanner.pendingRemediation.value.actionLabel }}</h2>
            <button type="button" class="icon-ghost-btn" aria-label="关闭" @click="scanner.cancelRemediation"><X :size="16" /></button>
          </div>
          <p class="modal-summary">{{ scanner.pendingRemediation.value.summary }}</p>

          <div class="impact-callout">
            <Info :size="16" />
            <div>
              <b>对日常使用的影响</b>
              <span>{{ scanner.pendingRemediation.value.userImpact }}</span>
            </div>
          </div>

          <dl class="inspector-meta-grid">
            <dt>作用目标</dt><dd>{{ scanner.pendingRemediation.value.relativePath }}</dd>
            <dt>预计消除风险</dt><dd>{{ scanner.pendingRemediation.value.impactedFindingCount }} 项（{{ scanner.pendingRemediation.value.impactedRules.join(', ') }}）</dd>
            <dt>可逆保障</dt>
            <dd class="reversible-dd">
              <ShieldCheck :size="14" />
              {{ scanner.pendingRemediation.value.actionKind === 'quarantine' ? '移入本机隔离区（不永久删除），可随时在“隔离与修复”一键还原' : '修改前自动保存完整备份，可随时在“隔离与修复”一键回滚' }}
            </dd>
          </dl>

          <div v-if="scanner.pendingRemediation.value.warnings?.length" class="remediation-warnings">
            <AlertCircle :size="15" />
            <div>
              <span v-for="(warning, idx) in scanner.pendingRemediation.value.warnings" :key="idx">{{ warning }}</span>
            </div>
          </div>

          <div v-if="scanner.pendingRemediation.value.diffLines?.length" class="diff-preview-box">
            <div class="diff-preview-head">
              <span>变更预览（Diff）</span>
              <span>红色为移除/替换前 · 绿色为新增/调整后</span>
            </div>
            <div class="diff-preview-lines" role="region" aria-label="修复变更预览">
              <div
                v-for="(line, idx) in scanner.pendingRemediation.value.diffLines"
                :key="idx"
                class="diff-line"
                :class="line.kind"
              >
                <code>{{ line.text }}</code>
              </div>
            </div>
          </div>

          <div v-else-if="scanner.pendingRemediation.value.quarantineInfo" class="quarantine-preview-box">
            <PackageX :size="18" />
            <div>
              <b>{{ scanner.pendingRemediation.value.quarantineInfo.kind === 'skill' ? '技能目录隔离预览' : '可疑文件隔离预览' }}</b>
              <span>
                将 <code>{{ scanner.pendingRemediation.value.quarantineInfo.sourceRelativePath }}</code>
                （共 {{ scanner.pendingRemediation.value.quarantineInfo.fileCount }} 个文件）移至本地隔离区并记录 SHA-256 校验清单。
              </span>
            </div>
          </div>

          <div class="modal-actions">
            <button type="button" class="secondary-action" :disabled="scanner.busy.value" @click="scanner.cancelRemediation">取消</button>
            <button type="button" class="primary-action" :disabled="scanner.busy.value" @click="scanner.confirmRemediation">
              {{ scanner.busy.value ? '正在应用并复扫…' : '确认应用并自动复扫' }}
            </button>
          </div>
        </div>
      </div>

      <div v-else-if="scanner.pendingMcpDisable.value" class="modal-backdrop" role="dialog" aria-modal="true" aria-label="确认停用 MCP 服务">
        <div class="modal-card">
          <div class="modal-head">
            <h2>确认停用 MCP 服务：{{ scanner.pendingMcpDisable.value.serverName }}</h2>
            <button type="button" class="icon-ghost-btn" aria-label="关闭" @click="scanner.cancelMcpDisable"><X :size="16" /></button>
          </div>
          <p class="modal-summary">{{ scanner.pendingMcpDisable.value.summary }}</p>
          <dl class="inspector-meta-grid">
            <dt>配置文件</dt><dd>{{ scanner.pendingMcpDisable.value.relativePath }}</dd>
            <dt>启动命令 / 地址</dt><dd>{{ scanner.pendingMcpDisable.value.commandOrUrl }}</dd>
            <dt>关联告警</dt><dd>{{ scanner.pendingMcpDisable.value.impactedFindingCount }} 项（{{ scanner.pendingMcpDisable.value.impactedRules.join(', ') }}）</dd>
          </dl>
          <div class="modal-actions">
            <button type="button" class="secondary-action" :disabled="scanner.busy.value" @click="scanner.cancelMcpDisable">取消</button>
            <button type="button" class="primary-action" :disabled="scanner.busy.value" @click="scanner.confirmMcpDisable">
              {{ scanner.busy.value ? '正在停用并复扫…' : '确认停用并自动复扫' }}
            </button>
          </div>
        </div>
      </div>
    </main>
    <BottomStatusBar :busy="scanner.busy.value" />
  </div>
</template>
