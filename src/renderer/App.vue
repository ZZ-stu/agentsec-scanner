<script setup lang="ts">
import {
  AlertCircle,
  CheckCircle2,
  Info,
  PackageX,
  ScanSearch,
  ShieldCheck,
  X,
} from '@lucide/vue';
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import AgentDiscoveryView from './components/AgentDiscoveryView.vue';
import BatchRemediationModal from './components/BatchRemediationModal.vue';
import HistoryView from './components/HistoryView.vue';
import ResultsView from './components/ResultsView.vue';
import ScanProgressView from './components/ScanProgressView.vue';
import SettingsView from './components/SettingsView.vue';
import StatusRail from './components/StatusRail.vue';
import TopBar from './components/TopBar.vue';
import { useScanner, type UiPreferences } from './composables/use-scanner';

const scanner = useScanner();
const searchQuery = ref('');
const searchEnabled = computed(() =>
  ['discovery', 'history'].includes(scanner.view.value)
  || (scanner.view.value === 'results' && Boolean(scanner.scanResult.value)),
);
const searchPlaceholder = computed(() => scanner.view.value === 'results'
  ? '搜索风险标题、规则编号、OWASP 或路径…'
  : scanner.view.value === 'history'
    ? '搜索隔离文件、信任记录或回滚历史…'
    : scanner.view.value === 'discovery'
      ? '搜索已发现的 AI 应用名称或类型…'
      : scanner.view.value === 'settings'
        ? '当前页面无需搜索'
        : '扫描完成后可搜索安全报告');

const topBarTitle = computed(() => {
  if (scanner.view.value === 'discovery') return '本机 AI 智能体总览';
  if (scanner.view.value === 'scanning') {
    return scanner.batchState.active
      ? `批量安全扫描 (${scanner.batchState.currentIndex}/${scanner.batchState.total})`
      : `正在扫描 · ${scanner.selectedTarget.value?.name ?? '智能体'}`;
  }
  if (scanner.view.value === 'results') {
    return scanner.scanResult.value
      ? `${scanner.scanResult.value.target.name} · 风险与修复`
      : '风险与修复';
  }
  if (scanner.view.value === 'settings') return '设置中心';
  return '隔离与恢复中心';
});

const enabledOptionCount = computed(() =>
  [
    scanner.scanOptions.enableOsvSupplyChain,
    scanner.scanOptions.enableOllamaReview,
    scanner.scanOptions.includeSessionContext,
    scanner.scanOptions.probeLiveMcpState,
    scanner.scanOptions.includeInstalledExtensions,
  ].filter(Boolean).length,
);
const scannedCount = computed(() =>
  scanner.targets.value.filter((t) => Boolean(scanner.resultsByTarget[t.id])).length,
);
const activeQuarantineCount = computed(() =>
  scanner.quarantineItems.value.filter((item) => item.status === 'quarantined').length,
);

const updateUiPref = <K extends keyof UiPreferences>(key: K, value: UiPreferences[K]): void => {
  scanner.uiPrefs[key] = value;
};

const updateScanOption = (key: keyof typeof scanner.scanOptions, value: boolean | string | number): void => {
  (scanner.scanOptions as Record<string, unknown>)[key] = value;
};

watch(scanner.view, () => { searchQuery.value = ''; });

const handleGlobalKeydown = (event: KeyboardEvent): void => {
  if ((event.metaKey || event.ctrlKey) && event.key === ',') {
    event.preventDefault();
    if (!scanner.busy.value) scanner.showSettings();
    return;
  }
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
    <StatusRail
      :targets="scanner.targets.value"
      :results-by-target="scanner.resultsByTarget"
      :suppressed-ids="scanner.suppressedIds.value"
      :selected-target-id="scanner.selectedTargetId.value"
      :active-view="scanner.view.value"
      :quarantine-count="activeQuarantineCount"
      :busy="scanner.busy.value"
      :scanned-count="scannedCount"
      :enabled-option-count="enabledOptionCount"
      @select="(id) => scanner.showSecurity(id)"
      @discover="scanner.showDiscovery"
      @security="() => scanner.showSecurity()"
      @history="() => scanner.showHistory()"
      @settings="() => scanner.showSettings()"
    />

    <TopBar
      v-model="searchQuery"
      :page-title="topBarTitle"
      :search-enabled="searchEnabled"
      :search-placeholder="searchPlaceholder"
      :theme="scanner.theme.value"
      :enabled-option-count="enabledOptionCount"
      @set-theme="scanner.setTheme"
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
          :busy="scanner.busy.value"
          :completed="scanner.discoveryCompleted.value"
          :query="searchQuery"
          @scan="scanner.discoverAgents"
          @scan-all="scanner.scanAllTargets"
          @scan-unscanned="scanner.scanUnscannedTargets"
          @choose="scanner.chooseTarget"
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
          :auto-expand-preview="scanner.uiPrefs.autoExpandPreview"
          :hide-low-by-default="scanner.uiPrefs.hideLowByDefault"
          :report-format="scanner.uiPrefs.reportFormat"
          :modal-open="Boolean(scanner.pendingBatch.value || scanner.pendingRemediation.value || scanner.pendingMcpDisable.value)"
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
          @confirm-drift="scanner.confirmBaselineDrift"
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
            <h1>暂无安全报告</h1>
            <p>请先前往「总览与扫描」选择目标执行扫描，完成后可在此查看风险详情并一键修复。</p>
            <button type="button" class="primary-action glow-btn" @click="scanner.showDiscovery">
              <ScanSearch :size="16" />前往总览与扫描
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
        <SettingsView
          v-else-if="scanner.view.value === 'settings'"
          key="settings"
          v-model:active-section="scanner.settingsSection.value"
          :theme="scanner.theme.value"
          :ui-prefs="scanner.uiPrefs"
          :scan-options="scanner.scanOptions"
          :targets="scanner.targets.value"
          :rule-catalog="scanner.ruleCatalog.value"
          :suppressed-count="scanner.suppressedIds.value.length"
          :diagnostics="scanner.diagnostics.value"
          :diagnostics-loading="scanner.diagnosticsLoading.value"
          :ollama-probe="scanner.ollamaProbe.value"
          :ollama-probing="scanner.ollamaProbing.value"
          :busy="scanner.busy.value"
          @set-theme="scanner.setTheme"
          @update-pref="updateUiPref"
          @update-scan-option="updateScanOption"
          @apply-profile="scanner.applyScanProfile"
          @add-exclusion="scanner.addExclusionPath"
          @remove-exclusion="scanner.removeExclusionPath"
          @pick-exclusion-dir="scanner.pickExclusionDirectory"
          @toggle-excluded-target="scanner.toggleExcludedTarget"
          @toggle-rule="scanner.toggleRuleDisabled"
          @reset-rules="scanner.resetAllRules"
          @reset-offline="scanner.resetScanOptionsToOffline"
          @probe-ollama="scanner.probeOllama"
          @refresh-diagnostics="scanner.loadDiagnostics"
          @clear-cache="scanner.clearScanCache"
          @clear-suppressed="scanner.clearAllSuppressedFindings"
          @open-data-dir="scanner.openDataDirectory"
        />
      </Transition>

      <Transition name="modal-pop">
        <BatchRemediationModal
          v-if="scanner.pendingBatch.value"
          :preview="scanner.pendingBatch.value"
          :busy="scanner.busy.value"
          @close="scanner.closeBatchWizard"
          @confirm="scanner.applyBatchSelection"
        />
      </Transition>

      <Transition name="modal-pop" mode="out-in">
        <div
          v-if="scanner.pendingRemediation.value"
          key="remediation-modal"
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
              <b>可能带来的影响</b>
              <span>{{ scanner.pendingRemediation.value.userImpact }}</span>
            </div>
          </div>

          <dl class="inspector-meta-grid">
            <dt>涉及文件</dt><dd>{{ scanner.pendingRemediation.value.relativePath }}</dd>
            <dt>预计解决风险</dt><dd>{{ scanner.pendingRemediation.value.impactedFindingCount }} 项</dd>
            <dt>安全保障</dt>
            <dd class="reversible-dd">
              <ShieldCheck :size="14" />
              {{ scanner.pendingRemediation.value.actionKind === 'quarantine' ? '将移入本地隔离区（不会永久删除），随时可在「隔离与恢复」中还原' : '修改前自动创建备份，随时可在「隔离与恢复」中一键撤销' }}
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
              <span>修改内容预览</span>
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
                （共 {{ scanner.pendingRemediation.value.quarantineInfo.fileCount }} 个文件）移入本地隔离区（不会删除原文件，随时可还原）。
              </span>
            </div>
          </div>

          <div class="modal-actions">
            <button type="button" class="secondary-action" :disabled="scanner.busy.value" @click="scanner.cancelRemediation">取消</button>
            <button type="button" class="primary-action" :disabled="scanner.busy.value" @click="scanner.confirmRemediation">
              {{ scanner.busy.value ? '正在修复并复检…' : '确认修复并复检' }}
            </button>
          </div>
        </div>
      </div>

      <div v-else-if="scanner.pendingMcpDisable.value" key="mcp-disable-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-label="确认停用 MCP 服务">
        <div class="modal-card">
          <div class="modal-head">
            <h2>确认停用 MCP 服务：{{ scanner.pendingMcpDisable.value.serverName }}</h2>
            <button type="button" class="icon-ghost-btn" aria-label="关闭" @click="scanner.cancelMcpDisable"><X :size="16" /></button>
          </div>
          <p class="modal-summary">{{ scanner.pendingMcpDisable.value.summary }}</p>
          <dl class="inspector-meta-grid">
            <dt>配置文件</dt><dd>{{ scanner.pendingMcpDisable.value.relativePath }}</dd>
            <dt>启动命令 / 地址</dt><dd>{{ scanner.pendingMcpDisable.value.commandOrUrl }}</dd>
            <dt>关联告警</dt><dd>{{ scanner.pendingMcpDisable.value.impactedFindingCount }} 项</dd>
          </dl>
          <div class="modal-actions">
            <button type="button" class="secondary-action" :disabled="scanner.busy.value" @click="scanner.cancelMcpDisable">取消</button>
            <button type="button" class="primary-action" :disabled="scanner.busy.value" @click="scanner.confirmMcpDisable">
              {{ scanner.busy.value ? '正在停用并复检…' : '确认停用并复检' }}
            </button>
          </div>
        </div>
      </div>
      </Transition>
    </main>
  </div>
</template>
