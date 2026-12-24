<script setup lang="ts">
import {
  Clock3,
  CornerUpLeft,
  FileText,
  Fingerprint,
  PackageX,
  ShieldCheck,
  Sparkles,
  Trash2,
} from '@lucide/vue';
import { computed, ref, watch } from 'vue';
import type { QuarantineItem, RemediationTransaction, ScanResult, TrustEntry } from '../../shared/contracts';
import type { HistoryTab } from '../composables/use-scanner';
import { targetKindLabel } from '../utils/agent-taxonomy';
import AgentAvatar from './AgentAvatar.vue';

const props = defineProps<{
  history: RemediationTransaction[];
  scanHistory: ScanResult[];
  quarantineItems: QuarantineItem[];
  trustEntries: TrustEntry[];
  initialTab: HistoryTab;
  busy: boolean;
  query: string;
}>();

const emit = defineEmits<{
  rollback: [transactionId: string];
  'restore-quarantine': [transactionId: string, alsoTrust: boolean, sourceRelativePath: string];
  'purge-quarantine': [transactionId: string, sourceRelativePath: string];
  'remove-trust': [entryId: string];
  'prune-trust': [];
  'open-scan': [result: ScanResult];
}>();

const activeTab = ref<HistoryTab>(props.initialTab);
const confirmingPurgeKey = ref<string>('');

watch(
  () => props.initialTab,
  (next) => {
    activeTab.value = next;
  },
);

const formatTime = (value: string): string =>
  new Intl.DateTimeFormat('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }).format(new Date(value));

const statusLabel: Record<RemediationTransaction['status'], string> = {
  applied: '已应用',
  rolled_back: '已回滚',
  purged: '已彻底清理',
  failed: '失败',
};

const quarantineStatusLabel: Record<QuarantineItem['status'], string> = {
  quarantined: '隔离中',
  restored: '已还原',
  purged: '已彻底删除',
};

const trustScopeLabel: Record<TrustEntry['scope'], string> = {
  finding: '单条风险',
  file: '整个文件',
  skill: '整个技能',
};

const trustStatusLabel: Record<TrustEntry['status'], string> = {
  active: '生效中',
  tampered: '内容已变更 · 已自动失效',
  stale: '原文件已不存在',
};

const activeQuarantineCount = computed(() =>
  props.quarantineItems.filter((item) => item.status === 'quarantined').length,
);

const activeTrustCount = computed(() =>
  props.trustEntries.filter((item) => item.status === 'active').length,
);

const staleTrustCount = computed(() =>
  props.trustEntries.filter((item) => item.status === 'stale').length,
);

const filteredQuarantine = computed(() => {
  const query = props.query.trim().toLocaleLowerCase('zh-CN');
  if (!query) return props.quarantineItems;
  return props.quarantineItems.filter((item) =>
    [item.sourceRelativePath, item.targetName, item.reason, ...item.ruleIds, quarantineStatusLabel[item.status]]
      .some((val) => val.toLocaleLowerCase('zh-CN').includes(query)),
  );
});

const filteredTrust = computed(() => {
  const query = props.query.trim().toLocaleLowerCase('zh-CN');
  if (!query) return props.trustEntries;
  return props.trustEntries.filter((item) =>
    [item.relativePath, item.targetName, item.title, item.ruleId ?? '', trustScopeLabel[item.scope], trustStatusLabel[item.status]]
      .some((val) => val.toLocaleLowerCase('zh-CN').includes(query)),
  );
});

const filteredHistory = computed(() => {
  const query = props.query.trim().toLocaleLowerCase('zh-CN');
  if (!query) return props.history;
  return props.history.filter((item) =>
    [item.message, item.id, statusLabel[item.status]].some((value) => value.toLocaleLowerCase('zh-CN').includes(query)),
  );
});

const filteredScans = computed(() => {
  const query = props.query.trim().toLocaleLowerCase('zh-CN');
  if (!query) return props.scanHistory;
  return props.scanHistory.filter((item) =>
    [item.target.name, targetKindLabel(item.target), item.target.kind, item.id, item.coverage.status].some((value) =>
      value.toLocaleLowerCase('zh-CN').includes(query),
    ),
  );
});

const quarantineKey = (item: QuarantineItem): string =>
  `${item.transactionId}::${item.sourceRelativePath}`;

const handlePurgeClick = (item: QuarantineItem): void => {
  const key = quarantineKey(item);
  if (confirmingPurgeKey.value === key) {
    confirmingPurgeKey.value = '';
    emit('purge-quarantine', item.transactionId, item.sourceRelativePath);
  } else {
    confirmingPurgeKey.value = key;
  }
};
</script>

<template>
  <section class="history-view">
    <header class="page-header">
      <div>
        <h1>隔离与恢复中心</h1>
        <p>统一管理隔离文件、受信任项目，以及支持一键撤销的历史修复记录。</p>
      </div>
    </header>

    <div class="posture-kpi-grid three-col history-kpi-grid">
      <button
        type="button"
        class="kpi-card interactive"
        :class="[activeQuarantineCount > 0 ? 'tone-warn' : 'tone-neutral', { active: activeTab === 'quarantine' }]"
        @click="activeTab = 'quarantine'"
      >
        <div class="kpi-head-row">
          <span>隔离区文件</span>
          <span class="kpi-icon-chip"><PackageX :size="14" /></span>
        </div>
        <strong>{{ activeQuarantineCount }} <small>项隔离中</small></strong>
        <p>隔离文件均保留完整原路径，随时可原位恢复</p>
      </button>
      <button
        type="button"
        class="kpi-card interactive tone-accent"
        :class="{ active: activeTab === 'trust' }"
        @click="activeTab = 'trust'"
      >
        <div class="kpi-head-row">
          <span>信任名单</span>
          <span class="kpi-icon-chip"><Fingerprint :size="14" /></span>
        </div>
        <strong>{{ activeTrustCount }} <small>条生效中</small></strong>
        <p>自动监测文件变动，内容被修改后自动恢复检查</p>
      </button>
      <button
        type="button"
        class="kpi-card interactive tone-clean"
        :class="{ active: activeTab === 'remediations' }"
        @click="activeTab = 'remediations'"
      >
        <div class="kpi-head-row">
          <span>可撤销修改</span>
          <span class="kpi-icon-chip"><CornerUpLeft :size="14" /></span>
        </div>
        <strong>{{ history.filter((item) => item.status === 'applied').length }} <small>条记录</small></strong>
        <p>所有配置修改前均自动备份，支持一键回滚</p>
      </button>
    </div>

    <div class="result-tabs-bar">
      <div class="result-tabs" role="tablist">
        <button type="button" class="result-tab" :class="{ active: activeTab === 'quarantine' }" @click="activeTab = 'quarantine'">
          <PackageX :size="14" />隔离区 <span>{{ activeQuarantineCount }}</span>
        </button>
        <button type="button" class="result-tab" :class="{ active: activeTab === 'trust' }" @click="activeTab = 'trust'">
          <Fingerprint :size="14" />信任名单 <span>{{ trustEntries.length }}</span>
        </button>
        <button type="button" class="result-tab" :class="{ active: activeTab === 'remediations' }" @click="activeTab = 'remediations'">
          <CornerUpLeft :size="14" />修复与回滚记录 <span>{{ history.length }}</span>
        </button>
        <button type="button" class="result-tab" :class="{ active: activeTab === 'scans' }" @click="activeTab = 'scans'">
          <FileText :size="14" />历史安全报告 <span>{{ scanHistory.length }}</span>
        </button>
      </div>
    </div>

    <!-- Tab 1: Quarantine Zone -->
    <Transition name="panel-fade" mode="out-in">
    <div v-if="activeTab === 'quarantine'" key="hist-quarantine" class="history-table">
      <div class="section-toolbar">
        <div>
          <h2>本地隔离区</h2>
          <span>隔离文件不会被永久删除，可随时原位还原，或还原并加入信任名单</span>
        </div>
        <span v-if="query" class="filter-note">已按“{{ query }}”筛选</span>
      </div>
      <div v-if="quarantineItems.length === 0" class="table-empty">
        <ShieldCheck :size="24" />
        <span><b>隔离区暂无文件</b><small>当前没有被隔离的技能或文件。所有隔离项均保留原路径与校验信息，可随时恢复。</small></span>
      </div>
      <div v-else-if="filteredQuarantine.length === 0" class="table-empty">
        <span><b>没有匹配的隔离项</b><small>请调整顶部搜索关键词。</small></span>
      </div>
      <div v-else class="security-zone-list">
        <article v-for="item in filteredQuarantine" :key="`${item.transactionId}:${item.sourceRelativePath}`" class="zone-card">
          <div class="zone-card-main">
            <div class="zone-card-top">
              <span class="transaction-state" :class="item.status === 'quarantined' ? 'warning-pill' : 'rolled_back'">
                {{ quarantineStatusLabel[item.status] }}
              </span>
              <span class="kind-tag">{{ item.kind === 'skill' ? '技能目录' : '可疑文件' }} · {{ item.fileCount }} 文件</span>
              <span class="mono-pill">{{ item.targetName }}</span>
              <span class="history-time"><Clock3 :size="13" />{{ formatTime(item.quarantinedAt) }}</span>
            </div>
            <b class="zone-path">{{ item.sourceRelativePath }}</b>
            <small class="zone-meta">隔离原因：{{ item.reason }}<template v-if="item.ruleIds.length > 0">（{{ item.ruleIds.join(', ') }}）</template></small>
          </div>
          <div v-if="item.status === 'quarantined'" class="zone-card-actions">
            <button
              type="button"
              class="primary-action compact-action"
              title="还原到原路径并按当前 SHA-256 指纹加入信任区，避免下次扫描再次报警"
              :disabled="busy"
              @click="emit('restore-quarantine', item.transactionId, true, item.sourceRelativePath)"
            >
              <ShieldCheck :size="14" />还原并加入信任
            </button>
            <button
              type="button"
              class="row-action"
              :disabled="busy"
              @click="emit('restore-quarantine', item.transactionId, false, item.sourceRelativePath)"
            >
              <CornerUpLeft :size="14" />仅还原
            </button>
            <span class="purge-confirm-group">
              <button
                type="button"
                class="danger-ghost-btn"
                :disabled="busy"
                @click="handlePurgeClick(item)"
              >
                <Trash2 :size="14" />{{ confirmingPurgeKey === quarantineKey(item) ? '确认彻底删除？' : '彻底删除' }}
              </button>
              <button
                v-if="confirmingPurgeKey === quarantineKey(item)"
                type="button"
                class="row-action"
                :disabled="busy"
                @click="confirmingPurgeKey = ''"
              >
                取消
              </button>
            </span>
          </div>
        </article>
      </div>
    </div>

    <!-- Tab 2: Fingerprint Trust Zone -->
    <div v-else-if="activeTab === 'trust'" key="hist-trust" class="history-table">
      <div class="section-toolbar">
        <div>
          <h2>信任名单（防篡改保护）</h2>
          <span>仅对内容未发生变化的当前版本生效；一旦文件被修改，信任将自动失效并重新预警</span>
        </div>
        <button
          v-if="staleTrustCount > 0"
          type="button"
          class="secondary-action compact-action"
          :disabled="busy"
          @click="emit('prune-trust')"
        >
          <Sparkles :size="14" />清理失效记录 ({{ staleTrustCount }})
        </button>
      </div>
      <div v-if="trustEntries.length === 0" class="table-empty">
        <Fingerprint :size="24" />
        <span><b>暂无信任记录</b><small>在风险详情中将确认可信的项目加入信任后，会集中显示在此统一管理。</small></span>
      </div>
      <div v-else-if="filteredTrust.length === 0" class="table-empty">
        <span><b>没有匹配的信任项</b><small>请调整顶部搜索关键词。</small></span>
      </div>
      <div v-else class="security-zone-list">
        <article v-for="entry in filteredTrust" :key="entry.id" class="zone-card">
          <div class="zone-card-main">
            <div class="zone-card-top">
              <span
                class="transaction-state"
                :class="entry.status === 'active' ? 'applied' : entry.status === 'tampered' ? 'failed' : 'rolled_back'"
                :title="`防篡改校验摘要：${entry.contentHash.slice(0, 12)}`"
              >
                {{ trustStatusLabel[entry.status] }}
              </span>
              <span class="kind-tag">{{ trustScopeLabel[entry.scope] }}</span>
              <span class="mono-pill">{{ entry.targetName }}</span>
              <span class="history-time"><Clock3 :size="13" />{{ formatTime(entry.createdAt) }}</span>
            </div>
            <b class="zone-path">{{ entry.relativePath }}<template v-if="entry.ruleId"> · {{ entry.ruleId }}</template></b>
            <small class="zone-meta">{{ entry.statusNote ?? entry.title }}</small>
          </div>
          <div class="zone-card-actions">
            <button
              type="button"
              class="row-action"
              :disabled="busy"
              @click="emit('remove-trust', entry.id)"
            >
              <Trash2 :size="14" />移除信任
            </button>
          </div>
        </article>
      </div>
    </div>

    <!-- Tab 3: Remediation Transactions -->
    <div v-else-if="activeTab === 'remediations'" key="hist-remediations" class="history-table">
      <div class="section-toolbar">
        <div><h2>修复与回滚记录</h2><span>共 {{ filteredHistory.length }} 条</span></div>
        <span v-if="query" class="filter-note">已按“{{ query }}”筛选</span>
      </div>
      <div class="history-table-head"><span>时间</span><span>操作内容</span><span>影响项</span><span>状态</span><span>操作</span></div>
      <div v-if="history.length === 0" class="table-empty"><ShieldCheck :size="24" /><span><b>暂无修复记录</b><small>扫描过程为纯只读模式，未经您确认不会修改任何配置或文件。</small></span></div>
      <div v-else-if="filteredHistory.length === 0" class="table-empty"><span><b>没有匹配的修复记录</b><small>请调整顶部搜索内容。</small></span></div>
      <template v-else>
        <article v-for="item in filteredHistory" :key="item.id" class="history-row">
          <span class="history-time"><Clock3 :size="17" />{{ formatTime(item.createdAt) }}</span>
          <span class="history-message"><b>{{ item.message }}</b><small>编号 {{ item.id.slice(-8) }}</small></span>
          <span>{{ item.changedCount }} 项</span>
          <span class="transaction-state" :class="item.status">{{ statusLabel[item.status] }}</span>
          <button v-if="item.status === 'applied'" class="row-action" type="button" :disabled="busy" @click="emit('rollback', item.id)">
            <CornerUpLeft :size="16" />{{ item.actionKind === 'quarantine' ? '从隔离区还原' : item.actionKind === 'mixed' ? '撤销本批修复' : '恢复原配置' }}
          </button>
          <span v-else>—</span>
        </article>
      </template>
    </div>

    <!-- Tab 4: Scan History -->
    <div v-else key="hist-scans" class="history-table">
      <div class="section-toolbar">
        <div><h2>历史安全报告（保留最近 40 份）</h2><span>{{ filteredScans.length }} 份</span></div>
        <span v-if="query" class="filter-note">已按“{{ query }}”筛选</span>
      </div>
      <div class="history-table-head"><span>扫描时间</span><span>应用与范围</span><span>发现风险</span><span>较上次变化</span><span>操作</span></div>
      <div v-if="scanHistory.length === 0" class="table-empty"><FileText :size="24" /><span><b>暂无历史扫描记录</b><small>完成任意一次扫描后将自动保存在本地。</small></span></div>
      <div v-else-if="filteredScans.length === 0" class="table-empty"><span><b>没有匹配的扫描记录</b><small>请调整顶部搜索内容。</small></span></div>
      <template v-else>
        <article v-for="scan in filteredScans" :key="scan.id" class="history-row">
          <span class="history-time"><Clock3 :size="15" />{{ formatTime(scan.completedAt) }}</span>
          <span class="history-scan-target">
            <AgentAvatar :name="scan.target.name" :adapter-id="scan.target.adapterId" size="sm" />
            <span class="history-message">
              <b>{{ scan.target.name }}</b>
              <small>{{ scan.filesScanned }} 文件 · {{ scan.coverage.status === 'partial' ? '部分覆盖' : '完整覆盖' }}</small>
            </span>
          </span>
          <span class="history-risk-pills">
            <template v-if="scan.counts.total > 0">
              <span v-if="scan.counts.high > 0" class="sev-mini-pill high">{{ scan.counts.high }} 高</span>
              <span v-if="scan.counts.medium > 0" class="sev-mini-pill medium">{{ scan.counts.medium }} 中</span>
              <span v-if="scan.counts.low > 0" class="sev-mini-pill low">{{ scan.counts.low }} 低</span>
            </template>
            <span v-else class="scan-clean-pill">安全</span>
          </span>
          <span class="history-diff-pills">
            <template v-if="scan.diff">
              <span v-if="scan.diff.counts.new > 0" class="sev-mini-pill high">新增 {{ scan.diff.counts.new }}</span>
              <span v-if="scan.diff.counts.resolved > 0" class="scan-clean-pill">解决 {{ scan.diff.counts.resolved }}</span>
              <span v-if="scan.diff.counts.unverified > 0" class="sev-mini-pill medium">未覆盖 {{ scan.diff.counts.unverified }}</span>
              <span v-if="scan.diff.counts.new === 0 && scan.diff.counts.resolved === 0 && scan.diff.counts.unverified === 0" class="scan-muted-text">无变化</span>
            </template>
            <span v-else class="scan-muted-text">首次扫描</span>
          </span>
          <button class="row-action" type="button" @click="emit('open-scan', scan)">
            <FileText :size="15" />查看报告
          </button>
        </article>
      </template>
    </div>
    </Transition>
  </section>
</template>
