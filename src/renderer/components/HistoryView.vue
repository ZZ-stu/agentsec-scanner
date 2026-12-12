<script setup lang="ts">
import {
  Clock3,
  CornerUpLeft,
  FileText,
  Fingerprint,
  History,
  PackageX,
  ShieldCheck,
  Sparkles,
  Trash2,
} from '@lucide/vue';
import { computed, ref, watch } from 'vue';
import type { QuarantineItem, RemediationTransaction, ScanResult, TrustEntry } from '../../shared/contracts';
import type { HistoryTab } from '../composables/use-scanner';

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
  failed: '失败',
};

const quarantineStatusLabel: Record<QuarantineItem['status'], string> = {
  quarantined: '隔离中',
  restored: '已还原',
  purged: '已彻底删除',
};

const trustScopeLabel: Record<TrustEntry['scope'], string> = {
  finding: '单条规则指纹',
  file: '文件指纹',
  skill: '技能目录指纹',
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
    [item.target.name, item.target.kind, item.id, item.coverage.status].some((value) =>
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
      <div class="result-title">
        <span class="result-symbol clean"><History :size="23" /></span>
        <div>
          <h1>隔离区、信任区与回滚记录</h1>
          <p>管理已移入隔离区的技能样本、SHA-256 指纹白名单以及可一键回滚的配置修改记录。</p>
        </div>
      </div>
    </header>

    <div class="history-summary">
      <div><span>隔离区样本</span><p><b>{{ activeQuarantineCount }}</b><small> 项隔离中</small></p></div>
      <div><span>指纹信任区</span><p><b>{{ activeTrustCount }}</b><small> 条生效中</small></p></div>
      <div><span>可一键回滚</span><p><b>{{ history.filter((item) => item.status === 'applied').length }}</b><small> 次变更</small></p></div>
    </div>

    <div class="result-tabs-bar">
      <div class="result-tabs" role="tablist">
        <button type="button" class="result-tab" :class="{ active: activeTab === 'quarantine' }" @click="activeTab = 'quarantine'">
          <PackageX :size="14" />隔离区 <span>{{ activeQuarantineCount }}</span>
        </button>
        <button type="button" class="result-tab" :class="{ active: activeTab === 'trust' }" @click="activeTab = 'trust'">
          <Fingerprint :size="14" />指纹信任区 <span>{{ trustEntries.length }}</span>
        </button>
        <button type="button" class="result-tab" :class="{ active: activeTab === 'remediations' }" @click="activeTab = 'remediations'">
          <CornerUpLeft :size="14" />配置回滚记录 <span>{{ history.length }}</span>
        </button>
        <button type="button" class="result-tab" :class="{ active: activeTab === 'scans' }" @click="activeTab = 'scans'">
          <FileText :size="14" />历史报告归档 <span>{{ scanHistory.length }}</span>
        </button>
      </div>
    </div>

    <!-- Tab 1: Quarantine Zone -->
    <div v-if="activeTab === 'quarantine'" class="history-table">
      <div class="section-toolbar">
        <div>
          <h2>本地隔离区</h2>
          <span>被隔离的技能目录或文件不会永久删除，支持原位还原或“还原并按指纹加入信任”</span>
        </div>
        <span v-if="query" class="filter-note">已按“{{ query }}”筛选</span>
      </div>
      <div v-if="quarantineItems.length === 0" class="table-empty">
        <ShieldCheck :size="24" />
        <span><b>隔离区干干净净</b><small>当前没有被隔离的技能或可疑文件。所有隔离操作均保留完整原路径与 SHA-256 校验。</small></span>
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
            <button
              type="button"
              class="danger-ghost-btn"
              :disabled="busy"
              @click="handlePurgeClick(item)"
            >
              <Trash2 :size="14" />{{ confirmingPurgeKey === quarantineKey(item) ? '确认彻底删除？' : '彻底删除' }}
            </button>
          </div>
        </article>
      </div>
    </div>

    <!-- Tab 2: Fingerprint Trust Zone -->
    <div v-else-if="activeTab === 'trust'" class="history-table">
      <div class="section-toolbar">
        <div>
          <h2>SHA-256 指纹信任区</h2>
          <span>仅对内容完全一致的版本生效；一旦文件或技能被静默修改，信任将自动失效并立刻恢复预警</span>
        </div>
        <button
          v-if="staleTrustCount > 0"
          type="button"
          class="secondary-action compact-action"
          :disabled="busy"
          @click="emit('prune-trust')"
        >
          <Sparkles :size="14" />清除失效项 ({{ staleTrustCount }})
        </button>
      </div>
      <div v-if="trustEntries.length === 0" class="table-empty">
        <Fingerprint :size="24" />
        <span><b>暂无指纹信任规则</b><small>在扫描结果详情页点击“按指纹信任”或“信任此技能”后，条目会集中在此统一管理。</small></span>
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
              >
                {{ trustStatusLabel[entry.status] }}
              </span>
              <span class="kind-tag">{{ trustScopeLabel[entry.scope] }}</span>
              <span class="mono-pill">{{ entry.targetName }}</span>
              <code class="rule-inline-code">sha256:{{ entry.contentHash.slice(0, 12) }}</code>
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
    <div v-else-if="activeTab === 'remediations'" class="history-table">
      <div class="section-toolbar">
        <div><h2>修复事务列表</h2><span>{{ filteredHistory.length }} 项</span></div>
        <span v-if="query" class="filter-note">已按“{{ query }}”筛选</span>
      </div>
      <div class="history-table-head"><span>时间</span><span>操作</span><span>变更</span><span>状态</span><span>处理</span></div>
      <div v-if="history.length === 0" class="table-empty"><ShieldCheck :size="24" /><span><b>暂无修复记录</b><small>扫描不会在未经确认时修改任何配置文件。</small></span></div>
      <div v-else-if="filteredHistory.length === 0" class="table-empty"><span><b>没有匹配的修复记录</b><small>请调整顶部搜索内容。</small></span></div>
      <template v-else>
        <article v-for="item in filteredHistory" :key="item.id" class="history-row">
          <span class="history-time"><Clock3 :size="17" />{{ formatTime(item.createdAt) }}</span>
          <span class="history-message"><b>{{ item.message }}</b><small>编号 {{ item.id.slice(-8) }}</small></span>
          <span>{{ item.changedCount }} 项</span>
          <span class="transaction-state" :class="item.status">{{ statusLabel[item.status] }}</span>
          <button v-if="item.status === 'applied'" class="row-action" type="button" :disabled="busy" @click="emit('rollback', item.id)">
            <CornerUpLeft :size="16" />{{ item.actionKind === 'quarantine' ? '从隔离区还原' : '恢复原配置' }}
          </button>
          <span v-else>—</span>
        </article>
      </template>
    </div>

    <!-- Tab 4: Scan History -->
    <div v-else class="history-table">
      <div class="section-toolbar">
        <div><h2>历史扫描记录（最近 40 份）</h2><span>{{ filteredScans.length }} 份</span></div>
        <span v-if="query" class="filter-note">已按“{{ query }}”筛选</span>
      </div>
      <div class="history-table-head"><span>时间</span><span>智能体与覆盖</span><span>检出风险</span><span>较上次变化</span><span>操作</span></div>
      <div v-if="scanHistory.length === 0" class="table-empty"><FileText :size="24" /><span><b>暂无历史扫描记录</b><small>完成任意一次扫描后将自动保存在本地。</small></span></div>
      <div v-else-if="filteredScans.length === 0" class="table-empty"><span><b>没有匹配的扫描记录</b><small>请调整顶部搜索内容。</small></span></div>
      <template v-else>
        <article v-for="scan in filteredScans" :key="scan.id" class="history-row">
          <span class="history-time"><Clock3 :size="17" />{{ formatTime(scan.completedAt) }}</span>
          <span class="history-message">
            <b>{{ scan.target.name }}</b>
            <small>{{ scan.filesScanned }} 文件 · {{ scan.coverage.status === 'partial' ? '部分覆盖' : '完整覆盖' }}</small>
          </span>
          <span>{{ scan.counts.total }} 项（高危 {{ scan.counts.high }}）</span>
          <span class="mono-cell">
            <template v-if="scan.diff">
              +{{ scan.diff.counts.new }} / -{{ scan.diff.counts.resolved }}<template v-if="scan.diff.counts.unverified > 0"> / ?{{ scan.diff.counts.unverified }}</template>
            </template>
            <template v-else>首次基线</template>
          </span>
          <button class="row-action" type="button" @click="emit('open-scan', scan)">
            <FileText :size="15" />查看报告
          </button>
        </article>
      </template>
    </div>
  </section>
</template>
