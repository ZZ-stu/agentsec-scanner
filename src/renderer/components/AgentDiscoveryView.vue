<script setup lang="ts">
import {
  BarChart3,
  BotOff,
  CheckCircle2,
  Cpu,
  Database,
  FileText,
  FolderCog,
  FolderPlus,
  Globe,
  HardDrive,
  Layers,
  Network,
  RefreshCw,
  ScanLine,
  ScanSearch,
  Settings2,
  ShieldAlert,
  Wrench,
  X,
} from '@lucide/vue';
import { computed, ref } from 'vue';
import type { ScanOptions, ScanResult, TargetSummary } from '../../shared/contracts';
import { hasSubstantiveCoverageGap, summarizeEffectiveRisks } from '../utils/score';

const props = defineProps<{
  targets: TargetSummary[];
  resultsByTarget: Readonly<Record<string, ScanResult>>;
  suppressedIds?: readonly string[];
  options: {
    enableOsvSupplyChain: boolean;
    enableOllamaReview: boolean;
    includeSessionContext: boolean;
    probeLiveMcpState: boolean;
    includeInstalledExtensions: boolean;
  };
  configOpen: boolean;
  busy: boolean;
  completed: boolean;
  query: string;
}>();

const emit = defineEmits<{
  scan: [];
  'scan-all': [];
  choose: [];
  'open-config': [];
  'close-config': [];
  'update-option': [key: keyof ScanOptions, value: boolean];
  'quick-scan': [targetId: string];
  'view-report': [targetId: string];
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

type GroupFilter = 'all' | 'coding' | 'desktop' | 'project' | 'ecosystem' | 'risky';
const activeGroup = ref<GroupFilter>('all');

const classifyGroup = (kind: string): 'coding' | 'desktop' | 'project' | 'ecosystem' => {
  const label = targetKindLabel(kind);
  if (kind === 'Project Workspace' || label.includes('项目工作区')) return 'project';
  if (label.includes('编程') || label.includes('命令行')) return 'coding';
  if (label.includes('桌面') || label.includes('IDE') || label.includes('OpenClaw') || label.includes('浏览器')) return 'desktop';
  return 'ecosystem';
};

const groupCounts = computed(() => {
  const counts = { coding: 0, desktop: 0, project: 0, ecosystem: 0 };
  for (const target of props.targets) {
    counts[classifyGroup(target.kind)] += 1;
  }
  return counts;
});

const enabledOptionCount = computed(() =>
  [
    props.options.enableOsvSupplyChain,
    props.options.enableOllamaReview,
    props.options.includeSessionContext,
    props.options.probeLiveMcpState,
    props.options.includeInstalledExtensions,
  ].filter(Boolean).length,
);

const effectiveForTarget = (targetId: string) => {
  const res = props.resultsByTarget[targetId];
  return res ? summarizeEffectiveRisks(res, props.suppressedIds ?? []) : undefined;
};

const filteredTargets = computed(() => {
  const q = props.query.trim().toLocaleLowerCase('zh-CN');
  return props.targets.filter((target) => {
    const label = targetKindLabel(target.kind);
    if (activeGroup.value === 'risky') {
      const effective = effectiveForTarget(target.id);
      if (!effective || effective.total === 0) return false;
    } else if (activeGroup.value !== 'all' && classifyGroup(target.kind) !== activeGroup.value) {
      return false;
    }
    if (!q) return true;
    return [target.name, label, target.adapterId ?? '', target.detectedVersion ?? '']
      .some((v) => v.toLocaleLowerCase('zh-CN').includes(q));
  });
});

const postureStats = computed(() => {
  let scanned = 0;
  let riskyAgents = 0;
  let highFindings = 0;
  let totalFindings = 0;
  for (const t of props.targets) {
    const res = props.resultsByTarget[t.id];
    if (!res) continue;
    scanned += 1;
    const effective = summarizeEffectiveRisks(res, props.suppressedIds ?? []);
    if (effective.total > 0) riskyAgents += 1;
    highFindings += effective.high;
    totalFindings += effective.total;
  }
  return { scanned, riskyAgents, highFindings, totalFindings };
});

const visibleGroupChips = computed(() => {
  const items: Array<{ key: 'coding' | 'desktop' | 'project' | 'ecosystem'; label: string; count: number }> = [
    { key: 'coding', label: '编程与 CLI 智能体', count: groupCounts.value.coding },
    { key: 'desktop', label: '桌面与 IDE 宿主', count: groupCounts.value.desktop },
    { key: 'project', label: '项目工作区', count: groupCounts.value.project },
    { key: 'ecosystem', label: 'Skill 与 MCP 生态', count: groupCounts.value.ecosystem },
  ];
  return items.filter((item) => item.count > 0 || activeGroup.value === item.key);
});

const riskDistributionBars = computed(() => {
  const rows = props.targets
    .map((t) => {
      const result = props.resultsByTarget[t.id];
      const effective = result ? summarizeEffectiveRisks(result, props.suppressedIds ?? []) : undefined;
      return { target: t, result, effective };
    })
    .filter((entry): entry is { target: TargetSummary; result: ScanResult; effective: NonNullable<typeof entry.effective> } =>
      Boolean(entry.result && entry.effective && entry.effective.total > 0),
    )
    .sort((a, b) => (b.effective.high - a.effective.high) || (b.effective.total - a.effective.total))
    .slice(0, 6);
  const maxTotal = Math.max(1, ...rows.map((r) => r.effective.total));
  return rows.map((row) => ({
    id: row.target.id,
    name: row.target.name,
    high: row.effective.high,
    medium: row.effective.medium,
    low: row.effective.low,
    total: row.effective.total,
    highPct: (row.effective.high / maxTotal) * 100,
    mediumPct: (row.effective.medium / maxTotal) * 100,
    lowPct: (row.effective.low / maxTotal) * 100,
  }));
});
</script>

<template>
  <section class="discovery-view">
    <header class="page-header discovery-page-header">
      <div>
        <h1>本机智能体发现与扫描</h1>
        <p>统一在此识别本机智能体资产、配置扫描策略并发起体检；扫描完成后前往「风险与修复」处置检测产物。</p>
      </div>
      <div class="page-actions">
        <button class="secondary-action" type="button" :disabled="busy" @click="emit('choose')">
          <FolderPlus :size="15" />添加项目/目录
        </button>
        <button class="secondary-action" type="button" :disabled="busy" @click="emit('open-config')">
          <Settings2 :size="15" />扫描策略<template v-if="enabledOptionCount > 0"> ({{ enabledOptionCount }})</template>
        </button>
        <button v-if="completed && !busy" class="secondary-action" type="button" @click="emit('scan')">
          <RefreshCw :size="15" />重新发现
        </button>
        <button v-if="completed && targets.length > 0" class="primary-action glow-btn" type="button" :disabled="busy" @click="emit('scan-all')">
          <Layers :size="15" />一键全机体检 ({{ targets.length }})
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
        <span class="radar-eyebrow">LOCAL AGENT ASSET DISCOVERY</span>
        <h2>{{ busy ? '正在检索这台电脑的智能体资产' : '发现本机已安装的 AI 智能体' }}</h2>
        <p>{{ busy ? '正在核验 38 类智能体适配器与目录指纹，自动剔除空壳卸载残留目录…' : '仅探测有效配置、扩展Skill与 MCP 宿主目录，发现阶段不读取任何聊天内容或密钥。' }}</p>
      </div>

      <button v-if="!busy" class="primary-action glow-btn radar-action" type="button" @click="emit('scan')">
        <ScanSearch :size="17" />开始扫描本机智能体
      </button>

      <div class="radar-privacy"><CheckCircle2 :size="14" /><span>纯本地元数据探测 · 自动发现用户宿主与项目工作区 · 静态引擎待命</span></div>
    </section>

    <template v-else>
      <div class="posture-kpi-grid">
        <div class="kpi-card">
          <span>有效智能体资产</span>
          <strong>{{ targets.length }} <small>个</small></strong>
          <p>均含可审计配置、Skill 或 MCP 文件</p>
        </div>
        <div class="kpi-card accent">
          <span>已体检覆盖</span>
          <strong>{{ postureStats.scanned }} <small>/ {{ targets.length }}</small></strong>
          <p>{{ postureStats.scanned === 0 ? '点击“开始扫描”或右上角“一键全机体检”' : `已完成 ${Math.round((postureStats.scanned / Math.max(targets.length, 1)) * 100)}% 资产巡检` }}</p>
        </div>
        <div class="kpi-card" :class="{ danger: postureStats.highFindings > 0 }">
          <span>待处置高危风险</span>
          <strong>{{ postureStats.highFindings }} <small>项</small></strong>
          <p>共检出 {{ postureStats.totalFindings }} 项待关注风险（涉及 {{ postureStats.riskyAgents }} 个对象）</p>
        </div>
      </div>

      <section v-if="riskDistributionBars.length > 1" class="chart-card">
        <div class="chart-card-head">
          <div>
            <h2><BarChart3 :size="15" />各智能体风险分布排行</h2>
            <span>点击任意条形即可进入「风险与修复」处置对应检测产物</span>
          </div>
          <div class="chart-legend">
            <span><i class="legend-dot high" />高风险</span>
            <span><i class="legend-dot medium" />中风险</span>
            <span><i class="legend-dot low" />低风险</span>
          </div>
        </div>
        <div class="stacked-bar-list">
          <button
            v-for="bar in riskDistributionBars"
            :key="bar.id"
            type="button"
            class="stacked-bar-row"
            @click="emit('view-report', bar.id)"
          >
            <span class="stacked-bar-label">{{ bar.name }}</span>
            <span class="stacked-bar-track">
              <span v-if="bar.high > 0" class="bar-seg high" :style="{ width: `${bar.highPct}%` }" />
              <span v-if="bar.medium > 0" class="bar-seg medium" :style="{ width: `${bar.mediumPct}%` }" />
              <span v-if="bar.low > 0" class="bar-seg low" :style="{ width: `${bar.lowPct}%` }" />
            </span>
            <span class="stacked-bar-value"><b>{{ bar.total }}</b><small v-if="bar.high > 0">({{ bar.high }}高)</small></span>
          </button>
        </div>
      </section>

      <section class="discovery-results-panel" aria-label="智能体发现结果">
        <div v-if="targets.length > 1 || activeGroup !== 'all'" class="discovery-toolbar">
          <div class="chip-bar" role="tablist" aria-label="资产分类筛选">
            <button type="button" class="filter-chip" :class="{ active: activeGroup === 'all' }" @click="activeGroup = 'all'">
              全部 ({{ targets.length }})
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
            <button v-if="postureStats.riskyAgents > 0" type="button" class="filter-chip danger" :class="{ active: activeGroup === 'risky' }" @click="activeGroup = 'risky'">
              存在风险 ({{ postureStats.riskyAgents }})
            </button>
          </div>
          <span class="toolbar-meta">显示 {{ filteredTargets.length }} 个对象</span>
        </div>

        <div v-if="targets.length === 0" class="discovery-state empty-result">
          <span class="discovery-state-icon"><BotOff :size="27" /></span>
          <div><b>未发现包含有效资产的已知智能体</b><span>可以手动添加一个自定义智能体数据目录进行扫描。</span></div>
          <button class="secondary-action" type="button" @click="emit('choose')">添加目录</button>
        </div>

        <div v-else-if="filteredTargets.length === 0" class="table-empty">
          <span><b>当前分类或搜索条件下无匹配智能体</b><small>请切换上方分类标签或清空顶部搜索关键词。</small></span>
        </div>

        <div v-else class="discovery-table" role="table" aria-label="已发现智能体">
          <div class="discovery-table-head" role="row">
            <span>安全状态</span>
            <span>智能体名称</span>
            <span>类别</span>
            <span>版本</span>
            <span>扫描覆盖</span>
            <span>操作</span>
          </div>
          <div
            v-for="(target, index) in filteredTargets"
            :key="target.id"
            class="discovery-table-row stagger-row"
            :style="{ '--stagger': `${Math.min(index, 12) * 24}ms` }"
            role="row"
          >
            <span>
              <template v-if="resultsByTarget[target.id]">
                <span v-if="resultsByTarget[target.id]!.filesScanned === 0" class="posture-badge neutral">无有效文件</span>
                <span v-else-if="(effectiveForTarget(target.id)?.high ?? 0) > 0" class="posture-badge high">
                  <ShieldAlert :size="12" />{{ effectiveForTarget(target.id)!.high }} 高危
                </span>
                <span v-else-if="(effectiveForTarget(target.id)?.total ?? 0) > 0" class="posture-badge medium">
                  {{ effectiveForTarget(target.id)!.total }} 风险
                </span>
                <span v-else-if="hasSubstantiveCoverageGap(resultsByTarget[target.id]!)" class="posture-badge medium">
                  部分覆盖
                </span>
                <span v-else class="posture-badge clean"><CheckCircle2 :size="12" />未见异常</span>
              </template>
              <span v-else class="asset-state"><span class="status-dot" />待体检</span>
            </span>

            <span class="asset-name">
              <span class="asset-icon"><HardDrive :size="15" /></span>
              <b>{{ target.name }}</b>
            </span>

            <span><span class="kind-tag">{{ targetKindLabel(target.kind) }}</span></span>
            <span class="mono-cell">{{ target.detectedVersion ?? '—' }}</span>
            <span class="mono-cell">
              <template v-if="resultsByTarget[target.id]">
                {{ resultsByTarget[target.id]!.filesScanned }} 文件 · {{ resultsByTarget[target.id]!.durationMs }}ms<template v-if="hasSubstantiveCoverageGap(resultsByTarget[target.id]!)"> · 部分覆盖</template>
              </template>
              <template v-else>—</template>
            </span>

            <span class="row-actions-group">
              <template v-if="resultsByTarget[target.id]">
                <button
                  :class="(effectiveForTarget(target.id)?.total ?? 0) > 0 ? 'primary-action compact-action' : 'row-action'"
                  type="button"
                  @click="emit('view-report', target.id)"
                >
                  <Wrench v-if="(effectiveForTarget(target.id)?.total ?? 0) > 0" :size="13" />
                  <FileText v-else :size="13" />
                  {{ (effectiveForTarget(target.id)?.total ?? 0) > 0 ? `去修复 (${effectiveForTarget(target.id)!.total})` : '查看产物' }}
                </button>
                <button class="row-action" type="button" :aria-label="`重新扫描 ${target.name}`" @click="emit('quick-scan', target.id)">
                  <ScanLine :size="13" />重扫
                </button>
              </template>
              <button
                v-else
                class="primary-action compact-action"
                type="button"
                :aria-label="`开始扫描 ${target.name}`"
                @click="emit('quick-scan', target.id)"
              >
                <ScanLine :size="13" />开始扫描
              </button>
            </span>
          </div>
        </div>
      </section>
    </template>

    <!-- Scan Policy Modal (consolidated from former HomeView) -->
    <div
      v-if="configOpen"
      class="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="扫描增强策略设置"
      @click.self="emit('close-config')"
    >
      <div class="modal-card wide">
        <div class="modal-head">
          <h2>扫描增强策略（可选开关）</h2>
          <button type="button" class="icon-ghost-btn" aria-label="关闭" @click="emit('close-config')"><X :size="16" /></button>
        </div>
        <p class="modal-summary">核心静态规则默认离线全开；以下增强项默认关闭，按需开启后对下一次扫描生效。</p>

        <div class="side-option-list">
          <label class="option-card">
            <Globe :size="18" />
            <div>
              <b>OSV.dev 依赖漏洞（CVE）查询</b>
              <span>联网核对 lockfile / requirements 第三方包漏洞（24h 本地缓存）</span>
            </div>
            <input
              type="checkbox"
              :checked="options.enableOsvSupplyChain"
              :disabled="busy"
              @change="emit('update-option', 'enableOsvSupplyChain', ($event.target as HTMLInputElement).checked)"
            />
          </label>
          <label class="option-card">
            <Cpu :size="18" />
            <div>
              <b>本机 Ollama 离线语义复核</b>
              <span>仅连接 127.0.0.1:11434 对高疑似提示注入做脱敏二次研判</span>
            </div>
            <input
              type="checkbox"
              :checked="options.enableOllamaReview"
              :disabled="busy"
              @change="emit('update-option', 'enableOllamaReview', ($event.target as HTMLInputElement).checked)"
            />
          </label>
          <label class="option-card">
            <Database :size="18" />
            <div>
              <b>近期会话上下文抽样审查</b>
              <span>按需扫描 sessions / conversations / history（最多 200 文件，输出脱敏）</span>
            </div>
            <input
              type="checkbox"
              :checked="options.includeSessionContext"
              :disabled="busy"
              @change="emit('update-option', 'includeSessionContext', ($event.target as HTMLInputElement).checked)"
            />
          </label>
          <label class="option-card">
            <Network :size="18" />
            <div>
              <b>MCP 宿主只读运行态核验</b>
              <span>仅调用受控宿主只读 mcp list 命令核对实际加载服务，绝不启动 MCP 进程</span>
            </div>
            <input
              type="checkbox"
              :checked="options.probeLiveMcpState"
              :disabled="busy"
              @change="emit('update-option', 'probeLiveMcpState', ($event.target as HTMLInputElement).checked)"
            />
          </label>
          <label class="option-card">
            <FolderCog :size="18" />
            <div>
              <b>已安装插件包体深度代码扫描</b>
              <span>按需抽样扫描宿主 extensions/ 目录源码（最多 300 文件），检测凭据窃取与命令执行</span>
            </div>
            <input
              type="checkbox"
              :checked="options.includeInstalledExtensions"
              :disabled="busy"
              @change="emit('update-option', 'includeInstalledExtensions', ($event.target as HTMLInputElement).checked)"
            />
          </label>
        </div>

        <div class="modal-actions">
          <button type="button" class="primary-action" @click="emit('close-config')">完成设置</button>
        </div>
      </div>
    </div>
  </section>
</template>
