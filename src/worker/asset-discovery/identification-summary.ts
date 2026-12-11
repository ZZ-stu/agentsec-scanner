import type { IdentifiedAsset, IdentificationSummary } from './identification-types';
import { assetDisplayPriority, assetUsage, isBackgroundAsset, summarizeAgentInstances, usageLabels } from './instance-summary';

const kindLabels: Record<string, string> = {
  'agent-directory': '配置目录线索', configuration: '配置', instruction: '指令', skill: 'Skill',
  mcp: 'MCP', memory: 'Memory', 'dependency-manifest': '依赖/项目清单', 'application-entry': '程序入口线索', archive: '安装包/归档线索',
};
const issueLabels: Record<string, string> = {
  'too-large': '超出单文件读取预算', 'read-budget': '超出总读取预算', unreadable: '无法读取', 'invalid-format': '格式未确认',
  link: '链接未读取', 'outside-root': '超出范围', 'asset-limit': '达到资产数量上限',
};
type GroupId = 'candidate' | 'project' | 'background' | 'example' | 'dependency' | 'archive' | 'unassigned';
const groups: { id: GroupId; title: string; note: string }[] = [
  { id: 'candidate', title: '应用／配置候选', note: '存在配置或程序入口线索，尚未确认已安装。候选数仍是资产条目数。' },
  { id: 'project', title: '项目与关联资产', note: '指令、技能、记忆或源码声明；用户位置不证明由用户创建或已启用。' },
  { id: 'background', title: '临时／缓存／插件市场资产', note: '保留所有识别记录，但不默认认定这些内容已启用，也不计入主配置候选。' },
  { id: 'example', title: '测试／样例', note: '依据路径标注为测试或样例，单独列出，归类仍需复核。' },
  { id: 'dependency', title: '依赖包资产', note: '依赖包携带的配置或指令，不计作用户已安装的 Agent。' },
  { id: 'archive', title: '安装包／归档', note: '文件名线索，未安装、执行或解包验证。' },
  { id: 'unassigned', title: '其他待确认线索', note: '类型或归属尚不明确，保留原始识别依据。' },
];
export function assetDisplayGroup(asset: IdentifiedAsset): GroupId {
  if (asset.origin === 'example') return 'example';
  if (asset.origin === 'dependency-package') return 'dependency';
  if (asset.kind === 'archive' || asset.origin === 'archive') return 'archive';
  if (isBackgroundAsset(asset)) return 'background';
  if (asset.origin === 'source-project') return 'project';
  if (['agent-directory', 'configuration', 'mcp', 'application-entry'].includes(asset.kind)) return 'candidate';
  if (['instruction', 'skill', 'memory', 'dependency-manifest'].includes(asset.kind)) return 'project';
  return 'unassigned';
}
const assetLines = (asset: IdentifiedAsset): string[] => [
  (asset.identity === 'suspected' ? '[疑似]' : '[特征匹配]') + ' ' + asset.agentName + ' | ' + kindLabels[asset.kind]
    + ' | 可信度：' + ({ high: '高', medium: '中', low: '低' }[asset.confidence]) + ' | ' + usageLabels[assetUsage(asset)],
  '  位置：' + asset.relativePath,
  '  依据：' + asset.evidence.join('；'),
];

/** Presentation grouping does not upgrade confidence, install status or enabled state. */
export function formatIdentificationSummary(summary: IdentificationSummary): string[] {
  const lines = [
    '\n基础资产识别：' + summary.assets.length + ' 项资产，规则 ' + summary.ruleVersion,
    '注意：资产数量不等于已安装 Agent 数量；本阶段未确认安装状态。',
    '支持：OpenClaw、Claude Code、Claude Desktop、Cursor、Codex、Gemini CLI。',
    '识别材料读取：' + summary.filesRead + ' 个文件 / ' + summary.bytesRead + ' 字节；识别范围：'
      + (summary.status === 'completed' ? '已处理本次范围' : '部分未完成'),
  ];
  if (!summary.assets.length) lines.push('在本次已处理范围内未发现受支持资产；不代表电脑上不存在 Agent。');
  const instances = summarizeAgentInstances(summary.assets);
  const assetsById = new Map(summary.assets.map((asset) => [asset.id, asset]));
  lines.push('\n【配置实例汇总】' + instances.length + ' 个候选实例（按配置根目录归集，不等于安装数量）');
  for (const instance of instances.slice(0, 10)) {
    lines.push(instance.agentName + ' | 根位置：' + instance.relativeRoot + ' | 关联资产：' + instance.assetCount
      + ' 项 | 主配置候选：' + instance.candidateAssetCount + ' 项');
    lines.push('  安装状态：未确认；启用状态：未确认。不同配置根目录分别保留。');
    lines.push('  类型：' + Object.entries(instance.kindCounts).map(([kind, count]) => (kindLabels[kind] ?? kind) + ' ' + count).join('；'));
    lines.push('  位置用途：' + Object.entries(instance.usageCounts).map(([usage, count]) => (usageLabels[usage as keyof typeof usageLabels] ?? usage) + ' ' + count).join('；'));
    const primary = instance.assetIds.map((id) => assetsById.get(id)!).filter((asset) => assetUsage(asset) === 'primary');
    for (const asset of primary.sort((a, b) => assetDisplayPriority(a) - assetDisplayPriority(b) || a.relativePath.localeCompare(b.relativePath)).slice(0, 3)) {
      lines.push('  优先关注：' + asset.relativePath + '（' + kindLabels[asset.kind] + '，' + (asset.identity === 'suspected' ? '疑似' : '特征匹配') + '）');
    }
  }
  if (instances.length > 10) lines.push('其余 ' + (instances.length - 10) + ' 个配置实例见导出报告。');

  const grouped = groups.map((group) => ({
    ...group, assets: summary.assets.filter((asset) => assetDisplayGroup(asset) === group.id)
      .sort((a, b) => assetDisplayPriority(a) - assetDisplayPriority(b) || a.relativePath.localeCompare(b.relativePath)),
  }));
  lines.push('\n分类汇总：' + grouped.filter((group) => group.assets.length || group.id === 'candidate')
    .map((group) => group.title + ' ' + group.assets.length + ' 项').join('；'));
  if (!grouped[0]!.assets.length) lines.push('本次未发现应用／配置候选；项目、样例和依赖包资产仍单独保留。');
  for (const group of grouped) {
    if (!group.assets.length) continue;
    lines.push('\n【' + group.title + '】' + group.assets.length + ' 项');
    lines.push(group.note);
    const limit = group.id === 'background' ? 5 : 10;
    for (const asset of group.assets.slice(0, limit)) lines.push(...assetLines(asset));
    if (group.assets.length > limit) lines.push('本组另有 ' + (group.assets.length - limit) + ' 项未展开；选择导出可查看完整清单。');
  }
  if (summary.status === 'partial') {
    lines.push('\n【未完成范围】');
    if (summary.issues === 0) lines.push('本次遍历存在跳过、取消或提前停止；具体范围见上方遍历统计。');
    else lines.push('存在以下识别限制；如遍历也存在跳过或提前停止，请同时参考上方遍历统计。');
  }
  for (const [reason, count] of Object.entries(summary.issueCounts)) lines.push('识别限制—' + (issueLabels[reason] ?? reason) + '：' + count);
  for (const issue of summary.issueExamples.slice(0, 5)) lines.push('  位置：' + issue.relativePath + ' — ' + (issueLabels[issue.reason] ?? issue.reason));
  if (summary.issues > 5) lines.push('其余识别限制未在终端展开，选择导出可查看完整记录。');
  return lines;
}
