import type { TargetSummary } from '../../shared/contracts';

export type AgentGroupKey = 'coding' | 'desktop' | 'ecosystem' | 'project' | 'other';

export interface AgentGroupDef {
  key: AgentGroupKey;
  label: string;
  description: string;
}

export const AGENT_GROUP_DEFS: readonly AgentGroupDef[] = [
  { key: 'coding', label: '编程与 IDE', description: 'AI 编程助手、命令行编码智能体与 IDE 宿主' },
  { key: 'desktop', label: '桌面与通用智能体', description: '自主智能体、桌面 AI 客户端与本地模型宿主' },
  { key: 'ecosystem', label: 'Skill 与 MCP', description: '共享 Skill 仓库、生态管理器与独立 MCP 服务' },
  { key: 'project', label: '项目工作区', description: '包含智能体规则或 MCP 配置的代码仓库目录' },
  { key: 'other', label: '其他目录', description: '启发式识别或手动添加的自定义智能体目录' },
];

const ADAPTER_GROUP_MAP: Readonly<Record<string, AgentGroupKey>> = {
  // 编程与 IDE
  'claude-code': 'coding',
  codex: 'coding',
  antigravity: 'coding',
  'gemini-cli': 'coding',
  cursor: 'coding',
  windsurf: 'coding',
  trae: 'coding',
  qoder: 'coding',
  codebuddy: 'coding',
  'github-copilot': 'coding',
  kiro: 'coding',
  'vscode-agent-host': 'coding',
  'zed-agent': 'coding',
  cline: 'coding',
  'roo-code': 'coding',
  'kilo-code': 'coding',
  continue: 'coding',
  opencode: 'coding',
  'qwen-code': 'coding',
  aider: 'coding',
  augment: 'coding',
  lingma: 'coding',
  marscode: 'coding',
  comate: 'coding',
  codemoss: 'coding',
  cagent: 'coding',

  // 桌面与通用智能体
  openclaw: 'desktop',
  hermes: 'desktop',
  'claude-desktop': 'desktop',
  workbuddy: 'desktop',
  goose: 'desktop',
  'cherry-studio': 'desktop',
  anythingllm: 'desktop',
  'lm-studio': 'desktop',
  ollama: 'desktop',
  'agent-browser': 'desktop',
  'apifox-agent': 'desktop',
  sheetagent: 'desktop',
  'pi-agent': 'desktop',

  // Skill 与 MCP（严格限定共享 Skill 仓库 / 生态管理 / 独立 MCP 服务）
  'agent-skills-hub': 'ecosystem',
  'skills-manager': 'ecosystem',
  'cc-switch': 'ecosystem',
  'cloudbase-mcp': 'ecosystem',

  // 项目工作区
  'project-workspace': 'project',

  // 其他目录
  generic: 'other',
};

const ADAPTER_KIND_LABELS: Readonly<Record<string, string>> = {
  openclaw: '自主智能体',
  hermes: '自主智能体',
  'claude-desktop': '桌面智能体',
  workbuddy: '桌面智能体',
  goose: '桌面与命令行智能体',
  'cherry-studio': '桌面智能体客户端',
  anythingllm: '桌面智能体',
  'lm-studio': '本地模型宿主',
  ollama: '本地模型运行时',
  'agent-browser': '浏览器自动化智能体',
  'apifox-agent': 'API 调试智能体',
  sheetagent: '表格智能体',
  'pi-agent': '本地智能体',
  'vscode-agent-host': 'IDE 智能体宿主',
  'zed-agent': 'IDE 智能体宿主',
  'agent-skills-hub': '共享 Skill 仓库',
  'skills-manager': 'Skill 生态管理',
  'cc-switch': '配置与 MCP 管理',
  'cloudbase-mcp': 'MCP 工具服务',
  'project-workspace': '项目工作区',
  generic: '自定义智能体',
};

const RAW_KIND_LABELS: Readonly<Record<string, string>> = {
  'OpenClaw Agent': '自主智能体',
  'Claude Desktop Agent': '桌面智能体',
  'Claude Code Agent': '编程智能体',
  'Cursor Agent': '编程智能体',
  'Project Workspace': '项目工作区',
  'Generic Agent': '自定义智能体',
  'Local Agent': '自定义智能体',
  '桌面与编程智能体': '桌面智能体',
  '桌面智能体与 MCP 客户端': '桌面智能体客户端',
  '本地模型与工具宿主': '本地模型宿主',
  '本地模型与 Skill 运行时': '本地模型运行时',
  'Skill 与生态管理器': 'Skill 生态管理',
  '智能体配置与 MCP 管理': '配置与 MCP 管理',
};

export const hasExplicitGroupMapping = (adapterId: string): boolean =>
  Object.prototype.hasOwnProperty.call(ADAPTER_GROUP_MAP, adapterId);

export function targetKindLabel(
  targetOrKind: Pick<TargetSummary, 'adapterId' | 'kind'> | string,
): string {
  if (typeof targetOrKind === 'string') {
    return RAW_KIND_LABELS[targetOrKind] ?? targetOrKind;
  }
  const adapterId = targetOrKind.adapterId?.trim();
  if (adapterId && ADAPTER_KIND_LABELS[adapterId]) {
    return ADAPTER_KIND_LABELS[adapterId]!;
  }
  return RAW_KIND_LABELS[targetOrKind.kind] ?? targetOrKind.kind;
}

export function classifyTargetGroup(
  target: Pick<TargetSummary, 'adapterId' | 'kind'>,
): AgentGroupKey {
  const adapterId = target.adapterId?.trim();
  if (adapterId && ADAPTER_GROUP_MAP[adapterId]) {
    return ADAPTER_GROUP_MAP[adapterId]!;
  }

  const label = targetKindLabel(target);
  if (target.kind === 'Project Workspace' || label.includes('项目工作区')) return 'project';
  if (label.includes('编程') || label.includes('IDE') || label.includes('命令行')) return 'coding';
  if (
    label.includes('桌面')
    || label.includes('自主')
    || label.includes('模型')
    || label.includes('浏览器')
    || label.includes('调试')
    || label.includes('表格')
    || label.includes('本地智能体')
  ) {
    return 'desktop';
  }
  if (label.includes('Skill') || label.includes('MCP')) return 'ecosystem';
  return 'other';
}
