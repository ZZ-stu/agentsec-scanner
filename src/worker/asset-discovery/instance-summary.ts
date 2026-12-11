import path from 'node:path';
import { createHash } from 'node:crypto';
import type { IdentifiedAsset, SupportedAgentId } from './identification-types';

export type AssetUsage = 'primary' | 'user-assets' | 'temporary' | 'cache' | 'marketplace' | 'other';
export const usageLabels: Record<AssetUsage, string> = {
  primary: '主配置／根目录', 'user-assets': '用户位置资产', temporary: '临时目录',
  cache: '缓存内容', marketplace: '插件市场内容', other: '其他关联资产',
};
const normalized = (value: string): string => value.replaceAll('\\', '/').toLowerCase();
const pathKey = (value: string): string => process.platform === 'win32' ? normalized(value) : value.replaceAll('\\', '/');
export function assetUsage(asset: IdentifiedAsset): AssetUsage {
  const relative = asset.instanceRoot ? path.relative(asset.instanceRoot, asset.path) : asset.relativePath;
  const parts = normalized(relative).split('/').filter(Boolean);
  if (parts.some((part) => ['.tmp', 'tmp', 'temp', '.temp', '.sandbox-bin'].includes(part))) return 'temporary';
  if (parts.some((part) => ['.cache', 'cache', 'caches'].includes(part))) return 'cache';
  if (parts.some((part) => ['marketplace', 'marketplaces', 'bundled-marketplaces'].includes(part))) return 'marketplace';
  if (parts.length <= 1 && ['agent-directory', 'configuration', 'mcp', 'instruction'].includes(asset.kind)) return 'primary';
  if (parts.some((part) => ['skills', 'memory', 'memories', 'rules', 'plugins'].includes(part))) return 'user-assets';
  return 'other';
}
export function isBackgroundAsset(asset: IdentifiedAsset): boolean {
  return ['temporary', 'cache', 'marketplace'].includes(assetUsage(asset));
}
export interface AgentInstanceSummary {
  id: string;
  agentId: SupportedAgentId;
  agentName: string;
  rootPath: string;
  relativeRoot: string;
  installationStatus: 'unconfirmed';
  enabledStatus: 'unconfirmed';
  assetCount: number;
  candidateAssetCount: number;
  kindCounts: Partial<Record<IdentifiedAsset['kind'], number>>;
  usageCounts: Partial<Record<AssetUsage, number>>;
  assetIds: string[];
}
/** Group only explicit, matching configuration roots. Never merge distant locations by Agent name alone. */
export function summarizeAgentInstances(assets: IdentifiedAsset[]): AgentInstanceSummary[] {
  const eligible = (asset: IdentifiedAsset): boolean => !!asset.agentId && !!asset.instanceRoot
    && !['example', 'dependency-package', 'source-project', 'archive'].includes(asset.origin)
    && asset.kind !== 'archive';
  const groups = new Map<string, IdentifiedAsset[]>();
  for (const asset of assets) {
    if (!eligible(asset)) continue;
    const identity = asset.agentId + '|' + pathKey(asset.instanceRoot!);
    const list = groups.get(identity) ?? [];
    list.push(asset); groups.set(identity, list);
  }
  const instances: AgentInstanceSummary[] = [];
  for (const [identity, list] of groups) {
    // Cached configs alone must not manufacture a user configuration instance.
    if (!list.some((asset) => !isBackgroundAsset(asset) && ['agent-directory', 'configuration', 'mcp'].includes(asset.kind))) continue;
    const first = list[0]!;
    const relativeToRoot = path.relative(first.instanceRoot!, first.path);
    const suffix = relativeToRoot.replaceAll('\\', '/');
    const relativeRoot = suffix ? first.relativePath.slice(0, -(suffix.length + 1)) || '.' : first.relativePath;
    const unique = [...new Map(list.map((asset) => [asset.id, asset])).values()];
    const summary: AgentInstanceSummary = {
      id: 'instance_' + createHash('sha256').update(identity).digest('hex').slice(0, 20),
      agentId: first.agentId!, agentName: first.agentName, rootPath: first.instanceRoot!, relativeRoot,
      installationStatus: 'unconfirmed', enabledStatus: 'unconfirmed', assetCount: unique.length, candidateAssetCount: 0,
      kindCounts: {}, usageCounts: {}, assetIds: [],
    };
    for (const asset of unique) {
      summary.assetIds.push(asset.id);
      summary.kindCounts[asset.kind] = (summary.kindCounts[asset.kind] ?? 0) + 1;
      const usage = assetUsage(asset);
      summary.usageCounts[usage] = (summary.usageCounts[usage] ?? 0) + 1;
      if (!isBackgroundAsset(asset) && ['agent-directory', 'configuration', 'mcp', 'application-entry'].includes(asset.kind)) summary.candidateAssetCount++;
    }
    instances.push(summary);
  }
  return instances.sort((a, b) => a.relativeRoot.localeCompare(b.relativeRoot) || a.agentId.localeCompare(b.agentId));
}
export function assetDisplayPriority(asset: IdentifiedAsset): number {
  const usage = assetUsage(asset);
  if (usage === 'primary' && asset.kind === 'configuration') return 0;
  if (usage === 'primary' && asset.kind === 'mcp') return 1;
  if (usage === 'primary') return 2;
  if (usage === 'user-assets') return 3;
  if (usage === 'other') return 4;
  return 5;
}
