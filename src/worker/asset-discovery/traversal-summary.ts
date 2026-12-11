import type { TraversalResult } from './traversal';

/** Execution outcome is distinct from coverage completeness (status: partial). */
export function traversalStatusLabel(result: Pick<TraversalResult, 'status' | 'stopReason' | 'issues' | 'directoriesOpened'>): string {
  if (result.status === 'cancelled' || result.stopReason === 'cancelled') return '已取消（提前停止，未完成）';
  if (result.stopReason) {
    const reasons = { 'entry-limit': '达到条目上限', 'depth-limit': '达到深度上限', 'time-limit': '达到时间上限' };
    return '提前停止（' + reasons[result.stopReason] + '，未完成）';
  }
  if (result.directoriesOpened === 0) return '未能开始（根目录无法读取）';
  if (result.issues > 0) return '遍历已结束，存在 ' + result.issues + ' 项跳过（覆盖不完整）';
  return '已完成';
}
