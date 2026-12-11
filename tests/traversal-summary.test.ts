import { describe, expect, it } from 'vitest';
import { traversalStatusLabel } from '../src/worker/asset-discovery/traversal-summary';

describe('traversal outcome display', () => {
  it('reports a finished walk with skipped scope without implying early termination', () => {
    expect(traversalStatusLabel({ status: 'partial', issues: 7, directoriesOpened: 65496 }))
      .toBe('遍历已结束，存在 7 项跳过（覆盖不完整）');
  });
  it.each(['entry-limit', 'depth-limit', 'time-limit'] as const)('reports early termination for %s', (stopReason) => {
    expect(traversalStatusLabel({ status: 'partial', stopReason, issues: 1, directoriesOpened: 1 })).toContain('提前停止');
  });
  it('does not call an inaccessible root a finished traversal', () => {
    expect(traversalStatusLabel({ status: 'partial', issues: 1, directoriesOpened: 0 })).toContain('未能开始');
  });
  it('preserves cancellation and clean completion outcomes', () => {
    expect(traversalStatusLabel({ status: 'cancelled', stopReason: 'cancelled', issues: 1, directoriesOpened: 1 })).toContain('已取消');
    expect(traversalStatusLabel({ status: 'completed', issues: 0, directoriesOpened: 1 })).toBe('已完成');
  });
});
