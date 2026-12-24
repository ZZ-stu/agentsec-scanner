import { onBeforeUnmount, ref, watch, type Ref } from 'vue';

const prefersReducedMotion = (): boolean => {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return true;
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
};

/**
 * Smoothly interpolates numeric KPI / score values with easeOutExpo.
 * Respects `prefers-reduced-motion: reduce` and cancels in-flight frames on unmount.
 */
export function useAnimatedNumber(
  source: () => number | null | undefined,
  options: { duration?: number; startFromZero?: boolean } = {},
): Ref<number | null> {
  const duration = options.duration ?? 420;
  const initial = source();
  const display = ref<number | null>(
    initial == null
      ? null
      : (options.startFromZero && !prefersReducedMotion() ? 0 : Math.round(initial)),
  );

  let rafId = 0;

  const cancelFrame = (): void => {
    if (rafId && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
  };

  const animateTo = (target: number | null | undefined, fromValue?: number): void => {
    cancelFrame();
    if (target == null || !Number.isFinite(target)) {
      display.value = null;
      return;
    }
    const end = Math.round(target);
    if (prefersReducedMotion() || typeof requestAnimationFrame !== 'function' || typeof performance === 'undefined') {
      display.value = end;
      return;
    }
    const start = fromValue ?? display.value ?? 0;
    if (start === end) {
      display.value = end;
      return;
    }
    const startTime = performance.now();
    const delta = end - start;
    const step = (now: number): void => {
      const elapsed = now - startTime;
      const progress = Math.min(1, elapsed / duration);
      const eased = progress >= 1 ? 1 : 1 - Math.pow(2, -10 * progress);
      display.value = Math.round(start + delta * eased);
      if (progress < 1) {
        rafId = requestAnimationFrame(step);
      } else {
        rafId = 0;
      }
    };
    rafId = requestAnimationFrame(step);
  };

  if (initial != null && options.startFromZero && !prefersReducedMotion()) {
    animateTo(initial, 0);
  }

  watch(
    source,
    (next, prev) => {
      if (next === prev) return;
      animateTo(next, prev == null ? 0 : (display.value ?? 0));
    },
  );

  onBeforeUnmount(cancelFrame);
  return display;
}
