import { onCleanup } from "solid-js";

// A display clock never runs in the background. Keep a short hide's deadline
// and coalesce overdue intervals into one update on return. The elapsed
// interval count lets a retry backoff keep advancing without polling.
export function visibleClock(
  period: number,
  tick: (at: number) => void,
  options: { since?: number; ready?: (elapsed: number) => boolean } = {},
) {
  let last = options.since ?? Date.now();
  let timer: number | undefined;
  const schedule = () => {
    window.clearTimeout(timer);
    timer = undefined;
    if (document.hidden) return;
    const at = Date.now();
    const elapsed = at < last ? 1 : Math.floor((at - last) / period);
    const due = elapsed > 0 && (options.ready?.(elapsed) ?? true);
    // If still backing off, keep the fractional interval: returning 1 ms
    // before a retry must not push it out by another full period.
    last = due || at < last ? at : last + elapsed * period;
    timer = window.setTimeout(schedule, last + period - at);
    if (due) tick(at);
  };
  document.addEventListener("visibilitychange", schedule);
  schedule();
  onCleanup(() => {
    window.clearTimeout(timer);
    document.removeEventListener("visibilitychange", schedule);
  });
}
