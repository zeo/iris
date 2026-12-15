import { onCleanup } from "solid-js";
import type { Sample } from "../components/BandwidthGraph";

// Canvas backing dimensions are integers, even at fractional display scales.
// Assigning either dimension resets the bitmap and the drawing state.
export function syncCanvasSize(canvas: HTMLCanvasElement, w: number, h: number, dpr: number) {
  const width = Math.trunc(w * dpr);
  const height = Math.trunc(h * dpr);
  const resizeW = canvas.width !== width;
  const resizeH = canvas.height !== height;
  if (resizeW) canvas.width = width;
  if (resizeH) canvas.height = height;
  return resizeW || resizeH;
}

function idle(samples: Sample[]) {
  for (let i = samples.length - 1; i >= 0; i--) {
    if (samples[i].sent !== 0 || samples[i].recv !== 0) return false;
  }
  return true;
}

// Every quiet window with at least two samples plots the same flat lines.
// Also reuse them while the live ring fills. A shorter series resets it.
// Remember only the geometry and theme, never a caller's sample array.
export function skipQuietFrame(canvas: HTMLCanvasElement) {
  let last: { n: number; w: number; h: number; dpr: number; theme?: string } | undefined;

  return (samples: Sample[], w: number, h: number, dpr: number, force = false) => {
    const resized = syncCanvasSize(canvas, w, h, dpr);
    const n = samples.length;
    if (n >= 2 && idle(samples)) {
      const theme = document.documentElement.dataset.theme;
      if (
        !force && !resized && last && n >= last.n && last.w === w && last.h === h &&
        last.dpr === dpr && last.theme === theme
      ) {
        last.n = n;
        return true;
      }
      last = { n, w, h, dpr, theme };
    } else {
      last = undefined;
    }
    return false;
  };
}

// A historical plot or an offline sparkline may receive no new samples
// after a manual or system theme change. Use the existing frame queue.
export function watchCanvasTheme(painted: () => string | undefined, request: () => void) {
  const root = document.documentElement;
  const observer = new MutationObserver(() => {
    if (painted() !== root.dataset.theme) request();
  });
  observer.observe(root, { attributes: true, attributeFilter: ["data-theme"] });
  onCleanup(() => observer.disconnect());
}

// Coalesce resize and data events, but don't leave a paint queued in a
// hidden window. On return, reread the current samples, dimensions and DPR.
export function canvasFrames(canvas: HTMLCanvasElement, paint: (force: boolean) => void) {
  let force = false;
  let frame: number | undefined;
  const cancel = () => {
    if (frame !== undefined) cancelAnimationFrame(frame);
    frame = undefined;
  };
  // Compare consecutive resize frames only. Any pending data, theme or
  // recovery request invalidates the comparison, even if a frame is queued.
  let previousWidth = window.innerWidth;
  let previous: { height: number; w: number; h: number; dpr: number; theme?: string } | undefined;
  const unchangedHeightDrag = () => {
    const width = window.innerWidth;
    if (previousWidth !== width) {
      previousWidth = width;
      previous = undefined;
      return false;
    }
    const { innerHeight: height, devicePixelRatio: dpr } = window;
    const w = canvas.clientWidth;
    const h = canvas.clientHeight;
    const theme = document.documentElement.dataset.theme;
    const last = previous;
    previous = { height, w, h, dpr, theme };
    return last && last.height !== height &&
      last.dpr === dpr && last.theme === theme && w > 0 && h > 0 &&
      last.w === w && last.h === h && canvas.width === Math.trunc(w * dpr) &&
      canvas.height === Math.trunc(h * dpr);
  };
  const request = (resizeOnly = false) => {
    if (!resizeOnly) previous = undefined;
    if (document.hidden || frame !== undefined) return;
    frame = requestAnimationFrame(() => {
      frame = undefined;
      if (document.hidden) return;
      const redraw = force;
      force = false;
      if (resizeOnly && unchangedHeightDrag()) return;
      paint(redraw);
    });
  };
  const resize = () => {
    force = true;
    request(true);
  };
  const invalidate = () => {
    force = true;
    request();
  };
  const visibility = () => (document.hidden ? cancel() : invalidate());
  window.addEventListener("resize", resize);
  canvas.addEventListener("contextrestored", invalidate);
  document.addEventListener("visibilitychange", visibility);
  onCleanup(() => {
    cancel();
    window.removeEventListener("resize", resize);
    canvas.removeEventListener("contextrestored", invalidate);
    document.removeEventListener("visibilitychange", visibility);
  });
  return () => request();
}
