import { onCleanup } from "solid-js";

// Canvas backing dimensions are integers, even at fractional display scales.
// Assigning either dimension resets the bitmap and the drawing state.
export function syncCanvasSize(canvas: HTMLCanvasElement, w: number, h: number, dpr: number) {
  const width = Math.trunc(w * dpr);
  const height = Math.trunc(h * dpr);
  if (canvas.width !== width) canvas.width = width;
  if (canvas.height !== height) canvas.height = height;
}

// Coalesce resize and data events, but don't leave a paint queued in a
// hidden window. On return, reread the current samples, dimensions and DPR.
export function canvasFrames(paint: () => void) {
  let frame: number | undefined;
  const cancel = () => {
    if (frame !== undefined) cancelAnimationFrame(frame);
    frame = undefined;
  };
  const request = () => {
    if (document.hidden || frame !== undefined) return;
    frame = requestAnimationFrame(() => {
      frame = undefined;
      if (!document.hidden) paint();
    });
  };
  const visibility = () => (document.hidden ? cancel() : request());
  window.addEventListener("resize", request);
  document.addEventListener("visibilitychange", visibility);
  onCleanup(() => {
    cancel();
    window.removeEventListener("resize", request);
    document.removeEventListener("visibilitychange", visibility);
  });
  return request;
}
