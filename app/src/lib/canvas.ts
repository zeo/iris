// Canvas backing dimensions are integers, even at fractional display scales.
// Assigning either dimension resets the bitmap and the drawing state.
export function syncCanvasSize(canvas: HTMLCanvasElement, w: number, h: number, dpr: number) {
  const width = Math.trunc(w * dpr);
  const height = Math.trunc(h * dpr);
  if (canvas.width !== width) canvas.width = width;
  if (canvas.height !== height) canvas.height = height;
}
