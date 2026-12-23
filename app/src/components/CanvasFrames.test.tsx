// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, expect, it, vi } from "vitest";
import { BandwidthGraph, type Sample } from "./BandwidthGraph";
import { Sparkline } from "./Sparkline";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function fixture(size: number) {
  let hidden = false;
  let next = 0;
  let resize: () => void = () => {};
  const frames = new Map<number, FrameRequestCallback>();
  const draw = vi.fn();
  const lineTo = vi.fn();
  const moveTo = vi.fn();
  const disconnect = vi.fn();
  const gradient = { addColorStop() {} };
  const context = new Proxy({ clearRect: draw, lineTo, moveTo, createLinearGradient: () => gradient }, {
    get: (target, key) => Reflect.get(target, key) ?? (() => {}),
  });
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(context as unknown as CanvasRenderingContext2D);
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockImplementation(() => size);
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockImplementation(() => size);
  vi.spyOn(document, "hidden", "get").mockImplementation(() => hidden);
  vi.stubGlobal("requestAnimationFrame", (fn: FrameRequestCallback) => {
    frames.set(next, fn);
    return next++;
  });
  vi.stubGlobal("cancelAnimationFrame", (id: number) => frames.delete(id));
  vi.stubGlobal("ResizeObserver", class {
    constructor(fn: () => void) { resize = fn; }
    observe() {}
    disconnect = disconnect;
  });
  const flush = () => {
    const queue = [...frames.values()];
    frames.clear();
    queue.forEach((f) => f(0));
  };
  const show = (visible: boolean) => {
    hidden = !visible;
    document.dispatchEvent(new Event("visibilitychange"));
  };
  return { frames, draw, lineTo, moveTo, flush, show, disconnect, layout: (n: number) => { size = n; resize(); } };
}

it("cancels a pending graph frame and paints the latest state on return", () => {
  const ui = fixture(100);
  const [data, setData] = createSignal<Sample[]>([]);
  const host = document.createElement("div");
  const dispose = render(() => <><BandwidthGraph data={data} /><Sparkline data={data} /></>, host);
  try {
    expect(ui.frames.size).toBe(1);
    expect(ui.draw).toHaveBeenCalledTimes(1); // titlebar paints synchronously
    ui.show(false);
    setData([{ sent: 1, recv: 2 }, { sent: 3, recv: 4 }]);
    window.dispatchEvent(new Event("resize"));
    expect(ui.frames.size).toBe(0);
    expect(ui.draw).toHaveBeenCalledTimes(1);
    ui.layout(200);
    ui.show(true);
    window.dispatchEvent(new Event("resize"));
    expect(ui.frames.size).toBe(2);
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(3);
    expect(ui.draw).toHaveBeenLastCalledWith(0, 0, 200, 200);
    setData([]);
    expect(ui.draw).toHaveBeenCalledTimes(5); // both charts paint with the data
    expect(ui.frames.size).toBe(0);
  } finally {
    dispose();
  }
  expect(ui.frames.size).toBe(0);
  ui.show(true);
  expect(ui.frames.size).toBe(0);
});

it("waits for a collapsed sparkline to be sized without polling frames", () => {
  const ui = fixture(0);
  const dispose = render(() => <Sparkline />, document.createElement("div"));
  try {
    ui.layout(0);
    expect(ui.frames.size).toBe(0);
    ui.layout(80);
    expect(ui.frames.size).toBe(1);
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(1);
    expect(ui.disconnect).toHaveBeenCalledTimes(1);
  } finally {
    dispose();
  }
});

it("releases a pending size observer and never wakes an unmounted panel", () => {
  const ui = fixture(0);
  ui.show(false);
  const dispose = render(() => <Sparkline />, document.createElement("div"));
  expect(ui.frames.size).toBe(0);
  ui.show(true);
  ui.flush();
  expect(ui.frames.size).toBe(0);
  dispose();
  expect(ui.disconnect).toHaveBeenCalledTimes(1);
  ui.layout(80); // a late observer callback
  expect(ui.frames.size).toBe(0);
});

it("retains a resize retry without ResizeObserver and suspends it while hidden", () => {
  const ui = fixture(0);
  vi.stubGlobal("ResizeObserver", undefined);
  const dispose = render(() => <Sparkline />, document.createElement("div"));
  try {
    expect(ui.frames.size).toBe(1);
    ui.show(false);
    expect(ui.frames.size).toBe(0);
    ui.layout(80);
    ui.show(true);
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(1);
    expect(ui.frames.size).toBe(0);
  } finally {
    dispose();
  }
});

it("reuses only identical quiet plots, never a spike or the no-signal marker", () => {
  const ui = fixture(100);
  const silence = (n = 300): Sample[] => Array.from({ length: n }, () => ({ sent: 0, recv: 0 }));
  const [data, setData] = createSignal(silence());
  const host = document.createElement("div");
  const dispose = render(() => <><BandwidthGraph data={data} /><Sparkline data={data} /></>, host);
  const tick = (samples: Sample[], paints: number) => {
    ui.draw.mockClear();
    setData(samples);
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(paints);
  };
  try {
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(2);
    tick(silence(), 0);
    for (const index of [0, 153, 299]) {
      const samples = silence();
      samples[index] = index ? { sent: 1, recv: 0 } : { sent: 0, recv: 1 };
      tick(samples, 2);
      tick(silence(), 2);
      tick(silence(), 0);
    }
    tick(silence(299), 2);
    tick(silence(1), 2);
    tick(silence(1), 2);
    tick(silence(), 2);
  } finally {
    dispose();
  }
});

it("paints a growing silent window once per chart and redraws when a packet arrives", () => {
  const ui = fixture(100);
  const silence = { sent: 0, recv: 0 };
  const [data, setData] = createSignal<Sample[]>([silence]);
  const host = document.createElement("div");
  const dispose = render(() => <><BandwidthGraph data={data} /><Sparkline data={data} /></>, host);
  try {
    ui.flush(); // the single-sample no-signal marker
    ui.draw.mockClear();
    for (let n = 2; n <= 300; n++) {
      setData(Array<Sample>(n).fill(silence));
      ui.flush();
    }
    expect(ui.draw).toHaveBeenCalledTimes(2);
    setData([...data().slice(1), { sent: 1, recv: 0 }]);
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(4);
  } finally {
    dispose();
  }
});

it("repaints quiet canvases on theme, scale, bitmap reset, visibility and context recovery", () => {
  const ui = fixture(100);
  const quiet = [{ sent: 0, recv: 0 }, { sent: 0, recv: 0 }];
  const [data, setData] = createSignal(quiet);
  const host = document.createElement("div");
  const theme = document.documentElement.dataset;
  const oldTheme = theme.theme;
  vi.stubGlobal("devicePixelRatio", 1);
  const dispose = render(() => <><BandwidthGraph data={data} /><Sparkline data={data} /></>, host);
  const canvases = host.querySelectorAll("canvas");
  const repaint = (action: () => void) => {
    ui.draw.mockClear();
    action();
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(2);
  };
  const tick = () => setData([...quiet]);
  const restore = () => canvases.forEach((canvas) => canvas.dispatchEvent(new Event("contextrestored")));
  try {
    ui.flush();
    theme.theme = oldTheme === "light" ? "dark" : "light";
    repaint(tick);
    vi.stubGlobal("devicePixelRatio", 1.001); // same integer backing dimensions
    repaint(tick);
    for (const canvas of canvases) canvas.width = 20;
    repaint(tick);
    repaint(() => window.dispatchEvent(new Event("resize")));
    repaint(restore);
    ui.show(false);
    restore();
    tick();
    expect(ui.frames.size).toBe(0);
    repaint(() => ui.show(true));
  } finally {
    dispose();
    if (oldTheme === undefined) delete theme.theme;
    else theme.theme = oldTheme;
  }
  restore();
  expect(ui.frames.size).toBe(0);
});

it("recolors static samples on a resolved theme change without waking hidden canvases", async () => {
  const ui = fixture(100);
  const theme = document.documentElement.dataset;
  const previous = theme.theme;
  theme.theme = "dark";
  const samples = [{ sent: 1, recv: 0 }, { sent: 0, recv: 2 }];
  const host = document.createElement("div");
  const dispose = render(() => <><BandwidthGraph data={() => samples} /><Sparkline data={() => samples} /></>, host);
  try {
    ui.flush();
    ui.draw.mockClear();
    theme.theme = "light";
    await Promise.resolve();
    expect(ui.frames.size).toBe(2);
    window.dispatchEvent(new Event("resize"));
    expect(ui.frames.size).toBe(2);
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(2);

    theme.theme = "dark";
    theme.theme = "light";
    await Promise.resolve();
    expect(ui.frames.size).toBe(0);
    ui.show(false);
    theme.theme = "dark";
    await Promise.resolve();
    expect(ui.frames.size).toBe(0);
    ui.show(true);
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(4);
  } finally {
    dispose();
    if (previous === undefined) delete theme.theme;
    else theme.theme = previous;
  }
  await Promise.resolve();
  expect(ui.frames.size).toBe(0);
});

it("reads one style declaration for a graph paint, including the idle marker", () => {
  const ui = fixture(100);
  const style = vi.spyOn(window, "getComputedStyle");
  const [data, setData] = createSignal<Sample[]>([]);
  const dispose = render(() => <BandwidthGraph data={data} />, document.createElement("div"));
  try {
    ui.flush();
    expect(style).toHaveBeenCalledTimes(1);
    setData([{ sent: 1, recv: 2 }, { sent: 3, recv: 4 }]);
    ui.flush();
    expect(style).toHaveBeenCalledTimes(2);
  } finally {
    dispose();
  }
});

it("reuses unchanged bitmaps during a vertical drag but honors concurrent invalidations", () => {
  const ui = fixture(100);
  vi.stubGlobal("innerWidth", 1024);
  vi.stubGlobal("innerHeight", 720);
  vi.stubGlobal("devicePixelRatio", 1);
  const [data, setData] = createSignal([{ sent: 1, recv: 3 }, { sent: 2, recv: 5 }]);
  const host = document.createElement("div");
  const dispose = render(() => <><BandwidthGraph data={data} /><Sparkline data={data} /></>, host);
  const canvases = host.querySelectorAll("canvas");
  const resize = () => {
    vi.stubGlobal("innerHeight", window.innerHeight + 1);
    window.dispatchEvent(new Event("resize"));
  };
  const drag = (paints: number, invalidate?: () => void) => {
    ui.draw.mockClear();
    resize();
    invalidate?.();
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(paints);
  };
  try {
    ui.flush();
    drag(2);
    drag(0);
    drag(0);
    drag(2, () => { for (const canvas of canvases) canvas.dispatchEvent(new Event("contextrestored")); });
    drag(0);
    drag(2, () => { for (const canvas of canvases) canvas.width = 20; });
    drag(2, () => vi.stubGlobal("devicePixelRatio", 1.001));
    drag(2, () => vi.stubGlobal("innerWidth", 1025));
    drag(2, () => ui.layout(85));
    drag(0);
    drag(2, () => setData([{ sent: 4, recv: 0 }, { sent: 7, recv: 5 }]));
    ui.draw.mockClear();
    setData([{ sent: 5, recv: 8 }, { sent: 8, recv: 7 }]);
    resize();
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(2);
    ui.show(false);
    drag(0);
    ui.show(true);
    drag(2);
    drag(2);
    drag(0);
  } finally {
    dispose();
  }
});

it("aligns live points and their fill to elapsed time, including a partial quiet window", () => {
  const ui = fixture(100);
  const pts = [{ sent: 0, recv: 0 }, { sent: 0, recv: 0 }, { sent: 0, recv: 0 }];
  const [data, setData] = createSignal(pts);
  let positions = [0.25, 0.9, 1];
  const dispose = render(() => <BandwidthGraph data={data} fractionAt={(i) => positions[i]} />, document.createElement("div"));
  try {
    ui.flush();
    expect(ui.moveTo).toHaveBeenCalledWith(25, 100);
    expect(ui.lineTo).toHaveBeenCalledWith(90, 99);
    positions = [0.1, 0.75, 1];
    ui.moveTo.mockClear();
    setData([...pts]);
    ui.flush();
    expect(ui.moveTo).toHaveBeenCalledWith(10, 100);
    expect(ui.lineTo).toHaveBeenCalledWith(75, 99);
  } finally {
    dispose();
  }
});
