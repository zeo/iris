// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { engine, type AppSample } from "../lib/engine";
import { invoke } from "../lib/host";
import { Protect, PROTECT_OVERSCAN, PROTECT_ROW_HEIGHT } from "./Protect";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), revealItemInDir: vi.fn() }));

it("reads scroll position on a shrinking table but not on same-size telemetry updates", async () => {
  const frames = new Map<number, FrameRequestCallback>();
  let id = 0;
  vi.stubGlobal("requestAnimationFrame", (fn: FrameRequestCallback) => {
    frames.set(++id, fn);
    return id;
  });
  vi.stubGlobal("cancelAnimationFrame", (frame: number) => frames.delete(frame));
  const paint = () => {
    const queue = [...frames.values()];
    frames.clear();
    for (const fn of queue) fn(0);
  };
  const make = (length: number, rate: number) => Array.from({ length }, (_, i): AppSample => ({
    app: "/fixture/" + String(i).padStart(2, "0"), name: null, online: true,
    rate_sent: rate, rate_recv: 0, connections: 1, total: { sent: rate, recv: 0 },
    hosts: [], processes: [],
  }));
  const [apps, setApps] = createSignal(make(60, 0));
  vi.spyOn(engine, "apps").mockImplementation(apps);
  vi.mocked(invoke).mockImplementation(async (name) => name === "list_caps" ? [] : null);
  const root = document.createElement("main");
  root.className = "content";
  document.body.append(root);
  const dispose = render(Protect, root);
  const first = () => root.querySelector(".protect-app-meta b")?.textContent;
  try {
    await Promise.resolve();
    paint();
    expect(first()).toBe("00");
    setApps(make(60, 10));
    expect(frames.size).toBe(0);
    expect(root.querySelector(".protect-table tbody")?.textContent).toContain("10 B/s");

    root.scrollTop = 30 * PROTECT_ROW_HEIGHT;
    root.dispatchEvent(new Event("scroll"));
    expect(first()).toBe(String(30 - PROTECT_OVERSCAN));
    setApps(make(60, 20));
    expect(frames.size).toBe(0);

    setApps(make(8, 30));
    expect(frames.size).toBe(1);
    root.scrollTop = 0; // the browser clamps an out-of-range scroll on layout
    paint();
    expect(first()).toBe("00");
    setApps(make(50, 40));
    expect(frames.size).toBe(1);
  } finally {
    dispose();
    root.remove();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  }
  expect(frames.size).toBe(0);
});

it("mounts other rows only when a scroll nears their edge or the window grows", () => {
  const apps = Array.from({ length: 200 }, (_, i): AppSample => ({
    app: "/fixture/" + String(i).padStart(3, "0"), name: null, online: true,
    rate_sent: 0, rate_recv: 0, connections: 1, total: { sent: 0, recv: 0 }, hosts: [], processes: [],
  }));
  vi.spyOn(engine, "apps").mockReturnValue(apps);
  vi.mocked(invoke).mockImplementation(async (name) => name === "list_caps" ? [] : null);
  const root = document.createElement("main");
  root.className = "content";
  let height = 10 * PROTECT_ROW_HEIGHT;
  Object.defineProperty(root, "clientHeight", { get: () => height });
  vi.spyOn(HTMLTableSectionElement.prototype, "getBoundingClientRect")
    .mockImplementation(() => ({ top: -root.scrollTop }) as DOMRect);
  document.body.append(root);
  const dispose = render(Protect, root);
  const rows = () => [...root.querySelectorAll(".protect-table tbody tr:not(.protect-spacer)")];
  const scrollTo = (row: number) => {
    root.scrollTop = row * PROTECT_ROW_HEIGHT;
    root.dispatchEvent(new Event("scroll"));
  };
  try {
    scrollTo(50);
    const mounted = rows();
    expect(mounted).toHaveLength(10 + 2 * PROTECT_OVERSCAN);
    scrollTo(53);
    expect(rows().every((row, i) => row === mounted[i])).toBe(true);
    scrollTo(50 + PROTECT_OVERSCAN);
    expect(rows()[0].textContent).toContain("/fixture/050");

    height = 40 * PROTECT_ROW_HEIGHT;
    window.dispatchEvent(new Event("resize"));
    expect(rows()).toHaveLength(40 + 2 * PROTECT_OVERSCAN);
  } finally {
    dispose();
    root.remove();
    vi.restoreAllMocks();
  }
});
