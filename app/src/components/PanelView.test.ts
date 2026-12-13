// @vitest-environment jsdom
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { fetchPanel, type Panel } from "../lib/plugins";
import { PanelView } from "./PanelView";

vi.mock("../lib/plugins", () => ({ fetchPanel: vi.fn() }));
vi.mock("../lib/engine", () => ({ engine: { online: () => true } }));
vi.mock("./Sparkline", () => ({ Sparkline: () => document.createElement("canvas") }));

it("keeps unchanged table scroll on stat updates and replaces changed content", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout", "setInterval", "clearInterval"] });
  const panel: Panel = {
    title: "Test",
    widgets: [
      { Stat: { label: "Counter", value: "1" } },
      { Table: { columns: ["Label"], rows: [["old", "clipped"]] } },
      { Sparkline: { label: "Series", points: [1, 2] } },
    ],
  };
  vi.mocked(fetchPanel).mockClear().mockImplementation(async () => structuredClone(panel));
  const root = document.createElement("div");
  const dispose = render(() => PanelView({ id: "fixture", name: "Example" }), root);
  const poll = () => vi.advanceTimersByTimeAsync(5000);
  try {
    await vi.advanceTimersByTimeAsync(0);
    const table = root.querySelector(".scrollx")!;
    const row = table.querySelector("tbody tr")!;
    const spark = root.querySelector("canvas")!;
    table.scrollLeft = 42;
    expect(table.textContent).toBe("Labelold");
    await poll();
    expect(root.querySelector("canvas")).toBe(spark);

    panel.widgets[0] = { Stat: { label: "Counter", value: "2" } };
    await poll();
    expect(root.querySelector(".tile .v")?.textContent).toBe("2");
    expect(root.querySelector(".scrollx")).toBe(table);
    expect(root.querySelector(".scrollx")?.scrollLeft).toBe(42);
    expect(root.querySelector("canvas")).not.toBe(spark);

    panel.title = "Updated";
    panel.widgets[1] = { Table: { columns: ["Label", "Value"], rows: [["new", "shown"]] } };
    await poll();
    expect(root.querySelector("h2")?.textContent).toBe("Updated");
    expect(root.querySelector("tbody tr")).toBe(row);
    expect(row.textContent).toBe("newshown");
    panel.widgets.splice(1, 2, { Note: "No table" });
    await poll();
    expect(root.querySelector("table")).toBeNull();
    expect(root.querySelector(".panel-note")?.textContent).toBe("No table");
    expect(fetchPanel).toHaveBeenCalledTimes(5);
  } finally {
    dispose();
    vi.useRealTimers();
  }
});

it("detects isolated widget edits even when every list length stays the same", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout", "setInterval", "clearInterval"] });
  const panel: Panel = {
    title: "Test",
    widgets: [
      { Kv: [["Key", "first"]] },
      { BadgeRow: [["Status", "info"]] },
      { Sparkline: { label: "Series", points: [1, 2] } },
      { Note: "old" },
    ],
  };
  vi.mocked(fetchPanel).mockClear().mockImplementation(async () => structuredClone(panel));
  const root = document.createElement("div");
  const dispose = render(() => PanelView({ id: "fixture", name: "Example" }), root);
  const poll = () => vi.advanceTimersByTimeAsync(5000);
  try {
    await vi.advanceTimersByTimeAsync(0);
    panel.widgets[0] = { Kv: [["Key", "next"]] };
    await poll();
    expect(root.querySelector(".pv")?.textContent).toBe("next");
    panel.widgets[1] = { BadgeRow: [["Status", "danger"]] };
    await poll();
    expect(root.querySelector(".tag.danger")?.textContent).toBe("Status");
    const spark = root.querySelector("canvas");
    panel.widgets[2] = { Sparkline: { label: "Series", points: [1, 3] } };
    await poll();
    expect(root.querySelector("canvas")).not.toBe(spark);
    panel.widgets[3] = { Note: "new" };
    await poll();
    expect(root.querySelector(".panel-note")?.textContent).toBe("new");
    panel.title = "Renamed";
    await poll();
    expect(root.querySelector("h2")?.textContent).toBe("Renamed");
  } finally {
    dispose();
    vi.useRealTimers();
  }
});

it("coalesces overdue panel reads without letting stale results overwrite the visible panel", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout", "setInterval", "clearInterval"] });
  let hidden = true;
  const visibility = vi.spyOn(document, "hidden", "get").mockImplementation(() => hidden);
  const show = (visible: boolean) => {
    hidden = !visible;
    document.dispatchEvent(new Event("visibilitychange"));
  };
  const old = Promise.withResolvers<Panel>();
  const staleError = Promise.withResolvers<Panel>();
  let reads = 0;
  vi.mocked(fetchPanel).mockImplementation(async () => {
    reads++;
    if (reads === 2) return old.promise;
    if (reads === 4) return staleError.promise;
    return { title: "Panel " + reads, widgets: [] };
  });
  const root = document.createElement("div");
  const dispose = render(() => PanelView({ id: "fixture", name: "Example" }), root);
  const advance = (ms: number) => vi.advanceTimersByTimeAsync(ms);
  try {
    await advance(2_000);
    expect(root.textContent).toContain("Panel 1");
    show(true);
    await advance(2_999);
    expect(reads).toBe(1);
    await advance(1);
    expect(reads).toBe(2);

    show(false);
    await advance(3_600_000);
    expect(reads).toBe(2);
    show(true);
    show(true);
    await advance(0);
    expect(reads).toBe(3);
    old.resolve({ title: "Old", widgets: [] });
    await advance(0);
    expect(root.textContent).toContain("Panel 3");

    await advance(10_000);
    staleError.reject(new Error("late"));
    await advance(0);
    expect(root.textContent).toContain("Panel 5");
    expect(root.querySelector(".tool-err")).toBeNull();
  } finally {
    old.resolve({ title: "Old", widgets: [] });
    staleError.resolve({ title: "Old", widgets: [] });
    dispose();
    show(false);
    show(true);
    await advance(60_000);
    visibility.mockRestore();
    vi.useRealTimers();
  }
  expect(reads).toBe(5);
});

it("counts overlapping timeouts and preserves the one-minute retry through a hide", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout", "setInterval", "clearInterval"] });
  let hidden = false;
  const visibility = vi.spyOn(document, "hidden", "get").mockImplementation(() => hidden);
  const first = Promise.withResolvers<Panel>();
  let reads = 0;
  vi.mocked(fetchPanel).mockImplementation(async () => {
    reads++;
    if (reads === 1) return first.promise;
    if (reads === 2) return new Promise((_, reject) => setTimeout(() => reject(new Error("second")), 100));
    if (reads === 3) throw new Error("third");
    return { title: "Recovered", widgets: [] };
  });
  const root = document.createElement("div");
  const dispose = render(() => PanelView({ id: "fixture", name: "Example" }), root);
  const advance = (ms: number) => vi.advanceTimersByTimeAsync(ms);
  try {
    await advance(5_001);
    first.reject(new Error("first"));
    await advance(4_999);
    expect(root.textContent).toContain("not responding");
    hidden = true;
    document.dispatchEvent(new Event("visibilitychange"));
    await advance(59_999);
    hidden = false;
    document.dispatchEvent(new Event("visibilitychange"));
    await advance(0);
    expect(reads).toBe(3);
    await advance(1);
    expect(reads).toBe(4);
    expect(root.textContent).toContain("Recovered");
    expect(root.querySelector(".tool-err")).toBeNull();
    await advance(5_000);
    expect(reads).toBe(5);
  } finally {
    first.resolve({ title: "Old", widgets: [] });
    dispose();
    visibility.mockRestore();
    vi.useRealTimers();
  }
});
