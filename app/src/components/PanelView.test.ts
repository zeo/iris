// @vitest-environment jsdom
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { fetchPanel, type Panel } from "../lib/plugins";
import { PanelView } from "./PanelView";

vi.mock("../lib/plugins", () => ({ fetchPanel: vi.fn() }));
vi.mock("../lib/engine", () => ({ engine: { online: () => true } }));
vi.mock("./Sparkline", () => ({ Sparkline: () => document.createElement("canvas") }));

it("keeps unchanged table scroll on stat updates and replaces changed content", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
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
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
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
