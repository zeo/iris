// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { activityExpanded, engine, type AppSample } from "../lib/engine";
import * as path from "../lib/path";
import * as format from "../lib/format";
import { invoke } from "../lib/host";
import { setRateUnits } from "../lib/settings";
import { Activity } from "./Activity";

vi.mock("../lib/host", () => ({ invoke: vi.fn(async () => null), listen: vi.fn() }));

it("skips unchanged compact rows without hiding changes, unit switches or immediate details", () => {
  const sample: AppSample = {
    app: "/fixture/one", name: null, online: true, connections: 2,
    total: { sent: 100, recv: 200 }, rate_sent: 0, rate_recv: 0,
    hosts: ["first.invalid"], processes: [],
  };
  const [apps, setApps] = createSignal([sample]);
  vi.spyOn(engine, "apps").mockImplementation(apps);
  const bytes = vi.spyOn(format, "bytes");
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Activity, host);
  const update = (patch: Partial<AppSample>) => setApps([{ ...structuredClone(apps()[0]), ...patch }]);
  try {
    const row = host.querySelector<HTMLTableRowElement>(".app-row")!;
    expect(row.querySelector(".name")?.textContent).toBe("one");
    expect(row.cells[7].textContent).toBe("300 B");
    bytes.mockClear();
    update({ hosts: ["other.invalid"] });
    expect(bytes).not.toHaveBeenCalled();
    setRateUnits("bits");
    expect(row.cells[1].textContent).toBe("0 bit/s");
    setRateUnits("bytes");
    update({ connections: 3 });
    expect(row.cells[6].textContent).toBe("3");
    update({ total: { sent: 101, recv: 200 } });
    expect(row.cells[7].textContent).toBe("301 B");
    update({ total: { sent: 101, recv: 201 } });
    expect(row.cells[7].textContent).toBe("302 B");
    update({ online: false });
    expect(row.classList.contains("off")).toBe(true);
    update({ name: "Renamed" });
    expect(row.querySelector(".name")?.textContent).toBe("Renamed");
    update({ online: true, rate_recv: 20, rate_sent: 10 });
    expect(row.cells[1].textContent).toBe("20 B/s");
    expect(row.cells[2].textContent).toBe("10 B/s");
    update({ rate_recv: 0, rate_sent: 0 });
    expect(row.cells[1].textContent).toBe("0 B/s");
    expect(row.cells[2].textContent).toBe("0 B/s");

    row.click();
    expect(activityExpanded()).toBe(true);
    const proc = {
      pid: 42, online: true, service: null, conns: [], total: sample.total, rate_recv: 0, rate_sent: 0,
    };
    update({ processes: [proc] });
    expect(host.querySelector(".proc-row .name")?.textContent).toBe("Process 42");
    update({ processes: [{ ...proc, service: "Service" }] });
    expect(host.querySelector(".proc-row .name")?.textContent).toBe("Service");
    update({ processes: [] });
    expect(host.querySelector(".proc-row")).toBeNull();
    expect(host.querySelector(".app-row")).toBe(row);
    expect(vi.mocked(invoke).mock.calls.every(([name]) => ["app_icon", "host_prefs"].includes(name))).toBe(true);
  } finally {
    dispose();
    host.remove();
    setRateUnits("bytes");
    localStorage.removeItem("settings.rateUnits");
    vi.restoreAllMocks();
  }
});

it("reuses unchanged name order but breaks ties in the latest stream order", () => {
  const sample = (app: string, connections: number, name: string | null = null): AppSample => ({
    app, name, connections, online: true, rate_sent: 0, rate_recv: 0,
    total: { sent: 0, recv: 0 }, hosts: [], processes: [],
  });
  const initial = () => [sample("/z", 1), sample("/a", 2)];
  const [apps, setApps] = createSignal(initial());
  vi.spyOn(engine, "apps").mockImplementation(apps);
  const names = vi.spyOn(path, "fileName");
  const host = document.createElement("div");
  const dispose = render(Activity, host);
  const rows = () => Array.from(host.querySelectorAll<HTMLTableRowElement>(".app-row"));
  try {
    setApps(initial());
    expect(rows().map((r) => r.cells[6].textContent)).toEqual(["2", "1"]);
    names.mockClear();
    setApps(initial());
    expect(names).not.toHaveBeenCalled();

    // The old permutation would put /a first. Both names now collate
    // equally, so the stream's /z must come first, with its fresh data.
    setApps([sample("/z", 3, "same"), sample("/a", 4, "same")]);
    expect(rows().map((r) => r.cells[6].textContent)).toEqual(["3", "4"]);
    setApps([sample("/a", 5, "same"), sample("/z", 6, "same")]);
    expect(rows().map((r) => r.cells[6].textContent)).toEqual(["5", "6"]);
  } finally {
    dispose();
    vi.restoreAllMocks();
  }
});

it("requests details only for visible expanded apps and restores expansion when they return", () => {
  const sample = (app: string): AppSample => ({
    app, name: null, connections: 1, online: true, rate_sent: 0, rate_recv: 0,
    total: { sent: 0, recv: 0 }, hosts: [], processes: [],
  });
  const a = sample("/alpha");
  const b = sample("/beta");
  const [apps, setApps] = createSignal([a, b]);
  vi.spyOn(engine, "apps").mockImplementation(apps);
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Activity, host);
  const search = (value: string) => {
    const input = host.querySelector<HTMLInputElement>('input[aria-label="Filter apps"]')!;
    input.value = value;
    input.dispatchEvent(new Event("input", { bubbles: true }));
  };
  try {
    host.querySelector<HTMLElement>(".app-row")!.click();
    expect(activityExpanded()).toBe(true);
    search("beta");
    expect(activityExpanded()).toBe(false);
    host.querySelector<HTMLElement>(".app-row")!.click();
    expect(activityExpanded()).toBe(true);
    search("");
    expect(host.querySelectorAll(".app-row .chev.open")).toHaveLength(2);
    setApps([b]);
    expect(activityExpanded()).toBe(true);
    setApps([sample("/other")]);
    expect(activityExpanded()).toBe(false);
    // Compact rows have no processes yet. Request the host's cached full tick.
    setApps([a]);
    expect(activityExpanded()).toBe(true);
    expect(host.querySelector(".app-row .chev.open")).not.toBeNull();
  } finally {
    dispose();
    host.remove();
    vi.restoreAllMocks();
  }
  expect(activityExpanded()).toBe(false);
});

it("skips filtering and counting a shared idle list but still responds to a query and fresh data", () => {
  const reads = vi.fn(() => 2);
  const row: AppSample = {
    app: "/idle", name: null, online: true, get connections() { return reads(); },
    total: { sent: 0, recv: 0 }, rate_sent: 0, rate_recv: 0, hosts: [], processes: [],
  };
  const shared = [row];
  const [apps, update] = createSignal(shared, { equals: false });
  vi.spyOn(engine, "apps").mockImplementation(apps);
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Activity, host);
  try {
    expect(host.querySelector(".app-row")).not.toBeNull();
    reads.mockClear();
    update(shared);
    expect(reads).not.toHaveBeenCalled();
    const input = host.querySelector<HTMLInputElement>("input")!;
    input.value = "editor";
    input.dispatchEvent(new Event("input", { bubbles: true }));
    expect(host.querySelector(".app-row")).toBeNull();
    update([{ ...row, name: "Editor", connections: 3 }]);
    const current = host.querySelector<HTMLTableRowElement>(".app-row")!;
    expect(current.querySelector(".name")?.textContent).toBe("Editor");
    expect(current.cells[6].textContent).toBe("3");
  } finally {
    dispose();
    host.remove();
    vi.restoreAllMocks();
  }
});
