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

it("explains when filters hide known apps and clears both filters without changing sort", () => {
  const sample: AppSample = {
    app: "/fixture/editor", name: "Editor", online: true, connections: 1,
    total: { sent: 0, recv: 0 }, rate_sent: 0, rate_recv: 0, hosts: [], processes: [],
  };
  vi.spyOn(engine, "online").mockReturnValue(true);
  vi.spyOn(engine, "apps").mockReturnValue([sample]);
  localStorage.setItem("activity.sort", JSON.stringify("down"));
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Activity, host);
  const status = (name: string) => Array.from(host.querySelectorAll<HTMLButtonElement>('.seg[aria-label="status"] button'))
    .find((button) => button.textContent === name)!;
  const heading = () => host.querySelector(".empty h3")?.textContent;
  const clear = () => host.querySelector<HTMLButtonElement>(".empty button");
  try {
    const input = host.querySelector<HTMLInputElement>('input[aria-label="Filter apps"]')!;
    status("offline").click();
    expect(heading()).toBe("No apps match these filters");
    expect(host.querySelector(".app-row")).toBeNull();

    input.value = "missing app";
    input.dispatchEvent(new Event("input", { bubbles: true }));
    expect(clear()?.textContent?.trim()).toBe("Clear filters");
    clear()!.click();
    expect(input.value).toBe("");
    expect(document.activeElement).toBe(input);
    expect(status("all").getAttribute("aria-pressed")).toBe("true");
    expect(localStorage.getItem("activity.filter")).toBe(JSON.stringify("all"));
    expect(localStorage.getItem("activity.sort")).toBe(JSON.stringify("down"));
    expect(host.querySelector(".app-row .name")?.textContent).toBe("Editor");

    input.value = "missing app";
    input.dispatchEvent(new Event("input", { bubbles: true }));
    expect(heading()).toBe("No apps match these filters");
  } finally {
    dispose();
    host.remove();
    localStorage.removeItem("activity.filter");
    localStorage.removeItem("activity.sort");
    vi.restoreAllMocks();
  }
});

it("keeps genuine no traffic and waiting-for-engine states free of filter suggestions", () => {
  const sample: AppSample = {
    app: "/fixture/editor", name: "Editor", online: true, connections: 1,
    total: { sent: 0, recv: 0 }, rate_sent: 0, rate_recv: 0, hosts: [], processes: [],
  };
  const [online, setOnline] = createSignal(true);
  const [apps, setApps] = createSignal<AppSample[]>([]);
  vi.spyOn(engine, "online").mockImplementation(online);
  vi.spyOn(engine, "apps").mockImplementation(apps);
  localStorage.setItem("activity.filter", JSON.stringify("offline"));
  const host = document.createElement("div");
  const dispose = render(Activity, host);
  const heading = () => host.querySelector(".empty h3")?.textContent;
  try {
    expect(heading()).toBe("No traffic yet");
    expect(host.querySelector(".empty button")).toBeNull();

    setApps([sample]);
    expect(heading()).toBe("No apps match these filters");
    setOnline(false);
    expect(heading()).toBe("Waiting for the engine");
    expect(host.querySelector(".empty button")).toBeNull();
  } finally {
    dispose();
    localStorage.removeItem("activity.filter");
    vi.restoreAllMocks();
  }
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

it("names the native disclosure buttons and keeps each expanded state accurate", () => {
  const counts = { online: true, rate_sent: 0, rate_recv: 0, total: { sent: 0, recv: 0 } };
  const sample: AppSample = {
    ...counts, app: "/fixture/editor", name: "Editor", connections: 1, hosts: [],
    processes: [
      {
        ...counts, pid: 42, service: "Preview",
        conns: [{ remote: { addr: "192.0.2.1", port: 443, protocol: "tcp" }, local_port: 12345,
          host: null, direction: "outbound", state: "active", rate_sent: 0, rate_recv: 0 }],
      },
      { ...counts, pid: 43, service: null, conns: [] },
    ],
  };
  vi.spyOn(engine, "apps").mockReturnValue([sample]);
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Activity, host);
  // jsdom does not synthesize keyboard activation. A native button's
  // keyboard-generated click bubbles with detail 0, which we exercise here.
  const activate = (button: HTMLButtonElement) => {
    button.focus();
    expect(document.activeElement).toBe(button);
    button.dispatchEvent(new MouseEvent("click", { bubbles: true, detail: 0 }));
  };
  try {
    const app = host.querySelector<HTMLButtonElement>(".app-row button.chev")!;
    expect(app.getAttribute("aria-label")).toBe("Editor processes");
    expect(app.getAttribute("aria-expanded")).toBe("false");
    expect(app.type).toBe("button");
    activate(app);
    expect(app.getAttribute("aria-expanded")).toBe("true");

    const [process, idle] = host.querySelectorAll<HTMLButtonElement>(".proc-row button.chev");
    expect(process.type).toBe("button");
    expect(process.getAttribute("aria-label")).toBe("Preview (PID 42) connections");
    expect(process.getAttribute("aria-expanded")).toBe("false");
    expect(idle.getAttribute("aria-label")).toBe("Process 43 connections");
    expect(idle.getAttribute("aria-expanded")).toBe("false");
    expect(idle.disabled).toBe(true);

    activate(process);
    expect(process.getAttribute("aria-expanded")).toBe("true");
    expect(host.querySelector(".conn-row")).not.toBeNull();
    expect(app.getAttribute("aria-expanded")).toBe("true");
    activate(process);
    expect(process.getAttribute("aria-expanded")).toBe("false");
    expect(host.querySelector(".conn-row")).toBeNull();

    activate(app);
    expect(app.getAttribute("aria-expanded")).toBe("false");
    expect(host.querySelector(".proc-row")).toBeNull();
  } finally {
    dispose();
    host.remove();
    vi.restoreAllMocks();
  }
});
