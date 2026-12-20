// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { engine, initEngine, type AdapterSample, type AppSample } from "../lib/engine";
import * as format from "../lib/format";
import { Graph } from "./Graph";

const mock = vi.hoisted(() => ({
  tick: undefined as undefined | ((event: { payload: unknown }) => void),
  slow: Promise.withResolvers<string>(),
  icons: [] as string[],
  history: vi.fn(),
}));

let series: () => unknown;
vi.mock("../components/BandwidthGraph", () => ({
  BandwidthGraph(props: { data: () => unknown }) {
    series = props.data;
    return null;
  },
}));
vi.mock("../lib/host", () => ({
  listen(name: string, handler: typeof mock.tick) {
    if (name === "engine-tick") mock.tick = handler;
  },
  invoke(name: string, args?: { path: string }) {
    if (name === "get_graph_usage") return mock.history(args);
    if (name === "engine_status") return Promise.resolve({ online: false, version: null, mismatch: false });
    if (name === "app_icon" && args) {
      mock.icons.push(args.path);
      return args.path === "/slow" ? mock.slow.promise : Promise.resolve("data:,fast");
    }
    return Promise.resolve(undefined);
  },
}));

it("keeps live Graph slots while updating ranks, adapter labels, rates and icons", async () => {
  initEngine();
  const host = document.createElement("div");
  const dispose = render(Graph, host);
  const app = (path: string, down: number, up: number) => ({ app: path, rate_recv: down, rate_sent: up });
  const wifi = { kind: "wifi", rate_recv: 40, rate_sent: 2 };
  const ethernet = { kind: "ethernet", rate_recv: 10, rate_sent: 0 };
  let at_ms = 0;
  const tick = (apps: ReturnType<typeof app>[], adapters: typeof wifi[]) => {
    at_ms += 1000;
    mock.tick!({ payload: { at_ms, apps, adapters, total_rate_recv: 50, total_rate_sent: 2 } });
  };
  const rows = () => host.querySelectorAll(".top-row");
  const tile = () => host.querySelector(".adapters .tile");
  try {
    tick([app("/slow", 80, 20), app("/fast", 50, 0)], [wifi]);
    const [first, second] = Array.from(rows());
    const device = tile();
    expect(device?.textContent).toContain("Wi-Fi");
    expect(first.querySelector(".name")?.textContent).toBe("slow");
    expect(first.querySelector(".up")?.textContent).toContain("20 B/s");

    tick([app("/slow", 20, 0), app("/fast", 80, 0)], [ethernet]);
    expect(rows()[0]).toBe(first);
    expect(rows()[1]).toBe(second);
    expect(tile()).toBe(device);
    expect(device?.textContent).toContain("Ethernet");
    expect(device?.textContent).toContain("10 B/s");
    expect(first.querySelector(".name")?.textContent).toBe("fast");
    expect(first.querySelector(".up")).toBeNull();
    const bar = second.querySelector<HTMLElement>(".meter span")!;
    expect(bar.style.width).toBe("25%");
    expect(bar.style.transition).toBe("none");

    mock.slow.resolve("data:,slow");
    await vi.waitFor(() => expect(second.querySelector("img")?.src).toBe("data:,slow"));
    expect(first.querySelector("img")?.src).toBe("data:,fast");
    expect(mock.icons.slice().sort()).toEqual(["/fast", "/slow"]);

    // A late leader displaces only the last tie, not the earliest one.
    const ranked = [
      app("/idle", 0, 0),
      app("/first", 7, 3),
      app("C:\\second", 0, 10),
      app("/third", 2, 8),
      app("/fourth", 10, 0),
      app("/fifth", 1, 9),
      app("/sixth", 6, 4),
      { ...app("/leader", 80, 20), name: "Leader" },
      app("/last", 10, 0),
    ];
    const order = ranked.map((a) => a.app);
    tick(ranked, []);
    expect(Array.from(rows(), (r) => r.querySelector(".name")?.textContent)).toEqual([
      "Leader", "first", "second", "third", "fourth", "fifth",
    ]);
    expect(first.querySelector<HTMLElement>(".meter span")?.style.width).toBe("100%");
    expect(bar.style.width).toBe("10%");
    expect(ranked.map((a) => a.app)).toEqual(order);

    tick([], []);
    expect(rows()).toHaveLength(0);
    expect(tile()).toBeNull();
    const idle = host.querySelector(".top-apps .picker-empty");
    expect(idle?.textContent).toBe("no traffic right now");
    tick([app("/idle", 0, 0)], [wifi]);
    expect(host.querySelector(".top-apps .picker-empty")).toBe(idle);
    tick([], []);
    expect(host.querySelector(".top-apps .picker-empty")).toBe(idle);
  } finally {
    dispose();
  }
});

it("uses compact history totals and scales each direction by the bucket width", async () => {
  const now = 1_800_000_012_345;
  vi.spyOn(Date, "now").mockReturnValue(now);
  mock.history.mockResolvedValue([[13, 71], [0, 0], [91, 7]]);
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Graph, host);
  try {
    const buttons = host.querySelectorAll<HTMLButtonElement>(".seg button");
    expect(mock.history).not.toHaveBeenCalled();
    for (const [index, unit, span, width] of [
      [1, "minute", 3_600_000, 60],
      [2, "hour", 86_400_000, 3_600],
      [3, "day", 604_800_000, 86_400],
    ] as const) {
      buttons[index].click();
      expect(mock.history).toHaveBeenLastCalledWith({
        fromMs: now - span, toMs: now, granularity: unit,
      });
      await vi.waitFor(() => expect(series()).toEqual([
        { sent: 13 / width, recv: 71 / width },
        { sent: 0, recv: 0 },
        { sent: 91 / width, recv: 7 / width },
      ]));
    }
    mock.history.mockRejectedValueOnce(new Error("offline"));
    buttons[1].click();
    await vi.waitFor(() => expect(series()).toEqual([]));
    buttons[0].click();
    expect(mock.history).toHaveBeenCalledTimes(4);
  } finally {
    dispose();
    host.remove();
    vi.restoreAllMocks();
  }
});

it("distinguishes loading, empty and unavailable history without labeling the live chart", async () => {
  const empty = Promise.withResolvers<[number, number][]>();
  const unavailable = Promise.withResolvers<[number, number][]>();
  mock.history.mockReset()
    .mockReturnValueOnce(empty.promise)
    .mockReturnValueOnce(unavailable.promise)
    .mockResolvedValueOnce([[0, 0], [0, 0]]);
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Graph, host);
  const status = () => host.querySelector('[role="status"]')?.textContent;
  const buttons = host.querySelectorAll<HTMLButtonElement>(".seg button");
  try {
    const live = series();
    expect(status() ?? "").toBe("");
    expect(mock.history).not.toHaveBeenCalled();

    buttons[1].click();
    expect(status()).toBe("Loading bandwidth history…");
    empty.resolve([]);
    await vi.waitFor(() => expect(status()).toBe("No bandwidth history for this range."));

    buttons[2].click();
    expect(status()).toBe("Loading bandwidth history…");
    unavailable.reject(new Error("offline"));
    await vi.waitFor(() => expect(status()).toBe("Bandwidth history is unavailable."));

    // Recorded zero traffic is still a valid, plottable history series.
    buttons[3].click();
    await vi.waitFor(() => expect(series()).toEqual([{ sent: 0, recv: 0 }, { sent: 0, recv: 0 }]));
    expect(status()).toBe("");
    buttons[0].click();
    expect(series()).toBe(live);
    expect(status()).toBe("");
    expect(mock.history).toHaveBeenCalledTimes(3);
  } finally {
    empty.resolve([]);
    unavailable.resolve([]);
    dispose();
    host.remove();
    mock.history.mockReset();
  }
});

it("shows both measured rates for a single historical interval, never for a live sample", async () => {
  const day = Promise.withResolvers<[number, number][]>();
  const live = [{ sent: 18, recv: 24 }];
  vi.spyOn(engine, "ring").mockReturnValue(live);
  mock.history.mockReset().mockResolvedValueOnce([[120, 360]]).mockReturnValueOnce(day.promise);
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Graph, host);
  const status = () => host.querySelector('[role="status"]')?.textContent ?? "";
  const buttons = host.querySelectorAll<HTMLButtonElement>(".seg button");
  try {
    expect(series()).toBe(live);
    expect(status()).toBe("");
    buttons[1].click();
    await vi.waitFor(() => expect(status()).toContain("One recorded interval"));
    expect(status()).toContain("Received: 6 B/s");
    expect(status()).toContain("Sent: 2 B/s");
    expect(series()).toEqual([{ sent: 2, recv: 6 }]);

    buttons[2].click();
    expect(status()).toBe("Loading bandwidth history…");
    day.resolve([[0, 0]]);
    await vi.waitFor(() => expect(status()).toContain("One recorded interval"));
    expect(status()).toContain("Received: 0 B/s");
    expect(status()).toContain("Sent: 0 B/s");

    buttons[0].click();
    expect(series()).toBe(live);
    expect(status()).toBe("");
    expect(mock.history).toHaveBeenCalledTimes(2);
  } finally {
    day.resolve([]);
    dispose();
    host.remove();
    mock.history.mockReset();
    vi.restoreAllMocks();
  }
});

it("never displays a previous history window or peak under a newly selected range", async () => {
  const day = Promise.withResolvers<[number, number][]>();
  const back = Promise.withResolvers<[number, number][]>();
  const week = Promise.withResolvers<[number, number][]>();
  const late = Promise.withResolvers<[number, number][]>();
  mock.history.mockReset()
    .mockResolvedValueOnce([[6000, 0], [0, 60]])
    .mockReturnValueOnce(day.promise)
    .mockReturnValueOnce(back.promise)
    .mockReturnValueOnce(week.promise)
    .mockReturnValueOnce(late.promise);
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Graph, host);
  const settle = async () => {
    for (let i = 0; i < 6; i++) await Promise.resolve();
  };
  const peak = () => host.querySelector(".scope-foot b:last-child")?.textContent;
  try {
    const buttons = host.querySelectorAll<HTMLButtonElement>(".seg button");
    const live = series();
    buttons[1].click();
    await settle();
    expect(series()).toEqual([{ sent: 100, recv: 0 }, { sent: 0, recv: 1 }]);
    expect(peak()).toBe("100 B/s");

    buttons[2].click();
    expect(buttons[2].getAttribute("aria-pressed")).toBe("true");
    expect(series()).toEqual([]);
    expect(peak()).toBe("–");
    buttons[1].click();
    expect(series()).toEqual([]);
    expect(peak()).toBe("–");
    expect(host.querySelector('[role="status"]')?.textContent).toBe("Loading bandwidth history…");

    buttons[3].click();
    back.resolve([[60, 120]]);
    day.resolve([[3600, 7200], [0, 3600]]);
    await settle();
    expect(series()).toEqual([]);
    week.resolve([[0, 864000], [86400, 0]]);
    await settle();
    expect(series()).toEqual([{ sent: 0, recv: 10 }, { sent: 1, recv: 0 }]);
    expect(peak()).toBe("10 B/s");

    buttons[1].click();
    expect(series()).toEqual([]);
    buttons[0].click();
    expect(series()).toBe(live);
    late.reject(new Error("late offline result"));
    await settle();
    expect(series()).toBe(live);
    expect(host.querySelector('[role="status"]')?.textContent).toBe("");
    expect(mock.history).toHaveBeenCalledTimes(5);
  } finally {
    day.resolve([]);
    back.resolve([]);
    week.resolve([]);
    late.resolve([]);
    dispose();
    host.remove();
    mock.history.mockReset();
  }
});

it("hides stale samples on reconnect and uses only the latest history refresh", async () => {
  const [online, setOnline] = createSignal(false);
  vi.spyOn(engine, "online").mockImplementation(online);
  const old = Promise.withResolvers<[number, number][]>();
  const current = Promise.withResolvers<[number, number][]>();
  mock.history.mockReset()
    .mockResolvedValueOnce([[6000, 0]])
    .mockReturnValueOnce(old.promise)
    .mockReturnValueOnce(current.promise)
    .mockRejectedValueOnce(new Error("offline"));
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Graph, host);
  const peak = () => host.querySelector(".scope-foot b:last-child")?.textContent;
  try {
    host.querySelectorAll<HTMLButtonElement>(".seg button")[1].click();
    await vi.waitFor(() => expect(peak()).toBe("100 B/s"));
    setOnline(true);
    expect(series()).toEqual([]);
    expect(peak()).toBe("–");
    setOnline(false);
    current.resolve([[120, 0]]);
    await vi.waitFor(() => expect(peak()).toBe("2 B/s"));
    old.resolve([[600, 0]]);
    for (let i = 0; i < 6; i++) await Promise.resolve();
    expect(peak()).toBe("2 B/s");
    setOnline(true);
    expect(peak()).toBe("–");
    await vi.waitFor(() => expect(host.querySelector('[role="status"]')?.textContent).toBe("Bandwidth history is unavailable."));
    expect(series()).toEqual([]);
    expect(mock.history).toHaveBeenCalledTimes(4);
  } finally {
    old.resolve([]);
    current.resolve([]);
    dispose();
    host.remove();
    mock.history.mockReset();
    vi.restoreAllMocks();
  }
});

it("skips repeated idle ranks, peak and tile text without hiding adapter or traffic changes", () => {
  const readApp = vi.fn(() => 0);
  const readHistory = vi.fn(() => 0);
  const idle: AppSample = {
    app: "/idle", name: null, online: true, connections: 1, total: { sent: 0, recv: 0 },
    rate_sent: 0, get rate_recv() { return readApp(); }, hosts: [], processes: [],
  };
  const wifi: AdapterSample = { kind: "wifi", rate_sent: 0, rate_recv: 0, total: { sent: 0, recv: 0 } };
  const [apps, updateApps] = createSignal([idle], { equals: false });
  const [ring, updateRing] = createSignal([{ sent: 0, get recv() { return readHistory(); } }], { equals: false });
  const [adapters, updateAdapters] = createSignal([wifi]);
  vi.spyOn(engine, "apps").mockImplementation(apps);
  vi.spyOn(engine, "ring").mockImplementation(ring);
  vi.spyOn(engine, "adapters").mockImplementation(adapters);
  const rate = vi.spyOn(format, "rate");
  const host = document.createElement("div");
  const dispose = render(Graph, host);
  try {
    expect(host.querySelector(".adapters .k")?.textContent).toBe("Wi-Fi");
    readApp.mockClear();
    readHistory.mockClear();
    rate.mockClear();
    updateApps(apps());
    updateRing(ring());
    updateAdapters([{ ...wifi, total: { sent: 1, recv: 2 } }]);
    expect(readApp).not.toHaveBeenCalled();
    expect(readHistory).not.toHaveBeenCalled();
    expect(rate).not.toHaveBeenCalled();
    expect(engine.adapters()[0].total.recv).toBe(2);

    updateAdapters([{ ...wifi, kind: "ethernet", rate_sent: 12 }]);
    expect(host.querySelector(".adapters .k")?.textContent).toBe("Ethernet");
    expect(host.querySelector(".adapters .v")?.textContent).toBe("12 B/s");
    updateRing([{ sent: 12, recv: 0 }]);
    expect(host.querySelector(".scope-foot b:last-child")?.textContent).toBe("12 B/s");
    updateApps([{ ...idle, rate_sent: 12 }]);
    expect(host.querySelector(".top-row .name")?.textContent).toBe("idle");
    updateAdapters([]);
    expect(host.querySelector(".adapters")).toBeNull();
  } finally {
    dispose();
    vi.restoreAllMocks();
  }
});

it("keeps unchanged top-consumer bindings quiet when background app rates change", () => {
  const app = (path: string, down: number, up: number, name: string | null = null): AppSample => ({
    app: path, name, online: true, connections: 1, total: { sent: 0, recv: 0 },
    rate_recv: down, rate_sent: up, hosts: [], processes: [],
  });
  const leaders = [
    app("/first", 90, 10), app("/second", 65, 5), app("/third", 48, 2),
    app("/fourth", 37, 3), app("/fifth", 24, 6), app("/sixth", 15, 5),
  ];
  const [apps, updateApps] = createSignal([...leaders, app("/background", 2, 1)]);
  vi.spyOn(engine, "apps").mockImplementation(apps);
  vi.spyOn(engine, "ring").mockReturnValue([]);
  vi.spyOn(engine, "adapters").mockReturnValue([]);
  const rate = vi.spyOn(format, "rate");
  const host = document.createElement("div");
  const dispose = render(Graph, host);
  const rows = () => Array.from(host.querySelectorAll(".top-row"));
  const names = () => rows().map((row) => row.querySelector(".name")?.textContent);
  const bar = (row: Element) => row.querySelector<HTMLElement>(".meter span")?.style.width;
  try {
    const original = rows();
    const first = original[0];
    const second = original[1];
    rate.mockClear();
    for (let i = 0; i < 30; i++) {
      updateApps([...leaders.map((row) => ({ ...row })), app("/background", i % 8, 1)]);
    }
    expect(rate).not.toHaveBeenCalled();
    expect(rows()).toEqual(original);
    expect(names()).toEqual(["first", "second", "third", "fourth", "fifth", "sixth"]);

    const faster = app("/first", 180, 20, "Renamed");
    updateApps([faster, ...leaders.slice(1)]);
    expect(rate).toHaveBeenCalledWith(180);
    expect(rate).toHaveBeenCalledWith(20);
    expect(rows()[0]).toBe(first);
    expect(names()[0]).toBe("Renamed");
    expect(second.querySelector(".dn")?.textContent).toContain("65 B/s");
    expect(bar(second)).toBe("35%");

    updateApps([faster, ...leaders.slice(1), app("/background", 240, 10)]);
    expect(rows()[0]).toBe(first);
    expect(names()).toEqual(["background", "Renamed", "second", "third", "fourth", "fifth"]);
    expect(bar(second)).toBe("80%");
    updateApps([app("/background", 0, 0)]);
    expect(rows()).toHaveLength(0);
    expect(host.querySelector(".top-apps .picker-empty")?.textContent).toBe("no traffic right now");
  } finally {
    dispose();
    vi.restoreAllMocks();
  }
});
