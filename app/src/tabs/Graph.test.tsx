// @vitest-environment jsdom
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { initEngine } from "../lib/engine";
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
    expect(host.textContent).toContain("no traffic right now");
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
