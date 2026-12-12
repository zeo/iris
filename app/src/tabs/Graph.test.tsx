// @vitest-environment jsdom
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { initEngine } from "../lib/engine";
import { Graph } from "./Graph";

const mock = vi.hoisted(() => ({
  tick: undefined as undefined | ((event: { payload: unknown }) => void),
  slow: Promise.withResolvers<string>(),
  icons: [] as string[],
}));

vi.mock("../components/BandwidthGraph", () => ({ BandwidthGraph: () => null }));
vi.mock("../lib/host", () => ({
  listen(name: string, handler: typeof mock.tick) {
    if (name === "engine-tick") mock.tick = handler;
  },
  invoke(name: string, args?: { path: string }) {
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
    tick([], []);
    expect(rows()).toHaveLength(0);
    expect(tile()).toBeNull();
    expect(host.textContent).toContain("no traffic right now");
  } finally {
    dispose();
  }
});
