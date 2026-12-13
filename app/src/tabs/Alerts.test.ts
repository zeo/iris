// @vitest-environment jsdom
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import type { BlockedConnection } from "../lib/alerts";
import { invoke } from "../lib/host";
import { Alerts } from "./Alerts";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), listen: vi.fn() }));

it("keeps blocked slots while updating timestamps, summaries and late icons across polls", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval", "setTimeout", "clearTimeout"] });
  localStorage.setItem("alerts.filter", JSON.stringify("blocks"));
  const at = Date.now();
  const first: BlockedConnection = {
    app: "/first",
    remote: { addr: "192.0.2.1", port: 443, protocol: "tcp" },
    direction: "outbound",
    first_ms: at,
    last_ms: at,
    count: 1,
  };
  const second = { ...first, app: "/second", first_ms: at - 1000, last_ms: at - 1000 };
  let log = [first, second];
  const slow = Promise.withResolvers<string>();
  vi.mocked(invoke).mockImplementation(async (name, args) => {
    if (name === "list_blocked") return structuredClone(log);
    if (name === "list_alerts") return [];
    if (name === "app_icon") {
      const { path } = args as { path: string };
      return path === "/first" ? slow.promise : "data:," + path.slice(1);
    }
    return null;
  });
  const host = document.createElement("div");
  const dispose = render(Alerts, host);
  const rows = () => host.querySelectorAll(".row.alert");
  const poll = async (data: BlockedConnection[]) => {
    log = data;
    await vi.advanceTimersByTimeAsync(30_000);
  };
  try {
    await vi.advanceTimersByTimeAsync(0);
    expect(invoke).toHaveBeenCalledWith("list_blocked", { limit: 200 });
    const [a, b] = Array.from(rows());
    expect(a.textContent).toContain("0s ago");
    await poll([first, second]);
    expect(rows()[0]).toBe(a);
    expect(a.textContent).toContain("30s ago");

    await poll([{ ...second, last_ms: Date.now(), direction: "inbound", count: 9 }, first]);
    expect(rows()[0]).toBe(a);
    expect(rows()[1]).toBe(b);
    expect(a.querySelector("b")?.textContent).toBe("second");
    expect(a.textContent).toContain("accepting 192.0.2.1:443, 9 times");
    expect(b.querySelector("img")).toBeNull();
    slow.resolve("data:,first");
    await vi.advanceTimersByTimeAsync(0);
    expect(a.querySelector("img")?.src).toBe("data:,second");
    expect(b.querySelector("img")?.src).toBe("data:,first");

    await poll([{ ...first, remote: { ...first.remote, addr: "2001:db8::1", port: 0 } }]);
    expect(rows()).toHaveLength(1);
    expect(a.textContent).toContain("reaching 2001:db8::1.");
    await poll([]);
    expect(rows()).toHaveLength(0);
  } finally {
    slow.resolve("data:,first");
    dispose();
    vi.useRealTimers();
    localStorage.removeItem("alerts.filter");
  }
});

it("pauses blocked-log polling while hidden, preserves short deadlines and catches up once", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval", "setTimeout", "clearTimeout"] });
  let hidden = false;
  const visibility = vi.spyOn(document, "hidden", "get").mockImplementation(() => hidden);
  const show = (visible: boolean) => {
    hidden = !visible;
    document.dispatchEvent(new Event("visibilitychange"));
  };
  localStorage.setItem("alerts.filter", JSON.stringify("blocks"));
  let reads = 0;
  const delayed = Promise.withResolvers<BlockedConnection[]>();
  vi.mocked(invoke).mockImplementation(async (name) => {
    if (name !== "list_blocked") return name === "list_alerts" ? [] : null;
    reads++;
    if (reads === 2) return delayed.promise;
    return [{
      app: "/fixture-" + reads,
      remote: { addr: "192.0.2.1", port: 443, protocol: "tcp" },
      direction: "outbound", first_ms: 0, last_ms: Date.now(), count: 1,
    }];
  });
  const host = document.createElement("div");
  const dispose = render(Alerts, host);
  const advance = (ms: number) => vi.advanceTimersByTimeAsync(ms);
  try {
    await advance(10_000);
    expect(reads).toBe(1);
    show(false);
    await advance(10_000);
    show(true);
    await advance(9_999);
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
    expect(host.textContent).toContain("fixture-3");
    delayed.resolve([]);
    await advance(0);
    expect(host.textContent).toContain("fixture-3");
    await advance(30_000);
    expect(reads).toBe(4);
  } finally {
    delayed.resolve([]);
    dispose();
    show(false);
    show(true);
    await advance(60_000);
    visibility.mockRestore();
    vi.useRealTimers();
    localStorage.removeItem("alerts.filter");
  }
  expect(reads).toBe(4);
});
