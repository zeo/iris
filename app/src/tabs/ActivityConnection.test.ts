// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { engine, type AppSample, type Conn } from "../lib/engine";
import { invoke } from "../lib/host";
import { setRateUnits } from "../lib/settings";
import { Activity } from "./Activity";

const selected = vi.hoisted(() => vi.fn());
vi.mock("../components/ConnDetails", () => ({
  ConnDetails(props: { conn: Conn }) {
    selected(props.conn);
    return null;
  },
}));
vi.mock("../lib/host", () => ({ invoke: vi.fn(async () => null), listen: vi.fn() }));

it("keeps direction icons stable but inspects the latest connection", () => {
  const first: Conn = {
    remote: { addr: "2001:db8::1", port: 443, protocol: "tcp" },
    local_port: 12345, host: "service.invalid", direction: "outbound",
    state: "active", rate_sent: 0, rate_recv: 0,
  };
  const appsFor = (conn: Conn): AppSample[] => {
    const stats = { online: true, rate_sent: 0, rate_recv: conn.rate_recv, total: { sent: 0, recv: 500 } };
    return [{
      ...stats, app: "/fixture", connections: 1, name: null, hosts: [],
      processes: [{ ...stats, pid: 42, service: null, conns: [conn] }],
    }];
  };
  const [apps, setApps] = createSignal(appsFor(first));
  vi.spyOn(engine, "apps").mockImplementation(apps);
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Activity, host);
  const observer = new MutationObserver(() => {});
  try {
    host.querySelector<HTMLElement>(".app-row")!.click();
    host.querySelector<HTMLElement>(".proc-row")!.click();
    const row = host.querySelector<HTMLTableRowElement>(".conn-row")!;
    row.focus();
    expect(row.getAttribute("aria-label")).toBe("Inspect connection service.invalid:443");
    const arrow = row.querySelector(".dir svg")!;
    const path = arrow.firstChild;
    observer.observe(arrow, { subtree: true, childList: true });
    const updated = structuredClone(first);
    setApps(appsFor(updated));
    expect(observer.takeRecords()).toHaveLength(0);
    expect(document.activeElement).toBe(row);
    row.click();
    expect(selected.mock.calls[0][0]).toBe(updated);

    const named: Conn = { ...updated, host: null, direction: "inbound", state: "closing", rate_recv: 100 };
    setApps(appsFor(named));
    expect(host.querySelector(".conn-row")).toBe(row);
    expect(row.classList.contains("in")).toBe(true);
    expect(arrow.firstChild).not.toBe(path);
    expect(row.querySelector(".state")?.textContent).toBe("closing");
    expect(row.getAttribute("aria-label")).toBe("Inspect connection 2001:db8::1:443");
    expect(row.querySelector(".addr")?.getAttribute("title")).toBe("2001:db8::1:443");
    expect(row.cells[1].textContent).toBe("100 B/s");
    setRateUnits("bits");
    expect(row.cells[1].textContent).toBe("800 bit/s");
    const enter = new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true });
    row.dispatchEvent(enter);
    expect(enter.defaultPrevented).toBe(true);
    expect(selected.mock.calls[1][0]).toBe(named);
    const next = { ...named, direction: "outbound" as const };
    setApps(appsFor(next));
    expect(row.classList.contains("out")).toBe(true);
    row.dispatchEvent(new KeyboardEvent("keydown", { key: " ", bubbles: true }));
    expect(selected.mock.calls[2][0]).toBe(next);
    expect(document.activeElement).toBe(row);
    expect(vi.mocked(invoke).mock.calls.every(([name]) => ["app_icon", "host_prefs"].includes(name))).toBe(true);
  } finally {
    observer.disconnect();
    dispose();
    host.remove();
    setRateUnits("bytes");
    localStorage.removeItem("settings.rateUnits");
    vi.restoreAllMocks();
  }
});
