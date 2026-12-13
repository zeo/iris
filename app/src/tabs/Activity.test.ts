// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { activityExpanded, engine, type AppSample } from "../lib/engine";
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
