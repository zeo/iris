// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import * as inventory from "../lib/apps";
import { engine, type AppSample } from "../lib/engine";
import { invoke } from "../lib/host";
import * as paths from "../lib/path";
import { refreshRules } from "../lib/rules";
import { Protect } from "./Protect";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), revealItemInDir: vi.fn() }));

it("reuses only name order, preserving tie order, fresh samples, renames and search", () => {
  const seed = Array.from({ length: 60 }, (_, i) => ({
    app: "/fixture/" + String(i).padStart(2, "0"),
    name: i < 2 ? "00 tied" : null,
    installed: true,
    last_seen: Date.now(),
  }));
  const [known, setKnown] = createSignal(seed);
  const sample: AppSample = {
    app: seed[0].app, name: null, online: true, connections: 1,
    rate_sent: 0, rate_recv: 0, total: { sent: 0, recv: 0 }, hosts: [], processes: [],
  };
  const [apps, setApps] = createSignal([sample]);
  vi.spyOn(inventory, "knownApps").mockImplementation(known);
  vi.spyOn(engine, "apps").mockImplementation(apps);
  vi.mocked(invoke).mockImplementation(async (name) => name === "list_caps" ? [] : null);
  const fileName = vi.spyOn(paths, "fileName");
  const pathKey = vi.spyOn(paths, "pathKey");
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Protect, host);
  const first = () => host.querySelector(".protect-app-meta small")?.textContent;
  const search = (value: string) => {
    const input = host.querySelector<HTMLInputElement>(".protect-search input")!;
    input.value = value;
    input.dispatchEvent(new Event("input", { bubbles: true }));
  };
  try {
    expect(first()).toBe(seed[0].app);
    setApps([{ ...sample }]);
    fileName.mockClear();
    pathKey.mockClear();
    const next = { ...sample, rate_recv: 70, hosts: ["fresh.invalid"] };
    setApps([next]);
    // The last app is outside the visible window and needn't be labelled again.
    expect(fileName).not.toHaveBeenCalledWith(seed[59].app);
    expect(pathKey).not.toHaveBeenCalledWith(seed[59].app);
    expect(host.querySelector(".protect-table tbody")?.textContent).toContain("70 B/s");
    expect(host.querySelector(".remote-field")?.textContent).toBe("fresh.invalid");

    setKnown([seed[1], seed[0], ...seed.slice(2)]);
    expect(first()).toBe(seed[1].app);
    setApps([{ ...next, name: "00 earlier" }]);
    expect(first()).toBe(seed[0].app);
    search("fresh.invalid");
    expect(first()).toBe(seed[0].app);
    const hosts = ["first.invalid", "fresh.invalid", "third.invalid", "fourth.invalid"];
    const label = "first.invalid, fresh.invalid +2";
    for (const row of [{ ...next, hosts: hosts.slice(0, 2), hidden_hosts: 2 }, { ...next, hosts }]) {
      setApps([row]);
      expect(first()).toBe(seed[0].app);
      const cell = host.querySelector(".remote-field");
      expect(cell?.textContent).toBe(label);
      expect(cell?.getAttribute("title")).toBe(label);
    }
    fileName.mockClear();
    setApps([sample]);
    expect(first()).toBeUndefined();
    expect(fileName).not.toHaveBeenCalledWith(seed[59].app);
    // A previous static miss can match either a fresh host or a renamed app.
    setApps([{ ...next, app: seed[59].app }]);
    expect(first()).toBe(seed[59].app);
    setApps([]);
    expect(first()).toBeUndefined();
    setKnown([...seed.slice(0, 59), { ...seed[59], name: "fresh.invalid" }]);
    expect(first()).toBe(seed[59].app);
    setKnown([seed[1], seed[0], ...seed.slice(2)]);
    expect(first()).toBeUndefined();
    search("");
    expect(first()).toBe(seed[1].app);
    host.querySelector<HTMLButtonElement>(".protect-sort")!.click();
    expect(first()).toBe(seed[59].app);
    setApps([{ ...next, name: "99 later" }]);
    expect(first()).toBe(seed[0].app);
  } finally {
    dispose();
    host.remove();
    vi.restoreAllMocks();
  }
});

it("keeps inventory, live and rule-only ties in order without leaking samples between ticks", async () => {
  const known = "/known/app";
  const transient = "/live/app";
  const ruled = "/ruled/app";
  const sample = (app: string, online = true): AppSample => ({
    app, name: null, online, connections: 1, rate_sent: 0, rate_recv: 70,
    total: { sent: 0, recv: 70 }, hosts: ["fresh.invalid"], processes: [],
  });
  const [apps, setApps] = createSignal([sample(ruled, false), sample(transient)]);
  vi.spyOn(engine, "apps").mockImplementation(apps);
  vi.spyOn(inventory, "knownApps").mockReturnValue([
    { app: known, name: null, installed: true, last_seen: Date.now() },
  ]);
  let blocked = ruled;
  vi.mocked(invoke).mockImplementation(async (name) => {
    if (name === "list_rules") return [{
      id: 1, enabled: true, filter_ids: [1],
      rule: { app: blocked, action: "block", direction: "outbound" },
    }];
    return name === "list_caps" ? [] : null;
  });
  await refreshRules();
  const host = document.createElement("div");
  const dispose = render(Protect, host);
  const order = () => Array.from(host.querySelectorAll(".protect-app-meta small"), (el) => el.textContent);
  const blockedPath = () => host.querySelector("tr.blocked .protect-app-meta small")?.textContent;
  const remotes = () => Array.from(host.querySelectorAll(".remote-field"), (el) => el.textContent);
  try {
    expect(order()).toEqual([known, transient, ruled]);
    expect(remotes()).toEqual(["no live endpoints", "fresh.invalid", "no live endpoints"]);
    expect(blockedPath()).toBe(ruled);
    setApps([sample(ruled), sample(transient), sample(known)]);
    expect(order()).toEqual([known, ruled, transient]);
    expect(remotes()).toEqual(["fresh.invalid", "fresh.invalid", "fresh.invalid"]);
    expect(blockedPath()).toBe(ruled);
    setApps([]);
    expect(order()).toEqual([known, ruled]);
    expect(remotes()).toEqual(["no live endpoints", "no live endpoints"]);
    blocked = known;
    await refreshRules();
    expect(order()).toEqual([known]);
    expect(blockedPath()).toBe(known);
  } finally {
    dispose();
    vi.restoreAllMocks();
  }
});

it("does not re-sort a quiet inventory but still crosses and reverses the inactivity cutoff", () => {
  const cutoff = 1_800_000_000_000;
  let now = cutoff - 1;
  vi.spyOn(Date, "now").mockImplementation(() => now);
  const known = {
    app: "/inventory/editor", name: null, installed: true, last_seen: cutoff - 30 * 86_400_000,
  };
  const [apps, setApps] = createSignal<AppSample[]>([]);
  vi.spyOn(engine, "apps").mockImplementation(apps);
  const [inventoryRows, setInventoryRows] = createSignal([known]);
  vi.spyOn(inventory, "knownApps").mockImplementation(inventoryRows);
  vi.mocked(invoke).mockImplementation(async (name) => name === "list_caps" ? [] : null);
  const fileName = vi.spyOn(paths, "fileName");
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Protect, host);
  const visible = () => host.querySelector(".protect-app-meta small")?.textContent;
  try {
    const input = host.querySelector<HTMLInputElement>(".protect-search input")!;
    input.value = "editor";
    input.dispatchEvent(new Event("input", { bubbles: true }));
    expect(visible()).toBe(known.app);
    fileName.mockClear();
    now = cutoff;
    setApps([]);
    expect(visible()).toBe(known.app);
    expect(fileName).not.toHaveBeenCalledWith(known.app);
    now++;
    setApps([]);
    expect(visible()).toBeUndefined();
    expect(host.querySelector(".protect-group-toggle b")?.textContent).toBe("1");
    now = cutoff - 1;
    setApps([]);
    expect(visible()).toBe(known.app);
    setInventoryRows([{ ...known, installed: false }]);
    expect(visible()).toBeUndefined();
    setInventoryRows([known]);
    expect(visible()).toBe(known.app);
    now = cutoff + 1;
    setApps([{
      app: known.app, name: null, online: true, connections: 1,
      rate_sent: 0, rate_recv: 30, total: { sent: 0, recv: 30 }, hosts: [], processes: [],
    }]);
    expect(visible()).toBe(known.app);
    expect(host.querySelector(".protect-table tbody")?.textContent).toContain("30 B/s");
    setApps([]);
    expect(visible()).toBeUndefined();
  } finally {
    dispose();
    host.remove();
    vi.restoreAllMocks();
  }
});
