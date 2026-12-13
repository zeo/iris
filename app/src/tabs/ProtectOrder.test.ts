// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import * as inventory from "../lib/apps";
import { engine, type AppSample } from "../lib/engine";
import { invoke } from "../lib/host";
import * as paths from "../lib/path";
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
    const next = { ...sample, rate_recv: 70, hosts: ["fresh.invalid"] };
    setApps([next]);
    // The last app is outside the visible window and needn't be labelled again.
    expect(fileName).not.toHaveBeenCalledWith(seed[59].app);
    expect(host.querySelector(".protect-table tbody")?.textContent).toContain("70 B/s");
    expect(host.querySelector(".remote-field")?.textContent).toBe("fresh.invalid");

    setKnown([seed[1], seed[0], ...seed.slice(2)]);
    expect(first()).toBe(seed[1].app);
    setApps([{ ...next, name: "00 earlier" }]);
    expect(first()).toBe(seed[0].app);
    search("fresh.invalid");
    expect(first()).toBe(seed[0].app);
    setApps([sample]);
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
