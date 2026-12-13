// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { engine } from "../lib/engine";
import { invoke } from "../lib/host";
import { isBlocked } from "../lib/rules";
import { Protect } from "./Protect";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), revealItemInDir: vi.fn() }));

it("refreshes Protect on reconnect without replacing edits or accepting older replies", async () => {
  const [online, setOnline] = createSignal(false);
  vi.spyOn(engine, "online").mockImplementation(online);
  const old = Promise.withResolvers<void>();
  let version = "first";
  const reads = ["list_rules", "list_apps", "list_proposals"];
  vi.mocked(invoke).mockImplementation(async (name) => {
    if (name === "list_caps") return [];
    if (!reads.includes(name)) return null;
    const label = version;
    if (label === "delayed") await old.promise;
    const app = "/fixture-" + label;
    const rule = { app, direction: "outbound", action: "block" };
    if (name === "list_apps") return [{ app, name: "App " + label, installed: true, last_seen: Date.now() }];
    if (name === "list_rules") return [{ id: 1, rule, enabled: true, filter_ids: [1] }];
    return [{ id: 2, source: "fixture", rule, reason: "Proposal " + label, state: "pending" }];
  });

  const root = document.createElement("div");
  document.body.append(root);
  const dispose = render(Protect, root);
  const calls = () => vi.mocked(invoke).mock.calls.map(([name]) => name);
  const visible = (label: string) => {
    expect(root.querySelector(".protect-app-meta b")?.textContent).toBe("App " + label);
    expect(root.querySelector(".proposal-entry small")?.textContent).toContain("Proposal " + label);
    expect(isBlocked("/fixture-" + label)).toBe(true);
  };
  try {
    setOnline(true);
    await vi.waitFor(() => visible("first"));

    root.querySelector<HTMLButtonElement>(".protect-command button.btn:not(.proposal-count)")!.click();
    const port = root.querySelector<HTMLInputElement>('[aria-label="Remote port"]')!;
    port.value = "8443";
    port.dispatchEvent(new Event("input", { bubbles: true }));
    setOnline(false);
    version = "delayed";
    setOnline(true);
    setOnline(false);
    version = "current";
    setOnline(true);
    setOnline(true);
    for (const name of reads) {
      expect(calls().filter((command) => command === name)).toHaveLength(3);
    }
    await vi.waitFor(() => visible("current"));

    old.resolve();
    await new Promise((resolve) => setTimeout(resolve, 0));
    visible("current");
    expect(isBlocked("/fixture-delayed")).toBe(false);
    expect(root.querySelector('[aria-label="Remote port"]')).toBe(port);
    expect(port.value).toBe("8443");
    expect(calls().every((name) => [...reads, "list_caps", "get_profiles", "app_icon"].includes(name))).toBe(true);
  } finally {
    old.resolve();
    dispose();
    root.remove();
    vi.restoreAllMocks();
  }
});
