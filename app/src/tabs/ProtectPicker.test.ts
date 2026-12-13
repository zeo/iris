// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { engine, type AppSample } from "../lib/engine";
import { invoke } from "../lib/host";
import { refreshRules } from "../lib/rules";
import { Protect } from "./Protect";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), revealItemInDir: vi.fn() }));

const sample = (app: string): AppSample => ({
  app, name: null, online: true, rate_sent: 0, rate_recv: 0,
  total: { sent: 0, recv: 0 }, hosts: [], processes: [], connections: 0,
});

it("indexes picker exclusions only while open and uses current apps and rules on reopen", async () => {
  const [apps, setApps] = createSignal<AppSample[]>([]);
  vi.spyOn(engine, "apps").mockImplementation(apps);
  const direction = vi.fn(() => "outbound");
  let covered = "/first";
  vi.mocked(invoke).mockImplementation(async (name) => {
    if (name === "list_rules") return [{
      id: 1, enabled: true, filter_ids: [1],
      rule: { app: covered, action: "allow", get direction() { return direction(); } },
    }];
    if (name === "list_caps") return [];
    return null;
  });
  await refreshRules();

  const root = document.createElement("div");
  document.body.append(root);
  const dispose = render(Protect, root);
  const showPicker = () => root.querySelector<HTMLButtonElement>(".protect-command button")!.click();
  const names = () => Array.from(root.querySelectorAll(".picker-row .name"), (el) => el.textContent);
  try {
    // Keep the table from reading the rule for its own decision controls.
    const search = root.querySelector<HTMLInputElement>(".protect-search input")!;
    search.value = "not-in-the-table";
    search.dispatchEvent(new Event("input", { bubbles: true }));
    direction.mockClear();
    setApps([sample("/first"), sample("/second")]);
    expect(direction).not.toHaveBeenCalled();

    showPicker();
    expect(names()).toEqual(["second"]);
    direction.mockClear();
    setApps([sample("/first"), sample("/third")]);
    expect(names()).toEqual(["third"]);
    expect(direction).not.toHaveBeenCalled();

    root.querySelector<HTMLButtonElement>('.picker-head [aria-label="close"]')!.click();
    covered = "/third";
    await refreshRules();
    setApps([sample("/third"), sample("/last")]);
    expect(direction).not.toHaveBeenCalled();
    showPicker();
    expect(names()).toEqual(["last"]);
    root.querySelectorAll<HTMLButtonElement>('[aria-label="direction"] button')[1].click();
    expect(names()).toEqual(["third", "last"]);
  } finally {
    dispose();
    root.remove();
    vi.restoreAllMocks();
  }
});
