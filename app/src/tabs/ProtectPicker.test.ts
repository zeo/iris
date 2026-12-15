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

it("keeps unchanged picker choices and focus without retaining closed or replaced rows", async () => {
  const [apps, setApps] = createSignal<AppSample[]>([
    { ...sample("/first"), name: "First Δ" },
    { ...sample("/second"), name: "Second" },
  ]);
  vi.spyOn(engine, "apps").mockImplementation(apps);
  vi.mocked(invoke).mockResolvedValue([]);
  await refreshRules();
  const root = document.createElement("div");
  document.body.append(root);
  const dispose = render(Protect, root);
  const choices = () => Array.from(root.querySelectorAll<HTMLButtonElement>(".picker-row"));
  const names = () => choices().map((button) => button.querySelector(".name")!.textContent);
  const open = () => root.querySelector<HTMLButtonElement>(".protect-command button")!.click();
  const close = () => root.querySelector<HTMLButtonElement>('.picker-head [aria-label="close"]')!.click();
  try {
    open();
    const [first, second] = choices();
    second.focus();
    expect(document.activeElement).toBe(second);
    setApps((items) => items.map((item, index) => ({
      ...item, rate_recv: 900 + index, hosts: ["fresh.example.invalid"],
    })));
    expect(choices()).toEqual([first, second]);
    expect(document.activeElement).toBe(second);
    setApps([
      { ...sample("/second"), name: "Second renamed" },
      { ...sample("/first"), name: "First Δ" },
      { ...sample("/first"), name: "Duplicate display row" },
    ]);
    expect(names()).toEqual(["Second renamed", "First Δ", "Duplicate display row"]);
    expect(choices()[0]).not.toBe(second);
    const replaced = choices();
    close();
    expect(choices()).toEqual([]);
    setApps([{ ...sample("/second"), name: "Latest second" }]);
    open();
    expect(names()).toEqual(["Latest second"]);
    expect(choices()[0]).not.toBe(replaced[0]);
    expect(vi.mocked(invoke).mock.calls.filter(([name]) => name === "rule_add" || name === "set_cap")).toEqual([]);
  } finally {
    dispose();
    root.remove();
    vi.restoreAllMocks();
  }
});

