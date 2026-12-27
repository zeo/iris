// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ConnectionPrompt } from "./ConnectionPrompt";

const host = vi.hoisted(() => ({
  calls: [] as Array<{ name: string; args: Record<string, unknown> }>,
  waiting: [] as Array<() => void>,
  hold: false,
  alerts: [] as unknown[],
}));

vi.mock("../lib/host", () => ({
  listen: async () => () => undefined,
  invoke: (name: string, args: Record<string, unknown>) => {
    if (name === "prompt_cards") return Promise.resolve({ decisions: host.alerts, info: [], error: null });
    if (name !== "resize_connection_prompts" && name !== "set_prompt_hit_region") return Promise.resolve(null);
    host.calls.push({ name, args });
    return host.hold ? new Promise<void>((resolve) => host.waiting.push(resolve)) : Promise.resolve();
  },
}));

const alert = (id: number, app: string) => ({
  id,
  at_ms: 0,
  acknowledged: false,
  kind: { kind: "new_app", app, remote: { addr: "192.168.80.1", port: 443, protocol: "tcp" }, direction: "outbound" },
});
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

let resized: () => void;
let dispose: () => void;

beforeEach(async () => {
  vi.stubGlobal("ResizeObserver", class {
    constructor(callback: () => void) {
      resized = callback;
    }
    observe() {}
    unobserve() {}
    disconnect() {}
  });
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockReturnValue({ height: 250 } as DOMRect);
  host.alerts = [alert(3, "a.exe"), alert(2, "b.exe"), alert(1, "c.exe")];
  dispose = render(() => <ConnectionPrompt />, document.body);
  await settle();
});

afterEach(() => {
  host.hold = false;
  host.waiting.splice(0).forEach((resolve) => resolve());
  dispose();
  host.calls.length = 0;
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it("sends one region update at a time while cards are dismissed quickly", async () => {
  expect(host.calls.at(-1)).toEqual({ name: "set_prompt_hit_region", args: { heights: [250, 250, 250] } });
  host.calls.length = 0;
  host.hold = true;
  for (let left = 2; left; left--) {
    document.querySelector<HTMLButtonElement>('[aria-label="dismiss"]')!.click();
    await settle();
    expect(host.calls).toHaveLength(1);
  }
  while (host.waiting.length) {
    expect(host.waiting).toHaveLength(1);
    host.waiting.shift()!();
    await settle();
  }
  expect(host.calls.map(({ name, args }) => [name, args.count ?? args.heights])).toEqual([
    ["resize_connection_prompts", 2],
    ["set_prompt_hit_region", [250]],
    ["resize_connection_prompts", 1],
    ["set_prompt_hit_region", [250]],
  ]);
});

it("reports again when a card changes height", async () => {
  host.calls.length = 0;
  vi.mocked(HTMLElement.prototype.getBoundingClientRect).mockReturnValue({ height: 232 } as DOMRect);
  resized();
  await settle();
  expect(host.calls).toEqual([{ name: "set_prompt_hit_region", args: { heights: [232, 232, 232] } }]);
});
