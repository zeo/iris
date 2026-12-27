// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { invoke } from "../lib/host";
import { ConnectionPrompt } from "./ConnectionPrompt";

const mock = vi.hoisted(() => ({ refresh: undefined as (() => Promise<void>) | undefined }));

vi.mock("../lib/host", () => ({
  invoke: vi.fn(),
  listen: vi.fn(async (name: string, handler: () => Promise<void>) => {
    if (name === "connection-prompts-refresh") mock.refresh = handler;
    return () => {};
  }),
}));

const host = document.createElement("div");
const outside = document.createElement("button");
const initial = { id: 1, title: "Data plan notice", body: "A new period started." };
let notice: typeof initial;
let dispose: () => void;

beforeEach(() => {
  vi.stubGlobal("ResizeObserver", class {
    observe() {}
    unobserve() {}
    disconnect() {}
  });
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  vi.mocked(invoke).mockClear();
  notice = initial;
  vi.mocked(invoke).mockImplementation(async (name) => {
    if (name === "prompt_cards") return { decisions: [], info: [{ ...notice }], error: null };
  });
  document.body.append(outside, host);
  dispose = render(ConnectionPrompt, host);
});

afterEach(() => {
  dispose();
  host.remove();
  outside.remove();
  mock.refresh = undefined;
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const advance = (ms: number) => vi.advanceTimersByTimeAsync(ms);
const card = () => host.querySelector<HTMLElement>(".connection-prompt.info");
const dismiss = () => card()?.querySelector<HTMLButtonElement>('button[aria-label^="Dismiss"]');
const wasDismissed = () => vi.mocked(invoke).mock.calls.some(([name]) => name === "dismiss_info_card");

it("keeps a non-actionable card focused across refresh and resumes its timeout on blur", async () => {
  await advance(0);
  const button = dismiss()!;
  button.focus();
  expect(document.activeElement).toBe(button);
  await advance(4_000);
  notice = { ...initial, body: "Updated note for the same card." };
  await mock.refresh!();
  expect(dismiss()).toBe(button);
  expect(document.activeElement).toBe(button);
  await advance(8_000);
  expect(card()?.textContent ?? "").toContain("Updated note for the same card.");
  expect(wasDismissed()).toBe(false);
  expect(button.getAttribute("aria-label")).toBe("Dismiss Data plan notice");

  outside.focus();
  await advance(7_999);
  expect(card()).not.toBeNull();
  await advance(1);
  expect(card()).toBeNull();
  expect(invoke).toHaveBeenCalledWith("dismiss_info_card", { id: initial.id });
});

it("does not resume a card timer until both keyboard focus and pointer hover leave", async () => {
  await advance(0);
  card()!.dispatchEvent(new Event("pointerenter"));
  dismiss()!.focus();
  outside.focus();
  await advance(8_000);
  expect(card()).not.toBeNull();

  dismiss()!.focus();
  card()!.dispatchEvent(new Event("pointerleave"));
  await advance(8_000);
  expect(card()).not.toBeNull();
  expect(wasDismissed()).toBe(false);

  outside.focus();
  await advance(8_000);
  expect(card()).toBeNull();
});

it("keeps the normal timeout when the same unfocused notification is refreshed", async () => {
  await advance(4_000);
  const first = card();
  expect(first).not.toBeNull();
  notice = { ...initial, body: "Refreshed." };
  await mock.refresh!();
  expect(card()).toBe(first);
  await advance(3_999);
  expect(card()).toBe(first);
  await advance(1);
  expect(card()).toBeNull();
  expect(invoke).toHaveBeenCalledWith("dismiss_info_card", { id: initial.id });
});
