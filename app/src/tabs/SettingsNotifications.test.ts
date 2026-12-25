// @vitest-environment jsdom
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { initCardLevel } from "../lib/settings";
import { Settings } from "./Settings";

const mock = vi.hoisted(() => ({
  change: vi.fn(),
  preferences: Promise.withResolvers<unknown>(),
  listeners: new Map<string, (event: { payload: unknown }) => void>(),
}));

vi.mock("../lib/host", () => ({
  invoke: vi.fn(async (command: string, args: unknown) => {
    if (command === "host_prefs") return mock.preferences.promise;
    if (command === "set_card_level") return mock.change(args);
  }),
  listen: vi.fn(async (event: string, handler: (event: { payload: unknown }) => void) => {
    mock.listeners.set(event, handler);
    return () => undefined;
  }),
  openUrl: vi.fn(),
}));

it("keeps the last confirmed level when the host rejects a change, and follows the tray", async () => {
  const rejected = Promise.withResolvers<void>();
  const accepted = Promise.withResolvers<void>();
  mock.change.mockReturnValueOnce(rejected.promise).mockReturnValueOnce(accepted.promise);
  const root = document.createElement("div");
  document.body.append(root);
  const dispose = render(Settings, root);
  void initCardLevel();
  const group = () => Array.from(root.querySelectorAll(".set-group"))
    .find((item) => item.querySelector(".set-section")?.textContent === "Notifications")!;
  const level = (label: string) => Array.from(
    group().querySelectorAll<HTMLButtonElement>('[aria-label="show on screen"] button'),
  ).find((button) => button.textContent === label)!;
  const chosen = () => group().querySelector('[aria-label="show on screen"] [aria-pressed="true"]')?.textContent;
  const cards = () => group().querySelector('[aria-label="First-seen apps"]');
  const notice = () => group().querySelector('[role="status"]')?.textContent ?? "";
  try {
    expect(level("nothing").getAttribute("aria-disabled")).toBe("true");
    level("nothing").click();
    expect(mock.change).not.toHaveBeenCalled();
    mock.preferences.resolve({ notifications: false, prompts: true, tray_graph: true, info_cards: {} });
    await vi.waitFor(() => expect(chosen()).toBe("only questions"));
    expect(cards()).toBeNull();
    level("every alert").focus();
    level("every alert").click();

    expect(mock.change).toHaveBeenCalledWith({ level: "all" });
    expect(chosen()).toBe("only questions");
    expect(level("nothing").getAttribute("aria-disabled")).toBe("true");
    level("nothing").click();
    expect(mock.change).toHaveBeenCalledTimes(1);

    rejected.reject(new Error("host unavailable"));
    await vi.waitFor(() => expect(notice()).toContain("Could not confirm the change"));
    expect(chosen()).toBe("only questions");
    expect(cards()).toBeNull();
    expect(document.activeElement).toBe(level("every alert"));

    level("every alert").click();
    expect(chosen()).toBe("only questions");
    accepted.resolve();
    await vi.waitFor(() => expect(chosen()).toBe("every alert"));
    expect(cards()).not.toBeNull();

    mock.listeners.get("card-level")!({ payload: "off" });
    expect(chosen()).toBe("nothing");
    expect(cards()).toBeNull();
    expect(notice()).toContain("no cards");
  } finally {
    rejected.resolve();
    accepted.resolve();
    dispose();
    root.remove();
  }
});
