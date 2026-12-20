// @vitest-environment jsdom
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { Settings } from "./Settings";

const mock = vi.hoisted(() => ({
  change: vi.fn(),
  preferences: Promise.withResolvers<unknown>(),
}));

vi.mock("../lib/host", () => ({
  invoke: vi.fn(async (command: string, args: unknown) => {
    if (command === "host_prefs") return mock.preferences.promise;
    if (command === "set_notifications_enabled") return mock.change(args);
  }),
  listen: vi.fn(),
  openUrl: vi.fn(),
}));

it("keeps the last confirmed Info cards setting when the host rejects the change", async () => {
  const rejected = Promise.withResolvers<void>();
  const accepted = Promise.withResolvers<void>();
  mock.change.mockReturnValueOnce(rejected.promise).mockReturnValueOnce(accepted.promise);
  const root = document.createElement("div");
  document.body.append(root);
  const dispose = render(Settings, root);
  const group = () => Array.from(root.querySelectorAll(".set-group"))
    .find((item) => item.querySelector(".set-section")?.textContent === "Notifications")!;
  const toggle = () => group().querySelector<HTMLButtonElement>('[role="switch"][aria-label="Info cards"]')!;
  const cards = () => group().querySelector('[aria-label="First-seen apps"]');
  const notice = () => group().querySelector('[role="status"]')?.textContent ?? "";
  try {
    expect(toggle().getAttribute("aria-disabled")).toBe("true");
    toggle().click();
    expect(mock.change).not.toHaveBeenCalled();
    mock.preferences.resolve({ notifications: false, tray_graph: true, info_cards: {} });
    await vi.waitFor(() => expect(toggle().getAttribute("aria-checked")).toBe("false"));
    expect(cards()).toBeNull();
    toggle().focus();
    toggle().click();

    expect(mock.change).toHaveBeenCalledWith({ enabled: true });
    expect(toggle().getAttribute("aria-checked")).toBe("false");
    expect(toggle().getAttribute("aria-disabled")).toBe("true");
    expect(cards()).toBeNull();
    toggle().click();
    expect(mock.change).toHaveBeenCalledTimes(1);

    rejected.reject(new Error("host unavailable"));
    await vi.waitFor(() => expect(notice()).toContain("Could not confirm the Info cards change"));
    expect(toggle().getAttribute("aria-checked")).toBe("false");
    expect(cards()).toBeNull();
    expect(document.activeElement).toBe(toggle());

    toggle().click();
    expect(mock.change).toHaveBeenLastCalledWith({ enabled: true });
    expect(toggle().getAttribute("aria-checked")).toBe("false");
    accepted.resolve();
    await vi.waitFor(() => expect(toggle().getAttribute("aria-checked")).toBe("true"));
    expect(cards()).not.toBeNull();
    expect(notice()).toBe("");
  } finally {
    rejected.resolve();
    accepted.resolve();
    dispose();
    root.remove();
  }
});
