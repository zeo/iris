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
    if (command === "set_tray_graph") return mock.change(args);
  }),
  listen: vi.fn(),
  openUrl: vi.fn(),
}));

it("keeps the confirmed tray graph setting until a save succeeds and allows a retry", async () => {
  const failed = Promise.withResolvers<void>();
  const saved = Promise.withResolvers<void>();
  mock.change.mockReturnValueOnce(failed.promise).mockReturnValueOnce(saved.promise);
  const root = document.createElement("div");
  document.body.append(root);
  const dispose = render(Settings, root);
  const toggle = root.querySelector<HTMLButtonElement>('[role="switch"][aria-label="Live graph in the tray"]')!;
  const checked = () => toggle.getAttribute("aria-checked");
  const disabled = () => toggle.getAttribute("aria-disabled");
  const message = (text: string) => Array.from(root.querySelectorAll('[role="status"]'))
    .some((node) => node.textContent?.includes(text));
  try {
    toggle.click();
    expect(mock.change).not.toHaveBeenCalled();
    expect(disabled()).toBe("true");
    mock.preferences.resolve({ notifications: true, tray_graph: false, info_cards: {} });
    await vi.waitFor(() => expect(disabled()).toBe("false"));
    expect(checked()).toBe("false");

    toggle.focus();
    toggle.click();
    expect(mock.change).toHaveBeenLastCalledWith({ enabled: true });
    expect(checked()).toBe("false");
    expect(disabled()).toBe("true");
    expect(message("Changing the live tray graph")).toBe(true);
    toggle.click();
    expect(mock.change).toHaveBeenCalledTimes(1);

    failed.reject(new Error("host unavailable"));
    await vi.waitFor(() => expect(message("Could not confirm the live tray graph change")).toBe(true));
    expect(checked()).toBe("false");
    expect(disabled()).toBe("false");
    expect(document.activeElement).toBe(toggle);

    toggle.click();
    expect(mock.change).toHaveBeenCalledTimes(2);
    expect(mock.change).toHaveBeenLastCalledWith({ enabled: true });
    saved.resolve();
    await vi.waitFor(() => expect(checked()).toBe("true"));
    expect(disabled()).toBe("false");
    expect(message("Could not confirm the live tray graph change")).toBe(false);
  } finally {
    mock.preferences.resolve(undefined);
    failed.resolve();
    saved.resolve();
    dispose();
    root.remove();
  }
});

it("waits for the legacy tray preference to be migrated before allowing new writes", async () => {
  vi.resetModules();
  mock.preferences = Promise.withResolvers<unknown>();
  const migrated = Promise.withResolvers<void>();
  mock.change.mockReset().mockReturnValueOnce(migrated.promise);
  localStorage.setItem("settings.trayGraph", "false");
  const { Settings: FreshSettings } = await import("./Settings");
  const root = document.createElement("div");
  document.body.append(root);
  const dispose = render(FreshSettings, root);
  const toggle = root.querySelector<HTMLButtonElement>('[role="switch"][aria-label="Live graph in the tray"]')!;
  try {
    mock.preferences.resolve(null);
    await vi.waitFor(() => expect(mock.change).toHaveBeenCalledWith({ enabled: false }));
    expect(toggle.getAttribute("aria-disabled")).toBe("true");
    expect(root.querySelector('[aria-label="show on screen"] button')?.getAttribute("aria-disabled")).toBe("false");
    toggle.click();
    expect(mock.change).toHaveBeenCalledTimes(1);

    migrated.resolve();
    await vi.waitFor(() => expect(toggle.getAttribute("aria-checked")).toBe("false"));
    expect(toggle.getAttribute("aria-disabled")).toBe("false");
    expect(localStorage.getItem("settings.trayGraph")).toBeNull();
  } finally {
    migrated.resolve();
    localStorage.removeItem("settings.trayGraph");
    dispose();
    root.remove();
  }
});
