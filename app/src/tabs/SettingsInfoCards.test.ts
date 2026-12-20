// @vitest-environment jsdom
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { Settings } from "./Settings";

const change = vi.hoisted(() => vi.fn());

vi.mock("../lib/host", () => ({
  invoke: vi.fn(async (command: string, args: unknown) => {
    if (command === "host_prefs") return { notifications: true, tray_graph: true, info_cards: { quota: false } };
    if (command === "set_info_cards") return change(args);
  }),
  listen: vi.fn(),
  openUrl: vi.fn(),
}));

it("keeps rejected category changes out of the next confirmed Info cards map", async () => {
  const rejected = Promise.withResolvers<void>();
  const accepted = Promise.withResolvers<void>();
  change.mockReturnValueOnce(rejected.promise).mockReturnValueOnce(accepted.promise).mockResolvedValueOnce(undefined);
  const root = document.createElement("div");
  document.body.append(root);
  const dispose = render(Settings, root);
  const toggle = (name: string) => root.querySelector<HTMLButtonElement>(`[role="switch"][aria-label="${name}"]`)!;
  const quota = () => toggle("Data quotas");
  const watchers = () => toggle("Watcher alerts");
  try {
    await vi.waitFor(() => expect(quota()?.getAttribute("aria-checked")).toBe("false"));
    expect(watchers().getAttribute("aria-checked")).toBe("true");
    quota().focus();
    quota().click();

    expect(change).toHaveBeenLastCalledWith({ cards: expect.objectContaining({ quota: true, watch: true }) });
    expect(quota().getAttribute("aria-checked")).toBe("false");
    expect(watchers().getAttribute("aria-disabled")).toBe("true");
    watchers().click();
    expect(change).toHaveBeenCalledTimes(1);

    rejected.reject(new Error("host unavailable"));
    await vi.waitFor(() => expect(root.textContent).toContain("Could not confirm the Info card change for Data quotas"));
    expect(quota().getAttribute("aria-checked")).toBe("false");
    expect(document.activeElement).toBe(quota());

    watchers().click();
    expect(change).toHaveBeenLastCalledWith({ cards: expect.objectContaining({ quota: false, watch: false }) });
    expect(watchers().getAttribute("aria-checked")).toBe("true");
    accepted.resolve();
    await vi.waitFor(() => expect(watchers().getAttribute("aria-checked")).toBe("false"));
    expect(quota().getAttribute("aria-checked")).toBe("false");

    quota().click();
    await vi.waitFor(() => expect(quota().getAttribute("aria-checked")).toBe("true"));
    expect(change).toHaveBeenLastCalledWith({ cards: expect.objectContaining({ quota: true, watch: false }) });
    expect(root.textContent).not.toContain("Could not confirm the Info card change");
  } finally {
    rejected.resolve();
    accepted.resolve();
    dispose();
    root.remove();
  }
});
