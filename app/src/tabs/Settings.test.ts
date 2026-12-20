// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { invoke, openUrl } from "../lib/host";
import { Settings } from "./Settings";

vi.mock("../lib/host", () => ({
  invoke: vi.fn(async () => undefined),
  listen: vi.fn(),
  openUrl: vi.fn(async () => undefined),
}));

const root = document.createElement("div");
let dispose: () => void;

const about = () => Array.from(root.querySelectorAll(".set-group"))
  .find((group) => group.querySelector(".set-section")?.textContent === "About")!;
const button = (label: string) => Array.from(about().querySelectorAll("button"))
  .find((item) => item.textContent?.trim() === label);
const checkButton = () => button("Check for updates")!;
const installButton = () => button("Install and restart");
const status = () => about().querySelector('[role="status"]')?.textContent;
const callCount = (command: string) => vi.mocked(invoke).mock.calls.filter(([name]) => name === command).length;

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(invoke).mockResolvedValue(undefined);
  vi.mocked(openUrl).mockResolvedValue(undefined);
  document.body.append(root);
  dispose = render(Settings, root);
});

afterEach(() => {
  dispose();
  root.remove();
});

describe("Settings updates", () => {
  it("only starts an available update on an explicit install click", async () => {
    const release = Promise.withResolvers<{ version: string }>();
    const installation = Promise.withResolvers<void>();
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "check_installer_update") return release.promise;
      if (command === "install_installer_update") return installation.promise;
    });

    checkButton().click();
    expect(checkButton().disabled).toBe(true);
    expect(status()).toBe("Checking for updates…");
    expect(installButton()).toBeUndefined();
    checkButton().click();
    expect(callCount("check_installer_update")).toBe(1);

    release.resolve({ version: "0.4.0" });
    await vi.waitFor(() => expect(status()).toBe("Version 0.4.0 is available."));
    expect(callCount("install_installer_update")).toBe(0);

    installButton()!.click();
    expect(status()).toBe("Starting the update to 0.4.0…");
    expect(installButton()!.disabled).toBe(true);
    expect(checkButton().disabled).toBe(true);
    installButton()!.click();
    checkButton().click();
    installation.resolve();
    await installation.promise;
    expect(callCount("install_installer_update")).toBe(1);
    expect(callCount("check_installer_update")).toBe(1);
  });

  it("clears the previous offer when a fresh check finds no update", async () => {
    let update: { version: string } | null = { version: "0.4.0" };
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "check_installer_update") return update;
    });

    checkButton().click();
    await vi.waitFor(() => expect(installButton()).toBeDefined());
    update = null;
    checkButton().click();
    expect(installButton()).toBeUndefined();
    await vi.waitFor(() => expect(status()).toBe("You are on the latest version."));
    expect(installButton()).toBeUndefined();
    expect(callCount("install_installer_update")).toBe(0);
  });

  it("makes the releases page an explicit choice after a check fails", async () => {
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "check_installer_update") throw new Error("offline");
    });

    checkButton().click();
    await vi.waitFor(() => expect(status()).toBe("Could not check for updates."));
    expect(installButton()).toBeUndefined();
    expect(openUrl).not.toHaveBeenCalled();
    expect(callCount("install_installer_update")).toBe(0);

    button("View releases")!.click();
    expect(openUrl).toHaveBeenCalledWith("https://github.com/zeo/iris/releases/latest");
  });

  it("keeps a failed install available for retry without opening a browser", async () => {
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "check_installer_update") return { version: "0.4.0" };
      if (command === "install_installer_update" && callCount(command) === 1) {
        throw new Error("installer unavailable");
      }
    });

    checkButton().click();
    await vi.waitFor(() => expect(installButton()).toBeDefined());
    installButton()!.click();
    await vi.waitFor(() => expect(status()).toBe("Could not start the update to 0.4.0. You can try again."));
    expect(openUrl).not.toHaveBeenCalled();
    expect(installButton()!.disabled).toBe(false);

    installButton()!.click();
    expect(callCount("install_installer_update")).toBe(2);
  });
});
