// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { Alert } from "../lib/alerts";
import { ConnectionPrompt } from "./ConnectionPrompt";

const mock = vi.hoisted(() => ({ app: "", invoke: vi.fn() }));
vi.mock("../lib/host", () => ({ invoke: mock.invoke, listen: vi.fn(async () => () => undefined) }));

const alert = (): Alert => ({
  id: 4,
  at_ms: 0,
  acknowledged: false,
  kind: { kind: "new_app", app: mock.app, remote: { addr: "203.0.113.7", port: 443, protocol: "udp" }, direction: "inbound" },
});
const root = document.createElement("div");
let dispose: () => void;
const button = (label: string) =>
  Array.from(root.querySelectorAll("button")).find((item) => item.textContent?.trim() === label || item.ariaLabel === label);
const decided = () => mock.invoke.mock.calls.filter(([name]) => name === "decide_alert").length;

async function open(app: string) {
  mock.app = app;
  dispose = render(ConnectionPrompt, root);
  await vi.waitFor(() => expect(button("Block")).toBeDefined());
}

beforeEach(() => {
  vi.stubGlobal("ResizeObserver", class {
    observe() {}
    unobserve() {}
    disconnect() {}
  });
  document.body.append(root);
  mock.invoke.mockReset().mockImplementation(async (name: string) =>
    name === "prompt_cards" ? { decisions: [alert()], info: [], error: null } : undefined);
});
afterEach(() => {
  dispose();
  vi.unstubAllGlobals();
});

it("blocks a part of windows only on a second press that names it", async () => {
  await open("c:\\windows\\system32\\svchost.exe");
  button("Block")!.click();
  expect(decided()).toBe(0);
  expect(root.querySelector('[role="alert"]')?.textContent).toContain("part of Windows");
  button("Block anyway")!.click();
  await vi.waitFor(() => expect(decided()).toBe(1));
});

it("blocks any other app at once and leads to the control that quiets cards", async () => {
  await open("c:\\users\\a\\svchost.exe");
  button("Choose which alerts show")!.click();
  expect(mock.invoke).toHaveBeenCalledWith("open_alerts");
  button("Block")!.click();
  expect(decided()).toBe(1);
});
