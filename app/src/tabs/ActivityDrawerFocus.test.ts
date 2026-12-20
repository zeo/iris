// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { engine, type AppSample, type Conn } from "../lib/engine";
import { Activity } from "./Activity";

vi.mock("../lib/host", () => ({ invoke: vi.fn(async () => null), listen: vi.fn(), openUrl: vi.fn() }));

const conn: Conn = {
  remote: { addr: "192.0.2.1", port: 443, protocol: "tcp" }, local_port: 12345,
  host: null, direction: "outbound", state: "active", rate_sent: 0, rate_recv: 0,
};
const traffic = { online: true, rate_sent: 0, rate_recv: 0, total: { sent: 0, recv: 0 } };
const samples = (conns: Conn[]): AppSample[] => [{
  ...traffic, app: "/fixture/editor", name: "Editor", connections: conns.length, hosts: [],
  processes: [{ ...traffic, pid: 42, service: null, conns }],
}];

const host = document.createElement("div");
let dispose: () => void;
let removeConnection: () => void;

beforeEach(() => {
  const [apps, setApps] = createSignal(samples([conn]));
  removeConnection = () => setApps(samples([]));
  vi.spyOn(engine, "apps").mockImplementation(apps);
  document.body.append(host);
  dispose = render(Activity, host);
  host.querySelector<HTMLTableRowElement>(".app-row")!.click();
  host.querySelector<HTMLTableRowElement>(".proc-row")!.click();
});

afterEach(() => {
  dispose();
  host.remove();
  vi.restoreAllMocks();
});

const search = () => host.querySelector<HTMLInputElement>('input[aria-label="Filter apps"]')!;
const drawer = () => host.querySelector<HTMLElement>(".details");
const close = () => drawer()?.querySelector<HTMLButtonElement>(".details-head button");
const key = (target: EventTarget, name: string) => target.dispatchEvent(new KeyboardEvent("keydown", { key: name, bubbles: true, cancelable: true }));

function openWithKeyboard() {
  const row = host.querySelector<HTMLTableRowElement>(".conn-row")!;
  row.focus();
  expect(document.activeElement).toBe(row);
  key(row, "Enter");
  return row;
}

it("moves focus into the connection drawer and returns it to the same row on Escape", () => {
  const row = openWithKeyboard();
  expect(drawer()).not.toBeNull();
  expect(document.activeElement).toBe(close());
  expect(close()?.getAttribute("aria-label")).toBe("Close connection details");
  const label = drawer()?.getAttribute("aria-labelledby");
  expect(label).toBe(drawer()?.querySelector("h3")?.id);
  expect(label).toBeTruthy();

  key(close()!, "Escape");
  expect(drawer()).toBeNull();
  expect(document.activeElement).toBe(row);
});

it("returns focus to Activity search if the original connection row disappears", () => {
  const row = openWithKeyboard();
  expect(document.activeElement).toBe(close());
  removeConnection();
  expect(row.isConnected).toBe(false);

  close()!.click();
  expect(drawer()).toBeNull();
  expect(document.activeElement).toBe(search());
});

it("does not steal focus on Escape after the user has left the non-modal drawer", () => {
  openWithKeyboard();
  search().focus();
  key(search(), "Escape");
  expect(drawer()).toBeNull();
  expect(document.activeElement).toBe(search());
});
