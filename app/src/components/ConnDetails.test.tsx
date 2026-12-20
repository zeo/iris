// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { Conn } from "../lib/engine";
import { ConnDetails } from "./ConnDetails";

vi.mock("../lib/host", () => ({ invoke: vi.fn(async () => null), listen: vi.fn(), openUrl: vi.fn() }));

const conn = (addr: string): Conn => ({
  remote: { addr, port: 443, protocol: "tcp" }, local_port: 12345,
  host: null, direction: "outbound", state: "active", rate_sent: 0, rate_recv: 0,
});
const firstAddress = "192.0.2.1:443";
const host = document.createElement("div");
const onClose = vi.fn();
let dispose: () => void;
let priorClipboard: PropertyDescriptor | undefined;

function setClipboard(value: { writeText: (text: string) => Promise<void> } | undefined) {
  Object.defineProperty(navigator, "clipboard", { configurable: true, value });
}

function mount() {
  const [selected, setSelected] = createSignal(conn("192.0.2.1"));
  document.body.append(host);
  dispose = render(() => <ConnDetails app="Editor" conn={selected()} onClose={onClose} />, host);
  return setSelected;
}

const button = () => Array.from(host.querySelectorAll("button")).find((item) => item.textContent?.trim() === "Copy address")!;
const status = () => host.querySelector('[role="status"]')?.textContent ?? "";
const manual = () => host.querySelector<HTMLInputElement>('input[aria-label="Address to copy"]');

beforeEach(() => {
  priorClipboard = Object.getOwnPropertyDescriptor(navigator, "clipboard");
  onClose.mockClear();
});

afterEach(() => {
  dispose();
  host.remove();
  if (priorClipboard) Object.defineProperty(navigator, "clipboard", priorClipboard);
  else Reflect.deleteProperty(navigator, "clipboard");
});

it("only confirms the selected address was copied once the clipboard write succeeds", async () => {
  const pending = Promise.withResolvers<void>();
  const writeText = vi.fn(() => pending.promise);
  setClipboard({ writeText });
  mount();
  button().focus();
  button().click();

  expect(writeText).toHaveBeenCalledWith(firstAddress);
  expect(status()).toBe("Copying address…");
  expect(document.activeElement).toBe(button());
  button().click();
  expect(writeText).toHaveBeenCalledTimes(1);
  pending.resolve();
  await vi.waitFor(() => expect(status()).toBe("Address copied."));
  expect(manual()).toBeNull();
  expect(onClose).not.toHaveBeenCalled();
});

it("offers the same address for manual copying when clipboard permission is denied and allows a retry", async () => {
  const writeText = vi.fn<(text: string) => Promise<void>>()
    .mockRejectedValueOnce(new DOMException("Clipboard denied", "NotAllowedError"))
    .mockResolvedValueOnce(undefined);
  setClipboard({ writeText });
  mount();
  button().focus();
  button().click();

  await vi.waitFor(() => expect(status()).toContain("Could not copy the address"));
  expect(manual()?.value).toBe(firstAddress);
  expect(manual()?.readOnly).toBe(true);
  expect(document.activeElement).toBe(button());
  expect(onClose).not.toHaveBeenCalled();
  button().click();
  await vi.waitFor(() => expect(status()).toBe("Address copied."));
  expect(manual()).toBeNull();
  expect(writeText).toHaveBeenCalledTimes(2);
});

it("offers manual copying when clipboard support is missing", () => {
  setClipboard(undefined);
  mount();
  button().click();

  expect(status()).toContain("Could not copy the address");
  expect(manual()?.value).toBe(firstAddress);
  expect(onClose).not.toHaveBeenCalled();
});

it("ignores a previous clipboard failure after the selected endpoint changes", async () => {
  const previous = Promise.withResolvers<void>();
  const writeText = vi.fn<(text: string) => Promise<void>>()
    .mockReturnValueOnce(previous.promise)
    .mockResolvedValueOnce(undefined);
  setClipboard({ writeText });
  const select = mount();
  button().click();
  select(conn("192.0.2.2"));
  expect(status()).toBe("");
  button().click();
  expect(writeText).toHaveBeenLastCalledWith("192.0.2.2:443");
  await vi.waitFor(() => expect(status()).toBe("Address copied."));

  previous.reject(new DOMException("Clipboard denied", "NotAllowedError"));
  await previous.promise.catch(() => {});
  expect(status()).toBe("Address copied.");
  expect(manual()).toBeNull();
  expect(onClose).not.toHaveBeenCalled();
});
