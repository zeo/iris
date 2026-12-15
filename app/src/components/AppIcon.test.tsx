// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { invoke } from "../lib/host";
import { AppIcon } from "./AppIcon";

vi.mock("../lib/host", () => ({ invoke: vi.fn() }));

it("bounds old icons while preserving visible ones, shared reads and late replies", async () => {
  const calls = new Map<string, number>();
  const pending = Promise.withResolvers<string>();
  vi.mocked(invoke).mockImplementation(async (_, args) => {
    const { path } = args as { path: string };
    calls.set(path, (calls.get(path) ?? 0) + 1);
    if (path === "/slow") return pending.promise;
    if (path === "/none") return null;
    return "data:," + path.slice(1);
  });
  const [path, setPath] = createSignal("/slow");
  const host = document.createElement("div");
  const dispose = render(() => <><AppIcon path="/pinned" /><AppIcon path={path()} /></>, host);
  const show = async (value: string) => {
    setPath(value);
    await Promise.resolve();
    await Promise.resolve();
  };
  try {
    await show("/first");
    await show("/slow");
    expect(calls.get("/slow")).toBe(1);
    await show("/second");
    pending.resolve("data:,slow");
    await vi.waitFor(() => expect(host.querySelectorAll("img")[1]?.src).toBe("data:,second"));
    for (let i = 0; i < 160; i++) await show("/row-" + i);
    expect(host.querySelector("img")?.src).toBe("data:,pinned");
    await show("/pinned");
    expect(calls.get("/pinned")).toBe(1);
    await show("/row-159");
    expect(calls.get("/row-159")).toBe(1);
    await show("/first");
    expect(calls.get("/first")).toBe(2);
    expect(host.querySelectorAll("img")[1]?.src).toBe("data:,first");
    await show("/none");
    expect(host.querySelectorAll("img")).toHaveLength(1);
    await show("/pinned");
    await show("/none");
    expect(calls.get("/none")).toBe(1);
  } finally {
    pending.resolve("data:,slow");
    dispose();
  }
});

it("displays an oversized theme icon without retaining it after unmount", async () => {
  const data = "data:," + "a".repeat(300_000);
  vi.mocked(invoke).mockClear().mockResolvedValue(data);
  for (let i = 0; i < 2; i++) {
    const host = document.createElement("div");
    const dispose = render(() => <AppIcon path="/large" />, host);
    try {
      await vi.waitFor(() => expect(host.querySelector("img")?.getAttribute("src")?.length).toBe(data.length));
    } finally {
      dispose();
    }
  }
  expect(invoke).toHaveBeenCalledTimes(2);
});

it("bounds host reads, drops abandoned work and drains shared icons after failures", async () => {
  const started: string[] = [];
  const firstWave = Promise.withResolvers<string>();
  vi.mocked(invoke).mockImplementation(async (_, args) => {
    const { path } = args as { path: string };
    started.push(path);
    if (path.startsWith("/busy-")) return firstWave.promise;
    return "data:," + path.slice(1);
  });
  const [last, setLast] = createSignal("/abandoned");
  const host = document.createElement("div");
  const dispose = render(() => (
    <>
      {Array.from({ length: 8 }, (_, i) => <AppIcon path={"/busy-" + i} />)}
      <AppIcon path={last()} />
      <AppIcon path="/shared" />
    </>
  ), host);
  try {
    expect(started).toHaveLength(8);
    setLast("/shared");
    firstWave.reject(new Error("host unavailable"));
    await vi.waitFor(() => expect(host.querySelectorAll("img")).toHaveLength(2));
    expect(started).not.toContain("/abandoned");
    expect(started.filter((path) => path === "/shared")).toHaveLength(1);
    expect(host.querySelector("img")?.src).toBe("data:,shared");
    setLast("/abandoned");
    await vi.waitFor(() => expect(host.querySelector("img")?.src).toBe("data:,abandoned"));
    expect(started.filter((path) => path === "/abandoned")).toHaveLength(1);
  } finally {
    firstWave.resolve("");
    dispose();
  }
});

it("renders active and recently cached icons on the first pass, before effects run", async () => {
  vi.mocked(invoke).mockClear().mockResolvedValue("data:,warm");
  const path = "/warm-remount";
  const host = document.createElement("div");
  const dispose = render(() => <AppIcon path={path} />, host);
  const checkFirstPass = () => {
    const target = document.createElement("div");
    let first: string | undefined;
    const unmount = render(() => {
      const row = <div><AppIcon path={path} /></div> as HTMLDivElement;
      first = row.querySelector("img")?.src;
      return row;
    }, target);
    try {
      expect(first).toBe("data:,warm");
      expect(target.querySelector("img")?.src).toBe(first);
      expect(invoke).toHaveBeenCalledTimes(1);
    } finally {
      unmount();
    }
  };
  try {
    await vi.waitFor(() => expect(host.querySelector("img")?.src).toBe("data:,warm"));
    checkFirstPass();
  } finally {
    dispose();
  }
  checkFirstPass();
});
