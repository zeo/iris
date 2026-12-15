// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, describe, expect, it, vi } from "vitest";
import { engine } from "../lib/engine";
import { invoke } from "../lib/host";
import { Usage } from "./Usage";

vi.mock("../lib/host", () => ({
  invoke: vi.fn(async () => undefined),
  revealItemInDir: vi.fn(),
}));

const bytes = { sent: 5, recv: 10 };
const total = (app: string) => ({ app, ...bytes });
const root = document.createElement("div");
let dispose: () => void;

function mount() {
  document.body.append(root);
  dispose = render(Usage, root);
}

afterEach(() => {
  dispose();
  root.remove();
  localStorage.removeItem("usage.span");
  vi.restoreAllMocks();
  vi.resetAllMocks();
});

describe("Usage selection", () => {
  it("does not display or export the previous period while loading the next", async () => {
    const week = Promise.withResolvers<unknown[]>();
    let day = true;
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals") return day ? [total("/old")] : week.promise;
      if (command === "get_adapter_usage") {
        return day ? [{ kind: "wifi", bytes }] : week.promise.then(() => []);
      }
    });
    mount();
    const exportButton = root.querySelector<HTMLButtonElement>(".actions .btn")!;
    await vi.waitFor(() => expect(exportButton.disabled).toBe(false));
    expect(root.textContent).toContain("Wi-Fi");

    day = false;
    root.querySelectorAll<HTMLButtonElement>(".seg button")[1].click();
    expect(root.textContent).not.toContain("old");
    expect(root.textContent).not.toContain("Wi-Fi");
    expect(exportButton.disabled).toBe(true);
    exportButton.click();
    expect(invoke).not.toHaveBeenCalledWith("save_download", expect.anything());

    week.resolve([total("/new")]);
    await vi.waitFor(() => expect(exportButton.disabled).toBe(false));
    exportButton.click();
    expect(invoke).toHaveBeenCalledWith("save_download", {
      name: "iris-usage-week.csv",
      contents: "app,path,sent_bytes,recv_bytes,total_bytes\nnew,/new,5,10,15",
    });
  });

  it("exports the exact sorted paths, preserving first-seen order for ties", async () => {
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals") return [
        { app: "/z,one", sent: 5, recv: 1 },
        { app: "/a", sent: 2, recv: 4 },
        { app: "/top", sent: 10, recv: 7 },
      ];
      return [];
    });
    mount();
    const button = root.querySelector<HTMLButtonElement>(".actions .btn")!;
    await vi.waitFor(() => expect(button.disabled).toBe(false));
    button.click();
    expect(invoke).toHaveBeenCalledWith("save_download", {
      name: "iris-usage-day.csv",
      contents: [
        "app,path,sent_bytes,recv_bytes,total_bytes",
        "top,/top,10,7,17",
        '"z,one","/z,one",5,1,6',
        "a,/a,2,4,6",
      ].join("\n"),
    });
  });

  it("reports a failed request for the selected period rather than an empty history", async () => {
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals") throw new Error("offline");
      return [];
    });
    mount();
    await vi.waitFor(() => expect(root.textContent).toContain("Couldn't load history"));
    expect(root.querySelector<HTMLButtonElement>(".actions .btn")!.disabled).toBe(true);
  });

  it("ignores an error that arrives after switching to an empty period", async () => {
    const day = Promise.withResolvers<never>();
    let first = true;
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals" && first) {
        first = false;
        return day.promise;
      }
      return [];
    });
    mount();
    root.querySelectorAll<HTMLButtonElement>(".seg button")[1].click();
    await vi.waitFor(() => expect(root.textContent).toContain("No history yet"));

    day.reject(new Error("delayed failure"));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(root.textContent).toContain("No history yet");
  });

  it("uses the full history peak and hidden count for the visible hosts", async () => {
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals") return [total("/a")];
      if (command === "get_host_summary") return {
        rows: Array.from({ length: 12 }, (_, i) => ({ host: "host-" + i + ".test", bytes })),
        hidden: 488,
        peak: 60,
      };
      return [];
    });
    mount();
    await vi.waitFor(() => expect(root.querySelector(".row.usage")).not.toBeNull());
    root.querySelector<HTMLButtonElement>(".row.usage")!.click();
    await vi.waitFor(() => expect(root.querySelectorAll(".usage-host")).toHaveLength(12));
    expect(root.textContent).toContain("and 488 more");
    expect(root.querySelector(".usage-host .name")?.textContent).toBe("host-0.test");
    expect(root.querySelector<HTMLElement>(".usage-host .meter span")?.style.width).toBe("25%");
    expect(invoke).toHaveBeenCalledWith("get_host_summary", expect.objectContaining({ path: "/a" }));
  });

  it("skips hosts for a missing app but restores its open row when it returns", async () => {
    localStorage.setItem("usage.span", JSON.stringify("month"));
    let month = true;
    const queries: string[] = [];
    const [online, setOnline] = createSignal(false);
    vi.spyOn(engine, "online").mockImplementation(online);
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === "get_usage_totals") return month ? [total("/rare")] : [total("/other")];
      if (command === "get_host_summary") {
        queries.push((args as { path: string }).path);
        return { rows: [{ host: "rare.test", bytes }], hidden: 0, peak: 15 };
      }
      return [];
    });
    mount();
    const periods = root.querySelectorAll<HTMLButtonElement>(".seg button");
    await vi.waitFor(() => expect(root.querySelector(".row.usage")).not.toBeNull());
    root.querySelector<HTMLButtonElement>(".row.usage")!.click();
    await vi.waitFor(() => expect(root.textContent).toContain("rare.test"));
    month = false;
    periods[0].click();
    await vi.waitFor(() => expect(root.textContent).toContain("other"));
    expect(root.querySelector(".usage-hosts")).toBeNull();
    expect(queries).toEqual(["/rare"]);
    month = true;
    periods[2].click();
    await vi.waitFor(() => expect(root.textContent).toContain("rare.test"));
    expect(queries).toEqual(["/rare", "/rare"]);
    setOnline(true);
    await vi.waitFor(() => expect(queries).toEqual(["/rare", "/rare", "/rare"]));
  });

  it("does not reuse the previous app's hosts while expanding another app", async () => {
    const next = Promise.withResolvers<unknown>();
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === "get_usage_totals") return [total("/a"), total("/b")];
      if (command === "get_host_summary") {
        return (args as { path: string }).path === "/a"
          ? { rows: [{ host: "first.test", bytes }], hidden: 1, peak: 15 }
          : next.promise;
      }
    });
    mount();
    const rows = () => root.querySelectorAll<HTMLButtonElement>(".row.usage");
    await vi.waitFor(() => expect(rows()).toHaveLength(2));
    rows()[0].click();
    await vi.waitFor(() => expect(root.textContent).toContain("first.test"));

    rows()[1].click();
    expect(root.textContent).not.toContain("first.test");
    expect(root.textContent).toContain("loading hosts");
    expect(root.textContent).not.toContain("and 1 more");
    next.resolve({ rows: [{ host: "second.test", bytes }], hidden: 0, peak: 15 });
    await vi.waitFor(() => expect(root.textContent).toContain("second.test"));
  });
});
