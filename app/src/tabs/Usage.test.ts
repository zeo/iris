// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, describe, expect, it, vi } from "vitest";
import { engine } from "../lib/engine";
import { invoke, revealItemInDir } from "../lib/host";
import { GB, refreshQuotas } from "../lib/quota";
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

describe("Usage data plan", () => {
  it("reports actual utilization without overflowing the meter", async () => {
    let used = 1.5 * GB;
    vi.spyOn(engine, "online").mockReturnValue(true);
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "list_quotas") return [{
        app: null,
        limit: { period: "month", bytes: 2 * GB, reset_day: 1 },
        used,
        period_start_ms: 0,
        period_end_ms: 1,
      }];
      return [];
    });
    mount();
    const card = () => root.querySelector(".quota");
    const width = () => card()?.querySelector<HTMLElement>(".quota-bar span")?.style.width;
    try {
      await refreshQuotas();
      expect(card()?.textContent).toContain("75% used");
      expect(card()?.textContent).toContain("0.5 GB left");
      expect(card()?.classList.contains("over")).toBe(false);
      expect(width()).toBe("75%");

      used = 2 * GB;
      await refreshQuotas();
      expect(card()?.textContent).toContain("100% used");
      expect(card()?.classList.contains("over")).toBe(true);
      expect(width()).toBe("100%");

      used = 2.5 * GB;
      await refreshQuotas();
      expect(card()?.textContent).toContain("125% used");
      expect(card()?.textContent).toContain("0.0 GB left");
      expect(card()?.classList.contains("over")).toBe(true);
      expect(width()).toBe("100%");
    } finally {
      vi.mocked(invoke).mockResolvedValue([]);
      await refreshQuotas();
    }
  });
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

  it("keeps the saved path visible when opening its folder fails", async () => {
    const path = "C:\\Users\\Demo\\Downloads\\iris-usage-day.csv";
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals") return [total("/a")];
      if (command === "save_download") return path;
      return [];
    });
    vi.mocked(revealItemInDir).mockRejectedValue(new Error("file manager unavailable"));
    mount();
    const button = root.querySelector<HTMLButtonElement>(".actions .btn")!;
    await vi.waitFor(() => expect(button.disabled).toBe(false));
    button.click();

    const status = () => root.querySelector('[role="status"]')?.textContent ?? "";
    await vi.waitFor(() => expect(status()).toContain("Could not open its folder"));
    expect(status()).toContain("CSV saved");
    expect(status()).toContain(path);
    expect(root.querySelector('[role="alert"]')).toBeNull();
    expect(revealItemInDir).toHaveBeenCalledWith(path);
  });

  it("reports a failed save with the original error and never tries to open its folder", async () => {
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals") return [total("/a")];
      if (command === "save_download") throw new Error("disk full");
      return [];
    });
    mount();
    const button = root.querySelector<HTMLButtonElement>(".actions .btn")!;
    await vi.waitFor(() => expect(button.disabled).toBe(false));
    button.click();

    const alert = () => root.querySelector('[role="alert"]')?.textContent ?? "";
    await vi.waitFor(() => expect(alert()).toContain("Could not save CSV"));
    expect(alert()).toContain("disk full");
    expect(root.textContent).not.toContain("CSV saved");
    expect(revealItemInDir).not.toHaveBeenCalled();
  });

  it("shows a saved path immediately and ignores a late folder error from an older export", async () => {
    const firstSave = Promise.withResolvers<string>();
    const firstReveal = Promise.withResolvers<void>();
    const secondPath = "/downloads/iris-usage-week.csv";
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === "get_usage_totals") return [total("/a")];
      if (command === "save_download") {
        return (args as { name: string }).name === "iris-usage-day.csv" ? firstSave.promise : secondPath;
      }
      return [];
    });
    vi.mocked(revealItemInDir).mockReturnValueOnce(firstReveal.promise).mockResolvedValueOnce(undefined);
    mount();
    const button = root.querySelector<HTMLButtonElement>(".actions .btn")!;
    const status = () => root.querySelector('[role="status"]')?.textContent ?? "";
    await vi.waitFor(() => expect(button.disabled).toBe(false));
    button.click();
    expect(button.disabled).toBe(true);
    button.click();
    expect(vi.mocked(invoke).mock.calls.filter(([name]) => name === "save_download")).toHaveLength(1);
    firstSave.resolve("/downloads/iris-usage-day.csv");
    await vi.waitFor(() => expect(status()).toContain("/downloads/iris-usage-day.csv"));

    root.querySelectorAll<HTMLButtonElement>(".seg button")[1].click();
    await vi.waitFor(() => expect(button.disabled).toBe(false));
    button.click();
    await vi.waitFor(() => expect(status()).toContain(secondPath));
    firstReveal.reject(new Error("old folder failure"));
    await firstReveal.promise.catch(() => {});
    expect(status()).toContain(secondPath);
    expect(status()).not.toContain("Could not open its folder");
    expect(revealItemInDir).toHaveBeenCalledWith(secondPath);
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

  it("retries a failed history in place without issuing duplicate requests", async () => {
    localStorage.setItem("usage.span", JSON.stringify("week"));
    const pending = Promise.withResolvers<unknown[]>();
    const requests: { fromMs: number; toMs: number }[] = [];
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === "get_usage_totals") {
        requests.push(args as typeof requests[number]);
        if (requests.length === 1) throw new Error("temporarily unavailable");
        return pending.promise;
      }
      return [];
    });
    mount();
    const retry = () => root.querySelector<HTMLButtonElement>(".empty button");
    await vi.waitFor(() => expect(retry()?.textContent).toBe("Try again"));
    const button = retry()!;
    button.click();
    button.click();
    expect(requests).toHaveLength(2);
    for (const { fromMs, toMs } of requests) {
      expect(Math.round((toMs - fromMs) / 86_400_000)).toBe(7);
    }
    expect(root.querySelector("[aria-pressed=true]")?.textContent).toBe("week");
    expect(root.textContent).toContain("Loading history");
    expect(root.querySelector<HTMLButtonElement>(".actions .btn")!.disabled).toBe(true);
    pending.resolve([total("/recovered")]);
    await vi.waitFor(() => expect(root.querySelector(".row.usage .name")?.textContent).toBe("recovered"));
    expect(retry()).toBeNull();
    expect(root.querySelector<HTMLButtonElement>(".actions .btn")!.disabled).toBe(false);
  });

  it("does not replace a different period with the result of an earlier retry", async () => {
    const pending = Promise.withResolvers<unknown[]>();
    let count = 0;
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals") {
        if (++count === 1) throw new Error("temporarily unavailable");
        if (count === 2) return pending.promise;
      }
      return [];
    });
    mount();
    const retry = () => root.querySelector<HTMLButtonElement>(".empty button");
    await vi.waitFor(() => expect(retry()).not.toBeNull());
    retry()!.click();
    root.querySelectorAll<HTMLButtonElement>(".seg button")[1].click();
    await vi.waitFor(() => expect(root.textContent).toContain("No history yet"));
    pending.resolve([total("/obsolete")]);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(root.textContent).toContain("No history yet");
    expect(root.textContent).not.toContain("obsolete");
    expect(retry()).toBeNull();
  });

  it("does not show zero-byte totals while loading or after the selected period fails", async () => {
    const day = Promise.withResolvers<unknown[]>();
    const week = Promise.withResolvers<unknown[]>();
    let active = day;
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals") return active.promise;
      return [];
    });
    mount();
    const amounts = () => Array.from(root.querySelectorAll(".tiles .tile .v"), (cell) => cell.textContent).slice(0, 2);
    try {
      expect(amounts()).toEqual(["–", "–"]);
      expect(root.textContent).toContain("Loading history");
      day.resolve([total("/a")]);
      await vi.waitFor(() => expect(amounts()).toEqual(["10 B", "5 B"]));

      active = week;
      root.querySelectorAll<HTMLButtonElement>(".seg button")[1].click();
      expect(amounts()).toEqual(["–", "–"]);
      week.reject(new Error("unavailable"));
      await vi.waitFor(() => expect(root.textContent).toContain("Couldn't load history"));
      expect(amounts()).toEqual(["–", "–"]);
    } finally {
      day.resolve([]);
      week.resolve([]);
    }
  });

  it("retains genuine zero-byte totals from a successful period", async () => {
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals") return [{ app: "/idle", sent: 0, recv: 0 }];
      return [];
    });
    mount();
    const amounts = () => Array.from(root.querySelectorAll(".tiles .tile .v"), (cell) => cell.textContent).slice(0, 2);
    await vi.waitFor(() => expect(root.querySelector(".row.usage .name")?.textContent).toBe("idle"));
    expect(amounts()).toEqual(["0 B", "0 B"]);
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

  it("reports a failed host-history request and retries the same row and period on click", async () => {
    const retry = Promise.withResolvers<unknown>();
    const queries: { path: string; fromMs: number }[] = [];
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === "get_usage_totals") return [total("/a")];
      if (command === "get_host_summary") {
        queries.push(args as { path: string; fromMs: number });
        if (queries.length === 1) throw new Error("offline");
        return retry.promise;
      }
      return [];
    });
    mount();
    const row = () => root.querySelector<HTMLButtonElement>(".row.usage");
    const detail = () => root.querySelector(".usage-hosts");
    await vi.waitFor(() => expect(row()).not.toBeNull());
    row()!.click();
    await vi.waitFor(() => expect(detail()?.textContent).toContain("Could not load host history"));
    expect(detail()?.textContent).not.toContain("no per-host history");
    expect(queries).toHaveLength(1);

    const button = detail()!.querySelector("button")!;
    expect(button.textContent).toBe("Try again");
    button.click();
    await vi.waitFor(() => expect(queries).toHaveLength(2));
    expect(queries[1]).toMatchObject({ path: "/a", fromMs: queries[0].fromMs });
    expect(detail()?.textContent).toContain("loading hosts");
    expect(detail()?.textContent).not.toContain("Could not load host history");
    retry.resolve({ rows: [{ host: "retried.test", bytes }], hidden: 0, peak: 15 });
    await vi.waitFor(() => expect(detail()?.textContent).toContain("retried.test"));
    expect(row()?.getAttribute("aria-expanded")).toBe("true");
    expect(detail()?.textContent).not.toContain("Try again");
  });

  it("shows a successfully empty host history without a retry button", async () => {
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals") return [total("/a")];
      if (command === "get_host_summary") return { rows: [], hidden: 0, peak: 1 };
      return [];
    });
    mount();
    await vi.waitFor(() => expect(root.querySelector(".row.usage")).not.toBeNull());
    root.querySelector<HTMLButtonElement>(".row.usage")!.click();
    await vi.waitFor(() => expect(root.querySelector(".usage-hosts")?.textContent).toContain("no per-host history"));
    expect(root.querySelector(".usage-hosts button")).toBeNull();
  });

  it("ignores a host-history failure that arrives after expanding a different app", async () => {
    const first = Promise.withResolvers<never>();
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === "get_usage_totals") return [total("/a"), total("/b")];
      if (command === "get_host_summary") {
        if ((args as { path: string }).path === "/a") return first.promise;
        return { rows: [], hidden: 0, peak: 1 };
      }
      return [];
    });
    mount();
    const rows = () => root.querySelectorAll<HTMLButtonElement>(".row.usage");
    await vi.waitFor(() => expect(rows()).toHaveLength(2));
    rows()[0].click();
    expect(root.querySelector(".usage-hosts")?.textContent).toContain("loading hosts");
    rows()[1].click();
    await vi.waitFor(() => expect(root.querySelector(".usage-hosts")?.textContent).toContain("no per-host history"));

    first.reject(new Error("delayed failure"));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(root.querySelector(".usage-hosts")?.textContent).toContain("no per-host history");
    expect(root.querySelector(".usage-hosts button")).toBeNull();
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
