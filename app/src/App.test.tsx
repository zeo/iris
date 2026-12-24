// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { panelPlugins, type PluginInfo } from "./lib/plugins";

vi.mock("./lib/plugins", () => ({ panelPlugins: vi.fn(), refreshPlugins: vi.fn() }));
vi.mock("./lib/engine", () => ({
  activityExpanded: () => false,
  engine: {
    online: () => false,
    down: () => 0,
    up: () => 0,
    version: () => undefined,
    mismatch: () => false,
  },
  initEngine: vi.fn(),
  serviceOffer: () => null,
  setTickCadence: vi.fn(),
}));
vi.mock("./lib/host", () => ({ invoke: vi.fn(async () => undefined), listen: vi.fn(async () => () => undefined) }));
vi.mock("./lib/alerts", () => ({ initAlerts: vi.fn(), refreshAlerts: vi.fn(), unackedCount: () => 0 }));
vi.mock("./lib/quota", () => ({ initQuota: vi.fn() }));
vi.mock("./lib/theme", () => ({ createTheme: () => ({ pref: () => "system", cycle: vi.fn() }) }));
vi.mock("./components/Titlebar", () => ({ Titlebar: () => <button>Theme</button> }));
vi.mock("./components/PanelView", () => ({
  PanelView: (props: { name: string }) => <button>{props.name} details</button>,
}));
vi.mock("./tabs/Protect", () => ({ Protect: () => <h2>Protect</h2> }));
vi.mock("./tabs/Activity", () => ({ Activity: () => null }));
vi.mock("./tabs/Graph", () => ({ Graph: () => null }));
vi.mock("./tabs/Usage", () => ({ Usage: () => null }));
vi.mock("./tabs/Alerts", () => ({ Alerts: () => null }));
vi.mock("./tabs/Plugins", () => ({ Plugins: () => null }));
vi.mock("./tabs/Settings", () => ({ Settings: () => null }));

const lab: PluginInfo = {
  id: "lab",
  name: "Lab",
  version: "1",
  description: "Test display-only panel",
  capabilities: ["ui:panel"],
  egress: [],
  granted: true,
  enabled: true,
};
const [catalog, setCatalog] = createSignal<PluginInfo[]>([]);
const root = document.createElement("div");
let dispose: () => void;

const pluginTab = () => document.getElementById("tab-panel%3Alab") as HTMLButtonElement;
const protectTab = () => document.getElementById("tab-protect") as HTMLButtonElement;
const panel = () => root.querySelector<HTMLElement>("[role=tabpanel]")!;

beforeEach(() => {
  setCatalog([lab]);
  vi.mocked(panelPlugins).mockImplementation(catalog);
  document.body.append(root);
  dispose = render(App, root);
});
afterEach(() => {
  dispose();
  root.remove();
});

describe("Iris tab navigation", () => {
  it("retains the focused plugin tab and its mounted panel on a refresh or rename", () => {
    const tab = pluginTab();
    tab.click();
    tab.focus();
    const view = panel();
    view.scrollTop = 42;

    setCatalog([{ ...lab, version: "2" }]);
    expect(pluginTab()).toBe(tab);
    expect(document.activeElement).toBe(tab);
    expect(panel()).toBe(view);
    expect(panel().scrollTop).toBe(42);

    setCatalog([{ ...lab, name: "Renamed" }]);
    expect(pluginTab()).toBe(tab);
    expect(document.activeElement).toBe(tab);
    expect(panel()).toBe(view);
    expect(tab.textContent).toContain("Renamed");
    expect(view.textContent).toContain("Renamed details");
  });

  it.each(["tab", "panel"] as const)("returns selection and removed %s focus to Protect", async (location) => {
    pluginTab().click();
    const focused = location === "tab" ? pluginTab() : panel().querySelector("button")!;
    focused.focus();
    expect(document.activeElement).toBe(focused);

    setCatalog([]);
    await Promise.resolve();
    expect(protectTab().getAttribute("aria-selected")).toBe("true");
    expect(protectTab().tabIndex).toBe(0);
    expect(panel().getAttribute("aria-labelledby")).toBe(protectTab().id);
    expect(document.activeElement).toBe(protectTab());

    setCatalog([lab]);
    expect(protectTab().getAttribute("aria-selected")).toBe("true");
    expect(pluginTab().getAttribute("aria-selected")).toBe("false");
  });

  it("does not steal focus from the title bar when the active plugin is removed", async () => {
    pluginTab().click();
    const theme = root.querySelector("button")!;
    theme.focus();
    setCatalog([]);
    await Promise.resolve();
    expect(protectTab().getAttribute("aria-selected")).toBe("true");
    expect(document.activeElement).toBe(theme);
  });
});
