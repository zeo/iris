// @vitest-environment jsdom
import { render } from "solid-js/web";
import { beforeAll, expect, it, vi } from "vitest";
import { ConnDetails } from "../components/ConnDetails";
import { engine, fetchEnrichment, initEngine, type Conn } from "./engine";

const mock = vi.hoisted(() => ({
  push: undefined as undefined | ((event: { payload: unknown }) => void),
  cached: [] as unknown[],
}));

vi.mock("./host", () => ({
  listen(name: string, handler: typeof mock.push) {
    if (name === "engine-enrichment") mock.push = handler;
  },
  invoke: async (name: string) => {
    if (name === "get_enrichment") return mock.cached;
    if (name === "engine_status") return { online: false, version: null, mismatch: false };
    return null;
  },
  openUrl: vi.fn(),
}));
vi.mock("./proposals", () => ({ upsertProposal: vi.fn() }));

beforeAll(() => initEngine());

const ip = "2001:db8::1";
const entry = (address: string, text: string) => ({
  target: { Endpoint: address },
  annotations: [{ key: "scope", label: "Scope", severity: "info", value: { Text: text } }],
});
const push = (payload: unknown) => mock.push!({ payload });

it("preserves snapshots and annotation identity across filtered, repeated and cached events", async () => {
  const first = entry(ip, "original");
  push(first);
  const old = engine.enrichment();
  push({ target: { App: "example" }, annotations: [] });
  push(entry("", "empty"));
  expect(engine.enrichment()).toBe(old);
  const last = entry(ip, "cached");
  mock.cached = [entry(ip, "older"), last];
  try {
    await fetchEnrichment([ip]);
  } finally {
    mock.cached = [];
  }
  expect(old.get(ip)).toBe(first.annotations);
  expect(engine.annotationsFor(ip)).toBe(last.annotations);
  expect(engine.enrichment()).not.toBe(old);
});

it("does not copy the full endpoint map on every push or point lookup", () => {
  push(entry(ip, "existing"));
  const old = engine.enrichment();
  const NativeMap = Map;
  let copies = 0;
  // Count full copies instead of timing a shared CI runner.
  vi.stubGlobal("Map", class extends NativeMap<unknown, unknown> {
    constructor(source?: Map<unknown, unknown>) {
      super(source);
      if (source instanceof NativeMap && source.has(ip)) copies++;
    }
  });
  try {
    for (let i = 0; i < 128; i++) {
      push(entry("2001:db8:1::" + i.toString(16), "new"));
      engine.annotationsFor(ip);
    }
  } finally {
    vi.unstubAllGlobals();
  }
  expect(copies).toBeLessThanOrEqual(1);
  expect(old.has("2001:db8:1::0")).toBe(false);
  expect(engine.annotationsFor("2001:db8:1::7f")[0].value).toEqual({ Text: "new" });
});

it("updates the open drawer on repeated pushes, deletion of annotations and refill", () => {
  const conn: Conn = {
    remote: { addr: ip, port: 443, protocol: "tcp" }, local_port: 1234, host: null,
    direction: "outbound", state: "active", rate_sent: 0, rate_recv: 0,
  };
  const host = document.createElement("div");
  const dispose = render(() => <ConnDetails app="sample" conn={conn} onClose={() => {}} />, host);
  try {
    push(entry(ip, "active annotation"));
    push(entry("2001:db8::2", "unrelated"));
    expect(host.textContent).toContain("active annotation");
    expect(host.textContent).not.toContain("unrelated");
    push({ target: { Endpoint: ip }, annotations: [] });
    expect(host.textContent).not.toContain("active annotation");
    push(entry(ip, "replacement"));
    expect(host.textContent).toContain("replacement");
  } finally {
    dispose();
  }
});
