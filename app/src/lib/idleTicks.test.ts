// @vitest-environment jsdom
import { createComputed, createRoot } from "solid-js";
import { expect, it, vi } from "vitest";
import { engine, initEngine, setTickCadence, type AppSample, type StatsTick } from "./engine";

const mock = vi.hoisted(() => ({
  tick: undefined as undefined | ((event: { payload: StatsTick }) => void),
  offline: undefined as undefined | (() => void),
}));
vi.mock("./host", () => ({
  listen(name: string, handler: (event: { payload: unknown }) => void) {
    if (name === "engine-tick") mock.tick = handler;
    if (name === "engine-status") mock.offline = () => handler({ payload: { online: false, mismatch: false, version: null } });
  },
  invoke: async () => ({ online: false, mismatch: false, version: null }),
}));

it("shares only unchanged idle app lists, not timestamps, mode, adapters or detailed trees", () => {
  initEngine();
  mock.offline!();
  const app = (): AppSample => ({
    app: "/editor", name: null, online: true, connections: 3, rate_sent: 0, rate_recv: 0,
    total: { sent: 123, recv: 456 }, hosts: ["one.test", "two.test"], hidden_hosts: 1, processes: [],
  });
  let at_ms = 0;
  const push = (apps: AppSample[], rest: Partial<StatsTick> = {}) => {
    at_ms += 4000;
    mock.tick!({ payload: { apps, at_ms, mode: "ask", adapters: [], total_rate_sent: 0, total_rate_recv: 0, ...rest } });
    return engine.apps();
  };
  const initial = push([app()]);
  const adapters: StatsTick["adapters"] = [{ kind: "wifi", rate_sent: 0, rate_recv: 0, total: { sent: 1, recv: 2 } }];
  expect(push([app()], { adapters, mode: "notify" })).toBe(initial);
  expect(engine.tick()?.at_ms).toBe(8000);
  expect(engine.tick()?.mode).toBe("notify");
  expect(engine.adapters()).toBe(adapters);
  expect(engine.ring()).toHaveLength(2);

  for (const change of [
    { app: "/other" }, { name: "Editor" }, { online: false }, { connections: 2 },
    { total: { sent: 124, recv: 456 } }, { rate_recv: 1 }, { hidden_hosts: 2 },
    { hosts: ["two.test", "one.test"] }, { hosts: ["one.test"] },
  ]) {
    const before = push([app()]);
    const next = [{ ...app(), ...change }];
    expect(push(next)).not.toBe(before);
    expect(engine.apps()).toEqual(next);
  }
  const proc = { pid: 7, service: null, online: true, total: app().total, rate_sent: 0, rate_recv: 0, conns: [] };
  const detailed = () => [{ ...app(), processes: [{ ...proc }] }];
  const first = push(detailed());
  expect(push(detailed())).not.toBe(first);
  expect(push([app()])[0].processes).toEqual([]);
  expect(push([])).toEqual([]);
});

it("reuses a full silent window but still wakes charts, ages out traffic and resets on disconnect", () => {
  initEngine();
  mock.offline!();
  let stamp = 0;
  const push = (recv = 0) => {
    stamp += 1000;
    mock.tick!({ payload: {
      apps: [], adapters: [], at_ms: stamp, mode: "ask", total_rate_sent: 0, total_rate_recv: recv,
    } });
  };
  let updates = 0;
  const dispose = createRoot((stop) => {
    createComputed(() => {
      engine.ring();
      updates++;
    });
    return stop;
  });
  try {
    for (let i = 0; i < 300; i++) push();
    const quiet = engine.ring();
    expect(quiet).toHaveLength(300);
    expect(new Set(quiet).size).toBe(1);
    const before = updates;
    push();
    expect(engine.ring()).toBe(quiet);
    expect(updates).toBe(before + 1);
    stamp -= 1000; // replay of the same timestamp must not add another sample
    push(31);
    expect(updates).toBe(before + 1);
    expect(engine.ring()).toBe(quiet);
    push(42);
    expect(quiet[299].recv).toBe(0);
    for (let i = 0; i < 299; i++) push();
    expect(engine.ring()[0].recv).toBe(42);
    push();
    expect(engine.ring()[0].recv).toBe(0);
    mock.offline!();
    expect(engine.ring()).toEqual([]);
    push();
    expect(engine.ring()).toEqual([{ sent: 0, recv: 0 }]);
  } finally {
    dispose();
  }
});

it("shows a corrected timestamp immediately and resumes the selected cadence from it", () => {
  initEngine();
  const start = 1_800_000_000_000;
  const corrected = start - 300_000;
  const push = (at_ms: number, rate: number) => {
    mock.tick!({ payload: {
      apps: [], adapters: [], at_ms, mode: "ask", total_rate_sent: 0, total_rate_recv: rate,
    } });
    return engine.down();
  };
  try {
    for (const cadence of [1000, 4000]) {
      mock.offline!();
      setTickCadence(cadence);
      expect(push(start, 1)).toBe(1);
      expect(push(corrected, 2)).toBe(2);
      expect(push(corrected + cadence - 1, 3)).toBe(2);
      expect(push(corrected + cadence, 4)).toBe(4);
    }
  } finally {
    setTickCadence(1000);
    mock.offline!();
  }
});

it("clears the ring once during an outage and wakes again on the first new sample", () => {
  initEngine();
  mock.offline!();
  const publish = (at_ms: number) => mock.tick!({ payload: {
    apps: [], adapters: [], at_ms, mode: "ask", total_rate_sent: 0, total_rate_recv: 15,
  } });
  let wakes = 0;
  const dispose = createRoot((stop) => {
    createComputed(() => { engine.ring(); wakes++; });
    return stop;
  });
  try {
    publish(10_000);
    const before = wakes;
    mock.offline!();
    expect(engine.ring()).toEqual([]);
    expect(wakes).toBe(before + 1);
    for (let i = 0; i < 50; i++) mock.offline!();
    expect(wakes).toBe(before + 1);
    publish(11_000);
    expect(wakes).toBe(before + 2);
    expect(engine.down()).toBe(15);
  } finally {
    dispose();
    mock.offline!();
  }
});

it("uses elapsed time for five-minute retention and graph positions, not tick count", () => {
  initEngine();
  mock.offline!();
  const push = (at_ms: number, recv = 0) => mock.tick!({ payload: {
    apps: [], adapters: [], at_ms, mode: "ask", total_rate_sent: 0, total_rate_recv: recv,
  } });
  try {
    for (let second = 0; second <= 1_200; second += 4) push(second * 1000, second === 8 ? 99 : 0);
    expect(engine.ring()).toHaveLength(75);
    expect(engine.ring().every((sample) => sample.recv === 0)).toBe(true);
    push(1_201_000, 42);
    expect(engine.ring()).toHaveLength(76);
    expect(engine.liveFraction(0)).toBe(1 - 297_000 / 300_000);
    expect(engine.liveFraction(74)).toBe(1 - 1_000 / 300_000);
    expect(engine.liveFraction(75)).toBe(1);
    push(1_201_000, 55); // same-stamp detail replay
    expect(engine.ring()[75].recv).toBe(42);
    push(1_501_000, 9); // exact half-open boundary and a dormant window
    expect(engine.ring()).toEqual([{ sent: 0, recv: 9 }]);
    push(20_000, 7); // clock correction starts a new timeline
    expect(engine.ring()).toEqual([{ sent: 0, recv: 7 }]);
    expect(engine.liveFraction(0)).toBe(1);
  } finally {
    mock.offline!();
  }
});
