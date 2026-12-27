import { describe, expect, it } from "vitest";

import {
  isDormantRule,
  isInactive,
  PROTECT_OVERSCAN,
  PROTECT_ROW_HEIGHT,
  PROTECT_SPARE_ROWS,
  settledRowWindow,
  visibleRowWindow,
  type AppRow,
  type RowWindow,
} from "./Protect";

const NOW = 1_800_000_000_000;
const DAY = 86_400_000;

const rule = (over: Partial<AppRow["rules"][number]> = {}) => ({
  id: 1,
  rule: {
    app: "c:\\program files\\hwinfo64\\hwinfo64.exe",
    direction: "outbound" as const,
    action: "block" as const,
    label: null,
  },
  filter_ids: [1],
  enabled: true,
  ...over,
});

const row = (over: Partial<AppRow> = {}): AppRow => ({
  app: "c:\\program files\\hwinfo64\\hwinfo64.exe",
  rules: [],
  ...over,
});

describe("a rule the engine could not install", () => {
  // the case that shipped as a silent lie: an enabled block rule whose
  // executable is gone has no WFP filter behind it and enforces nothing
  it("is dormant when it is enabled with no backing filter", () => {
    expect(isDormantRule(row({ rules: [rule({ filter_ids: [] })] }), "outbound")).toBe(true);
  });

  it("is not dormant once a filter backs it", () => {
    expect(isDormantRule(row({ rules: [rule()] }), "outbound")).toBe(false);
  });

  it("is not dormant when the rule is switched off, which is already visible", () => {
    expect(
      isDormantRule(row({ rules: [rule({ filter_ids: [], enabled: false })] }), "outbound"),
    ).toBe(false);
  });

  it("does not report a dormant rule against the other direction", () => {
    expect(isDormantRule(row({ rules: [rule({ filter_ids: [] })] }), "inbound")).toBe(false);
  });
});

describe("inactive apps", () => {
  it("counts an app with no traffic for over thirty days", () => {
    expect(isInactive(row({ lastSeen: NOW - 31 * DAY, installed: true }), NOW)).toBe(true);
    expect(isInactive(row({ lastSeen: NOW - 29 * DAY, installed: true }), NOW)).toBe(false);
  });

  it("counts an uninstalled program however recently it ran", () => {
    expect(isInactive(row({ lastSeen: NOW - 60_000, installed: false }), NOW)).toBe(true);
  });

  it("never sweeps an app that is on the network right now", () => {
    const live = row({
      lastSeen: NOW - 400 * DAY,
      installed: false,
      sample: { online: true } as AppRow["sample"],
    });
    expect(isInactive(live, NOW)).toBe(false);
  });

  it("keeps an app whose age is unknown rather than guessing it is stale", () => {
    expect(isInactive(row({ installed: true }), NOW)).toBe(false);
  });
});

describe("row windowing", () => {
  it("returns an empty window when there are no rows", () => {
    expect(visibleRowWindow(0, 0, 620, 200)).toEqual({
      start: 0,
      end: 0,
      topPx: 0,
      bottomPx: 0,
    });
  });

  it("renders all rows with zero spacers when the list fits within the viewport and overscan", () => {
    expect(visibleRowWindow(7, 0, 620, 200)).toEqual({
      start: 0,
      end: 7,
      topPx: 0,
      bottomPx: 0,
    });
  });

  it("clamps the initial scrollTop = 0 window and preserves total height", () => {
    const win = visibleRowWindow(200, 0, 620, 200);
    expect(win.start).toBe(0);
    expect(win.topPx).toBe(0);
    expect(win.end).toBe(Math.ceil((620 - 200) / PROTECT_ROW_HEIGHT) + PROTECT_OVERSCAN);
    expect(win.topPx + (win.end - win.start) * PROTECT_ROW_HEIGHT + win.bottomPx).toBe(
      200 * PROTECT_ROW_HEIGHT,
    );
  });

  it("tracks middle scroll offsets with overscan on both sides", () => {
    const win = visibleRowWindow(200, 2000, 620, 200);
    const expectedStart = Math.floor(1800 / PROTECT_ROW_HEIGHT) - PROTECT_OVERSCAN;
    const expectedEnd = Math.ceil(2420 / PROTECT_ROW_HEIGHT) + PROTECT_OVERSCAN;
    expect(win.start).toBe(expectedStart);
    expect(win.end).toBe(expectedEnd);
    expect(win.topPx).toBe(expectedStart * PROTECT_ROW_HEIGHT);
    expect(win.bottomPx).toBe((200 - expectedEnd) * PROTECT_ROW_HEIGHT);
  });

  it("mounts zero rows while keeping full spacer height when scrolled completely above or below a section", () => {
    const below = visibleRowWindow(50, 0, 620, 10_000);
    expect(below).toEqual({
      start: 0,
      end: 0,
      topPx: 0,
      bottomPx: 50 * PROTECT_ROW_HEIGHT,
    });

    const above = visibleRowWindow(200, 12_000, 620, 200);
    expect(above).toEqual({
      start: 200,
      end: 200,
      topPx: 200 * PROTECT_ROW_HEIGHT,
      bottomPx: 0,
    });
  });

  it("keeps the mounted rows until a scroll nears their edge", () => {
    const at = (row: number) => 200 + row * PROTECT_ROW_HEIGHT;
    const first = settledRowWindow(undefined, 200, at(50), 620, 200);
    expect(first).toEqual(visibleRowWindow(200, at(50), 620, 200));
    const room = PROTECT_OVERSCAN - PROTECT_SPARE_ROWS;
    for (const row of [50 - room, 50.5, 50 + room]) {
      expect(settledRowWindow(first, 200, at(row), 620, 200)).toBe(first);
    }
    for (const row of [50 - room - 1, 50 + room + 1]) {
      expect(settledRowWindow(first, 200, at(row), 620, 200)).toEqual(visibleRowWindow(200, at(row), 620, 200));
    }
  });

  it("covers the visible rows and the whole height at every scroll offset", () => {
    for (const total of [200, 40, 24, 9]) {
      const last = 200 + total * PROTECT_ROW_HEIGHT - 620;
      const offsets = Array.from({ length: Math.ceil(Math.max(0, last) / 13) + 1 }, (_, i) => i * 13);
      let win: RowWindow | undefined;
      for (const top of [...offsets, ...offsets.toReversed(), last / 2, 0, last, last / 3]) {
        win = settledRowWindow(win, total, top, 620, 200);
        const visible = visibleRowWindow(total, top, 620, 200, PROTECT_ROW_HEIGHT, 0);
        expect(win.start).toBeLessThanOrEqual(visible.start);
        expect(win.end).toBeGreaterThanOrEqual(visible.end);
        expect(win.topPx).toBe(win.start * PROTECT_ROW_HEIGHT);
        expect(win.bottomPx).toBe((total - win.end) * PROTECT_ROW_HEIGHT);
      }
    }
  });

  it("mounts other rows when the list or the viewport grows or the section leaves the view", () => {
    const first = settledRowWindow(undefined, 60, 1000, 620, 200);
    expect(settledRowWindow(first, 61, 1000, 620, 200)).toEqual(visibleRowWindow(61, 1000, 620, 200));
    expect(settledRowWindow(first, 60, 1000, 1240, 200)).toEqual(visibleRowWindow(60, 1000, 1240, 200));
    expect(settledRowWindow(first, 60, 12_000, 620, 200)).toEqual(visibleRowWindow(60, 12_000, 620, 200));
  });
});
