import { createEffect, createMemo, createSignal, For, onCleanup, onMount, Show, untrack } from "solid-js";
import { Key } from "@solid-primitives/keyed";
import { invoke, revealItemInDir } from "../lib/host";
import { AppIcon } from "../components/AppIcon";
import { Icon } from "../components/Icon";
import { forgetKnownApp, forgetKnownApps, knownApps, refreshKnownApps } from "../lib/apps";
import { engine, type AppSample } from "../lib/engine";
import { bytes, rate } from "../lib/format";
import { acceptProposal, pendingProposals, refreshProposals, rejectProposal } from "../lib/proposals";
import { activeProfile, profileState, refreshProfiles } from "../lib/profiles";
import {
  addRule,
  appliesIn,
  caps,
  refreshCaps,
  setCap,
  coversWholeApp,
  describeLifetime,
  describeScope,
  downloadLimitsSupported,
  isPermanent,
  refreshRules,
  removeRule,
  rules,
  type RuleOptions,
  type StoredRule,
} from "../lib/rules";
import { fileName, pathKey } from "../lib/path";

type Direction = "inbound" | "outbound";
type Decision = "open" | "allow" | "block" | "paused";
type SortKey = "app" | "down" | "up" | "session";
type SortDirection = "asc" | "desc";

export interface AppRow {
  app: string;
  name?: string;
  sample?: AppSample;
  rules: StoredRule[];
  lastSeen?: number;
  installed?: boolean;
}

// scoped, temporary, and profile rules are listed apart; the matrix shows each
// direction's whole-app decision that holds on every network
const isSpecial = (stored: StoredRule) =>
  !coversWholeApp(stored.rule) || !isPermanent(stored.rule) || Boolean(stored.rule.profile);
const wholeAppRules = (row: AppRow, direction: Direction) =>
  row.rules.filter((stored) => stored.rule.direction === direction && !isSpecial(stored));

const DURATIONS: Array<{ label: string; minutes?: number }> = [
  { label: "permanent" },
  { label: "1 hour", minutes: 60 },
  { label: "1 day", minutes: 1440 },
  { label: "until restart", minutes: 0 },
];

function decisionFor(row: AppRow, direction: Direction): Decision {
  const directional = wholeAppRules(row, direction);
  if (directional.some((stored) => stored.enabled && stored.rule.action === "block")) return "block";
  if (directional.some((stored) => stored.enabled && stored.rule.action === "allow")) return "allow";
  return directional.length ? "paused" : "open";
}

// a rule the engine accepted but could not install: no backing filter exists, so
// it decides nothing. the usual cause is an executable that has been uninstalled
// or moved, which the engine retries until the image comes back. showing this as
// a confident block would be a lie about what the firewall is doing.
export function isDormantRule(row: AppRow, direction: Direction, active: string | null = null): boolean {
  return row.rules.some(
    (stored) =>
      stored.rule.direction === direction &&
      stored.enabled &&
      stored.filter_ids.length === 0 &&
      appliesIn(stored.rule, active),
  );
}

const DAY_MS = 86_400_000;
const INACTIVE_AFTER_MS = 30 * DAY_MS;
export const PROTECT_ROW_HEIGHT = 49;
export const PROTECT_OVERSCAN = 7;

export interface RowWindow {
  start: number;
  end: number;
  topPx: number;
  bottomPx: number;
}

export function visibleRowWindow(
  total: number,
  scrollTop: number,
  viewportHeight: number,
  sectionOffsetTop: number,
  rowHeight = PROTECT_ROW_HEIGHT,
  overscan = PROTECT_OVERSCAN,
): RowWindow {
  if (total <= 0) return { start: 0, end: 0, topPx: 0, bottomPx: 0 };
  const step = Math.max(1, rowHeight);
  const visibleStart = scrollTop - sectionOffsetTop;
  const visibleEnd = visibleStart + Math.max(0, viewportHeight);
  const rawStart = Math.floor(visibleStart / step) - overscan;
  const rawEnd = Math.ceil(visibleEnd / step) + overscan;
  const start = Math.max(0, Math.min(total, rawStart));
  const end = Math.max(start, Math.min(total, rawEnd));
  return {
    start,
    end,
    topPx: start * step,
    bottomPx: (total - end) * step,
  };
}

// every change of the mounted rows lays out the whole table, so while scrolling
// keep them until fewer than this many are left beyond the visible ones
export const PROTECT_SPARE_ROWS = 2;

export function settledRowWindow(
  previous: RowWindow | undefined,
  total: number,
  scrollTop: number,
  viewportHeight: number,
  sectionOffsetTop: number,
): RowWindow {
  const next = visibleRowWindow(total, scrollTop, viewportHeight, sectionOffsetTop);
  if (!previous || next.start === next.end) return next;
  const needed = visibleRowWindow(
    total, scrollTop, viewportHeight, sectionOffsetTop, PROTECT_ROW_HEIGHT, PROTECT_SPARE_ROWS,
  );
  const reach = PROTECT_OVERSCAN - PROTECT_SPARE_ROWS;
  const settled = previous.end * PROTECT_ROW_HEIGHT + previous.bottomPx === total * PROTECT_ROW_HEIGHT &&
    previous.start <= needed.start && previous.start >= next.start - reach &&
    previous.end >= needed.end && previous.end <= next.end + reach;
  return settled ? previous : next;
}

const rowWindowEqual = (a: RowWindow, b: RowWindow) =>
  a.start === b.start && a.end === b.end && a.topPx === b.topPx && a.bottomPx === b.bottomPx;

const compareName =
  typeof Intl !== "undefined" && typeof Intl.Collator === "function"
    ? new Intl.Collator().compare
    : (a: string, b: string) => a.localeCompare(b);

const compareLabels = (a: { label: string }, b: { label: string }) =>
  a.label === b.label ? 0 : compareName(a.label, b.label);

// sort apps with no recent network activity into their own group at
// the bottom, where they can be cleared out individually or all at once. iris
// counts a vanished executable as inactive too: those are the entries that
// accumulate rules which can never be enforced.
export function isInactive(row: AppRow, now: number): boolean {
  if (row.sample?.online) return false;
  if (row.installed === false) return true;
  return row.lastSeen !== undefined && now - row.lastSeen > INACTIVE_AFTER_MS;
}

// Check insertion order as well as names so stable ties stay exact.
function reuseNameOrder(rows: AppRow[], previous: AppRow[], slots: Uint32Array, ordered: AppRow[]) {
  let slot = 0;
  for (const row of rows) {
    const index = slots[slot++];
    const old = previous[index];
    if (row.app !== old.app || row.name !== old.name) return false;
    ordered[index] = row;
  }
  return true;
}

function hostsFor(sample?: AppSample): string {
  if (!sample) return "no live endpoints";
  const list = sample.hosts;
  if (list.length === 0) return sample.online ? "waiting for connection" : "last seen this session";
  // Detailed ticks still carry all hosts, including on an immediate replay.
  const hidden = sample.hidden_hosts ?? list.length - 2;
  const shown = list.length > 2 ? list.slice(0, 2) : list;
  return hidden > 0 ? `${shown.join(", ")} +${hidden}` : shown.join(", ");
}

export function Protect() {
  const [query, setQuery] = createSignal("");
  const [filter, setFilter] = createSignal<"all" | "active" | "ruled">("all");
  const [adding, setAdding] = createSignal(false);
  const [action, setAction] = createSignal<"block" | "allow" | "limit">("block");
  const [limitKb, setLimitKb] = createSignal("512");
  void refreshCaps();
  const [direction, setDirection] = createSignal<Direction>("outbound");
  const [remote, setRemote] = createSignal("");
  const [ports, setPorts] = createSignal("");
  const [protocol, setProtocol] = createSignal<"" | "tcp" | "udp">("");
  const [duration, setDuration] = createSignal(0);
  const [ruleProfile, setRuleProfile] = createSignal("");
  void refreshProfiles();
  const ruleOptions = (): RuleOptions => ({
    remote: remote().trim() || undefined,
    ports: ports().trim() || undefined,
    protocol: protocol() || undefined,
    minutes: DURATIONS[duration()].minutes,
    profile: ruleProfile() || undefined,
  });
  const narrowed = () => Boolean(remote().trim() || ports().trim() || protocol() || ruleProfile());
  const specialRules = () => rules().filter(isSpecial);
  const [toolError, setToolError] = createSignal("");
  const [toolNote, setToolNote] = createSignal("");
  const [ioBusy, setIoBusy] = createSignal(false);
  const [changing, setChanging] = createSignal("");
  const [sort, setSort] = createSignal<SortKey>("app");
  const [sortDirection, setSortDirection] = createSignal<SortDirection>("asc");
  const [showInactive, setShowInactive] = createSignal(false);
  // re-read the clock on each engine tick so the inactive cut-off stays current
  // through a long-running session without a timer of its own
  const now = () => {
    engine.apps();
    return Date.now();
  };

  // re-read on every engine reconnect, not just the first online transition:
  // rules and the app inventory can change while the UI was offline (service
  // restart, elevated import), so one missed refresh leaves stale rows until a
  // manual action happens to trigger another read
  createEffect(() => {
    if (!engine.online()) return;
    void refreshRules();
    void refreshProposals();
    void refreshKnownApps();
  });

  // The inventory and rules change on refresh, not on every telemetry
  // tick. Build the static rows once, keeping rule-only paths separate:
  // they come after live apps and must not admit unknown offline samples.
  const inventory = createMemo(() => {
    const slots = new Map<string, number>();
    const rows: AppRow[] = [];
    let allLiveThrough = Infinity;
    for (const known of knownApps()) {
      allLiveThrough = known.installed ? Math.min(allLiveThrough, known.last_seen + INACTIVE_AFTER_MS) : -Infinity;
      const key = pathKey(known.app);
      const slot = slots.get(key) ?? rows.length;
      slots.set(key, slot);
      rows[slot] = {
        app: known.app,
        name: known.name ?? undefined,
        rules: [],
        lastSeen: known.last_seen,
        installed: known.installed,
      };
    }
    const ruleOnly = new Map<string, AppRow>();
    for (const stored of rules()) {
      const key = pathKey(stored.rule.app);
      const slot = slots.get(key);
      if (slot !== undefined) {
        rows[slot].rules.push(stored);
      } else {
        const row = ruleOnly.get(key) ?? { app: stored.rule.app, rules: [] };
        row.rules.push(stored);
        ruleOnly.set(key, row);
      }
    }
    return { rows, slots, ruleOnly, allLiveThrough };
  });

  // A quiet tick can advance the inactivity cutoff and rule lifetimes
  // without changing the app list. Keep the clock on the raw feed above.
  const tableSamples = createMemo(() => {
    const samples = engine.apps();
    return samples.length ? samples : undefined;
  });

  // Remember misses only for unmodified inventory slots. A live overlay
  // can match on its current name or hosts, even if the static row didn't.
  const search = createMemo(() => {
    const needle = query().trim().toLowerCase();
    return { needle, misses: needle ? new Uint8Array(inventory().rows.length) : undefined };
  });

  // Overlay each tick without retaining last tick's samples. Unchanged
  // inventory rows keep their identity for the keyed table.
  let nameOrder: { dir: number; slots: Uint32Array } | undefined;
  const appRows = createMemo<AppRow[]>((previous) => {
    const base = inventory();
    const knownCount = base.rows.length;
    const rows = base.rows.slice();
    const extra = new Map<string, number>();
    let stableNames = true;
    for (const sample of tableSamples() ?? []) {
      const key = pathKey(sample.app);
      let slot = base.slots.get(key) ?? extra.get(key);
      if (slot === undefined) {
        if (!sample.online) continue;
        slot = rows.length;
        extra.set(key, slot);
      }
      const row = rows[slot];
      if (sample.name != null && sample.name !== row?.name) stableNames = false;
      rows[slot] = {
        app: sample.app,
        name: sample.name ?? row?.name,
        sample,
        rules: row?.rules ?? base.ruleOnly.get(key)?.rules ?? [],
        lastSeen: row?.lastSeen,
        installed: row?.installed,
      };
    }
    for (const [key, row] of base.ruleOnly) {
      if (!extra.has(key)) rows.push(row);
    }

    const { needle, misses } = search();
    const mode = filter();
    const sortKey = sort();
    const dir = sortDirection() === "desc" ? -1 : 1;
    const byName = stableNames && sortKey === "app" && mode === "all" && !needle &&
      knownCount > 0 && rows.length === knownCount && previous.length === knownCount;
    if (nameOrder && (!byName || nameOrder.slots.length !== knownCount)) nameOrder = undefined;
    const ordered = byName ? new Array<AppRow>(knownCount) : undefined;
    if (ordered && nameOrder?.dir === dir && reuseNameOrder(rows, previous, nameOrder.slots, ordered)) {
      return ordered;
    }
    const entries: Array<{ row: AppRow; label: string; metric: number }> = [];

    for (let i = 0; i < rows.length; i++) {
      const row = rows[i];
      if (misses?.[i] && row === base.rows[i]) continue;
      if (mode === "active" && !row.sample?.online) continue;
      if (mode === "ruled" && row.rules.length === 0) continue;
      const label = row.sample?.name ?? row.name ?? fileName(row.app);
      if (needle) {
        if (
          !label.toLowerCase().includes(needle) &&
          !row.app.toLowerCase().includes(needle) &&
          !hostsFor(row.sample).toLowerCase().includes(needle)
        ) {
          if (misses && row === base.rows[i]) misses[i] = 1;
          continue;
        }
      }
      let metric = 0;
      if (sortKey === "down") metric = row.sample?.rate_recv ?? 0;
      else if (sortKey === "up") metric = row.sample?.rate_sent ?? 0;
      else if (sortKey === "session") metric = (row.sample?.total.recv ?? 0) + (row.sample?.total.sent ?? 0);
      else if (ordered) metric = entries.length; // source slot for name sort
      entries.push({ row, label, metric });
    }

    if (sortKey === "app") {
      entries.sort(dir === 1 ? compareLabels : (a, b) => -compareLabels(a, b));
      if (ordered) {
        const slots = nameOrder?.slots ?? new Uint32Array(entries.length);
        for (let i = 0; i < entries.length; i++) {
          slots[entries[i].metric] = i;
          ordered[i] = entries[i].row;
        }
        nameOrder = { dir, slots };
        return ordered;
      }
    } else {
      entries.sort((a, b) => {
        const order = (a.metric - b.metric) * dir;
        if (order !== 0) return order;
        return compareLabels(a, b);
      });
    }
    return entries.map((entry) => entry.row);
  }, []);

  // active rows first, then the inactive group. both keep the
  // chosen sort within the group.
  type Sections = { rows: AppRow[]; at: number; through: number; live: AppRow[]; inactive: AppRow[] };
  const partitionedRows = createMemo((previous?: Sections): Sections => {
    const rows = appRows();
    const current = now();
    // Inactivity starts strictly after the 30-day mark. Recheck if the
    // wall clock moves backwards, or if any input affecting the list changed.
    if (previous?.rows === rows && current >= previous.at && current <= previous.through) return previous;
    // Only inventory rows can expire. A live overlay can keep a row active,
    // never make it inactive before that cutoff.
    const { allLiveThrough } = inventory();
    if (current <= allLiveThrough) return { rows, at: current, through: allLiveThrough, live: rows, inactive: [] };
    const live: AppRow[] = [];
    const inactive: AppRow[] = [];
    for (const row of rows) {
      if (isInactive(row, current)) inactive.push(row);
      else live.push(row);
    }
    // Avoid a second scan on live feeds. Even if identical compact rows
    // are reused, the raw clock will still recheck this mixed inventory.
    const through = tableSamples() ? current : live.reduce(
      (end, row) => row.lastSeen === undefined ? end : Math.min(end, row.lastSeen + INACTIVE_AFTER_MS),
      Infinity,
    );
    return { rows, at: current, through, live, inactive };
  });
  const liveRows = () => partitionedRows().live;
  const inactiveRows = () => partitionedRows().inactive;

  // The virtual rows have fixed height. A fresh sample can change every
  // row's contents without changing either section's scroll extent.
  const liveCount = createMemo(() => liveRows().length);
  const inactiveCount = createMemo(() => inactiveRows().length);

  let sectionEl: HTMLElement | undefined;
  let scroller: HTMLElement | null = null;
  const [tbodyEl, setTbodyEl] = createSignal<HTMLTableSectionElement>();
  const [scrollTop, setScrollTop] = createSignal(0);
  const [viewportHeight, setViewportHeight] = createSignal(
    typeof window !== "undefined" ? window.innerHeight : 720,
  );
  const [tbodyOffsetTop, setTbodyOffsetTop] = createSignal(0);

  const measureScrollBounds = () => {
    if (!scroller) scroller = (sectionEl?.closest(".content") as HTMLElement | null) ?? null;
    if (!scroller) return;
    setScrollTop(scroller.scrollTop);
    if (scroller.clientHeight > 0) setViewportHeight(scroller.clientHeight);
    const body = tbodyEl();
    if (body) {
      const offset =
        body.getBoundingClientRect().top - scroller.getBoundingClientRect().top + scroller.scrollTop;
      setTbodyOffsetTop(Math.max(0, offset));
    }
  };

  onMount(() => {
    scroller = (sectionEl?.closest(".content") as HTMLElement | null) ?? null;
    if (!scroller) return;
    const onScroll = () => setScrollTop(scroller!.scrollTop);
    scroller.addEventListener("scroll", onScroll, { passive: true });
    // only the window can resize the scroller. a ResizeObserver on it would have
    // the page laid out again on every step of a scroll
    window.addEventListener("resize", measureScrollBounds);
    measureScrollBounds();
    const frame = requestAnimationFrame(measureScrollBounds);
    onCleanup(() => {
      cancelAnimationFrame(frame);
      scroller?.removeEventListener("scroll", onScroll);
      window.removeEventListener("resize", measureScrollBounds);
    });
  });

  createEffect(() => {
    // re-measure tbody offset when the table mounts or blocks above it change height
    const body = tbodyEl();
    adding();
    pendingProposals().length;
    caps().length;
    specialRules().length;
    toolError();
    toolNote();
    if (!body) return;
    measureScrollBounds();
  });

  createEffect(() => {
    // sync scrollTop when filters shrink the table and clamp scroll position
    query();
    filter();
    sort();
    sortDirection();
    liveCount();
    inactiveCount();
    showInactive();
    // An open picker above the table can grow or shrink with live apps.
    if (adding()) liveRows();
    if (!scroller) return;
    const frame = requestAnimationFrame(() => {
      // the runtime keeps an offset the shorter page can't reach
      if (scroller) setScrollTop(Math.min(scroller.scrollTop, scroller.scrollHeight - scroller.clientHeight));
    });
    onCleanup(() => cancelAnimationFrame(frame));
  });

  const liveWindow = createMemo(
    (previous: RowWindow | undefined) => settledRowWindow(previous, liveCount(), scrollTop(), viewportHeight(), tbodyOffsetTop()),
    undefined,
    { equals: rowWindowEqual },
  );
  const visibleLive = createMemo(() => {
    const { start, end } = liveWindow();
    return liveRows().slice(start, end);
  });

  const inactiveWindow = createMemo(
    (previous: RowWindow | undefined) => {
      if (!showInactive()) return { start: 0, end: 0, topPx: 0, bottomPx: 0 };
      const offset = tbodyOffsetTop() + (liveCount() + 1) * PROTECT_ROW_HEIGHT;
      return settledRowWindow(previous, inactiveCount(), scrollTop(), viewportHeight(), offset);
    },
    undefined,
    { equals: rowWindowEqual },
  );
  const visibleInactive = createMemo(() => {
    if (!showInactive()) return [];
    const { start, end } = inactiveWindow();
    return inactiveRows().slice(start, end);
  });

  const sweepInactive = async () => {
    const stale = inactiveRows();
    if (stale.length === 0 || ioBusy()) return;
    setIoBusy(true);
    setToolError("");
    setToolNote("");
    try {
      const removed = await forgetKnownApps(stale.map((row) => row.app));
      setToolNote(`cleared ${removed} inactive app${removed === 1 ? "" : "s"}`);
    } catch (error) {
      setToolError(String(error));
    } finally {
      setIoBusy(false);
    }
  };

  const chooseSort = (next: SortKey) => {
    if (sort() === next) {
      setSortDirection((current) => (current === "asc" ? "desc" : "asc"));
      return;
    }
    setSort(next);
    setSortDirection(next === "app" ? "asc" : "desc");
  };

  const coveredPaths = createMemo(() => {
    // Drop the picker index while closed. Narrowed rules and speed limits
    // can sit beside a whole-app rule, so they don't need exclusions.
    if (!adding() || narrowed() || action() === "limit") return;
    const paths = new Set<string>();
    const dir = direction();
    for (const { rule } of rules()) {
      if (rule.direction === dir && coversWholeApp(rule)) paths.add(pathKey(rule.app));
    }
    return paths;
  });
  type CandidateView = Pick<AppSample, "app" | "name"> & { key: number };
  type PickerView = { slots: CandidateView[]; keys: number[]; byKey: Map<number, CandidateView> };
  const noCandidates: PickerView = { slots: [], keys: [], byKey: new Map() };
  const releaseCandidates = (view: PickerView) => {
    if (view === noCandidates) return;
    view.slots.length = 0;
    view.byKey.clear();
  };
  let nextCandidateKey = 0;
  const candidateView = createMemo<PickerView>((previous) => {
    // Drop the display projection on close. The rendered rows keep only
    // their primitive key and the same app path/name they show and act on.
    if (!adding()) {
      releaseCandidates(previous);
      return noCandidates;
    }
    const covered = coveredPaths();
    const apps = engine.apps();
    let next: CandidateView[] | undefined;
    let index = 0;
    for (const sample of apps) {
      if (covered?.size && covered.has(pathKey(sample.app))) continue;
      const old = previous.slots[index];
      if (old?.app === sample.app && old.name === sample.name) {
        next?.push(old);
      } else {
        next ??= previous.slots.slice(0, index);
        next.push({ key: nextCandidateKey++, app: sample.app, name: sample.name });
      }
      index++;
    }
    const slots = next ?? (index === previous.slots.length ? previous.slots : previous.slots.slice(0, index));
    if (slots === previous.slots) return previous;
    const keys: number[] = [];
    const byKey = new Map<number, CandidateView>();
    for (const item of slots) {
      keys.push(item.key);
      byKey.set(item.key, item);
    }
    releaseCandidates(previous);
    return { slots, keys, byKey };
  }, noCandidates);
  onCleanup(() => releaseCandidates(untrack(candidateView)));

  const blockedCount = () =>
    new Set(
      rules()
        .filter((stored) => stored.enabled && stored.rule.action === "block" && coversWholeApp(stored.rule))
        .map((stored) => pathKey(stored.rule.app)),
    ).size;
  const activeCount = () => engine.apps().filter((sample) => sample.online).length;
  const connectionCount = () => engine.apps().reduce((sum, sample) => sum + sample.connections, 0);

  const chooseDecision = async (row: AppRow, direction: Direction, next: Decision) => {
    const key = `${row.app}:${direction}`;
    if (decisionFor(row, direction) === next || changing()) return;
    setChanging(key);
    setToolError("");
    try {
      // the engine replaces the rule in the same slot, so a switch is one change
      if (next === "allow" || next === "block") await addRule(row.app, direction, next);
      else for (const stored of wholeAppRules(row, direction)) await removeRule(stored.id);
    } catch (error) {
      setToolError(String(error));
      await refreshRules();
    } finally {
      setChanging("");
    }
  };

  const toggleInternet = (row: AppRow) =>
    chooseDecision(row, "outbound", decisionFor(row, "outbound") === "block" ? "open" : "block");

  const exportRules = async () => {
    if (ioBusy()) return;
    setIoBusy(true);
    setToolError("");
    setToolNote("");
    try {
      const contents = JSON.stringify(
        // a temporary rule is not worth restoring on another machine
        rules()
          .filter((stored) => isPermanent(stored.rule))
          .map((stored) => ({ ...stored.rule, enabled: stored.enabled })),
        null,
        2,
      );
      const path = await invoke<string>("save_download", { name: "iris-rules.json", contents });
      await revealItemInDir(path);
    } catch (error) {
      setToolError(String(error));
    } finally {
      setIoBusy(false);
    }
  };

  const importRules = async () => {
    if (ioBusy()) return;
    setIoBusy(true);
    setToolError("");
    setToolNote("");
    try {
      const count = await invoke<number | null>("rule_import");
      if (count === null) return;
      await refreshRules();
      setToolNote(`imported ${count} rule${count === 1 ? "" : "s"}`);
    } catch (error) {
      setToolError(String(error));
    } finally {
      setIoBusy(false);
    }
  };

  const accept = async (id: number) => {
    setToolError("");
    try {
      await acceptProposal(id);
    } catch (error) {
      setToolError(String(error));
    }
  };

  const dismiss = async (id: number) => {
    setToolError("");
    try {
      await rejectProposal(id);
    } catch (error) {
      setToolError(String(error));
    }
  };

  return (
    <section class="protect-console" ref={sectionEl}>
      <div class="protect-deck">
        <div class="protect-gauge">
          <span class="label">Enforcement</span>
          <div class="protect-state">
            <span class="lamp" classList={{ live: engine.online(), off: !engine.online() }} />
            <strong>{engine.online() ? "ON LINE" : "OFF LINE"}</strong>
          </div>
          <span class="protect-caption">engine {engine.version() ?? "unavailable"}</span>
        </div>
        <div class="protect-gauge">
          <span class="label">Live field</span>
          <div class="protect-readout"><b>{activeCount()}</b> apps <i>{connectionCount()} links</i></div>
          <span class="protect-caption">{rate(engine.down())} down · {rate(engine.up())} up</span>
        </div>
        <div class="protect-gauge">
          <span class="label">Rule bank</span>
          <div class="protect-readout"><b>{rules().length}</b> rules <i>{blockedCount()} blocked</i></div>
          <span class="protect-caption">inbound and outbound decisions</span>
        </div>
        <div class="protect-tools">
          <label class="field protect-search">
            <Icon name="search" />
            <input
              aria-label="Search apps, paths, or endpoints"
              placeholder="search app, path, or endpoint"
              value={query()}
              onInput={(event) => setQuery(event.currentTarget.value)}
            />
          </label>
          <div class="seg" role="group" aria-label="application filter">
            <For each={["all", "active", "ruled"] as const}>
              {(mode) => <button classList={{ on: filter() === mode }} aria-pressed={filter() === mode} onClick={() => setFilter(mode)}>{mode}</button>}
            </For>
          </div>
        </div>
      </div>

      <div class="protect-command">
        <span class="label">Application control</span>
        <span class="protect-legend"><i class="open" /> open <i class="allow" /> allow rule <i class="block" /> blocked</span>
        <span class="grow" />
        <Show when={pendingProposals().length > 0}>
          <button class="btn proposal-count" onClick={() => setAdding(false)}>{pendingProposals().length} proposed</button>
        </Show>
        <button class="btn" onClick={() => setAdding((open) => !open)}><Icon name="plus" /> Add rule</button>
        <button class="btn icon" onClick={exportRules} disabled={ioBusy() || rules().length === 0} title="Export rules"><Icon name="download" /></button>
        <button class="btn icon" onClick={importRules} disabled={ioBusy()} title="Import rules"><Icon name="upload" /></button>
      </div>

      <Show when={toolError()}><div class="tool-err">{toolError()}</div></Show>
      <Show when={toolNote()}><div class="tool-note">{toolNote()}</div></Show>

      <Show when={pendingProposals().length > 0}>
        <div class="proposal-strip">
          <For each={pendingProposals()}>
            {(proposal) => (
              <div class="proposal-entry">
                <AppIcon path={proposal.rule.app} />
                <span><b>{fileName(proposal.rule.app)}</b><small>{proposal.source} · {proposal.reason}</small></span>
                <span class={`decision-mark ${proposal.rule.action}`}>{proposal.rule.action} {proposal.rule.direction === "outbound" ? "out" : "in"}</span>
                <button class="btn" onClick={() => accept(proposal.id)}>Accept</button>
                <button class="iconbtn" onClick={() => dismiss(proposal.id)} aria-label="dismiss proposal"><Icon name="x" /></button>
              </div>
            )}
          </For>
        </div>
      </Show>

      <Show when={adding()}>
        <div class="panel picker protect-picker">
          <div class="picker-head">
            <span class="label">new rule from a live application</span>
            <div class="picker-opts">
              <div class="seg" role="group" aria-label="action">
                <button classList={{ on: action() === "block" }} aria-pressed={action() === "block"} onClick={() => setAction("block")}>block</button>
                <button classList={{ on: action() === "allow" }} aria-pressed={action() === "allow"} onClick={() => setAction("allow")}>allow</button>
                <button classList={{ on: action() === "limit" }} aria-pressed={action() === "limit"} onClick={() => { setAction("limit"); if (!downloadLimitsSupported) setDirection("outbound"); }} title="Cap how fast the app can upload or download">limit</button>
              </div>
              <div class="seg" role="group" aria-label="direction">
                <button classList={{ on: direction() === "outbound" }} aria-pressed={direction() === "outbound"} onClick={() => setDirection("outbound")}>out</button>
                <button classList={{ on: direction() === "inbound" }} aria-pressed={direction() === "inbound"} disabled={action() === "limit" && !downloadLimitsSupported} onClick={() => setDirection("inbound")}>in</button>
              </div>
            </div>
            <button class="iconbtn" onClick={() => setAdding(false)} aria-label="close"><Icon name="x" /></button>
          </div>
          <Show when={action() === "limit"}>
            <div class="picker-scope">
              <label class="field">
                <input aria-label="Speed limit in KB/s" inputMode="numeric" value={limitKb()} onInput={(event) => setLimitKb(event.currentTarget.value)} />
              </label>
              <small class="picker-note">
                KB/s. Out limits upload from the app's next connection on.
                {downloadLimitsSupported
                  ? " In limits download within a second, and steps aside while a game's anti-cheat runs."
                  : " Download limits are only available on Windows."}
              </small>
            </div>
          </Show>
          <div class="picker-scope" classList={{ hidden: action() === "limit" }}>
            <label class="field">
              <input aria-label="Remote address or network" placeholder="any host, or 203.0.113.0/24" value={remote()} onInput={(event) => setRemote(event.currentTarget.value)} />
            </label>
            <label class="field">
              <input aria-label="Remote port" placeholder="any port, or 443, 8000-8100" value={ports()} onInput={(event) => setPorts(event.currentTarget.value)} />
            </label>
            <div class="seg" role="group" aria-label="protocol">
              <For each={["", "tcp", "udp"] as const}>
                {(value) => (
                  <button classList={{ on: protocol() === value }} aria-pressed={protocol() === value} onClick={() => setProtocol(value)}>
                    {value || "any"}
                  </button>
                )}
              </For>
            </div>
            <Show when={(profileState()?.profiles.length ?? 0) > 0}>
              <div class="seg" role="group" aria-label="profile">
                <button classList={{ on: ruleProfile() === "" }} aria-pressed={ruleProfile() === ""} onClick={() => setRuleProfile("")}>
                  every network
                </button>
                <For each={profileState()?.profiles ?? []}>
                  {(profile) => (
                    <button
                      classList={{ on: ruleProfile() === profile.name }}
                      aria-pressed={ruleProfile() === profile.name}
                      onClick={() => setRuleProfile(profile.name)}
                    >
                      {profile.name}
                    </button>
                  )}
                </For>
              </div>
            </Show>
            <div class="seg" role="group" aria-label="duration">
              <For each={DURATIONS}>
                {(choice, index) => (
                  <button classList={{ on: duration() === index() }} aria-pressed={duration() === index()} onClick={() => setDuration(index())}>
                    {choice.label}
                  </button>
                )}
              </For>
            </div>
          </div>
          <div class="picker-list">
            <For each={candidateView().keys} fallback={<div class="picker-empty">no uncovered live applications</div>}>
              {(key) => {
                const app = untrack(() => candidateView().byKey.get(key)!.app);
                const name = untrack(() => candidateView().byKey.get(key)!.name);
                return (
                  <button
                    class="picker-row"
                    onClick={async () => {
                      setToolError("");
                      try {
                        const choice = action();
                        if (choice === "limit") {
                          const kb = Number(limitKb());
                          if (!Number.isFinite(kb) || kb <= 0) throw new Error("Enter a limit above 0 KB/s.");
                          const rate = Math.round(kb * 1024);
                          const existing = caps().find((cap) => pathKey(cap.app) === pathKey(app));
                          await setCap(
                            app,
                            direction() === "outbound" ? rate : (existing?.up_bytes_per_sec ?? null),
                            direction() === "inbound" ? rate : (existing?.down_bytes_per_sec ?? null),
                          );
                      } else {
                        await addRule(app, direction(), choice, ruleOptions());
                      }
                    } catch (error) {
                      setToolError(String(error));
                    }
                  }}
                >
                  <AppIcon path={app} />
                  <span class="name">{name ?? fileName(app)}</span>
                  <span class="grow" />
                  <span class={`decision-mark ${action()}`}>
                    {action() === "limit" ? `${limitKb()} KB/s ${direction() === "outbound" ? "up" : "down"}` : `${action()} ${direction() === "outbound" ? "out" : "in"}`}
                  </span>
                </button>
                );
              }}
            </For>
          </div>
        </div>
      </Show>

      <Show when={caps().length > 0}>
        <div class="panel scoped-rules">
          <span class="label">speed limits</span>
          <For each={caps()}>
            {(cap) => (
              <div class="scoped-rule">
                <AppIcon path={cap.app} />
                <span><b>{fileName(cap.app)}</b><small>{cap.app}</small></span>
                <Show when={cap.up_bytes_per_sec}>{(rate) => <span class="decision-mark limit">{bytes(rate())}/s up</span>}</Show>
                <Show when={cap.down_bytes_per_sec}>{(rate) => <span class="decision-mark limit">{bytes(rate())}/s down</span>}</Show>
                <small class="scoped-life">until lifted</small>
                <button
                  class="iconbtn"
                  aria-label="lift speed limits"
                  onClick={async () => {
                    setToolError("");
                    try {
                      await setCap(cap.app, null, null);
                    } catch (error) {
                      setToolError(String(error));
                    }
                  }}
                >
                  <Icon name="x" />
                </button>
              </div>
            )}
          </For>
        </div>
      </Show>

      <Show when={specialRules().length > 0}>
        <div class="panel scoped-rules">
          <span class="label">scoped and temporary rules</span>
          <For each={specialRules()}>
            {(stored) => (
              <div class="scoped-rule" classList={{ paused: !stored.enabled || !appliesIn(stored.rule, activeProfile()) }}>
                <AppIcon path={stored.rule.app} />
                <span><b>{fileName(stored.rule.app)}</b><small>{describeScope(stored.rule)}</small></span>
                <span class={`decision-mark ${stored.rule.action}`}>{stored.rule.action} {stored.rule.direction === "outbound" ? "out" : "in"}</span>
                <small class="scoped-life">{describeLifetime(stored.rule, now())}</small>
                <button
                  class="iconbtn"
                  aria-label="remove rule"
                  onClick={async () => {
                    setToolError("");
                    try {
                      await removeRule(stored.id);
                    } catch (error) {
                      setToolError(String(error));
                    }
                  }}
                >
                  <Icon name="x" />
                </button>
              </div>
            )}
          </For>
        </div>
      </Show>

      <Show
        when={appRows().length > 0}
        fallback={
          <div class="empty protect-empty">
            <Icon name="shield" class="glyph" size={44} />
            <h3>{engine.online() ? "No applications match" : "Waiting for the engine"}</h3>
            <p>Live applications and saved rules appear here as soon as the engine reports them.</p>
          </div>
        }
      >
        <div class="panel protect-table-wrap">
          <table class="tbl protect-table">
            <thead>
              <tr>
                <SortHeader label="Application" value="app" sort={sort()} direction={sortDirection()} choose={chooseSort} />
                <th class="access-heading">Internet</th>
                <th>Inbound</th>
                <th>Outbound</th>
                <th>Remote field</th>
                <SortHeader label="↓ rate" value="down" numeric sort={sort()} direction={sortDirection()} choose={chooseSort} />
                <SortHeader label="↑ rate" value="up" numeric sort={sort()} direction={sortDirection()} choose={chooseSort} />
                <SortHeader label="session" value="session" numeric sort={sort()} direction={sortDirection()} choose={chooseSort} />
              </tr>
            </thead>
            <tbody ref={setTbodyEl}>
              <Show when={liveWindow().topPx > 0}>
                <tr class="protect-spacer" aria-hidden="true">
                  <td
                    colSpan={8}
                    style={{ height: `${liveWindow().topPx}px`, padding: "0", border: "0" }}
                  />
                </tr>
              </Show>
              <Key each={visibleLive()} by={(row) => pathKey(row.app)}>
                {(row) => (
                  <AppRowView
                    row={row()}
                    changing={changing()}
                    choose={chooseDecision}
                    toggle={toggleInternet}
                  />
                )}
              </Key>
              <Show when={liveWindow().bottomPx > 0}>
                <tr class="protect-spacer" aria-hidden="true">
                  <td
                    colSpan={8}
                    style={{ height: `${liveWindow().bottomPx}px`, padding: "0", border: "0" }}
                  />
                </tr>
              </Show>

              <Show when={inactiveRows().length > 0}>
                <tr class="protect-group">
                  <td colSpan={8}>
                    <button
                      class="protect-group-toggle"
                      aria-expanded={showInactive()}
                      onClick={() => setShowInactive((open) => !open)}
                    >
                      <Icon name="chevron" size={11} class={showInactive() ? "open" : undefined} />
                      Inactive apps <b>{inactiveRows().length}</b>
                      <small>no traffic in 30 days, or the program is gone</small>
                    </button>
                    <span class="grow" />
                    <button
                      class="protect-group-clear"
                      disabled={ioBusy()}
                      title="Remove every inactive app"
                      onClick={() => void sweepInactive()}
                    >
                      clear all <Icon name="x" size={10} />
                    </button>
                  </td>
                </tr>
                <Show when={showInactive()}>
                  <Show when={inactiveWindow().topPx > 0}>
                    <tr class="protect-spacer" aria-hidden="true">
                      <td
                        colSpan={8}
                        style={{ height: `${inactiveWindow().topPx}px`, padding: "0", border: "0" }}
                      />
                    </tr>
                  </Show>
                  <Key each={visibleInactive()} by={(row) => pathKey(row.app)}>
                    {(row) => (
                      <AppRowView
                        row={row()}
                        changing={changing()}
                        choose={chooseDecision}
                        toggle={toggleInternet}
                      />
                    )}
                  </Key>
                  <Show when={inactiveWindow().bottomPx > 0}>
                    <tr class="protect-spacer" aria-hidden="true">
                      <td
                        colSpan={8}
                        style={{
                          height: `${inactiveWindow().bottomPx}px`,
                          padding: "0",
                          border: "0",
                        }}
                      />
                    </tr>
                  </Show>
                </Show>
              </Show>
            </tbody>
          </table>
        </div>
      </Show>
    </section>
  );
}

function AppRowView(props: {
  row: AppRow;
  changing: string;
  choose: (row: AppRow, direction: Direction, decision: Decision) => Promise<void>;
  toggle: (row: AppRow) => Promise<void>;
}) {
  const missing = () => props.row.installed === false;
  return (
    <tr
      classList={{
        dormant: !props.row.sample?.online,
        missing: missing(),
        blocked:
          decisionFor(props.row, "inbound") === "block" ||
          decisionFor(props.row, "outbound") === "block",
      }}
    >
      <td>
        <div class="protect-app-cell">
          <span class="app-live" classList={{ on: !!props.row.sample?.online }} />
          <AppIcon path={props.row.app} />
          <span class="protect-app-meta">
            <b>
              {props.row.sample?.name ?? props.row.name ?? fileName(props.row.app)}
              <Show when={missing()}>
                <span class="protect-gone" title="This program is no longer on disk, so no rule for it can be enforced">
                  uninstalled
                </span>
              </Show>
            </b>
            <small title={props.row.app}>{props.row.app}</small>
          </span>
          <Show when={!props.row.sample?.online}>
            <button
              class="protect-forget"
              aria-label={`remove ${fileName(props.row.app)} from Protect`}
              title="Remove from Protect"
              onClick={() => void forgetKnownApp(props.row.app)}
            >
              <Icon name="x" size={10} />
            </button>
          </Show>
        </div>
      </td>
      <td>
        <InternetToggle row={props.row} changing={props.changing} toggle={props.toggle} />
      </td>
      <td>
        <DecisionSelect
          row={props.row}
          direction="inbound"
          changing={props.changing}
          choose={props.choose}
        />
      </td>
      <td>
        <DecisionSelect
          row={props.row}
          direction="outbound"
          changing={props.changing}
          choose={props.choose}
        />
      </td>
      <td>
        <span class="remote-field" title={hostsFor(props.row.sample)}>
          {hostsFor(props.row.sample)}
        </span>
      </td>
      <td class="num">{rate(props.row.sample?.rate_recv ?? 0)}</td>
      <td class="num">{rate(props.row.sample?.rate_sent ?? 0)}</td>
      <td class="num">
        {bytes((props.row.sample?.total.recv ?? 0) + (props.row.sample?.total.sent ?? 0))}
      </td>
    </tr>
  );
}

function InternetToggle(props: {
  row: AppRow;
  changing: string;
  toggle: (row: AppRow) => Promise<void>;
}) {
  const allowed = () => decisionFor(props.row, "outbound") !== "block";
  return (
    <button
      class="rocker internet-toggle"
      role="switch"
      aria-checked={allowed()}
      aria-label={`${allowed() ? "disable" : "enable"} internet access for ${fileName(props.row.app)}`}
      title={`${allowed() ? "Disable" : "Enable"} internet access`}
      disabled={props.changing !== ""}
      onClick={() => void props.toggle(props.row)}
    >
      <span class="knob" />
    </button>
  );
}

function SortHeader(props: {
  label: string;
  value: SortKey;
  numeric?: boolean;
  sort: SortKey;
  direction: SortDirection;
  choose: (sort: SortKey) => void;
}) {
  const selected = () => props.sort === props.value;
  return (
    <th classList={{ num: !!props.numeric }} aria-sort={selected() ? (props.direction === "asc" ? "ascending" : "descending") : "none"}>
      <button class="protect-sort" classList={{ on: selected() }} onClick={() => props.choose(props.value)}>
        <span>{props.label}</span>
        <span class="protect-sort-mark">{selected() ? (props.direction === "asc" ? "↑" : "↓") : "↕"}</span>
      </button>
    </th>
  );
}

function DecisionSelect(props: {
  row: AppRow;
  direction: Direction;
  changing: string;
  choose: (row: AppRow, direction: Direction, decision: Decision) => Promise<void>;
}) {
  const value = () => decisionFor(props.row, props.direction);
  const busy = () => props.changing === `${props.row.app}:${props.direction}`;
  // a rule with no backing filter is not deciding anything yet; say so instead
  // of rendering the same confident state as an enforced one
  const dormant = () => isDormantRule(props.row, props.direction, activeProfile());
  const label = () => {
    const base = `${props.direction} rule for ${fileName(props.row.app)}`;
    return dormant() ? `${base}, waiting for the program to return` : base;
  };
  return (
    <label
      class="decision-select"
      classList={{
        busy: busy(),
        block: value() === "block",
        allow: value() === "allow",
        paused: value() === "paused",
        dormant: dormant(),
      }}
      title={
        dormant()
          ? "Saved, but not enforcing: the program is not on disk. Iris applies it the moment it returns."
          : undefined
      }
    >
      <span class="decision-light" />
      <select
        value={value()}
        disabled={busy()}
        aria-label={label()}
        onChange={(event) => props.choose(props.row, props.direction, event.currentTarget.value as Decision)}
      >
        <option value="open">open</option>
        <Show when={value() === "paused"}><option value="paused" disabled>paused</option></Show>
        <option value="allow">allow</option>
        <option value="block">block</option>
      </select>
      <Show when={dormant()}>
        <span class="decision-dormant" aria-hidden="true">!</span>
      </Show>
      <Icon name="chevron" size={11} />
    </label>
  );
}
