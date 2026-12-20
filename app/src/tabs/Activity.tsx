import { batch, createEffect, createMemo, createSignal, For, onCleanup, Show, untrack } from "solid-js";
import { Key } from "@solid-primitives/keyed";
import { mountedList } from "../lib/mountedList";
import { Icon } from "../components/Icon";
import { AppIcon } from "../components/AppIcon";
import { ConnDetails } from "../components/ConnDetails";
import { engine, setActivityExpanded, type AppSample, type Conn } from "../lib/engine";
import { blockApp, capFor, downloadLimitsSupported, isBlocked, setCap, unblockApp } from "../lib/rules";
import { formatGb, GB, quota, setQuota, throttleRate, type QuotaPeriod } from "../lib/quota";
import { persisted } from "../lib/persist";
import { bytes, rate } from "../lib/format";
import { fileName } from "../lib/path";

const compareName =
  typeof Intl !== "undefined" && typeof Intl.Collator === "function"
    ? new Intl.Collator().compare
    : (a: string, b: string) => a.localeCompare(b);

// This view never needs the host rollup. Retaining an idle row must not
// also keep a previous tick's full list of hostnames alive.
type ActivityRow = Omit<AppSample, "hosts">;

function summaryRow(row: ActivityRow, old?: ActivityRow): ActivityRow {
  if (row.rate_sent || row.rate_recv || row.processes.length) return row;
  const { app, name, rate_sent, rate_recv, total, connections, online, processes } = row;
  if (
    old && old.app === app && old.name === name && old.online === online &&
    old.rate_sent === rate_sent && old.rate_recv === rate_recv && !old.processes.length &&
    old.connections === connections && old.total.sent === total.sent && old.total.recv === total.recv
  ) return old;
  return { app, name, rate_sent, rate_recv, total, connections, online, processes };
}

function label(s: ActivityRow): string {
  return s.name ?? fileName(s.app);
}

type Sort = "rate" | "down" | "up" | "conns" | "name";
type Filter = "all" | "online" | "offline";

// live per-app tree, monitor-only. app -> process -> connection. an app that
// stops connecting lingers (dimmed red) before drop.
export function Activity() {
  const [q, setQ] = createSignal("");
  let filterInput: HTMLInputElement | undefined;
  // default to a stable order (by name) so rows do not jump every tick; the
  // user can sort by rate when they want the busiest at the top
  const [sort, setSort] = persisted<Sort>("activity.sort", "name");
  const [filter, setFilter] = persisted<Filter>("activity.filter", "all");
  const [openApps, setOpenApps] = createSignal<Set<string>>(new Set());
  const [openProcs, setOpenProcs] = createSignal<Set<number>>(new Set());
  const [sel, setSel] = createSignal<{ app: string; conn: Conn; trigger: HTMLTableRowElement } | null>(null);
  const [pendingRules, setPendingRules] = createSignal<Set<string>>(new Set());
  const [ruleError, setRuleError] = createSignal("");

  const toggleApp = (app: string) =>
    setOpenApps((s) => {
      const n = new Set(s);
      n.has(app) ? n.delete(app) : n.add(app);
      return n;
    });
  const toggleProc = (pid: number) =>
    setOpenProcs((s) => {
      const n = new Set(s);
      n.has(pid) ? n.delete(pid) : n.add(pid);
      return n;
    });
  const toggleBlock = async (sample: ActivityRow) => {
    if (pendingRules().has(sample.app)) return;
    const blocked = isBlocked(sample.app);
    setPendingRules((paths) => new Set(paths).add(sample.app));
    setRuleError("");
    try {
      await (blocked ? unblockApp(sample.app) : blockApp(sample.app));
    } catch (error) {
      setRuleError(
        `Could not ${blocked ? "unblock" : "block"} ${label(sample)}: ${String(error)}`,
      );
    } finally {
      setPendingRules((paths) => {
        const next = new Set(paths);
        next.delete(sample.app);
        return next;
      });
    }
  };

  // Quiet ticks share the same compact list. Don't re-filter, sort or
  // count it unless a row, query or display option actually changes.
  const apps = mountedList(engine.apps);
  const filtersHideApps = () => engine.online() && apps().length > 0 && (q().trim() !== "" || filter() !== "all");
  const clearFilters = () => {
    batch(() => {
      setQ("");
      setFilter("all");
    });
    filterInput?.focus();
  };

  // Keep only indices into the unfiltered stream, not labels or samples.
  // If rates shuffled the input, use last tick's permutation as a sort
  // hint, breaking collation ties in the current stream's order.
  let slots: Uint32Array | undefined;
  const rows = createMemo<ActivityRow[]>((previous) => {
    const needle = q().trim().toLowerCase();
    const f = filter();
    const so = sort();
    const source = apps();
    const filtered: ActivityRow[] = [];
    let hasSummary = false;
    for (const s of source) {
      if (f === "online" && !s.online) continue;
      if (f === "offline" && s.online) continue;
      if (needle && !label(s).toLowerCase().includes(needle) && !s.app.toLowerCase().includes(needle)) {
        continue;
      }
      filtered.push(s);
      if (!hasSummary && !s.rate_recv && !s.rate_sent && !s.processes.length) hasSummary = true;
    }
    const track = so === "name" && hasSummary && !needle && f === "all" && previous.length === filtered.length;
    if (!track || slots?.length !== filtered.length) slots = undefined;
    if (slots && slots.every((index, i) =>
      source[index].app === previous[i].app && source[index].name === previous[i].name
    )) {
      for (let i = 0; i < slots.length; i++) filtered[i] = source[slots[i]];
    } else if (so === "name") {
      const entries = filtered.map((_, i) => {
        const index = slots?.[i] ?? i;
        const sample = filtered[index];
        return { sample, text: label(sample), index };
      });
      entries.sort((a, b) => (a.text === b.text ? 0 : compareName(a.text, b.text)) || a.index - b.index);
      if (track) slots ??= new Uint32Array(filtered.length);
      for (let i = 0; i < entries.length; i++) {
        filtered[i] = entries[i].sample;
        if (slots) slots[i] = entries[i].index;
      }
    } else {
      filtered.sort((a, b) => {
        switch (so) {
          case "down": return b.rate_recv - a.rate_recv;
          case "up": return b.rate_sent - a.rate_sent;
          case "conns": return b.connections - a.connections;
          default: return b.rate_recv + b.rate_sent - (a.rate_recv + a.rate_sent);
        }
      });
    }
    if (!hasSummary) return filtered;
    let unchanged = previous.length === filtered.length;
    for (let i = 0; i < filtered.length; i++) {
      filtered[i] = summaryRow(filtered[i], previous[i]);
      if (filtered[i] !== previous[i]) unchanged = false;
    }
    return unchanged ? previous : filtered;
  }, []);

  // Remember expansion through filters and temporary departures, but only
  // request the full process tree while a displayed row actually needs it.
  createEffect(() => {
    const open = openApps();
    setActivityExpanded(open.size > 0 && rows().some((row) => open.has(row.app)));
  });
  onCleanup(() => setActivityExpanded(false));

  const summary = createMemo(() => {
    let online = 0;
    let conns = 0;
    for (const s of apps()) {
      if (s.online) online++;
      conns += s.connections;
    }
    return { online, conns };
  });
  const onlineCount = () => summary().online;
  const connTotal = () => summary().conns;
  const th = (key: Sort, cls: string, text: string) => (
    <th class={cls} classList={{ sorted: sort() === key }} aria-sort={sort() === key ? "descending" : "none"}>
      <button class="col-sort" onClick={() => setSort(key)}>
        {text}
        <span class="sort">▾</span>
      </button>
    </th>
  );

  return (
    <section>
      <div class="head">
        <div class="titles">
          <h2>Activity</h2>
          <span class="sub">live per-app traffic</span>
        </div>
        <div class="actions">
          <label class="field">
            <Icon name="search" />
            <input ref={filterInput} aria-label="Filter apps" placeholder="filter apps…" value={q()} onInput={(e) => setQ(e.currentTarget.value)} />
          </label>
          <div class="seg" role="group" aria-label="status">
            <For each={["all", "online", "offline"] as Filter[]}>
              {(f) => (
                <button classList={{ on: filter() === f }} aria-pressed={filter() === f} onClick={() => setFilter(f)}>{f}</button>
              )}
            </For>
          </div>
        </div>
      </div>

      <div class="tiles">
        <div class="tile"><div class="k">online apps</div><div class="v">{onlineCount()}</div></div>
        <div class="tile"><div class="k">connections</div><div class="v">{connTotal().toLocaleString()}</div></div>
        <div class="tile"><div class="k">download</div><div class="v">{rate(engine.down())}</div></div>
        <div class="tile"><div class="k">upload</div><div class="v">{rate(engine.up())}</div></div>
      </div>

      <Show when={ruleError()}>
        <div class="tool-err" role="alert">{ruleError()}</div>
      </Show>

      <Show
        when={rows().length > 0}
        fallback={
          <div class="empty">
            <Icon name="activity" class="glyph" size={44} />
            <Show when={filtersHideApps()} fallback={<>
              <h3>{engine.online() ? "No traffic yet" : "Waiting for the engine"}</h3>
              <p>
                Every app, its processes, and the endpoints they are talking to stream in here in real
                time.
              </p>
            </>}>
              <h3>No apps match these filters</h3>
              <p>Try a different search or clear the filters to see all apps.</p>
              <button class="btn" type="button" onClick={clearFilters}>Clear filters</button>
            </Show>
          </div>
        }
      >
        <div class="panel table-wrap">
          <table class="tbl activity">
            <thead>
              <tr>
                {th("name", "", "Application")}
                {th("down", "num", "↓ rate")}
                {th("up", "num", "↑ rate")}
                <th class="num">↓ limit</th>
                <th class="num">↑ limit</th>
                <th class="num">quota</th>
                {th("conns", "num", "conns")}
                <th class="num">session</th>
              </tr>
            </thead>
            <tbody>
              <Key each={rows()} by={(a) => a.app}>
                {(app) => {
                  // the row key stays fixed across ticks, so read it once and memoize slow-changing fields
                  const appPath = untrack(() => app().app);
                  const appName = createMemo(() => label(app()));
                  const online = createMemo(() => app().online);
                  const blocked = createMemo(() => isBlocked(appPath));
                  const expanded = createMemo(() => openApps().has(appPath));
                  const pending = createMemo(() => pendingRules().has(appPath));
                  return (
                    <>
                      <tr class="app-row" classList={{ off: !online() }} onClick={() => toggleApp(appPath)}>
                        <td>
                          <div class="app-cell">
                            <button
                              class="chev"
                              type="button"
                              classList={{ open: expanded() }}
                              aria-label={`${appName()} processes`}
                              aria-expanded={expanded()}
                            >
                              <Icon name="chevron" size={12} />
                            </button>
                            <AppIcon path={appPath} />
                            <span class="name" classList={{ offline: !online(), blocked: blocked() }}>{appName()}</span>
                            <span class="grow" />
                            <button
                              class="block-btn"
                              classList={{ on: blocked() }}
                              title={blocked() ? "unblock" : "block"}
                              aria-label={`${blocked() ? "Unblock" : "Block"} ${appName()}`}
                              aria-busy={pending()}
                              disabled={pending()}
                              onClick={(e) => {
                                e.stopPropagation();
                                void toggleBlock(app());
                              }}
                            >
                              <Icon name="block" size={13} />
                            </button>
                          </div>
                        </td>
                        <td class="num">{rate(app().rate_recv)}</td>
                        <td class="num">{rate(app().rate_sent)}</td>
                        <LimitCell app={appPath} name={appName()} dir="down" onError={setRuleError} />
                        <LimitCell app={appPath} name={appName()} dir="up" onError={setRuleError} />
                        <QuotaCell app={appPath} name={appName()} onError={setRuleError} />
                        <td class="num">{app().connections}</td>
                        <td class="num">{bytes(app().total.sent + app().total.recv)}</td>
                      </tr>
                      <Show when={expanded()}>
                        <Key each={app().processes} by={(p) => p.pid}>
                          {(proc) => {
                            const pid = untrack(() => proc().pid);
                            const procOnline = createMemo(() => proc().online);
                            const procOpen = createMemo(() => openProcs().has(pid));
                            const serviceName = createMemo(() => proc().service);
                            const procName = () => serviceName() ?? `Process ${pid}`;
                            return (
                              <>
                                <tr class="proc-row" classList={{ off: !procOnline() }} onClick={() => toggleProc(pid)}>
                                  <td>
                                    <div class="proc-cell">
                                      <button
                                        class="chev"
                                        type="button"
                                        classList={{ open: procOpen() }}
                                        disabled={proc().conns.length === 0}
                                        aria-label={`${procName()}${serviceName() ? ` (PID ${pid})` : ""} connections`}
                                        aria-expanded={procOpen()}
                                      >
                                        <Icon name="chevron" size={12} />
                                      </button>
                                      <Icon name="cpu" class="proc-ico" size={13} />
                                      <span class="name" classList={{ offline: !procOnline() }}>
                                        {procName()}
                                      </span>
                                      <Show when={serviceName()}>
                                        <span class="pid">#{pid}</span>
                                      </Show>
                                    </div>
                                  </td>
                                  <td class="num">{rate(proc().rate_recv)}</td>
                                  <td class="num">{rate(proc().rate_sent)}</td>
                                  <td colSpan={3} />
                                  <td class="num">{proc().conns.length}</td>
                                  <td class="num">{bytes(proc().total.sent + proc().total.recv)}</td>
                                </tr>
                                <Show when={procOpen()}>
                                  <ConnectionRows conns={proc().conns} onSelect={(conn, trigger) => setSel({ app: appPath, conn, trigger })} />
                                  <Show when={proc().conns.length === 0}>
                                    <tr class="conn-row"><td colSpan={8} class="conn-empty">no active connections</td></tr>
                                  </Show>
                                </Show>
                              </>
                            );
                          }}
                        </Key>
                      </Show>
                    </>
                  );
                }}
              </Key>
            </tbody>
          </table>
        </div>
      </Show>

      <Show when={sel()} keyed>
        {(s) => (
          <ConnDetails
            app={s.app}
            conn={s.conn}
            onClose={() => setSel(null)}
            getReturnFocus={() => s.trigger.isConnected ? s.trigger : filterInput}
          />
        )}
      </Show>
    </section>
  );
}

// A detailed tick replaces every connection object, even for idle sockets.
// Reuse only rows whose identity and visible fields still match in place.
// The drawer always opens the latest sample, not the retained display row.
function ConnectionRows(props: { conns: Conn[]; onSelect: (conn: Conn, trigger: HTMLTableRowElement) => void }) {
  const rows = createMemo<Conn[]>((previous) => {
    const next = props.conns;
    if (next.length !== previous.length) return next;
    let result = previous;
    for (let i = 0; i < next.length; i++) {
      const a = previous[i];
      const b = next[i];
      if (
        a.rate_recv === b.rate_recv && a.rate_sent === b.rate_sent &&
        a.state === b.state && a.direction === b.direction && a.local_port === b.local_port &&
        a.remote.port === b.remote.port && a.remote.protocol === b.remote.protocol &&
        a.remote.addr === b.remote.addr && a.host === b.host
      ) continue;
      if (result === previous) result = previous.slice();
      result[i] = b;
    }
    return result;
  }, []);
  return (
    <Key each={rows()} by={(c) => `${c.remote.protocol}:${c.remote.addr}:${c.remote.port}:${c.local_port}`}>
      {(c, index) => <ConnRow c={c()} onSelect={(trigger) => props.onSelect(props.conns[index()], trigger)} />}
    </Key>
  );
}

function ConnRow(props: { c: Conn; onSelect: (trigger: HTMLTableRowElement) => void }) {
  const c = () => props.c;
  // Protocol, address and both ports form the row key. The host can
  // still resolve or change while this row stays mounted.
  const { addr, port, protocol } = untrack(() => c().remote);
  const localPort = untrack(() => c().local_port);
  const host = createMemo(() => c().host);
  const address = () => `${host() || addr}:${port}`;
  const out = createMemo(() => c().direction === "outbound");
  return (
    <tr
      class="conn-row"
      classList={{ out: out(), in: !out() }}
      role="button"
      tabindex={0}
      aria-label={`Inspect connection ${address()}`}
      onClick={(event) => props.onSelect(event.currentTarget)}
      onKeyDown={(event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          props.onSelect(event.currentTarget);
        }
      }}
    >
      <td>
        <div class="conn-cell">
          <span class="dir"><Icon name={out() ? "out" : "in"} size={13} /></span>
          <span class="addr" classList={{ host: !!host() }} title={address()}>{address()}</span>
          <span class="proto">{protocol}</span>
          <span class="state">{c().state}</span>
        </div>
      </td>
      <td class="num">{rate(c().rate_recv)}</td>
      <td class="num">{rate(c().rate_sent)}</td>
      <td colSpan={3} />
      <td class="num local">:{localPort}</td>
      <td />
    </tr>
  );
}

// a table cell that shows its value as a button until clicked, then a field
// that saves on enter and backs out on escape or a click elsewhere
function useInlineEdit() {
  const [editing, setEditing] = createSignal(false);
  const leaveOnFocusOut = (event: FocusEvent) => {
    const next = event.relatedTarget as Node | null;
    if (!next || !(event.currentTarget as Node).contains(next)) setEditing(false);
  };
  const keys = (save: () => void) => (event: KeyboardEvent) => {
    if (event.key === "Enter") {
      event.preventDefault();
      save();
    } else if (event.key === "Escape") setEditing(false);
  };
  return { editing, setEditing, leaveOnFocusOut, keys };
}

function LimitCell(props: { app: string; name: string; dir: "down" | "up"; onError: (message: string) => void }) {
  if (props.dir === "down" && !downloadLimitsSupported) {
    return <td class="num" title="Download limits are only available on Windows">n/a</td>;
  }
  const edit = useInlineEdit();
  let input!: HTMLInputElement;
  const cap = () => capFor(props.app);
  const value = () => (props.dir === "down" ? cap()?.down_bytes_per_sec : cap()?.up_bytes_per_sec) ?? null;
  const word = () => (props.dir === "down" ? "download" : "upload");
  const save = async () => {
    const text = input.value.trim();
    const kb = text === "" ? 0 : Number(text);
    if (!Number.isFinite(kb) || kb < 0) {
      props.onError("Enter a speed in KB/s, or clear the field to lift the limit.");
      return;
    }
    edit.setEditing(false);
    const next = kb > 0 ? Math.round(kb * 1024) : null;
    if (next === value()) return;
    const current = cap();
    props.onError("");
    try {
      await setCap(
        current?.app ?? props.app,
        props.dir === "up" ? next : (current?.up_bytes_per_sec ?? null),
        props.dir === "down" ? next : (current?.down_bytes_per_sec ?? null),
      );
    } catch (error) {
      props.onError(String(error));
    }
  };
  return (
    <td class="num inline-cell" onClick={(event) => event.stopPropagation()}>
      <Show
        when={edit.editing()}
        fallback={
          <button
            class="inline-btn"
            classList={{ set: value() !== null }}
            aria-label={value() === null ? `Limit the ${word()} speed of ${props.name}` : `Change the ${word()} limit for ${props.name}`}
            onClick={() => edit.setEditing(true)}
          >
            {value() === null ? "+" : `${bytes(value()!)}/s`}
          </button>
        }
      >
        <span class="num-field inline-edit" onFocusOut={edit.leaveOnFocusOut}>
          <input
            ref={(el) => {
              input = el;
              queueMicrotask(() => {
                el.focus();
                el.select();
              });
            }}
            inputmode="decimal"
            aria-label={`${props.name} ${word()} limit in KB/s, empty to lift`}
            value={value() === null ? "" : String(Math.round(value()! / 1024))}
            onKeyDown={edit.keys(() => void save())}
          />
          <span class="unit">KB/s</span>
        </span>
      </Show>
    </td>
  );
}

const PERIODS: QuotaPeriod[] = ["day", "week", "month"];

function QuotaCell(props: { app: string; name: string; onError: (message: string) => void }) {
  const edit = useInlineEdit();
  let input!: HTMLInputElement;
  let rateInput: HTMLInputElement | undefined;
  const current = () => quota.forApp(props.app);
  const slowedTo = () => {
    const q = current();
    return q ? throttleRate(q.limit) : null;
  };
  const [period, setPeriod] = createSignal<QuotaPeriod>("day");
  const [slow, setSlow] = createSignal(false);
  const used = () => {
    const q = current();
    return q ? q.used / q.limit.bytes : 0;
  };
  const open = () => {
    setPeriod(current()?.limit.period ?? "day");
    setSlow(slowedTo() !== null);
    edit.setEditing(true);
  };
  const save = async () => {
    const text = input.value.trim();
    const gb = text === "" ? 0 : Number(text);
    if (!Number.isFinite(gb) || gb < 0) {
      props.onError("Enter a quota in GB, or clear the field to remove it.");
      return;
    }
    const kb = Number(rateInput?.value.trim() || 0);
    if (gb > 0 && slow() && !(Number.isFinite(kb) && kb > 0)) {
      props.onError("Enter the speed in KB/s to slow the app to once its quota is spent.");
      return;
    }
    edit.setEditing(false);
    const q = current();
    const action = slow() ? { throttle: { bytes_per_sec: Math.round(kb * 1024) } } : ("block" as const);
    // monthly app quotas roll over with the data plan
    const limit =
      gb > 0
        ? { period: period(), bytes: Math.round(gb * GB), reset_day: quota.plan()?.limit.reset_day ?? 1, action }
        : null;
    if (!limit && !q) return;
    if (
      limit &&
      q &&
      limit.bytes === q.limit.bytes &&
      limit.period === q.limit.period &&
      throttleRate(limit) === throttleRate(q.limit)
    )
      return;
    props.onError("");
    try {
      await setQuota(q?.app ?? props.app, limit);
    } catch (error) {
      props.onError(String(error));
    }
  };
  return (
    <td class="num inline-cell" onClick={(event) => event.stopPropagation()}>
      <Show
        when={edit.editing()}
        fallback={
          <button
            class="inline-btn"
            classList={{ set: !!current(), warn: used() >= 0.8, over: used() >= 1 }}
            title={
              current()
                ? `${formatGb(current()!.used)} used this ${current()!.limit.period}` +
                  (slowedTo() === null ? "" : `, then slowed to ${bytes(slowedTo()!)}/s`)
                : undefined
            }
            aria-label={current() ? `Change the data quota for ${props.name}` : `Set a data quota for ${props.name}`}
            onClick={open}
          >
            {current() ? `${formatGb(current()!.limit.bytes)}/${current()!.limit.period}` : "+"}
          </button>
        }
      >
        <span class="num-field inline-edit" onFocusOut={edit.leaveOnFocusOut}>
          <input
            ref={(el) => {
              input = el;
              queueMicrotask(() => {
                el.focus();
                el.select();
              });
            }}
            inputmode="decimal"
            aria-label={`${props.name} data quota in GB, empty to remove`}
            value={current() ? String(current()!.limit.bytes / GB) : ""}
            onKeyDown={edit.keys(() => void save())}
          />
          <span class="unit">GB</span>
          <button
            class="period-btn"
            aria-label={`quota period, per ${period()}`}
            onClick={() => setPeriod(PERIODS[(PERIODS.indexOf(period()) + 1) % PERIODS.length])}
            onKeyDown={edit.keys(() => void save())}
          >
            /{period()}
          </button>
          <button
            class="period-btn"
            aria-label={`once the quota is spent, ${slow() ? "slow" : "block"} ${props.name}`}
            title={slow() && !downloadLimitsSupported ? "Linux slows only uploads" : undefined}
            onClick={() => setSlow(!slow())}
            onKeyDown={edit.keys(() => void save())}
          >
            {slow() ? "slow" : "block"}
          </button>
          <Show when={slow()}>
            <input
              ref={(el) => (rateInput = el)}
              inputmode="decimal"
              aria-label={`${props.name} speed once its quota is spent, in KB/s`}
              value={slowedTo() === null ? "" : String(Math.round(slowedTo()! / 1024))}
              onKeyDown={edit.keys(() => void save())}
            />
            <span class="unit">KB/s</span>
          </Show>
        </span>
      </Show>
    </td>
  );
}
