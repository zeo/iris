import { createSignal, For, Index, Match, onCleanup, onMount, Show, Switch } from "solid-js";
import { visibleClock } from "../lib/visibleClock";
import { Icon } from "./Icon";
import { Sparkline } from "./Sparkline";
import { engine } from "../lib/engine";
import { fetchPanel, type Panel, type Widget } from "../lib/plugins";

// how often an open panel tab re-asks its plugin for fresh state
const PANEL_REFRESH_MS = 5_000;

function sameValues<T>(a: T[], b: T[]) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function sameRows(a: string[][], b: string[][]) {
  return a.length === b.length && a.every((row, i) => sameValues(row, b[i]));
}

// Compare the wire model directly instead of serializing both panels.
function sameWidget(a: Widget, b: Widget): boolean {
  if ("Stat" in a) {
    return "Stat" in b && a.Stat.label === b.Stat.label && a.Stat.value === b.Stat.value;
  }
  if ("Table" in a) {
    return "Table" in b && sameValues(a.Table.columns, b.Table.columns) && sameRows(a.Table.rows, b.Table.rows);
  }
  if ("Sparkline" in a) {
    return "Sparkline" in b && a.Sparkline.label === b.Sparkline.label &&
      sameValues(a.Sparkline.points, b.Sparkline.points);
  }
  if ("Kv" in a) return "Kv" in b && sameRows(a.Kv, b.Kv);
  if ("BadgeRow" in a) return "BadgeRow" in b && sameRows(a.BadgeRow, b.BadgeRow);
  return "Note" in b && a.Note === b.Note;
}

// Keep unchanged tables and text mounted when only a neighboring counter
// changes. A changed panel can resize or restyle a sparkline, so leave that
// canvas on its existing remount path.
function reuseWidgets(previous: Panel | null, fresh: Panel) {
  if (!previous) return fresh;
  let changed = previous.title !== fresh.title || previous.widgets.length !== fresh.widgets.length;
  const widgets = fresh.widgets.map((widget, i) => {
    const old = previous.widgets[i];
    if (!old || !sameWidget(old, widget)) {
      changed = true;
      return widget;
    }
    return "Sparkline" in widget ? widget : old;
  });
  return changed ? { ...fresh, widgets } : previous;
}

type DisplayWidget = Widget | { Stats: { label: string; value: string }[] };

// A display slot can switch kind on any poll. Narrow the current value,
// rather than capturing the first occupant of that slot.
function widgetOf<K extends string>(widget: DisplayWidget, kind: K) {
  return kind in widget && (widget as Extract<DisplayWidget, Record<K, unknown>>);
}

// renders a plugin's declarative panel with the same primitives the built-in
// tabs use. the plugin only ever supplies data, never markup or script.
export function PanelView(props: { id: string; name: string }) {
  const [panel, setPanel] = createSignal<Panel | null>(null);
  const [err, setErr] = createSignal("");
  // a quarantined plugin stops answering; the poll must not spin on it forever.
  // after repeated failures, back off to a slow retry so recovery (the user
  // toggling the plugin, or the engine restarting it) still shows up.
  let failures = 0;
  let issued = 0;
  let settled = 0;

  const load = async () => {
    if (!engine.online()) return;
    // The host timeout is also five seconds. An older response still counts
    // until a newer one settles; otherwise overlapping timeouts never back off.
    const request = ++issued;
    try {
      const fresh = await fetchPanel(props.id);
      if (request < settled) return;
      settled = request;
      setPanel((prev) => reuseWidgets(prev, fresh));
      setErr("");
      failures = 0;
    } catch (e) {
      if (request < settled || !engine.online()) return;
      settled = request;
      failures += 1;
      if (failures >= 3) {
        setErr(`${props.name} is not responding. It may have crashed or been quarantined.`);
      } else {
        setErr(String(e));
      }
    }
  };

  onMount(() => {
    void load();
    visibleClock(PANEL_REFRESH_MS, load, {
      // After three failures retry once per minute. Advance up to eleven
      // skipped five-second slots, never issuing a burst of catch-up reads.
      ready(elapsed) {
        if (failures < 3) return true;
        while ((failures - 2) % 12 !== 0) {
          failures++;
          if (--elapsed === 0) return false;
        }
        return true;
      },
    });
    onCleanup(() => {
      settled = issued + 1;
    });
  });

  // consecutive stats sit side by side as tiles, like the built-in summaries
  const grouped = () => {
    const widgets = panel()?.widgets ?? [];
    const out: DisplayWidget[] = [];
    for (const w of widgets) {
      const last = out[out.length - 1];
      if ("Stat" in w) {
        if (last && "Stats" in last) last.Stats.push(w.Stat);
        else out.push({ Stats: [w.Stat] });
      } else {
        out.push(w);
      }
    }
    return out;
  };

  return (
    <section>
      <div class="head">
        <div class="titles">
          <h2>{panel()?.title ?? props.name}</h2>
          <span class="sub">plugin panel</span>
        </div>
      </div>

      <Show when={err()}>
        <div class="tool-err">{err()}</div>
      </Show>

      <Show
        when={panel()}
        fallback={
          <Show when={!err()}>
            <div class="empty">
              <Icon name="plug" class="glyph" size={44} />
              <h3>Waiting for {props.name}</h3>
              <p>The plugin has not published a panel yet.</p>
            </div>
          </Show>
        }
      >
        <Index each={grouped()}>
          {(w) => (
            <Switch>
              <Match when={widgetOf(w(), "Stats")}>
                {(stats) => (
                  <div class="tiles">
                    <For each={stats().Stats}>
                      {(s) => (
                        <div class="tile">
                          <div class="k">{s.label}</div>
                          <div class="v">{s.value}</div>
                        </div>
                      )}
                    </For>
                  </div>
                )}
              </Match>
              <Match when={widgetOf(w(), "Kv")}>
                {(kv) => (
                  <div class="panel props pw">
                    <For each={kv().Kv}>
                      {([k, v]) => (
                        <div class="prow">
                          <span class="pk">{k}</span>
                          <span class="pv">{v}</span>
                        </div>
                      )}
                    </For>
                  </div>
                )}
              </Match>
              <Match when={widgetOf(w(), "Table")}>
                {(t) => (
                  <div class="panel pw scrollx">
                    <table class="tbl">
                      <thead>
                        <tr>
                          <For each={t().Table.columns}>{(c) => <th>{c}</th>}</For>
                        </tr>
                      </thead>
                      <tbody>
                        <Index each={t().Table.rows}>
                          {(row) => (
                            <tr>
                              <For each={row().slice(0, t().Table.columns.length)}>
                                {(cell) => <td>{cell}</td>}
                              </For>
                            </tr>
                          )}
                        </Index>
                      </tbody>
                    </table>
                  </div>
                )}
              </Match>
              <Match when={widgetOf(w(), "BadgeRow")}>
                {(b) => (
                  <div class="badge-row pw">
                    <For each={b().BadgeRow}>
                      {([label, severity]) => (
                        <span class="tag" classList={{ warn: severity === "warn", danger: severity === "danger" }}>
                          {label}
                        </span>
                      )}
                    </For>
                  </div>
                )}
              </Match>
              <Match when={widgetOf(w(), "Sparkline")} keyed>
                {(s) => (
                  <div class="panel pw spark-widget">
                    <div class="plabel">{s.Sparkline.label}</div>
                    <div class="spark-well">
                      <Sparkline data={() => s.Sparkline.points.map((p) => ({ sent: p, recv: 0 }))} />
                    </div>
                  </div>
                )}
              </Match>
              <Match when={widgetOf(w(), "Note")}>
                {(n) => <p class="panel-note pw">{n().Note}</p>}
              </Match>
            </Switch>
          )}
        </Index>
      </Show>
    </section>
  );
}
