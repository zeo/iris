import { createMemo, createResource, createSignal, For, Index, onCleanup, onMount, Show } from "solid-js";
import { Icon } from "../components/Icon";
import { AppIcon } from "../components/AppIcon";
import {
  ackAlert,
  ackAll,
  alerts,
  blockedLogSupported,
  blockedSummary,
  decideAlert,
  fileName,
  initAlerts,
  listBlocked,
  needsDecision,
  refreshAlerts,
  type Alert,
  type BlockedConnection,
} from "../lib/alerts";
import { persisted } from "../lib/persist";

const FILTERS = ["all", "new apps", "blocks", "flags"] as const;

function ago(atMs: number, nowMs: number): string {
  const s = Math.max(0, Math.floor((nowMs - atMs) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

// first-seen "new app connected" events and block notices, mirrored to tray
// toasts. durable, so alerts raised while the window was closed appear on launch.
export function Alerts() {
  const [filter, setFilter] = persisted<(typeof FILTERS)[number]>("alerts.filter", "all");
  // a coarse clock so relative timestamps re-derive instead of freezing at the
  // value they had when their row first rendered
  const [now, setNow] = createSignal(Date.now());
  // in-flight decisions as a set of alert ids, so acting on one row never
  // disables the buttons on the others
  const [deciding, setDeciding] = createSignal<Set<number>>(new Set());
  const isDeciding = (id: number) => deciding().has(id);
  const [decisionError, setDecisionError] = createSignal("");
  onMount(() => {
    initAlerts();
    refreshAlerts();
    // Only the visible list needs a relative-time clock or blocked-log poll.
    // Preserve a short hide's deadline; catch up once after a long absence.
    const period = 30_000;
    let last = now();
    let timer: number | undefined;
    const schedule = () => {
      window.clearTimeout(timer);
      timer = undefined;
      if (document.hidden) return;
      const at = Date.now();
      if (at < last || at - last >= period) {
        last = at;
        setNow(at);
      }
      timer = window.setTimeout(schedule, last + period - at);
    };
    document.addEventListener("visibilitychange", schedule);
    schedule();
    onCleanup(() => {
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", schedule);
    });
  });

  // the store can hold hundreds of alerts; render a bounded window so we don't
  // mount that many rows (each with its own icon lookup) at once
  const RENDER_CAP = 200;
  const list = createMemo(() => {
    const f = filter();
    let a = alerts();
    if (f === "new apps") a = a.filter((x) => x.kind.kind === "new_app");
    else if (f === "flags") a = a.filter((x) => x.kind.kind === "plugin" || x.kind.kind === "watch");
    return a;
  });
  const shown = createMemo(() => list().slice(0, RENDER_CAP));
  // the blocks filter reads the blocked log rather than alerts, refetched on
  // the coarse clock while it is open
  const [blocked] = createResource(
    () => filter() === "blocks" && now(),
    () => listBlocked(RENDER_CAP),
  );

  const title = (a: Alert) =>
    a.kind.kind === "new_app"
      ? "initiated its first network connection."
      : "was blocked from connecting.";

  const decide = async (event: MouseEvent, alert: Alert, action: "allow" | "block") => {
    event.stopPropagation();
    if (isDeciding(alert.id)) return;
    setDeciding((current) => new Set(current).add(alert.id));
    setDecisionError("");
    try {
      await decideAlert(alert.id, action);
    } catch (reason) {
      setDecisionError(String(reason));
    } finally {
      setDeciding((current) => {
        const next = new Set(current);
        next.delete(alert.id);
        return next;
      });
    }
  };

  const flagRow = (a: Alert, k: Extract<Alert["kind"], { kind: "plugin" }>) => (
    <div class="row alert" classList={{ unread: !a.acknowledged }} onClick={() => ackAlert(a.id)}>
      <span class="unread-dot" />
      <span class="alert-badge block">
        <Icon name="eye" size={13} />
      </span>
      <div class="alert-body">{k.message}</div>
      <div class="alert-when">
        <span class="alert-cat">{k.source}</span>
        <span class="alert-time">{ago(a.at_ms, now())}</span>
      </div>
    </div>
  );

  const WATCH_LABEL = {
    binary_changed: "App changed on disk",
    traffic_spike: "Traffic spike",
    new_host: "New destination",
    gateway_changed: "Gateway changed",
    quota: "Data quota",
    caps_paused: "Download caps",
  } as const;

  const watchRow = (a: Alert, k: Extract<Alert["kind"], { kind: "watch" }>) => (
    <div class="row alert" classList={{ unread: !a.acknowledged }} onClick={() => ackAlert(a.id)}>
      <span class="unread-dot" />
      <span class="alert-badge block">
        <Icon name="eye" size={13} />
      </span>
      <Show when={k.app}>{(path) => <AppIcon path={path()} />}</Show>
      <div class="alert-body">{k.message}</div>
      <div class="alert-when">
        <span class="alert-cat">{WATCH_LABEL[k.reason]}</span>
        <span class="alert-time">{ago(a.at_ms, now())}</span>
      </div>
    </div>
  );

  // These read-only slots have no per-connection controls. A poll returns
  // fresh objects, so bind every field to the current occupant of each slot.
  const blockedRow = (b: () => BlockedConnection) => (
    <div class="row alert">
      <span class="unread-dot" />
      <span class="alert-badge block">
        <Icon name="block" size={13} />
      </span>
      <AppIcon path={b().app} />
      <div class="alert-body">
        <b>{fileName(b().app)}</b> {blockedSummary(b())}
      </div>
      <div class="alert-when">
        <span class="alert-cat">Blocked connection</span>
        <span class="alert-time">{ago(b().last_ms, now())}</span>
      </div>
    </div>
  );

  const blocksView = () => (
    <Show
      when={(blocked() ?? []).length > 0}
      fallback={
        <div class="empty">
          <Icon name="block" class="glyph" size={44} />
          <h3>Nothing blocked</h3>
          <p>
            {blockedLogSupported
              ? "When a block rule, lockdown, or ask mode stops a connection, Iris lists it here with how often it was tried."
              : "Blocked connections are only logged on Windows."}
          </p>
        </div>
      }
    >
      <div class="rows">
        <Index each={blocked()}>{blockedRow}</Index>
      </div>
    </Show>
  );

  return (
    <section>
      <div class="head">
        <div class="titles">
          <h2>Alerts</h2>
          <span class="sub">first-seen apps, blocks, and flags</span>
        </div>
        <div class="actions">
          <div class="seg" role="group" aria-label="filter">
            <For each={FILTERS}>
              {(f) => (
                <button classList={{ on: filter() === f }} aria-pressed={filter() === f} onClick={() => setFilter(f)}>{f}</button>
              )}
            </For>
          </div>
          <button class="btn" onClick={ackAll}>
            <Icon name="check" /> Mark all read
          </button>
        </div>
      </div>

      <Show
        when={filter() !== "blocks" && list().length > 0}
        fallback={
          filter() === "blocks" ? blocksView() : <div class="empty">
            <Icon name="bell" class="glyph" size={44} />
            <h3>Nothing to report</h3>
            <p>
              The first time a new program reaches the network, Iris flags it here and raises a tray
              notification, so nothing connects without you knowing.
            </p>
          </div>
        }
      >
        <div class="rows">
          <For each={shown()}>
            {(a) => {
              const k = a.kind;
              if (k.kind === "plugin") return flagRow(a, k);
              if (k.kind === "watch") return watchRow(a, k);
              const blocked = k.kind === "blocked";
              return (
                <div
                  class="row alert"
                  classList={{ unread: !a.acknowledged, decision: needsDecision(a) }}
                  onClick={() => !needsDecision(a) && ackAlert(a.id)}
                >
                  <span class="unread-dot" />
                  <span class="alert-badge" classList={{ block: blocked }}>
                    {blocked ? <Icon name="block" size={13} /> : "NEW"}
                  </span>
                  <AppIcon path={k.app} />
                  <div class="alert-body">
                    <b>{fileName(k.app)}</b> {title(a)}
                  </div>
                  <Show when={needsDecision(a)}>
                    <div class="alert-decisions">
                      <button
                        class="alert-decision block"
                        disabled={isDeciding(a.id)}
                        onClick={(event) => decide(event, a, "block")}
                      >
                        Block
                      </button>
                      <button
                        class="alert-decision allow"
                        disabled={isDeciding(a.id)}
                        onClick={(event) => decide(event, a, "allow")}
                      >
                        {isDeciding(a.id) ? "Applying…" : "Allow"}
                      </button>
                    </div>
                  </Show>
                  <div class="alert-when">
                    <span class="alert-cat">{blocked ? "Blocked connection" : "First network activity"}</span>
                    <span class="alert-time">{ago(a.at_ms, now())}</span>
                  </div>
                </div>
              );
            }}
          </For>
        </div>
        <Show when={list().length > shown().length}>
          <div class="rows-more">showing {shown().length} of {list().length} · mark read to clear the rest</div>
        </Show>
        <Show when={decisionError()}>
          <div class="alert-decision-error">{decisionError()}</div>
        </Show>
      </Show>
    </section>
  );
}
