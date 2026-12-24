import { createMemo, createResource, createSignal, For, Index, Show } from "solid-js";
import { mountedList } from "../lib/mountedList";
import { invoke } from "../lib/host";
import { BandwidthGraph, type Sample } from "../components/BandwidthGraph";
import { AppIcon } from "../components/AppIcon";
import { adapterLabel, engine, type AppSample } from "../lib/engine";
import { rate } from "../lib/format";
import { fileName } from "../lib/path";

const RANGES = ["5m", "1h", "24h", "7d"] as const;
type GraphRange = (typeof RANGES)[number];
type HistoryRange = Exclude<GraphRange, "5m">;
type Consumer = { app: string; name: string; dn: number; up: number; total: number };
const NO_CONSUMERS = [] as const;
const NO_SAMPLES: Sample[] = [];

// One pair of byte totals per occupied time bucket, oldest first.
type GraphBucket = [sent: number, recv: number];

// history windows past the live 5m ring come from the usage rollups: pick the
// bucket granularity, then turn each bucket's byte total back into an average
// rate (bytes/sec) so the same graph renders history and live data the same way
const HISTORY: Record<HistoryRange, { granularity: string; ms: number; widthSec: number }> = {
  "1h": { granularity: "minute", ms: 3_600_000, widthSec: 60 },
  "24h": { granularity: "hour", ms: 86_400_000, widthSec: 3_600 },
  "7d": { granularity: "day", ms: 7 * 86_400_000, widthSec: 86_400 },
};


// the scope: a live, scrolling picture of bandwidth, with the apps driving it
// right now listed underneath.
export function Graph() {
  const [range, setRange] = createSignal<GraphRange>("5m");

  const [history] = createResource(
    () => {
      const selected = range();
      if (selected !== "5m") return { range: selected, online: engine.online() };
    },
    async ({ range: r }): Promise<{ range: HistoryRange; samples: Sample[] | null }> => {
      const cfg = HISTORY[r];
      const now = Date.now();
      try {
        const buckets = await invoke<GraphBucket[]>("get_graph_usage", {
          fromMs: now - cfg.ms,
          toMs: now,
          granularity: cfg.granularity,
        });
        const samples = buckets.map(([sent, recv]) => ({
          sent: sent / cfg.widthSec,
          recv: recv / cfg.widthSec,
        }));
        return { range: r, samples };
      } catch {
        return { range: r, samples: null };
      }
    },
  );

  // Solid keeps the last result while refreshing. Neither a changed range
  // nor a reconnect should show old samples or their peak as current.
  const selectedHistory = createMemo(() => {
    const selected = range();
    if (selected === "5m" || history.loading) return;
    const result = history();
    if (result?.range === selected) return result;
  });
  const series = (): Sample[] => range() === "5m" ? engine.ring() : selectedHistory()?.samples ?? NO_SAMPLES;
  const singleInterval = () => {
    const historySamples = selectedHistory()?.samples;
    // History supplies rates but no timestamp for an isolated bucket. Show
    // its readings without choosing an arbitrary position on the x-axis.
    if (historySamples?.length === 1) return historySamples[0];
  };
  const historyStatus = () => {
    if (range() === "5m") return "";
    const result = selectedHistory();
    if (!result) return "Loading bandwidth history…";
    if (result.samples === null) return "Bandwidth history is unavailable.";
    return result.samples.length ? "" : "No bandwidth history for this range.";
  };
  // Keep the chart subscribed to every frame for DPR changes, but
  // don't rescan an identical ring or rank an unchanged compact list.
  const samples = mountedList(series);
  const apps = mountedList(engine.apps);
  // Adapter totals change independently of the rates shown by these tiles.
  const adapters = mountedList(engine.adapters, (a, b) =>
    a.length === b.length && a.every((row, i) =>
      row.kind === b[i].kind && row.rate_sent === b[i].rate_sent && row.rate_recv === b[i].rate_recv),
  );
  const peak = createMemo(() => samples().reduce((m, s) => Math.max(m, s.sent, s.recv), 0));

  const top = createMemo<readonly Consumer[]>(() => {
    const limit = 6;
    const ranked: AppSample[] = [];
    // Only the six visible rows need labels. Insert after equal rates to
    // preserve engine order, just like a stable descending sort.
    for (const app of apps()) {
      const rate = app.rate_recv + app.rate_sent;
      if (!(rate > 0)) continue;
      let rank = ranked.length;
      while (rank > 0) {
        const previous = ranked[rank - 1];
        if (previous.rate_recv + previous.rate_sent >= rate) break;
        if (rank < limit) ranked[rank] = previous;
        rank--;
      }
      if (rank < limit) ranked[rank] = app;
    }
    // Keep the existing fallback mounted while every app is idle.
    if (!ranked.length) return NO_CONSUMERS;
    return ranked.map((a) => ({
      app: a.app,
      name: a.name ?? fileName(a.app),
      dn: a.rate_recv,
      up: a.rate_sent,
      total: a.rate_recv + a.rate_sent,
    }));
  }, NO_CONSUMERS, {
    // Background rates can change without altering any displayed consumer.
    equals: (a, b) => a.length === b.length && a.every((row, i) => {
      const next = b[i];
      return row.app === next.app && row.name === next.name && row.dn === next.dn && row.up === next.up;
    }),
  });
  const topPeak = () => Math.max(1, top()[0]?.total ?? 0);

  return (
    <section>
      <div class="head">
        <div class="titles">
          <h2>Graph</h2>
          <span class="sub">bandwidth over time</span>
        </div>
        <div class="actions">
          <div class="legend">
            <span class="key recv" /> received
            <span class="key sent" /> sent
          </div>
          <div class="seg" role="group" aria-label="time range">
            <For each={RANGES}>
              {(r) => (
                <button
                  classList={{ on: range() === r }}
                  aria-pressed={range() === r}
                  onClick={() => setRange(r)}
                >
                  {r}
                </button>
              )}
            </For>
          </div>
        </div>
      </div>

      <div class="graph-scope">
        <BandwidthGraph height={300} data={series} fractionAt={range() === "5m" ? engine.liveFraction : undefined} />
        <div class="graph-history-status" classList={{ shown: !!(singleInterval() || historyStatus()) }} role="status">
          <Show when={singleInterval()} fallback={historyStatus()}>
            {(interval) => (
              <div class="graph-single-interval">
                <strong>One recorded interval</strong>
                <span>Received: {rate(interval().recv)} · Sent: {rate(interval().sent)}</span>
              </div>
            )}
          </Show>
        </div>
      </div>

      <div class="scope-foot">
        <span class="label">window</span>
        <b>{range()}</b>
        <span class="sp" />
        <span class="label">peak</span>
        <b>{peak() > 0 ? rate(peak()) : "–"}</b>
      </div>

      <Show when={adapters().length > 0}>
        <div class="tiles adapters">
          <Index each={adapters()}>
            {(a) => (
              <div class="tile">
                <div class="k">{adapterLabel(a().kind)}</div>
                <div class="v">{rate(a().rate_recv + a().rate_sent)}</div>
                <div class="sub">
                  <span class="dn">↓ {rate(a().rate_recv)}</span>
                  <span class="up">↑ {rate(a().rate_sent)}</span>
                </div>
              </div>
            )}
          </Index>
        </div>
      </Show>

      <div class="top-apps">
        <div class="label">top consumers</div>
        <Index each={top()} fallback={<div class="picker-empty">no traffic right now</div>}>
          {(a) => (
            <div class="top-row">
              <AppIcon path={a().app} />
              <span class="name">{a().name}</span>
              {/* A rank can switch apps; never animate from the previous occupant. */}
              <div class="meter"><span style={{ transition: "none", width: `${(a().total / topPeak()) * 100}%` }} /></div>
              <span class="top-rate">
                <span class="dn">↓ {rate(a().dn)}</span>
                <Show when={a().up > 0}><span class="up">↑ {rate(a().up)}</span></Show>
              </span>
            </div>
          )}
        </Index>
      </div>
    </section>
  );
}
