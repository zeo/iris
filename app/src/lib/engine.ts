import { batch, createSignal, untrack } from "solid-js";
import { invoke, listen } from "./host";
import type { Sample } from "../components/BandwidthGraph";
import { upsertProposal, type RuleProposal } from "./proposals";
import type { FirewallMode } from "./rules";

// shapes mirror iris-core's serialized types. AppId is a newtype over String, so
// it arrives as a plain path string.
export interface Endpoint {
  addr: string;
  port: number;
  protocol: "tcp" | "udp";
}
export interface Conn {
  remote: Endpoint;
  host: string | null;
  local_port: number;
  direction: "inbound" | "outbound";
  state: "listen" | "active" | "closing";
  rate_sent: number;
  rate_recv: number;
}
export interface ProcSample {
  pid: number;
  service: string | null;
  rate_sent: number;
  rate_recv: number;
  total: { sent: number; recv: number };
  online: boolean;
  conns: Conn[];
}
export interface AppSample {
  app: string;
  name: string | null;
  rate_sent: number;
  rate_recv: number;
  total: { sent: number; recv: number };
  connections: number;
  online: boolean;
  hosts: string[];
  // Compact desktop ticks carry just the visible host names and the excess.
  hidden_hosts?: number;
  processes: ProcSample[];
}
export type AdapterKind = "ethernet" | "wifi" | "vpn" | "loopback" | "other";
export interface AdapterSample {
  kind: AdapterKind;
  rate_sent: number;
  rate_recv: number;
  total: { sent: number; recv: number };
}
export interface StatsTick {
  at_ms: number;
  total_rate_sent: number;
  total_rate_recv: number;
  apps: AppSample[];
  adapters: AdapterSample[];
  mode: FirewallMode;
}

const ADAPTER_LABELS: Record<AdapterKind, string> = {
  ethernet: "Ethernet",
  wifi: "Wi-Fi",
  vpn: "VPN",
  loopback: "Loopback",
  other: "Other",
};
export function adapterLabel(kind: AdapterKind): string {
  return ADAPTER_LABELS[kind] ?? kind;
}
interface Status {
  online: boolean;
  version: string | null;
  mismatch: boolean;
}

// mirrors iris-core's enrichment types (externally-tagged enums over the wire)
export type EnrichTarget = { Endpoint: string } | { App: string };
export type AnnotationValue =
  | { Text: string }
  | { Badge: string }
  | { Link: { label: string; url: string } };
export interface Annotation {
  key: string;
  label: string;
  value: AnnotationValue;
  severity: "info" | "warn" | "danger";
}
interface EnrichmentEvent {
  target: EnrichTarget;
  annotations: Annotation[];
}

function endpointIp(t: EnrichTarget): string | null {
  return "Endpoint" in t ? t.Endpoint : null;
}

// Bound both the age and the number of samples. The native feed can slow
// down to one tick every four seconds while Graph is not selected.
const RING = 300;
const WINDOW_MS = 5 * 60_000;
// Parallel circular buffer: preserve the shared quiet sample and avoid
// allocating a timestamped object for every quiet tick.
const ringStamps = new Float64Array(RING);
let oldest = 0;

// Fraction of the five-minute axis occupied by this sample. Only the live
// Graph uses this axis; historical buckets and plugin sparklines are unchanged.
function liveFraction(index: number) {
  const at = ringStamps[(oldest + index) % RING];
  return 1 - ((lastRingAtMs ?? at) - at) / WINDOW_MS;
}

const [online, setOnline] = createSignal(false);
const [version, setVersion] = createSignal<string | null>(null);
const [mismatch, setMismatch] = createSignal(false);
const [tick, setTick] = createSignal<StatsTick | null>(null);
// Even when a full silent window is unchanged, notify charts so they
// can detect a new display scale without a resize event.
const [ring, setRing] = createSignal<Sample[]>([], { equals: false });
const QUIET = Object.freeze({ sent: 0, recv: 0 });
let quietRun = 0;
// Most pushes have no full-map reader. Keep point lookups reactive without
// copying every previous endpoint on every event. Once a caller takes a
// snapshot, detach it on the next write so earlier snapshots stay stable.
const [byEndpoint, setByEndpoint] = createSignal(new Map<string, Annotation[]>(), { equals: false });
let shared = false;
function enrichment() {
  shared = true;
  return byEndpoint();
}
// byte capture is down while connections still flow; throughput and usage
// history are incomplete until the engine recovers the capture session
const [captureDegraded, setCaptureDegraded] = createSignal(false);

export type Health = { history_in_memory: boolean; outbound_blocked: string[]; outbound_policy: string[] };
const [health, setHealth] = createSignal<Health | null>(null);

function refreshHealth() {
  invoke<Health>("engine_health")
    .then(setHealth)
    .catch(() => setHealth(null));
}

let started = false;
let tickCadenceMs = 1000;
let lastVisibleTick = 0;
let lastRingAtMs: number | undefined;
const [activityExpanded, setActivityExpandedSignal] = createSignal(false);

export { activityExpanded };

export function setActivityExpanded(expanded: boolean) {
  if (expanded && !activityExpanded()) {
    // accept an immediate detailed tick re-emitted for the current timestamp
    lastVisibleTick = 0;
  }
  setActivityExpandedSignal(expanded);
}

export function setTickCadence(milliseconds: number) {
  tickCadenceMs = milliseconds;
  lastVisibleTick = 0;
}

function mergeEnrichment(target: EnrichTarget, annotations: Annotation[]) {
  const ip = endpointIp(target);
  if (!ip) return;
  setByEndpoint((current) => {
    const next = shared ? new Map(current) : current;
    shared = false;
    return next.set(ip, annotations);
  });
}

// Even with sockets open, a quiet feed can repeat the same compact rows.
// Share only those rows, never process details, a changed host or order.
function sameIdleApps(previous: AppSample[], next: AppSample[]) {
  if (previous.length !== next.length) return false;
  for (let i = 0; i < next.length; i++) {
    const a = previous[i], b = next[i];
    if (
      a.app !== b.app || a.name !== b.name || a.online !== b.online || a.connections !== b.connections ||
      a.rate_sent !== 0 || a.rate_recv !== 0 || b.rate_sent !== 0 || b.rate_recv !== 0 ||
      a.processes.length || b.processes.length ||
      a.total.sent !== b.total.sent || a.total.recv !== b.total.recv ||
      a.hidden_hosts !== b.hidden_hosts || a.hosts.length !== b.hosts.length || a.hosts.length > 2 ||
      a.hosts[0] !== b.hosts[0] || a.hosts[1] !== b.hosts[1]
    ) return false;
  }
  return true;
}

// register the host event listeners once. safe to call from any component's
// onMount; subsequent calls are no-ops.
export function initEngine() {
  if (started) return;
  started = true;

  listen<Status>("engine-status", (e) => {
    setOnline(e.payload.online);
    setVersion(e.payload.version);
    setMismatch(e.payload.mismatch);
    if (e.payload.online) refreshHealth();
    if (!e.payload.online) {
      setHealth(null);
      setTick(null);
      quietRun = 0;
      if (untrack(ring).length) setRing([]);
      setCaptureDegraded(false);
      // the reconnect's first tick must land immediately, not wait out a stale
      // cadence window measured against the pre-outage stamp
      lastVisibleTick = 0;
      lastRingAtMs = undefined;
      oldest = 0;
    }
  });

  listen<StatsTick>("engine-tick", (e) => {
    const t = e.payload;
    batch(() => {
      // an out-of-order stamp (wall clock stepped back after sleep) must still
      // pass the gate, or every view freezes on stale data until time catches up
      if (t.at_ms < lastVisibleTick || t.at_ms - lastVisibleTick >= tickCadenceMs) {
        // Keep the new stamp, adapters and mode even when only the clock advances.
        const previous = t.total_rate_sent === 0 && t.total_rate_recv === 0 && t.apps.length ? untrack(tick) : null;
        setTick(previous && sameIdleApps(previous.apps, t.apps) ? { ...t, apps: previous.apps } : t);
        lastVisibleTick = t.at_ms;
      }
      if (t.at_ms !== lastRingAtMs) {
        const rollback = lastRingAtMs !== undefined && t.at_ms < lastRingAtMs;
        lastRingAtMs = t.at_ms;
        const sample = t.total_rate_sent === 0 && t.total_rate_recv === 0
          ? QUIET : { sent: t.total_rate_sent, recv: t.total_rate_recv };
        setRing((r) => {
          let keep = rollback ? 0 : r.length;
          while (keep && (keep === RING || t.at_ms - ringStamps[oldest] >= WINDOW_MS)) {
            oldest = (oldest + 1) % RING;
            keep--;
          }
          ringStamps[(oldest + keep) % RING] = t.at_ms;
          if (sample === QUIET && quietRun === r.length && r.length === keep + 1) return r;
          quietRun = sample === QUIET ? Math.min(quietRun, keep) + 1 : 0;
          if (keep === r.length) return [...r, sample];
          const next = r.slice(r.length - keep);
          next.push(sample);
          return next;
        });
      }
    });
  });

  listen<EnrichmentEvent>("engine-enrichment", (e) => {
    mergeEnrichment(e.payload.target, e.payload.annotations);
  });

  listen<RuleProposal>("engine-proposal", (e) => upsertProposal(e.payload));

  listen<boolean>("engine-capture-degraded", (e) => {
    setCaptureDegraded(e.payload);
  });

  // seed from managed state so a status event that fired before this listener
  // registered is not missed
  invoke<Status>("engine_status")
    .then((s) => {
      setOnline(s.online);
      setVersion(s.version);
      setMismatch(s.mismatch);
      if (s.online) refreshHealth();
    })
    .catch(() => {});
}

// what the install banner says, and how long to wait before showing it;
// null while the engine is the one this app shipped with
export function serviceOffer(
  online: boolean,
  version: string | null,
  mismatch: boolean,
  appVersion: string,
): { delayMs: number; message: string } | null {
  if (online && version === appVersion) return null;
  if (online || mismatch) {
    return { delayMs: 0, message: "The Iris engine needs to be updated to match this version of Iris." };
  }
  return {
    delayMs: 8000,
    message: "The Iris engine service isn't running. Install it to start monitoring in the background.",
  };
}

// fetch any cached annotations for these ips now; live pushes keep them current
export async function fetchEnrichment(ips: string[]) {
  try {
    const list = await invoke<EnrichmentEvent[]>("get_enrichment", { ips });
    for (const e of list) mergeEnrichment(e.target, e.annotations);
  } catch {
    // engine offline; the live push path fills these in once it connects
  }
}

export const engine = {
  online,
  version,
  mismatch,
  tick,
  ring,
  liveFraction,
  enrichment,
  captureDegraded,
  health,
  refreshHealth,
  annotationsFor: (ip: string): Annotation[] => byEndpoint().get(ip) ?? [],
  down: () => tick()?.total_rate_recv ?? 0,
  up: () => tick()?.total_rate_sent ?? 0,
  apps: () => tick()?.apps ?? [],
  adapters: () => tick()?.adapters ?? [],
};
