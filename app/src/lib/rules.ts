import { batch, createSignal } from "solid-js";
import { confirmBlock } from "./essential";
import { invoke } from "./host";
import { pathKey } from "./path";

export interface RuleScope {
  remote?: { addr: string; prefix: number } | null;
  ports?: { start: number; end: number } | null;
  protocol?: "tcp" | "udp" | null;
}
export type FirewallMode = "ask" | "notify" | "lockdown";
export type RuleLifetime =
  | { kind: "permanent" }
  | { kind: "until_restart" }
  | { kind: "until"; at_ms: number };
export interface Rule {
  app: string;
  direction: "inbound" | "outbound";
  action: "allow" | "block";
  label: string | null;
  scope?: RuleScope;
  lifetime?: RuleLifetime;
  profile?: string | null;
}

/// what the rule editor sends besides app, direction, and action
export interface RuleOptions {
  remote?: string;
  ports?: string;
  protocol?: "tcp" | "udp";
  /// minutes until it lapses; 0 lasts until the engine restarts
  minutes?: number;
  profile?: string;
}
export interface StoredRule {
  id: number;
  rule: Rule;
  filter_ids: number[];
  enabled: boolean;
}

const [rules, setRules] = createSignal<StoredRule[]>([]);
const [blockedApps, setBlockedApps] = createSignal<Set<string>>(new Set());
export { rules };

/// a rule over all of an app's traffic in its direction, the kind the Protect
/// matrix shows as that direction's decision
export const coversWholeApp = (rule: Rule): boolean =>
  !rule.scope?.remote && !rule.scope?.ports && !rule.scope?.protocol;

export const isPermanent = (rule: Rule): boolean => (rule.lifetime?.kind ?? "permanent") === "permanent";

/// whether the engine enforces the rule while `active` is the profile in force
export const appliesIn = (rule: Rule, active: string | null): boolean => !rule.profile || rule.profile === active;

export function describeScope(rule: Rule): string {
  const { remote, ports, protocol } = rule.scope ?? {};
  const parts = [
    remote && (remote.prefix === (remote.addr.includes(":") ? 128 : 32) ? remote.addr : `${remote.addr}/${remote.prefix}`),
    ports && (ports.start === ports.end ? `port ${ports.start}` : `ports ${ports.start}-${ports.end}`),
    protocol?.toUpperCase(),
  ].filter(Boolean);
  if (rule.profile) parts.push(`${rule.profile} profile`);
  return parts.length ? parts.join(" · ") : "all traffic";
}

export function describeLifetime(rule: Rule, now = Date.now()): string {
  const lifetime = rule.lifetime ?? { kind: "permanent" };
  if (lifetime.kind === "permanent") return "permanent";
  if (lifetime.kind === "until_restart") return "until restart";
  const minutes = Math.max(0, Math.ceil((lifetime.at_ms - now) / 60_000));
  return minutes >= 120 ? `${Math.round(minutes / 60)} h left` : `${minutes} min left`;
}

// A delayed reply from an older connection must not overwrite a newer read.
let latestRulesRead = 0;
export async function refreshRules(): Promise<void> {
  const read = ++latestRulesRead;
  try {
    const next = await invoke<StoredRule[]>("list_rules");
    if (read !== latestRulesRead) return;
    const blocked = new Set<string>();
    for (const r of next) {
      if (r.enabled && r.rule.action === "block" && coversWholeApp(r.rule)) {
        blocked.add(r.rule.app);
      }
    }
    batch(() => {
      setRules(next);
      setBlockedApps(blocked);
    });
  } catch {
    /* engine offline */
  }
}

/// is there an enabled block rule covering this app path?
export function isBlocked(path: string): boolean {
  return blockedApps().has(pathKey(path));
}

const blocksOnly = (rule: Rule, addr: string): boolean => {
  const { remote, ports, protocol } = rule.scope ?? {};
  return remote?.addr === addr && remote.prefix === (addr.includes(":") ? 128 : 32) && !ports && !protocol;
};

/// does each address have an enabled outbound block rule of its own for this app?
export function blocksHosts(path: string, addresses: string[]): boolean {
  const p = pathKey(path);
  return (
    addresses.length > 0 &&
    addresses.every((addr) =>
      rules().some(
        (r) =>
          r.enabled &&
          r.rule.app === p &&
          r.rule.direction === "outbound" &&
          r.rule.action === "block" &&
          !r.rule.profile &&
          blocksOnly(r.rule, addr),
      ),
    )
  );
}

/// one outbound block rule per address not blocked yet, so a name that resolved
/// to several hosts is blocked at each
export async function blockHosts(path: string, addresses: string[]): Promise<void> {
  try {
    for (const remote of addresses.filter((addr) => !blocksHosts(path, [addr]))) {
      await invoke("rule_add", { path, direction: "outbound", action: "block", options: { remote } });
    }
  } finally {
    await refreshRules();
  }
}

// rule mutations are privileged and only accepted over the admin endpoint
export async function addRule(
  path: string,
  direction: "inbound" | "outbound",
  action: "allow" | "block",
  options?: RuleOptions,
): Promise<void> {
  // a block limited to one host leaves the rest of the app's traffic alone
  if (action === "block" && !options?.remote && !(await confirmBlock(path))) return;
  await invoke("rule_add", { path, direction, action, options });
  await refreshRules();
}

export interface RateCap {
  app: string;
  up_bytes_per_sec: number | null;
  down_bytes_per_sec: number | null;
}

const [caps, setCaps] = createSignal<RateCap[]>([]);
const [capsByKey, setCapsByKey] = createSignal<Map<string, RateCap>>(new Map());
export { caps };

export function capFor(path: string): RateCap | undefined {
  return capsByKey().get(pathKey(path));
}

export async function refreshCaps(): Promise<void> {
  try {
    const next = await invoke<RateCap[]>("list_caps");
    const map = new Map<string, RateCap>();
    for (const cap of next) map.set(pathKey(cap.app), cap);
    batch(() => {
      setCaps(next);
      setCapsByKey(map);
    });
  } catch {
    /* engine offline */
  }
}

/// the engine paces downloads only through the Windows driver; the UI and engine share a machine
export const downloadLimitsSupported = navigator.userAgent.includes("Windows");

/// cap an app's upload and download in bytes per second, lifting each with null
export async function setCap(path: string, upBytesPerSec: number | null, downBytesPerSec: number | null): Promise<void> {
  try {
    await invoke("set_cap", { path, upBytesPerSec, downBytesPerSec });
  } finally {
    await refreshCaps();
  }
}

export const blockApp = (path: string): Promise<void> => addRule(path, "outbound", "block");

export async function unblockApp(path: string): Promise<void> {
  const p = pathKey(path);
  const hits = rules().filter((r) => r.rule.action === "block" && r.rule.app === p && coversWholeApp(r.rule));
  // one round trip per rule, but never leave a half-finished unblock behind:
  // a failure on the second rule (engine restart, declined prompt) must still
  // report, and the caller's catch shows it
  try {
    for (const r of hits) await invoke("rule_remove", { id: r.id });
  } finally {
  await refreshRules();
  }
}

export async function removeRule(id: number): Promise<void> {
  await invoke("rule_remove", { id });
  await refreshRules();
}

export async function setRuleEnabled(id: number, enabled: boolean): Promise<void> {
  const rule = enabled && rules().find((stored) => stored.id === id)?.rule;
  if (rule && rule.action === "block" && !rule.scope?.remote && !(await confirmBlock(rule.app))) return;
  await invoke("rule_set_enabled", { id, enabled });
  await refreshRules();
}
