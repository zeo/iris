import { createSignal } from "solid-js";
import { invoke } from "./host";

export interface KnownApp {
  app: string;
  name: string | null;
  last_seen: number;
  /// whether the executable is still on disk; a rule cannot be enforced without it
  installed: boolean;
}

const [knownApps, setKnownApps] = createSignal<KnownApp[]>([]);
export { knownApps };

// A newer read supersedes the old one. Remember successful removals only
// until this read settles, since a later connection may see the app again.
let pendingRemovals: Set<string> | undefined;
export async function refreshKnownApps(): Promise<void> {
  const removed = new Set<string>();
  pendingRemovals = removed;
  try {
    const next = await invoke<KnownApp[]>("list_apps");
    if (pendingRemovals !== removed) return;
    setKnownApps(removed.size ? next.filter((app) => !removed.has(app.app)) : next);
  } catch {
    /* engine offline */
  } finally {
    if (pendingRemovals === removed) pendingRemovals = undefined;
  }
}

export async function forgetKnownApp(path: string): Promise<void> {
  try {
    await invoke("forget_app", { path });
    pendingRemovals?.add(path);
    setKnownApps((apps) => apps.filter((app) => app.app !== path));
  } catch {
    /* engine offline */
  }
}

/// clear a whole group of apps in one engine round trip; returns how many went
export async function forgetKnownApps(paths: string[]): Promise<number> {
  if (paths.length === 0) return 0;
  const gone = new Set(paths);
  const removed = await invoke<number>("forget_apps", { paths });
  if (pendingRemovals) {
    for (const path of gone) pendingRemovals.add(path);
  }
  setKnownApps((apps) => apps.filter((app) => !gone.has(app.app)));
  return removed;
}
