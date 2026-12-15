import { createEffect, createMemo, createSignal, onCleanup, untrack, type Accessor } from "solid-js";
import { invoke } from "./host";

// Share mounted icons and pending reads. Only keep a small, bounded history
// for scrolling back: a single large Linux theme icon can dwarf a row.
interface IconEntry {
  src: Accessor<string | undefined>;
  users: number;
}
const active = new Map<string, IconEntry>();
const recent = new Map<string, string>();
const MAX_RECENT = 128;
const MAX_CHARS = 256 * 1024;
let chars = 0;

// The desktop starts a blocking command thread for each icon. Don't launch
// hundreds at once when a history period opens, or read rows already gone.
const MAX_READS = 8;
const waiting = new Map<string, () => Promise<void>>();
let reading = 0;

function startNext() {
  if (reading >= MAX_READS) return;
  const next = waiting.entries().next().value;
  if (!next) return;
  const [path, read] = next;
  waiting.delete(path);
  reading++;
  void read().finally(() => {
    reading--;
    startNext();
  });
}

function release(path: string, entry: IconEntry) {
  if (entry.users || active.get(path) !== entry) return;
  const src = untrack(entry.src);
  if (src === undefined) {
    // Drop queued reads, but keep sharing in-flight reads until they settle.
    if (waiting.delete(path)) active.delete(path);
    return;
  }
  active.delete(path);
  if (src.length > MAX_CHARS) return;
  recent.set(path, src);
  chars += src.length;
  while (recent.size > MAX_RECENT || chars > MAX_CHARS) {
    const oldest = recent.keys().next().value!;
    chars -= recent.get(oldest)!.length;
    recent.delete(oldest);
  }
}

function acquire(path: string): IconEntry {
  const existing = active.get(path);
  if (existing) {
    existing.users++;
    return existing;
  }
  const cached = recent.get(path);
  const [src, setSrc] = createSignal(cached);
  const entry = { src, users: 1 };
  active.set(path, entry);
  if (cached !== undefined) {
    recent.delete(path);
    chars -= cached.length;
  } else {
    waiting.set(path, async () => {
      let data: string | null;
      try {
        data = await invoke<string | null>("app_icon", { path });
      } catch {
        data = null;
      }
      setSrc(data ?? "");
      release(path, entry);
    });
    startNext();
  }
  return entry;
}

export function createAppIcon(path: Accessor<string>) {
  const key = createMemo(path);
  const [entry, setEntry] = createSignal<IconEntry>();
  createEffect(() => {
    const current = key();
    const icon = acquire(current);
    setEntry(icon);
    onCleanup(() => {
      icon.users--;
      release(current, icon);
    });
  });
  // A remount renders before the effect acquires its entry. Peek without
  // starting IPC to avoid building and discarding an SVG on every cache hit.
  return () => {
    const current = entry();
    return (current ? current.src() : recent.get(key()) ?? active.get(key())?.src()) || undefined;
  };
}
