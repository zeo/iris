import { invoke } from "./host";
import { batch, createSignal } from "solid-js";
import { persisted } from "./persist";

// user preferences that live only in the UI. anything the engine must enforce
// (retention, autostart) goes through a command instead.

export type RateUnits = "bytes" | "bits";

// throughput display: bytes/s (MiB/s) or bits/s (Mbit/s, the way link speeds are
// usually quoted). totals always stay in bytes.
const [rateUnits, setRateUnits] = persisted<RateUnits>("settings.rateUnits", "bytes");

// which kinds of passing card show; decision prompts always do
export type InfoKind = "new_app" | "watch" | "quota" | "caps" | "plugin";
type InfoCards = Record<InfoKind, boolean>;
const ALL_CARDS: InfoCards = { new_app: true, watch: true, quota: true, caps: true, plugin: true };

// the rust host acts on these and saves them so they hold from boot with this
// webview closed; it owns them, and this module shows and edits its copy
interface HostPrefs {
  notifications: boolean;
  tray_graph: boolean;
  info_cards: InfoCards;
}
const [showNotifications, setNotificationsSignal] = createSignal(true);
const [notificationChange, setNotificationChange] = createSignal<"loading" | "idle" | "saving" | "failed">("loading");
const [infoCards, setInfoCardsSignal] = createSignal<InfoCards>(ALL_CARDS);
const [infoCardChange, setInfoCardChange] = createSignal<{ kind: InfoKind; status: "saving" | "failed" }>();
const [trayGraph, setTrayGraphSignal] = createSignal(true);
const [trayGraphChange, setTrayGraphChange] = createSignal<"loading" | "idle" | "saving" | "failed">("loading");
const trayGraphBusy = () => trayGraphChange() === "loading" || trayGraphChange() === "saving";

const host = <T>(command: string, args?: Record<string, unknown>): Promise<T | undefined> => {
  try {
    return invoke<T>(command, args).catch(() => undefined);
  } catch {
    /* host command unavailable (tests, plain browser) */
    return Promise.resolve(undefined);
  }
};

const setShowNotifications = async (enabled: boolean) => {
  if (notificationChange() === "loading" || notificationChange() === "saving" || enabled === showNotifications()) return;
  setNotificationChange("saving");
  try {
    await invoke<void>("set_notifications_enabled", { enabled });
    batch(() => {
      setNotificationsSignal(enabled);
      setNotificationChange("idle");
    });
  } catch {
    setNotificationChange("failed");
  }
};
const setInfoCard = async (kind: InfoKind, enabled: boolean) => {
  const masterStatus = notificationChange();
  if (!showNotifications() || masterStatus === "loading" || masterStatus === "saving" ||
      infoCardChange()?.status === "saving" || enabled === infoCards()[kind]) return;
  // The host updates the entire map. Base each change on confirmed values and
  // finish it before accepting a write for another category.
  const cards = { ...infoCards(), [kind]: enabled };
  setInfoCardChange({ kind, status: "saving" });
  try {
    await invoke<void>("set_info_cards", { cards });
    batch(() => {
      setInfoCardsSignal(cards);
      setInfoCardChange(undefined);
    });
  } catch {
    setInfoCardChange({ kind, status: "failed" });
  }
};
const writeTrayGraph = async (enabled: boolean) => {
  setTrayGraphChange("saving");
  try {
    await invoke<void>("set_tray_graph", { enabled });
    batch(() => {
      setTrayGraphSignal(enabled);
      setTrayGraphChange("idle");
    });
  } catch {
    setTrayGraphChange("failed");
  }
};
const setTrayGraph = (enabled: boolean) => {
  if (trayGraphBusy() || enabled === trayGraph()) return;
  return writeTrayGraph(enabled);
};

// before 0.2.0 these lived only in this webview's storage
const LEGACY_KEYS = ["settings.notifications", "settings.trayGraph", "settings.infoCards"];
const legacy = (key: string): unknown => {
  try {
    const raw = localStorage.getItem(key);
    return raw == null ? undefined : JSON.parse(raw);
  } catch {
    return undefined;
  }
};

void host<HostPrefs | null>("host_prefs").then((prefs) => {
  if (prefs === undefined) return;
  const migrationWrites: Promise<unknown>[] = [];
  if (prefs) {
    setNotificationsSignal(prefs.notifications);
    setInfoCardsSignal({ ...ALL_CARDS, ...prefs.info_cards });
    setTrayGraphSignal(prefs.tray_graph);
  } else {
    // the host has saved nothing yet: carry over what an older version kept here
    const notifications = legacy("settings.notifications");
    if (typeof notifications === "boolean") {
      setNotificationsSignal(notifications);
      migrationWrites.push(host("set_notifications_enabled", { enabled: notifications }));
    }
    const cards = legacy("settings.infoCards");
    if (cards && typeof cards === "object") {
      const merged = { ...ALL_CARDS, ...(cards as Partial<InfoCards>) };
      setInfoCardsSignal(merged);
      migrationWrites.push(host("set_info_cards", { cards: merged }));
    }
    const graph = legacy("settings.trayGraph");
    if (typeof graph === "boolean") void writeTrayGraph(graph);
  }
  try {
    for (const key of LEGACY_KEYS) localStorage.removeItem(key);
  } catch {
    /* storage unavailable */
  }
  return Promise.all(migrationWrites);
}).finally(() => {
  setNotificationChange("idle");
  if (trayGraphChange() === "loading") setTrayGraphChange("idle");
});


export {
  rateUnits,
  setRateUnits,
  showNotifications,
  setShowNotifications,
  notificationChange,
  infoCards,
  infoCardChange,
  setInfoCard,
  trayGraph,
  trayGraphBusy,
  trayGraphChange,
  setTrayGraph,
};
