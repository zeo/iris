import { createEffect, createMemo, createSignal, onCleanup, onMount, Show, type JSX } from "solid-js";
import { Key } from "@solid-primitives/keyed";
import { invoke, listen } from "./lib/host";
import { EssentialDialog } from "./components/EssentialDialog";
import { Titlebar } from "./components/Titlebar";
import { Icon } from "./components/Icon";
import { createTheme } from "./lib/theme";
import { persisted } from "./lib/persist";
import { activityExpanded, engine, initEngine, serviceOffer, setTickCadence } from "./lib/engine";
import { initAlerts, refreshAlerts, unackedCount } from "./lib/alerts";
import { initQuota } from "./lib/quota";
import { initCardLevel } from "./lib/settings";
import { Protect } from "./tabs/Protect";
import { Activity } from "./tabs/Activity";
import { Graph } from "./tabs/Graph";
import { Usage } from "./tabs/Usage";
import { Alerts } from "./tabs/Alerts";
import { Plugins } from "./tabs/Plugins";
import { Settings } from "./tabs/Settings";
import { PanelView } from "./components/PanelView";
import { panelPlugins, refreshPlugins } from "./lib/plugins";

type Tab = {
  id: string;
  label: string;
  icon: string;
} & ({ view: () => JSX.Element } | { pluginId: string });

const TABS: Tab[] = [
  { id: "protect", label: "Protect", icon: "shield", view: Protect },
  { id: "activity", label: "Activity", icon: "activity", view: Activity },
  { id: "graph", label: "Graph", icon: "graph", view: Graph },
  { id: "usage", label: "Usage", icon: "clock", view: Usage },
  { id: "alerts", label: "Alerts", icon: "bell", view: Alerts },
  { id: "plugins", label: "Plugins", icon: "plug", view: Plugins },
  { id: "settings", label: "Settings", icon: "settings", view: Settings },
];

const tabId = (id: string) => `tab-${encodeURIComponent(id)}`;
const panelId = (id: string) => `panel-${encodeURIComponent(id)}`;

export function App() {
  const theme = createTheme();
  const [tab, setTab] = createSignal("protect");

  // enabled plugins with a panel grant appear as their own tabs, between the
  // built-ins and Settings
  const allTabs = createMemo((): Tab[] => {
    const dynamic: Tab[] = panelPlugins().map((p) => ({
      id: `panel:${p.id}`,
      label: p.name,
      icon: "plug",
      pluginId: p.id,
    }));
    const base = TABS.slice(0, -1);
    return [...base, ...dynamic, TABS[TABS.length - 1]];
  });
  const current = createMemo(() => allTabs().find((t) => t.id === tab()) ?? TABS[0]);
  createEffect(() => {
    // Don't jump back if an unavailable plugin publishes its panel again.
    const id = current().id;
    if (tab() !== id) setTab(id);
  });
  const restoreRemovedTabFocus = (id: string, node: HTMLElement) => {
    if (!node.contains(document.activeElement) || allTabs().some((t) => t.id === id)) return;
    // Wait until the tab and panel have been removed. Keep any focus that
    // moved elsewhere before the browser applied its body fallback.
    queueMicrotask(() => {
      if (document.activeElement === document.body) {
        document.getElementById(tabId(current().id))?.focus();
      }
    });
  };
  const moveTabFocus = (event: KeyboardEvent, id: string) => {
    const tabs = allTabs();
    const index = tabs.findIndex((t) => t.id === id);
    if (index < 0) return;

    let next = index;
    if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
    else if (event.key === "ArrowLeft") next = (index - 1 + tabs.length) % tabs.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = tabs.length - 1;
    else return;

    event.preventDefault();
    const nextTab = tabs[next];
    setTab(nextTab.id);
    document.getElementById(tabId(nextTab.id))?.focus();
  };

  createEffect(() => {
    const liveView = tab() === "activity" || tab() === "graph";
    const cadenceMs = liveView ? 1000 : 4000;
    setTickCadence(cadenceMs);
    void invoke("set_tick_details", {
      enabled: tab() === "activity" && activityExpanded(),
      cadenceMs,
    });
  });

  onMount(() => {
    initEngine();
    initAlerts();
    initQuota();
    void initCardLevel();
    // a card asked for a tab: named up front for a window it opened, as an
    // event for one already here
    const show = listen<string>("show-tab", ({ payload }) => setTab(payload));
    onCleanup(() => void show.then((unlisten) => unlisten()));
    void invoke<string | null>("opening_tab").then((asked) => asked && setTab(asked)).catch(() => undefined);
  });

  // the tab list depends on the plugin catalog, so load it with the engine
  createEffect(() => {
    if (engine.online()) {
      refreshPlugins();
      void refreshAlerts();
    }
  });

  // offer to install the background service if the engine stays unreachable
  const [offerInstall, setOfferInstall] = createSignal(false);
  const [installing, setInstalling] = createSignal(false);
  const [installError, setInstallError] = createSignal<string>();
  const offer = () => serviceOffer(engine.online(), engine.version(), engine.mismatch(), __APP_VERSION__);
  createEffect(() => {
    const next = offer();
    if (!next) {
      setOfferInstall(false);
      return;
    }
    const t = setTimeout(() => setOfferInstall(true), next.delayMs);
    onCleanup(() => clearTimeout(t));
  });
  // a dismissed notice stays hidden until what it reports changes
  const [dismissedNotice, setDismissedNotice] = persisted<string | null>("iris.healthNotice", null);
  const healthNotice = () => {
    const health = engine.health();
    if (!health) return null;
    const notices: string[] = [];
    if (health.history_in_memory) {
      notices.push(
        "The history database could not open, so usage and alerts recorded now are lost when the engine restarts. The engine log has the cause.",
      );
    }
    if (health.outbound_blocked.length > 0) {
      const profiles = (names: string[]) => `${names.join(", ")} ${names.length > 1 ? "profiles" : "profile"}`;
      notices.push(
        `Windows Firewall blocks outbound connections by default on the ${profiles(health.outbound_blocked)}, which overrides apps Iris allows.`,
      );
      if (health.outbound_policy.length > 0) {
        notices.push(
          `Group policy sets that on the ${profiles(health.outbound_policy)}, so only whoever manages the policy can change it.`,
        );
      }
    }
    const notice = notices.join(" ");
    return notice && notice !== dismissedNotice() ? notice : null;
  };
  // profiles a local change can hand back to iris; policy ones would revert
  const resettable = () => {
    const health = engine.health();
    return health ? health.outbound_blocked.filter((name) => !health.outbound_policy.includes(name)) : [];
  };
  const [resetting, setResetting] = createSignal(false);
  const [resetError, setResetError] = createSignal<string>();
  const resetOutbound = async () => {
    setResetting(true);
    setResetError(undefined);
    try {
      await invoke("reset_outbound");
      engine.refreshHealth();
    } catch (error) {
      setResetError(`Could not change Windows Firewall: ${String(error)}`);
    }
    setResetting(false);
  };
  const installService = async () => {
    setInstalling(true);
    setInstallError(undefined);
    try {
      await invoke("install_service");
      setOfferInstall(false);
    } catch (error) {
      setInstallError(String(error));
    }
    setInstalling(false);
  };

  return (
    <div class="app">
      <Titlebar
        theme={theme.pref()}
        onCycleTheme={theme.cycle}
        down={engine.down()}
        up={engine.up()}
      />

      <nav class="bar tabs" role="tablist" aria-label="sections" aria-orientation="horizontal">
        <Key each={allTabs()} by="id">
          {(t) => {
            const id = t().id;
            let button!: HTMLButtonElement;
            const selected = () => current().id === id;
            onCleanup(() => restoreRemovedTabFocus(id, button));
            return (
              <button
                ref={button}
                id={tabId(id)}
                class="tab"
                classList={{ on: selected() }}
                role="tab"
                aria-selected={selected()}
                aria-controls={panelId(id)}
                tabindex={selected() ? 0 : -1}
                onClick={() => setTab(id)}
                onKeyDown={(event) => moveTabFocus(event, id)}
              >
                <Icon name={t().icon} class="ti" />
                {t().label}
                <Show when={id === "alerts" && unackedCount() > 0}>
                  <span class="badge">{unackedCount()}</span>
                </Show>
              </button>
            );
          }}
        </Key>
      </nav>

      <Show when={offerInstall()}>
        <div class="install-banner">
          <Icon name="shield" />
          <span>
            {installError() ?? offer()?.message}
          </span>
          <span class="grow" />
          <button class="btn" onClick={installService} disabled={installing()}>
            {installing() ? "Installing…" : "Install service"}
          </button>
        </div>
      </Show>

      <Show when={engine.online() && engine.captureDegraded()}>
        <div class="install-banner degraded" role="status">
          <Icon name="activity" />
          <span>
            Live throughput and usage history are temporarily incomplete: the
            engine is recovering its traffic capture. Connection lists stay
            current.
          </span>
        </div>
      </Show>

      <Show when={engine.online() && !engine.captureDegraded() && !offerInstall() && healthNotice()}>
        {(notice) => (
          <div class="install-banner degraded" role="status">
            <Icon name="shield" />
            <span>{resetError() ?? notice()}</span>
            <span class="grow" />
            <Show when={resettable().length > 0}>
              <button class="btn" onClick={resetOutbound} disabled={resetting()}>
                Let Iris decide
              </button>
            </Show>
            <button class="btn" onClick={() => setDismissedNotice(notice())}>
              Dismiss
            </button>
          </div>
        )}
      </Show>

      <main class="content">
        <Show when={current().id} keyed>
          {(id) => {
            const t = current();
            let panel!: HTMLDivElement;
            onCleanup(() => restoreRemovedTabFocus(id, panel));
            return (
              <div
                ref={panel}
                id={panelId(id)}
                class="view"
                role="tabpanel"
                aria-labelledby={tabId(id)}
                tabindex={0}
              >
                {"view" in t ? <t.view /> : <PanelView id={t.pluginId} name={current().label} />}
              </div>
            );
          }}
        </Show>
      </main>

      <footer class="sb">
        <span class="cell">
          <span class="lamp" classList={{ live: engine.online(), off: !engine.online() }} />
          engine <b>{engine.online() ? "online" : "offline"}</b>
        </span>
        <span class="cell">
          section <b>{current().label}</b>
        </span>
        <span class="sp" />
        <span class="cell">iris v{__APP_VERSION__}</span>
      </footer>
      <EssentialDialog />
    </div>
  );
}
