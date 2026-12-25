import { createEffect, createSignal, For, onMount, Show } from "solid-js";
import { invoke } from "../lib/host";
import { CardLevelRow } from "../components/CardLevel";
import { Icon } from "../components/Icon";
import { engine } from "../lib/engine";
import { checkForUpdate, installUpdate, openUpdateReleases } from "../lib/updater";
import { profileState, refreshProfiles, saveProfiles, withNetwork, type Profile } from "../lib/profiles";
import type { FirewallMode } from "../lib/rules";
import { GB, quota, setQuota } from "../lib/quota";
import {
  rateUnits,
  setRateUnits,
  cardLevel,
  cardLevelBusy,
  cardLevelChange,
  infoCards,
  infoCardChange,
  setInfoCard,
  setTrayGraph,
  trayGraph,
  trayGraphBusy,
  trayGraphChange,
  type InfoKind,
  type RateUnits,
} from "../lib/settings";

const CARD_KINDS: { id: InfoKind; name: string; desc: string }[] = [
  { id: "new_app", name: "First-seen apps", desc: "An app reaches the network for the first time." },
  { id: "watch", name: "Watcher alerts", desc: "An app changed on disk, a traffic spike, a new destination, or a new gateway." },
  { id: "quota", name: "Data quotas", desc: "An app spent its quota and is blocked or slowed until the period resets." },
  { id: "caps", name: "Download limits paused", desc: "An anti-cheat started, so download limits stepped aside." },
  { id: "plugin", name: "Plugin alerts", desc: "Messages raised by installed plugins." },
];

const MODE_OPTS: { id: FirewallMode; label: string }[] = [
  { id: "ask", label: "ask" },
  { id: "notify", label: "allow + notify" },
  { id: "lockdown", label: "lockdown" },
];

const MODE_DESC: Record<FirewallMode, string> = {
  ask: "A new app stays blocked until you allow it from its prompt.",
  notify: "A new app connects right away and its prompt arrives afterwards.",
  lockdown: "Every connection off this machine is blocked, whatever the rules say.",
};

const UNIT_OPTS: { id: RateUnits; label: string }[] = [
  { id: "bytes", label: "bytes/s" },
  { id: "bits", label: "bits/s" },
];

// only windows verifies who signed a program; the UI and engine share a machine
const signaturesSupported = navigator.userAgent.includes("Windows");

type UpdateState =
  | { status: "idle" | "checking" | "current" | "check-error" | "releases-error" }
  | { status: "available" | "installing" | "install-error"; version: string };

export function Settings() {
  const trayGraphMessage = () => {
    switch (trayGraphChange()) {
      case "loading": return "Loading the live tray graph setting…";
      case "saving": return "Changing the live tray graph…";
      case "failed": return "Could not confirm the live tray graph change. Try again.";
      default: return "";
    }
  };
  const infoCardMessage = () => {
    const change = infoCardChange();
    if (!change) return "";
    const name = CARD_KINDS.find((kind) => kind.id === change.kind)?.name ?? change.kind;
    return change.status === "saving"
      ? `Changing ${name}…`
      : `Could not confirm the Info card change for ${name}. Try again.`;
  };
  const [atLogin, setAtLogin] = createSignal(false);
  const [planErr, setPlanErr] = createSignal("");
  const planResetDay = () => quota.plan()?.limit.reset_day ?? 1;
  const savePlan = async (capGb: number, resetDay: number) => {
    const reset_day = Math.min(28, Math.max(1, Math.round(resetDay)));
    const limit = capGb > 0 ? { period: "month" as const, bytes: Math.round(capGb * GB), reset_day } : null;
    try {
      await setQuota(null, limit);
      setPlanErr("");
    } catch (error) {
      setPlanErr(String(error));
    }
  };
  const [busy, setBusy] = createSignal("");
  const [update, setUpdate] = createSignal<UpdateState>({ status: "idle" });
  const [svcMsg, setSvcMsg] = createSignal("");
  const [granted, setGranted] = createSignal(false);
  const [grantMsg, setGrantMsg] = createSignal("");
  const [mode, setMode] = createSignal<FirewallMode>();
  const [modeMsg, setModeMsg] = createSignal("");

  const readMode = async () => {
    try {
      setMode(await invoke<FirewallMode>("firewall_mode"));
    } catch {
      /* engine offline */
    }
  };

  createEffect(() => {
    const live = engine.tick()?.mode;
    if (live) setMode(live);
  });

  const [profileName, setProfileName] = createSignal("");
  const [profileMsg, setProfileMsg] = createSignal("");
  const changeProfiles = async (profiles: Profile[], manual: string | null) => {
    if (busy()) return;
    setBusy("profiles");
    setProfileMsg("");
    try {
      await saveProfiles(profiles, manual);
    } catch (error) {
      setProfileMsg(String(error));
    }
    await readMode();
    setBusy("");
  };
  const profiles = () => profileState()?.profiles ?? [];
  const manual = () => profileState()?.manual ?? null;
  const addProfile = () => {
    const name = profileName().trim();
    const network = profileState()?.network;
    if (!name) return;
    if (profiles().some((profile) => profile.name === name)) {
      setProfileMsg(`There is already a profile named ${name}.`);
      return;
    }
    const added = [...profiles(), { name, networks: [] }];
    setProfileName("");
    void changeProfiles(network ? withNetwork(added, name, network) : added, manual());
  };
  const setProfileMode = (name: string, next: FirewallMode | undefined) =>
    changeProfiles(
      profiles().map((profile) => (profile.name === name ? { ...profile, mode: next } : profile)),
      manual(),
    );

  const chooseMode = async (next: FirewallMode) => {
    if (next === mode() || busy()) return;
    setBusy("mode");
    setModeMsg("");
    try {
      await invoke("set_firewall_mode", { mode: next });
    } catch (error) {
      setModeMsg(String(error));
    }
    await readMode();
    setBusy("");
  };

  const [trustSigned, setTrustSigned] = createSignal<boolean>();
  const [signedMsg, setSignedMsg] = createSignal("");
  const readTrustSigned = async () => {
    try {
      setTrustSigned(await invoke<boolean>("trust_signed"));
    } catch {
      /* engine offline */
    }
  };
  const toggleTrustSigned = async () => {
    setBusy("signed");
    setSignedMsg("");
    try {
      await invoke("set_trust_signed", { trust: !trustSigned() });
    } catch (error) {
      setSignedMsg(String(error));
    }
    await readTrustSigned();
    setBusy("");
  };

  const readGrant = async () => {
    try {
      setGranted(await invoke<boolean>("rule_grant"));
    } catch {
      /* engine offline */
    }
  };

  onMount(async () => {
    try {
      setAtLogin(await invoke<boolean>("get_launch_at_login"));
    } catch {
      /* non-windows or unreadable */
    }
    void readGrant();
    void readMode();
    if (signaturesSupported) void readTrustSigned();
    void refreshProfiles();
  });

  const toggleGrant = async () => {
    const next = !granted();
    setBusy("grant");
    setGrantMsg("");
    try {
      await invoke("set_rule_grant", { granted: next });
      // trust the engine's answer over the optimistic one: the grant names a
      // specific account, and only the engine can say whether it matched
      await readGrant();
    } catch (error) {
      setGrantMsg(String(error));
    }
    setBusy("");
  };

  const toggleLogin = async () => {
    const next = !atLogin();
    setAtLogin(next); // optimistic
    try {
      await invoke("set_launch_at_login", { enabled: next });
    } catch (e) {
      setAtLogin(!next); // revert on failure
      setSvcMsg(String(e));
    }
  };

  const runService = async (cmd: "install_service" | "uninstall_service", label: string) => {
    setBusy(label);
    setSvcMsg("");
    try {
      await invoke(cmd);
      setSvcMsg(cmd === "install_service" ? "Engine installed." : "Engine removed.");
    } catch (e) {
      setSvcMsg(String(e));
    }
    setBusy("");
  };

  const checkingOrInstalling = () => update().status === "checking" || update().status === "installing";
  const availableVersion = () => {
    const state = update();
    return "version" in state ? state.version : undefined;
  };
  const updateMessage = () => {
    const state = update();
    switch (state.status) {
      case "idle": return "";
      case "checking": return "Checking for updates…";
      case "current": return "You are on the latest version.";
      case "available": return `Version ${state.version} is available.`;
      case "installing": return `Starting the update to ${state.version}…`;
      case "check-error": return "Could not check for updates.";
      case "install-error": return `Could not start the update to ${state.version}. You can try again.`;
      case "releases-error": return "Could not open the releases page.";
    }
  };

  const check = async () => {
    if (checkingOrInstalling()) return;
    setUpdate({ status: "checking" });
    try {
      const next = await checkForUpdate();
      setUpdate(next ? { status: "available", version: next.version } : { status: "current" });
    } catch {
      setUpdate({ status: "check-error" });
    }
  };

  const install = async () => {
    const version = availableVersion();
    if (!version || checkingOrInstalling()) return;
    setUpdate({ status: "installing", version });
    try {
      await installUpdate();
      // The native updater exits Iris after handing off to the installer.
    } catch {
      setUpdate({ status: "install-error", version });
    }
  };

  const viewReleases = async () => {
    const previous = update();
    try {
      await openUpdateReleases();
    } catch {
      if (update() === previous) setUpdate({ status: "releases-error" });
    }
  };

  return (
    <section>
      <div class="head">
        <div class="titles">
          <h2>Settings</h2>
          <span class="sub">display, notifications, startup, and the engine</span>
        </div>
      </div>

      <div class="set-group">
        <div class="set-section">Display</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Throughput units</span>
            <span class="set-desc">How rates are shown across the app. Totals stay in bytes.</span>
          </div>
          <div class="seg" role="group" aria-label="throughput units">
            <For each={UNIT_OPTS}>
              {(o) => (
                <button classList={{ on: rateUnits() === o.id }} aria-pressed={rateUnits() === o.id} onClick={() => setRateUnits(o.id)}>
                  {o.label}
                </button>
              )}
            </For>
          </div>
        </div>
      </div>

      <div class="set-group">
        <div class="set-section">Notifications</div>
        <CardLevelRow />
        <Show when={cardLevelChange() !== "loading" && cardLevel() === "all"}>
          <For each={CARD_KINDS}>
            {(kind) => (
              <div class="set-row sub">
                <div class="set-meta">
                  <span class="set-name">{kind.name}</span>
                  <span class="set-desc">{kind.desc}</span>
                </div>
                <button
                  class="rocker"
                  type="button"
                  role="switch"
                  aria-checked={infoCards()[kind.id]}
                  aria-label={kind.name}
                  aria-disabled={cardLevelBusy() || infoCardChange()?.status === "saving"}
                  onClick={() => void setInfoCard(kind.id, !infoCards()[kind.id])}
                >
                  <span class="knob" />
                </button>
              </div>
            )}
          </For>
          <div classList={{ "set-actions": !!infoCardMessage() }}>
            <span class="set-msg" role="status">{infoCardMessage()}</span>
          </div>
        </Show>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Live graph in the tray</span>
            <span class="set-desc">Draw download and upload into the tray icon; hover it for the current rates.</span>
          </div>
          <button
            class="rocker"
            type="button"
            role="switch"
            aria-checked={trayGraph()}
            aria-label="Live graph in the tray"
            aria-disabled={trayGraphBusy()}
            onClick={() => void setTrayGraph(!trayGraph())}
          >
            <span class="knob" />
          </button>
        </div>
        <div classList={{ "set-actions": !!trayGraphMessage() }}>
          <span class="set-msg" role="status">{trayGraphMessage()}</span>
        </div>
      </div>

      <div class="set-group">
        <div class="set-section">Firewall</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">New applications</span>
            <span class="set-desc">
              {MODE_DESC[mode() ?? "ask"]} The tray menu switches this too.
              <Show when={profiles().find((profile) => profile.name === profileState()?.active)?.mode}>
                {" "}The {profileState()?.active} profile sets this mode while it is active; lockdown still overrides it.
              </Show>
            </span>
            <Show when={modeMsg()}><span class="set-desc">{modeMsg()}</span></Show>
          </div>
          <div class="seg" role="group" aria-label="Firewall mode">
            <For each={MODE_OPTS}>
              {(option) => (
                <button
                  classList={{ on: mode() === option.id }}
                  aria-pressed={mode() === option.id}
                  disabled={busy() === "mode" || mode() === undefined}
                  onClick={() => void chooseMode(option.id)}
                >
                  {option.label}
                </button>
              )}
            </For>
          </div>
        </div>
        <Show when={signaturesSupported}>
          <div class="set-row">
            <div class="set-meta">
              <span class="set-name">Let signed apps connect</span>
              <span class="set-desc">
                An app goes online without asking when Windows verifies its publisher's signature. Unsigned
                apps, scripts, and anything that listens for connections still ask.
              </span>
              <Show when={signedMsg()}><span class="set-desc">{signedMsg()}</span></Show>
            </div>
            <button
              class="rocker"
              role="switch"
              aria-checked={trustSigned() ?? false}
              aria-label="Let signed apps connect"
              disabled={busy() === "signed" || trustSigned() === undefined}
              onClick={() => void toggleTrustSigned()}
            >
              <span class="knob" />
            </button>
          </div>
        </Show>
      </div>

      <div class="set-group">
        <div class="set-section">Network profiles</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">This network</span>
            <span class="set-desc">
              {profileState()?.network?.label ?? "No default route right now."}
              {profileState()?.active ? ` Profile in force: ${profileState()?.active}.` : " No profile matches it."}
            </span>
            <Show when={profileMsg()}><span class="set-desc">{profileMsg()}</span></Show>
          </div>
          <label class="field">
            <input
              aria-label="New profile name"
              placeholder="profile for this network"
              value={profileName()}
              onInput={(event) => setProfileName(event.currentTarget.value)}
              onKeyDown={(event) => event.key === "Enter" && addProfile()}
            />
          </label>
          <button class="btn" disabled={busy() === "profiles" || !profileName().trim()} onClick={addProfile}>Add</button>
        </div>
        <For each={profiles()}>
          {(profile) => (
            <div class="set-row">
              <div class="set-meta">
                <span class="set-name">
                  {profile.name}
                  <Show when={profileState()?.active === profile.name}> · active</Show>
                </span>
                <span class="set-desc">
                  {profile.networks.length ? profile.networks.map((network) => network.label).join(", ") : "no networks yet"}
                </span>
              </div>
              <div class="seg" role="group" aria-label={`${profile.name} mode`}>
                <For each={[undefined, ...MODE_OPTS.map((option) => option.id)]}>
                  {(option) => (
                    <button
                      classList={{ on: (profile.mode ?? undefined) === option }}
                      aria-pressed={(profile.mode ?? undefined) === option}
                      disabled={busy() === "profiles"}
                      onClick={() => void setProfileMode(profile.name, option)}
                    >
                      {option ? MODE_OPTS.find((choice) => choice.id === option)?.label : "global mode"}
                    </button>
                  )}
                </For>
              </div>
              <Show when={profileState()?.network && !profile.networks.some((network) => network.key === profileState()?.network?.key)}>
                <button
                  class="btn"
                  disabled={busy() === "profiles"}
                  onClick={() => void changeProfiles(withNetwork(profiles(), profile.name, profileState()!.network!), manual())}
                >
                  Use here
                </button>
              </Show>
              <button
                class="btn"
                classList={{ on: manual() === profile.name }}
                aria-pressed={manual() === profile.name}
                disabled={busy() === "profiles"}
                title="Keep this profile active on every network until unpinned"
                onClick={() => void changeProfiles(profiles(), manual() === profile.name ? null : profile.name)}
              >
                {manual() === profile.name ? "Unpin" : "Pin"}
              </button>
              <button
                class="iconbtn"
                aria-label={`Delete ${profile.name}`}
                disabled={busy() === "profiles"}
                onClick={() =>
                  void changeProfiles(
                    profiles().filter((other) => other.name !== profile.name),
                    manual() === profile.name ? null : manual(),
                  )
                }
              >
                <Icon name="x" />
              </button>
            </div>
          )}
        </For>
      </div>

      <div class="set-group">
        <div class="set-section">Rule changes</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Change rules without asking</span>
            <span class="set-desc">
              Authorize this account once so blocking or allowing an app stops prompting for
              elevation. Turning it back off asks once more, then restores the prompt every time.
            </span>
            <Show when={grantMsg()}><span class="set-desc">{grantMsg()}</span></Show>
          </div>
          <button
            class="rocker"
            role="switch"
            aria-checked={granted()}
            aria-label="Change rules without asking"
            disabled={busy() === "grant"}
            onClick={() => void toggleGrant()}
          >
            <span class="knob" />
          </button>
        </div>
      </div>

      <div class="set-group">
        <div class="set-section">Data plan</div>
        <Show when={planErr()}>
          <div class="tool-err">{planErr()}</div>
        </Show>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Monthly cap</span>
            <span class="set-desc">Set a cap to track usage against and get warned near the limit. 0 turns it off.</span>
          </div>
          <label class="num-field">
            <input
              type="number"
              min="0"
              step="1"
              aria-label="Monthly data cap in gigabytes"
              value={(quota.plan()?.limit.bytes ?? 0) / GB}
              onChange={(e) => savePlan(Number(e.currentTarget.value) || 0, planResetDay())}
            />
            <span class="unit">GB</span>
          </label>
        </div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Resets on day</span>
            <span class="set-desc">Day of the month the billing period restarts (1 to 28).</span>
          </div>
          <label class="num-field">
            <input
              type="number"
              min="1"
              max="28"
              step="1"
              aria-label="Billing reset day"
              value={planResetDay()}
              disabled={!quota.plan()}
              onChange={(e) => savePlan((quota.plan()?.limit.bytes ?? 0) / GB, Number(e.currentTarget.value) || 1)}
            />
          </label>
        </div>
      </div>

      <div class="set-group">
        <div class="set-section">Startup</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Launch at login</span>
            <span class="set-desc">Start Iris in the tray when you sign in.</span>
          </div>
          <button
            class="rocker"
            role="switch"
            aria-checked={atLogin()}
            aria-label="Launch at login"
            onClick={toggleLogin}
          >
            <span class="knob" />
          </button>
        </div>
      </div>

      <div class="set-group">
        <div class="set-section">Engine</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Background service</span>
            <span class="set-desc">
              The privileged engine that monitors and enforces rules, even with this window closed.
            </span>
          </div>
          <div class="set-status">
            <span class="lamp" classList={{ live: engine.online(), off: !engine.online() }} />
            {engine.online() ? `online · v${engine.version() ?? "?"}` : "offline"}
          </div>
        </div>
        <div class="set-actions">
          <button class="btn" disabled={!!busy()} onClick={() => runService("install_service", "install")}>
            {busy() === "install" ? "Installing…" : "Install / repair"}
          </button>
          <button
            class="btn"
            data-variant="danger"
            disabled={!!busy()}
            onClick={() => runService("uninstall_service", "uninstall")}
          >
            {busy() === "uninstall" ? "Removing…" : "Uninstall"}
          </button>
          <Show when={svcMsg()}>
            <span class="set-msg">{svcMsg()}</span>
          </Show>
        </div>
      </div>

      <div class="set-group">
        <div class="set-section">About</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Iris</span>
            <span class="set-desc">
              Version {__APP_VERSION__}. Country data by DB-IP (CC-BY-4.0).
            </span>
          </div>
          <button class="btn" type="button" disabled={checkingOrInstalling()} onClick={check}>
            <Icon name="download" /> Check for updates
          </button>
        </div>
        <div classList={{ "set-actions": update().status !== "idle" }}>
          <span class="set-msg" role="status">{updateMessage()}</span>
          <Show when={availableVersion()}>
            <button class="btn" type="button" disabled={checkingOrInstalling()} onClick={install}>
              Install and restart
            </button>
          </Show>
          <Show when={update().status === "check-error" || update().status === "releases-error"}>
            <button class="btn" type="button" onClick={viewReleases}>View releases</button>
          </Show>
        </div>
      </div>
    </section>
  );
}
