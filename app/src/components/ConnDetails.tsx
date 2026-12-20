import { createEffect, createMemo, createResource, createSignal, createUniqueId, For, onCleanup, onMount, Show } from "solid-js";
import { invoke, openUrl } from "../lib/host";
import { Icon } from "./Icon";
import { engine, fetchEnrichment, type Annotation, type Conn } from "../lib/engine";

type CopyStatus = "copying" | "copied" | "failed";

// the connection detail drawer: properties + tools for one connection, opened by
// clicking a connection row. rules are handled in Protect, so this omits them.
export function ConnDetails(props: {
  app: string;
  conn: Conn;
  onClose: () => void;
  getReturnFocus?: () => HTMLElement | undefined;
}) {
  const headingId = createUniqueId();
  let drawer: HTMLElement | undefined;
  let closeButton: HTMLButtonElement | undefined;
  const close = () => {
    // This is a non-modal drawer. Preserve focus if the user moved elsewhere.
    const restoreFocus = drawer?.contains(document.activeElement);
    props.onClose();
    if (restoreFocus) props.getReturnFocus?.()?.focus();
  };
  const [rdns] = createResource(
    () => props.conn.remote.addr,
    // a failed lookup (engine offline, ipv6, command error) must not throw in
    // render and take down the whole ui; fall back to unresolved like a miss
    (ip) => invoke<string | null>("reverse_dns", { ip }).catch(() => null),
  );
  // pull any cached engine annotations for this endpoint; live pushes keep the
  // store current while the drawer is open
  createEffect(() => {
    fetchEnrichment([props.conn.remote.addr]);
  });
  onMount(() => {
    closeButton?.focus({ preventScroll: true });
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") close();
    };
    window.addEventListener("keydown", onKey);
    onCleanup(() => window.removeEventListener("keydown", onKey));
  });

  const annotations = createMemo(() => engine.annotationsFor(props.conn.remote.addr));
  const annText = (a: Annotation): string => {
    if ("Text" in a.value) return a.value.Text;
    if ("Badge" in a.value) return a.value.Badge;
    return a.value.Link.label;
  };
  // plugin-supplied links are only ever opened as http(s); a plugin cannot drive
  // the system handler to file:, custom-scheme, or javascript: targets
  const openExternal = (raw: string) => {
    try {
      const url = new URL(raw);
      if (url.protocol === "http:" || url.protocol === "https:") void openUrl(url.href);
    } catch {
      /* not a usable url */
    }
  };
  const annClick = (a: Annotation) => {
    if ("Link" in a.value) openExternal(a.value.Link.url);
  };

  const [killed, setKilled] = createSignal(false);
  const [killErr, setKillErr] = createSignal("");
  const remote = () => `${props.conn.remote.addr}:${props.conn.remote.port}`;
  const [copyResult, setCopyResult] = createSignal<{ address: string; status: CopyStatus }>();
  const copyStatus = () => {
    const result = copyResult();
    if (result?.address === remote()) return result.status;
  };
  const copyMessage = () => {
    switch (copyStatus()) {
      case "copying": return "Copying address…";
      case "copied": return "Address copied.";
      case "failed": return "Could not copy the address. Select it below to copy it manually.";
      default: return "";
    }
  };
  const copy = async () => {
    if (copyStatus() === "copying") return;
    const address = remote();
    const pending = { address, status: "copying" } as const;
    setCopyResult(pending);
    let status: CopyStatus = "failed";
    try {
      const clipboard = navigator.clipboard;
      if (clipboard?.writeText) {
        await clipboard.writeText(address);
        status = "copied";
      }
    } catch {
      // The address stays available for manual copying when access is denied.
    }
    if (copyResult() === pending) setCopyResult({ address, status });
  };
  const whois = () =>
    openUrl(`https://who.is/whois-ip/ip-address/${encodeURIComponent(props.conn.remote.addr)}`);
  const virustotal = () =>
    openUrl(
      props.conn.host
        ? `https://www.virustotal.com/gui/domain/${encodeURIComponent(props.conn.host)}`
        : `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(props.conn.remote.addr)}`,
    );
  const kill = async () => {
    setKillErr("");
    try {
      await invoke("kill_connection", {
        localPort: props.conn.local_port,
        remoteAddr: props.conn.remote.addr,
        remotePort: props.conn.remote.port,
      });
      setKilled(true);
    } catch (e) {
      setKillErr(String(e));
    }
  };

  const row = (k: string, v: unknown) => (
    <div class="prow">
      <span class="pk">{k}</span>
      <span class="pv">{v as string}</span>
    </div>
  );

  return (
    <aside ref={drawer} class="details" aria-labelledby={headingId}>
      <div class="details-head">
        <span class="dir">{props.conn.direction === "outbound" ? "↗" : "↘"}</span>
        <div class="titles">
          <h3 id={headingId}>{props.conn.direction === "outbound" ? "Outgoing" : "Incoming"} connection</h3>
          <span class="sub">{props.app.split(/[\\/]/).pop()}</span>
        </div>
        <button ref={closeButton} class="iconbtn" type="button" onClick={close} aria-label="Close connection details">
          <Icon name="x" />
        </button>
      </div>

      <div class="props">
        <div class="plabel">Connection properties</div>
        {row("Protocol", props.conn.remote.protocol.toUpperCase())}
        {row("Host", props.conn.host ?? <span class="unresolved">Unknown</span>)}
        {row("Local port", `:${props.conn.local_port}`)}
        {row("Remote address", props.conn.remote.addr)}
        {row("Remote port", props.conn.remote.port)}
        {row(
          "Reverse DNS",
          <Show when={!rdns.loading} fallback={<span class="resolving">resolving…</span>}>
            {rdns() ?? <span class="unresolved">Unresolved</span>}
          </Show>,
        )}
        <For each={annotations()}>
          {(a) => (
            <div class="prow" classList={{ warn: a.severity === "warn", danger: a.severity === "danger" }}>
              <span class="pk">{a.label}</span>
              <Show
                when={"Link" in a.value}
                fallback={<span class="pv">{annText(a)}</span>}
              >
                <button class="pv linklike" onClick={() => annClick(a)}>{annText(a)}</button>
              </Show>
            </div>
          )}
        </For>
        {row("State", props.conn.state)}
      </div>

      <div class="tools">
        <div class="plabel">Tools</div>
        <div class="tool-row">
          <button class="btn" type="button" aria-disabled={copyStatus() === "copying"} onClick={copy}>Copy address</button>
          <button class="btn" onClick={whois}>Whois</button>
          <button class="btn" onClick={virustotal}>VirusTotal</button>
          <button class="btn" data-variant="danger" onClick={kill} disabled={killed()}>
            <Icon name="power" /> {killed() ? "Killed" : "Kill connection"}
          </button>
        </div>
        <div classList={{ "tool-note": !!copyStatus() }} role="status">{copyMessage()}</div>
        <Show when={copyStatus() === "failed"}>
          <label class="field copy-address-field">
            <input aria-label="Address to copy" readOnly value={remote()} />
          </label>
        </Show>
        <Show when={killErr()}>
          <div class="tool-err">{killErr()}</div>
        </Show>
      </div>
    </aside>
  );
}
