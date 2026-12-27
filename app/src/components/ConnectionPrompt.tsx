import { createEffect, createSignal, For, Index, onCleanup, onMount, Show } from "solid-js";
import { Key } from "@solid-primitives/keyed";
import { invoke, listen } from "../lib/host";
import {
  type Alert,
  type AlertKind,
  decisionAlreadySettled,
  fileName,
  promptHost,
  visibleDecisionPrompts,
} from "../lib/alerts";
import { essentialWarning, isEssential } from "../lib/essential";
import type { RuleOptions } from "../lib/rules";
import { AppIcon } from "./AppIcon";
import { Icon } from "./Icon";

// keep in sync with MAX_CARDS in prompt.rs
const MAX_CARDS = 3;
const INFO_TIMEOUT_MS = 8_000;

const DURATIONS: Array<{ label: string; minutes?: number }> = [
  { label: "Always" },
  { label: "1 hour", minutes: 60 },
  { label: "Until restart", minutes: 0 },
];

type InfoCard = { id: number; title: string; body: string };
type Answer = { host: boolean; minutes?: number };
type PromptCards = { decisions: Alert[]; info: InfoCard[]; error: string | null };

function destination(remote: Extract<AlertKind, { kind: "new_app" }>["remote"]): string {
  return remote ? `${remote.addr}:${remote.port}` : "Network access";
}

/// the way from any card to the control that quiets them all
function QuietButton() {
  return (
    <button
      class="iconbtn"
      type="button"
      aria-label="Choose which alerts show"
      title="Choose which alerts show"
      onClick={() => void invoke("open_alerts").catch(() => undefined)}
    >
      <Icon name="bell" />
    </button>
  );
}

function TimedInfoCard(props: { card: InfoCard; measure: (card: HTMLElement) => void; onDismiss: (id: number) => void }) {
  const [hovered, setHovered] = createSignal(false);
  const [focused, setFocused] = createSignal(false);
  const dismiss = () => props.onDismiss(props.card.id);
  createEffect(() => {
    if (hovered() || focused()) return;
    const timer = window.setTimeout(dismiss, INFO_TIMEOUT_MS);
    onCleanup(() => window.clearTimeout(timer));
  });
  return (
    <section
      class="connection-prompt info"
      ref={props.measure}
      role="status"
      onPointerEnter={() => setHovered(true)}
      onPointerLeave={() => setHovered(false)}
      onFocusIn={() => setFocused(true)}
      onFocusOut={(event) => {
        if (!(event.relatedTarget instanceof Node) || !event.currentTarget.contains(event.relatedTarget)) {
          setFocused(false);
        }
      }}
    >
      <header>
        <span class="prompt-mark"><Icon name="shield" /></span>
        <span><b>{props.card.title}</b></span>
        <QuietButton />
        <button class="iconbtn" type="button" aria-label={`Dismiss ${props.card.title}`} onClick={dismiss}>
          <Icon name="x" />
        </button>
      </header>
      <p class="prompt-body">{props.card.body}</p>
    </section>
  );
}

export function ConnectionPrompt() {
  const [decisions, setDecisions] = createSignal<Alert[]>([]);
  const [info, setInfo] = createSignal<InfoCard[]>([]);
  const [loadError, setLoadError] = createSignal<string>();
  // the host closes when the count reaches zero, so stay quiet until the
  // first read lands
  const [loaded, setLoaded] = createSignal(false);
  // decisions answered or set aside here, hidden until the host's own list
  // catches up
  const [hidden, setHidden] = createSignal<Set<number>>(new Set());
  const [busy, setBusy] = createSignal<Set<number>>(new Set());
  const [error, setError] = createSignal<{ id: number; message: string }>();
  // cards render by slot, so each answer's choices are kept by alert id
  const [answers, setAnswers] = createSignal<Record<number, Answer>>({});
  // cards on which Block was pressed once for a part of windows
  const [warned, setWarned] = createSignal<Set<number>>(new Set());
  const answerFor = (id: number): Answer => answers()[id] ?? { host: false };
  const choose = (id: number, change: Partial<Answer>) =>
    setAnswers((current) => ({ ...current, [id]: { ...(current[id] ?? { host: false }), ...change } }));
  let refreshSequence = 0;
  let resizeQueue = Promise.resolve();

  const visibleDecisions = () =>
    visibleDecisionPrompts(decisions(), hidden(), MAX_CARDS - (loadError() ? 1 : 0));
  const visibleInfo = () => {
    const room = MAX_CARDS - visibleDecisions().length - (loadError() ? 1 : 0);
    return room > 0 ? info().slice(-room) : [];
  };
  // each stacked prompt decides independently, so track in-flight ids as a set
  // rather than a single value that would freeze the whole stack
  const isBusy = (id: number) => busy().has(id);

  const refresh = async () => {
    const sequence = ++refreshSequence;
    try {
      const next = await invoke<PromptCards>("prompt_cards");
      if (sequence !== refreshSequence) return;
      setDecisions(next.decisions);
      setHidden((current) => new Set(next.decisions.filter((alert) => current.has(alert.id)).map((alert) => alert.id)));
      setInfo(next.info);
      setLoadError(next.error ?? undefined);
    } catch (reason) {
      if (sequence === refreshSequence) setLoadError(String(reason));
    }
    setLoaded(true);
  };

  let stack: HTMLElement | undefined;
  // heights only: a card's position moves with the rise animation and with a
  // window size this page may not have laid out for yet
  const reportHitRegion = () => {
    const heights = Array.from(
      stack?.querySelectorAll<HTMLElement>(".connection-prompt") ?? [],
      (card) => card.getBoundingClientRect().height,
    );
    return invoke<void>("set_prompt_hit_region", { heights });
  };
  // the host runs commands side by side, so each waits for the one before it
  // or an older region could land last
  const queueHostUpdate = (update: () => Promise<void>) => {
    resizeQueue = resizeQueue.then(update).catch(() => undefined);
  };
  const cardSizes = new ResizeObserver(() => queueHostUpdate(reportHitRegion));
  onCleanup(() => cardSizes.disconnect());
  const measure = (card: HTMLElement) => {
    cardSizes.observe(card);
    onCleanup(() => cardSizes.unobserve(card));
  };

  const hide = (id: number) => setHidden((current) => new Set(current).add(id));
  const unhide = (id: number) =>
    setHidden((current) => {
      if (!current.has(id)) return current;
      const next = new Set(current);
      next.delete(id);
      return next;
    });

  const setDecisionAside = (id: number) => {
    hide(id);
    void invoke("set_prompt_aside", { id }).catch(() => undefined);
  };

  const dismissInfo = (id: number) => {
    setInfo((current) => current.filter((card) => card.id !== id));
    void invoke("dismiss_info_card", { id }).catch(() => undefined);
  };

  onMount(() => {
    // register cleanup synchronously: an onCleanup after an await runs outside
    // the owner scope and would silently fail to unregister these listeners
    let disposed = false;
    const unlisteners: Array<() => void> = [];
    const track = (pending: Promise<() => void>) => {
      void pending.then((unlisten) => (disposed ? unlisten() : unlisteners.push(unlisten)));
    };
    track(listen("connection-prompts-refresh", refresh));
    // the app asking again brings a set-aside card back; a decision settled
    // elsewhere arrives acknowledged and leaves
    track(
      listen<Alert>("engine-alert", ({ payload }) => {
        if (!payload.acknowledged) unhide(payload.id);
        void refresh();
      }),
    );
    // Escape sets the front decision aside (same as its X); it never decides,
    // so a stray key can't allow or block a connection
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      const shown = visibleDecisions();
      if (shown.length) setDecisionAside(shown[shown.length - 1].id);
    };
    window.addEventListener("keydown", onKey);
    onCleanup(() => {
      disposed = true;
      for (const unlisten of unlisteners) unlisten();
      window.removeEventListener("keydown", onKey);
    });
    void refresh();
  });

  createEffect(() => {
    if (!loaded()) return;
    const count = visibleDecisions().length + visibleInfo().length + (loadError() ? 1 : 0);
    queueHostUpdate(() => invoke<void>("resize_connection_prompts", { count }).then(reportHitRegion));
  });

  const decide = async (alert: Alert, action: "allow" | "block") => {
    if (isBusy(alert.id)) return;
    const { app } = alert.kind as Extract<AlertKind, { kind: "new_app" }>;
    if (action === "block" && isEssential(app) && !answerFor(alert.id).host && !warned().has(alert.id)) {
      setWarned((current) => new Set(current).add(alert.id));
      return;
    }
    setBusy((current) => new Set(current).add(alert.id));
    setError(undefined);
    try {
      const answer = answerFor(alert.id);
      const options: RuleOptions = {
        remote: answer.host ? promptHost(alert) : undefined,
        minutes: answer.minutes,
      };
      await invoke("decide_alert", { id: alert.id, action, options });
      hide(alert.id);
    } catch (reason) {
      if (decisionAlreadySettled(reason)) {
        hide(alert.id);
        void refresh();
      } else {
        setError({ id: alert.id, message: String(reason) });
      }
    } finally {
      setBusy((current) => {
        const next = new Set(current);
        next.delete(alert.id);
        return next;
      });
    }
  };

  return (
    <main class="connection-prompt-stack" ref={stack}>
      {/* Keep focus and each timeout with the notice id across refreshes. */}
      <Key each={visibleInfo()} by={(card) => card.id}>
        {(card) => <TimedInfoCard card={card()} measure={measure} onDismiss={dismissInfo} />}
      </Key>
      <Show when={loadError()}>
        {(message) => (
          <section class="connection-prompt info" ref={measure} role="alert">
            <header>
              <span class="prompt-mark"><Icon name="shield" /></span>
              <span><b>Could not load pending connections</b></span>
              <button class="iconbtn" aria-label="dismiss" onClick={() => setLoadError(undefined)}>
                <Icon name="x" />
              </button>
            </header>
            <p class="prompt-body prompt-error">{message()}</p>
          </section>
        )}
      </Show>
      <Index each={visibleDecisions()}>
        {(alert) => {
          const application = () => alert().kind as Extract<AlertKind, { kind: "new_app" }>;
          return (
            <section
              class="connection-prompt"
              ref={measure}
              role="alertdialog"
              aria-modal="true"
              aria-label={`New network connection from ${fileName(application().app)}`}
            >
              <header>
                <span class="prompt-mark"><Icon name="shield" /></span>
                <span><b>New network connection</b><small>Choose how Iris should handle this application</small></span>
                <QuietButton />
                <button class="iconbtn" aria-label="dismiss" onClick={() => setDecisionAside(alert().id)}>
                  <Icon name="x" />
                </button>
              </header>
              <div class="prompt-app">
                <AppIcon path={application().app} />
                <span><b>{fileName(application().app)}</b><small>{application().app}</small></span>
              </div>
              <div class="prompt-target">
                <span><small>Destination</small><b>{destination(application().remote)}</b></span>
                <span><small>Protocol</small><b>{application().remote?.protocol.toUpperCase() ?? "Unknown"}</b></span>
                <span><small>Direction</small><b>{application().direction ?? "outbound"}</b></span>
              </div>
              <Show
                when={!warned().has(alert().id)}
                fallback={<p class="prompt-warning" role="alert">{essentialWarning(application().app)}</p>}
              >
                <div class="prompt-options">
                  <Show when={promptHost(alert())}>
                    {(host) => (
                      <div class="seg" role="group" aria-label="applies to">
                        <button classList={{ on: !answerFor(alert().id).host }} aria-pressed={!answerFor(alert().id).host} onClick={() => choose(alert().id, { host: false })}>
                          Any host
                        </button>
                        <button classList={{ on: answerFor(alert().id).host, "prompt-host": true }} aria-pressed={answerFor(alert().id).host} title={host()} onClick={() => choose(alert().id, { host: true })}>
                          {host()}
                        </button>
                      </div>
                    )}
                  </Show>
                  <div class="seg" role="group" aria-label="duration">
                    <For each={DURATIONS}>
                      {(duration) => (
                        <button
                          classList={{ on: answerFor(alert().id).minutes === duration.minutes }}
                          aria-pressed={answerFor(alert().id).minutes === duration.minutes}
                          onClick={() => choose(alert().id, { minutes: duration.minutes })}
                        >
                          {duration.label}
                        </button>
                      )}
                    </For>
                  </div>
                </div>
              </Show>
              <Show when={error()?.id === alert().id}>
                <div class="prompt-error" role="alert">{error()?.message}</div>
              </Show>
              <footer>
                <button class="prompt-btn block" disabled={isBusy(alert().id)} onClick={() => decide(alert(), "block")}>
                  {warned().has(alert().id) ? "Block anyway" : "Block"}
                </button>
                <button class="prompt-btn allow" disabled={isBusy(alert().id)} onClick={() => decide(alert(), "allow")}>
                  {isBusy(alert().id) ? "Applying…" : "Allow"}
                </button>
              </footer>
            </section>
          );
        }}
      </Index>
    </main>
  );
}
