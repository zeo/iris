import { For } from "solid-js";
import { engine } from "../lib/engine";
import { cardLevel, cardLevelBusy, cardLevelChange, setCardLevel, type CardLevel } from "../lib/settings";

const LEVELS: { id: CardLevel; label: string }[] = [
  { id: "all", label: "every alert" },
  { id: "questions", label: "only questions" },
  { id: "off", label: "nothing" },
];

const DESC: Record<CardLevel, string> = {
  all: "Iris raises a card for every alert.",
  questions: "Iris raises a card only when a connection needs you to allow or block it. The rest waits in Alerts.",
  off: "Iris raises no cards. Everything waits in Alerts.",
};

/// how much iris shows on screen by itself, the same control everywhere it is offered
export function CardLevelRow() {
  const desc = () =>
    cardLevel() === "off" && engine.tick()?.mode === "ask"
      ? `${DESC.off} A new app stays blocked until you answer it there.`
      : DESC[cardLevel()];
  const message = () => {
    switch (cardLevelChange()) {
      case "saving": return "Changing what Iris shows…";
      case "failed": return "Could not confirm the change. Try again.";
      default: return "";
    }
  };
  return (
    <div class="set-row">
      <div class="set-meta">
        <span class="set-name">Show on screen</span>
        <span class="set-desc" role="status">{message() || desc()}</span>
      </div>
      <div class="seg" role="group" aria-label="show on screen">
        <For each={LEVELS}>
          {(level) => (
            <button
              classList={{ on: cardLevel() === level.id }}
              aria-pressed={cardLevel() === level.id}
              aria-disabled={cardLevelBusy()}
              onClick={() => void setCardLevel(level.id)}
            >
              {level.label}
            </button>
          )}
        </For>
      </div>
    </div>
  );
}
