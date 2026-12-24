import { onCleanup, onMount, Show } from "solid-js";
import { essentialQuestion, essentialWarning } from "../lib/essential";
import { fileName } from "../lib/path";

export function EssentialDialog() {
  return (
    <Show when={essentialQuestion()} keyed>
      {(question) => {
        let keep!: HTMLButtonElement;
        const opener = document.activeElement;
        const onKey = (event: KeyboardEvent) => event.key === "Escape" && question.answer(false);
        onMount(() => {
          keep.focus();
          window.addEventListener("keydown", onKey);
        });
        onCleanup(() => {
          window.removeEventListener("keydown", onKey);
          if (opener instanceof HTMLElement) opener.focus();
        });
        return (
          <div class="dialog-veil">
            <div class="dialog" role="alertdialog" aria-modal="true" aria-labelledby="essential-title" aria-describedby="essential-body">
              <h3 id="essential-title">Block {fileName(question.path)}?</h3>
              <p id="essential-body">{essentialWarning(question.path)}</p>
              <footer>
                <button class="btn" data-variant="danger" onClick={() => question.answer(true)}>Block anyway</button>
                <button class="btn" ref={keep} onClick={() => question.answer(false)}>Keep it allowed</button>
              </footer>
            </div>
          </div>
        );
      }}
    </Show>
  );
}
