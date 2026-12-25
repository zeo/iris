import { createSignal } from "solid-js";
import { fileName } from "./path";

// keep in sync with crates/iris-platform-win/src/essential.rs. the engine goes
// by the real system folder; this only decides whether to ask first
const ESSENTIAL = /^(system|[a-z]:\\windows\\system32\\(svchost|lsass)\.exe)$/i;

/// whether blocking this program would take the whole machine offline
export const isEssential = (path: string): boolean => ESSENTIAL.test(path);

export const essentialWarning = (path: string): string =>
  `${fileName(path)} is part of Windows, which needs it to look up addresses and sign in to networks. Every app can lose its connection until you undo this.`;

type Question = { path: string; answer: (block: boolean) => void };
const [question, setQuestion] = createSignal<Question>();
export { question as essentialQuestion };

/// ask before a block that would cut the machine off. anything else needs no
/// question, so it answers yes at once
export function confirmBlock(path: string): Promise<boolean> {
  if (!isEssential(path)) return Promise.resolve(true);
  question()?.answer(false);
  return new Promise((resolve) => {
    setQuestion({
      path,
      answer: (block) => {
        setQuestion(undefined);
        resolve(block);
      },
    });
  });
}
