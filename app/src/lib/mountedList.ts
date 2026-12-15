import { createComputed, createSignal, onCleanup, type Accessor } from "solid-js";

// Reuse unchanged lists while a panel is visible. A detached element can
// outlive its owner, so release the last snapshot explicitly on disposal.
export function mountedList<T>(read: Accessor<T[]>, equals?: (a: T[], b: T[]) => boolean) {
  const [list, setList] = createSignal<T[]>([], equals ? { equals } : undefined);
  createComputed(() => {
    setList(read());
  });
  onCleanup(() => setList([]));
  return list;
}
