// @vitest-environment jsdom
import { createRoot, createSignal } from "solid-js";
import { expect, it } from "vitest";
import { mountedList } from "./mountedList";

it("releases the last rows when the panel closes, even if a reader survives", () => {
  const [source, update] = createSignal([{ app: "/editor" }]);
  const { rows, close } = createRoot((close) => ({ rows: mountedList(source), close }));
  expect(rows()).toBe(source());
  update([{ app: "/new" }]);
  expect(rows()).toBe(source());
  close();
  expect(rows()).toEqual([]);
  update([{ app: "/later" }]);
  expect(rows()).toEqual([]);
});
