// @vitest-environment jsdom
import { expect, it } from "vitest";
import { syncCanvasSize } from "./canvas";

it("keeps the graph bitmap across fractional-scale ticks and only resets changed axes", () => {
  const canvas = document.createElement("canvas");
  const mutations = new MutationObserver(() => {});
  mutations.observe(canvas, { attributes: true });
  const changed = () => mutations.takeRecords().map((entry) => entry.attributeName);

  syncCanvasSize(canvas, 653, 298, 1.25);
  expect([canvas.width, canvas.height]).toEqual([816, 372]);
  expect(changed()).toEqual(["width", "height"]);
  syncCanvasSize(canvas, 653, 298, 1.25);
  expect(changed()).toEqual([]);
  syncCanvasSize(canvas, 654, 298, 1.25);
  expect(changed()).toEqual(["width"]);
  syncCanvasSize(canvas, 654, 298, 2);
  expect([canvas.width, canvas.height]).toEqual([1308, 596]);
  mutations.disconnect();
});
