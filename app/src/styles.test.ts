import { expect, it, vi } from "vitest";

async function rules() {
  const { readFileSync } = await vi.importActual<{ readFileSync(path: string, encoding: "utf8"): string }>("node:fs");
  return readFileSync("src/styles.css", "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
}

it("lets the engine keep styles and boxes from one frame to the next", async () => {
  // either selector, anywhere in the sheet, has every tab styled and laid out
  // from nothing on every frame
  expect(await rules()).not.toMatch(/:empty\b|\[\s*style\b/);
});

it("lets the engine scroll a page without laying it out", async () => {
  // a box that depends on the scroll position has everything in its scroller
  // laid out from nothing on every step of the scroll
  expect(await rules()).not.toMatch(/position:\s*(-webkit-)?sticky\b|content-visibility:\s*auto\b/);
});
