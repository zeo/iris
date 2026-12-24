import { expect, it, vi } from "vitest";

it("lets the engine keep styles and boxes from one frame to the next", async () => {
  const { readFileSync } = await vi.importActual<{ readFileSync(path: string, encoding: "utf8"): string }>("node:fs");
  const rules = readFileSync("src/styles.css", "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  // either selector, anywhere in the sheet, has every tab styled and laid out
  // from nothing on every frame
  expect(rules).not.toMatch(/:empty\b|\[\s*style\b/);
});
