import { expect, it } from "vitest";
import { fileName } from "./path";

it("keeps the final app label verbatim, falling back to the full path for an empty leaf", () => {
  for (const [path, label] of [
    ["", ""],
    ["System", "System"],
    ["C:helper.exe", "C:helper.exe"],
    ["C:\\Apps\\iris.exe", "iris.exe"],
    ["/usr/bin/iris", "iris"],
    ["\\\\server\\share/a\\b.exe", "b.exe"],
    ["\\\\server\\share\\a/b.exe", "b.exe"],
    ["a/\\\\/b", "b"],
    ["a/b/", "a/b/"],
    ["C:\\Apps\\", "C:\\Apps\\"],
    ["/", "/"],
    ["./..", ".."],
    ["/Δ/試験/👩‍🔬.exe", "👩‍🔬.exe"],
    ["C:\\a\\line\nbreak,\"file\"", "line\nbreak,\"file\""],
    ["/a\\".repeat(500) + "leaf", "leaf"],
    ["C:/a\\b/" + "x".repeat(4096), "x".repeat(4096)],
  ]) {
    expect(fileName(path)).toBe(label);
  }
});
