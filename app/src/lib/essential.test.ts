import { beforeEach, expect, it, vi } from "vitest";
import { confirmBlock, essentialQuestion, isEssential } from "./essential";
import { decideAlert, type Alert } from "./alerts";
import { addRule, blockApp } from "./rules";

const invoke = vi.hoisted(() => vi.fn(async (..._: unknown[]) => []));
vi.mock("./host", () => ({ invoke, listen: vi.fn(async () => () => undefined) }));

const SVCHOST = "c:\\windows\\system32\\svchost.exe";
const sent = (command: string) => invoke.mock.calls.filter(([name]) => name === command).length;
beforeEach(() => invoke.mockClear());

it("knows the real files from ones that borrow their names", () => {
  for (const path of [SVCHOST, "C:\\Windows\\System32\\lsass.exe", "system"]) expect(isEssential(path)).toBe(true);
  for (const path of ["c:\\users\\a\\svchost.exe", "svchost.exe", "c:\\windows\\syswow64\\svchost.exe", "c:\\x\\system"]) {
    expect(isEssential(path)).toBe(false);
  }
});

it("blocks a part of windows only after a clear yes", async () => {
  const kept = blockApp(SVCHOST);
  expect(essentialQuestion()?.path).toBe(SVCHOST);
  essentialQuestion()!.answer(false);
  await kept;
  expect(sent("rule_add")).toBe(0);
  expect(essentialQuestion()).toBeUndefined();

  const blocked = addRule(SVCHOST, "inbound", "block");
  essentialQuestion()!.answer(true);
  await blocked;
  expect(sent("rule_add")).toBe(1);
});

it("asks nothing for an allow, one host, or any other app", async () => {
  await addRule(SVCHOST, "outbound", "allow");
  await addRule(SVCHOST, "outbound", "block", { remote: "203.0.113.7" });
  await blockApp("c:\\apps\\chat.exe");
  expect(sent("rule_add")).toBe(3);
});

it("covers a block answered from the alerts list, and a newer question replaces an older one", async () => {
  const alert: Alert = {
    id: 7,
    at_ms: 0,
    acknowledged: false,
    kind: { kind: "new_app", app: SVCHOST, remote: { addr: "203.0.113.7", port: 443, protocol: "tcp" }, direction: "outbound" },
  };
  const older = confirmBlock(SVCHOST);
  const deciding = decideAlert(alert, "block");
  expect(await older).toBe(false);
  essentialQuestion()!.answer(false);
  await deciding;
  expect(sent("decide_alert")).toBe(0);
});
