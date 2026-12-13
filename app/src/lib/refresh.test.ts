import { beforeEach, expect, it, vi } from "vitest";
import { forgetKnownApp, forgetKnownApps, knownApps, refreshKnownApps } from "./apps";
import { invoke } from "./host";
import { proposals, refreshProposals, upsertProposal, type RuleProposal } from "./proposals";

vi.mock("./host", () => ({ invoke: vi.fn() }));

const app = (path: string) => ({ app: path, name: null, installed: true, last_seen: 100 });
const proposal = (id: number, reason: string): RuleProposal => ({
  id, source: "fixture", reason, at_ms: 10, state: "pending",
  rule: { app: "/sample", direction: "outbound", action: "block", label: null },
});

beforeEach(async () => {
  vi.mocked(invoke).mockReset().mockResolvedValue([]);
  await Promise.all([refreshKnownApps(), refreshProposals()]);
});

it.each(["forget first", "read first"])("preserves successful forgets and unrelated new rows: %s", async (order) => {
  const snapshot = Promise.withResolvers<unknown[]>();
  const removed = Promise.withResolvers<number>();
  const saved = [app("/one"), app("/two"), app("/three")];
  vi.mocked(invoke).mockResolvedValueOnce(saved);
  await refreshKnownApps();
  vi.mocked(invoke).mockImplementation((name) =>
    name === "list_apps" ? snapshot.promise : removed.promise,
  );
  const read = refreshKnownApps();
  const changes = Promise.all([forgetKnownApp("/one"), forgetKnownApps(["/two", "/three"])]);
  const reply = [...saved, app("/new")];
  if (order === "forget first") {
    removed.resolve(2);
    await changes;
    snapshot.resolve(reply);
  } else {
    snapshot.resolve(reply);
    await read;
    removed.resolve(2);
  }
  await Promise.all([read, changes]);
  expect(knownApps()).toEqual([app("/new")]);

  // A later read can legitimately see the path again.
  vi.mocked(invoke).mockResolvedValueOnce(reply);
  await refreshKnownApps();
  expect(knownApps()).toEqual(reply);
});

it("does not suppress a row when forgetting failed", async () => {
  const snapshot = Promise.withResolvers<unknown[]>();
  vi.mocked(invoke).mockReturnValueOnce(snapshot.promise).mockRejectedValueOnce(new Error("offline"));
  const read = refreshKnownApps();
  await forgetKnownApp("/one");
  snapshot.resolve([app("/one")]);
  await read;
  expect(knownApps()).toEqual([app("/one")]);
});

it.each(["push first", "read first"])("preserves live proposals in newest-first order: %s", async (order) => {
  const snapshot = Promise.withResolvers<RuleProposal[]>();
  vi.mocked(invoke).mockReturnValueOnce(snapshot.promise);
  const read = refreshProposals();
  const push = () => {
    upsertProposal(proposal(7, "first"));
    upsertProposal(proposal(8, "second"));
    upsertProposal(proposal(7, "updated"));
  };
  if (order === "push first") push();
  snapshot.resolve([proposal(7, "older"), proposal(6, "unrelated")]);
  await read;
  if (order === "read first") push();
  expect(proposals()).toEqual([proposal(7, "updated"), proposal(8, "second"), proposal(6, "unrelated")]);

  vi.mocked(invoke).mockResolvedValueOnce([]);
  await refreshProposals();
  expect(proposals()).toEqual([]);
});

it("finishing an obsolete read does not detach the newer read's changes", async () => {
  const old = Promise.withResolvers<unknown[]>();
  const apps = Promise.withResolvers<unknown[]>();
  const pending = Promise.withResolvers<unknown[]>();
  vi.mocked(invoke)
    .mockReturnValueOnce(old.promise).mockReturnValueOnce(old.promise)
    .mockReturnValueOnce(apps.promise).mockReturnValueOnce(pending.promise);
  const first = Promise.all([refreshKnownApps(), refreshProposals()]);
  const second = Promise.all([refreshKnownApps(), refreshProposals()]);
  old.resolve([]);
  await first;
  await forgetKnownApp("/old");
  upsertProposal(proposal(2, "pushed"));
  apps.resolve([app("/old"), app("/new")]);
  pending.resolve([proposal(1, "read")]);
  await second;
  expect(proposals()).toEqual([proposal(2, "pushed"), proposal(1, "read")]);
  expect(knownApps()).toEqual([app("/new")]);
});
