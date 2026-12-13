import { createSignal } from "solid-js";
import { invoke } from "./host";
import { refreshRules, type Rule } from "./rules";

// a rule a plugin suggested. nothing is enforced until the user accepts, which
// runs elevated exactly like adding the rule by hand.
export interface RuleProposal {
  id: number;
  source: string;
  rule: Rule;
  reason: string;
  at_ms: number;
  state: "pending" | "accepted" | "rejected";
}

const [proposals, setProposals] = createSignal<RuleProposal[]>([]);
export { proposals };

export const pendingProposals = () => proposals().filter((p) => p.state === "pending");

// Keep pushes received during the latest snapshot ahead of its older rows.
// The signal already has their newest-first order and latest value per id.
let pendingPushes: Set<number> | undefined;
export async function refreshProposals(): Promise<void> {
  const pushed = new Set<number>();
  pendingPushes = pushed;
  try {
    const next = await invoke<RuleProposal[]>("list_proposals");
    if (pendingPushes !== pushed) return;
    setProposals((current) => pushed.size ? [
      ...current.filter((p) => pushed.has(p.id)),
      ...next.filter((p) => !pushed.has(p.id)),
    ] : next);
  } catch {
    /* engine offline */
  } finally {
    if (pendingPushes === pushed) pendingPushes = undefined;
  }
}

// a live push while the window is open; the engine dedupes, so replace by id
export function upsertProposal(p: RuleProposal): void {
  pendingPushes?.add(p.id);
  setProposals((list) => [p, ...list.filter((x) => x.id !== p.id)]);
}

export async function acceptProposal(id: number): Promise<void> {
  await invoke("proposal_accept", { id });
  await Promise.all([refreshProposals(), refreshRules()]);
}

export async function rejectProposal(id: number): Promise<void> {
  await invoke("reject_proposal", { id });
  await refreshProposals();
}
