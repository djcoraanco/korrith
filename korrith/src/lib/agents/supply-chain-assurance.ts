import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { verifyAttestation, sharedFromRow, type SharedAttestation } from "@/lib/agents/attestation-verifier";
import { deriveAttestationFreshness } from "@/lib/agents/attestation-lifecycle";
import type { AttestationBody } from "@/lib/agents/posture-attestation";
import { relianceBlock, type RelianceBlock } from "@/lib/agents/reliance-language";

/*
 * Phase 5.3 -- SUPPLY-CHAIN ASSURANCE. Continuous verified posture across a supply chain: each link's posture
 * is INDEPENDENTLY verifiable (on the attestation's own cryptographic merits, no trust in Korrith) and HONESTLY
 * FRESH. It COMPOSES the Phase-1 attestation/verifier/lifecycle and the 5.1/5.2 trust-center; it rebuilds
 * nothing. supply-chain-assurance composes trust-center; trust-center never imports it back (no module cycle).
 *
 * NAME DISTINCTNESS (load-bearing): this is a DIFFERENT capability from the existing "supply-chain"
 * (Magecart / third-party-script) monitor. It shares no module, function, or agent-id name with it, so there
 * is no collision -- the two are unrelated despite the shared English phrase.
 *
 * DERIVE-ON-READ (load-bearing): no verdict and no freshness is cached. Every render re-verifies each link
 * OFFLINE (recompute hash + Ed25519 under the pinned key) and re-derives freshness. The SupplyChainAssuranceLink
 * row only records the link (and, for an external link, the supplier's shared attestation + pinned key).
 *
 * WEAKEST-LINK HONESTY: the chain's freshness is the FLOOR of its links over an ordered ladder -- a chain is
 * verified-fresh ONLY if EVERY link is verified-fresh; one invalid/unattested/expired/stale link pulls the
 * whole chain to that rung. An unattested link reads honest-unavailable, NEVER clean, so an all-green chain is
 * structurally unreachable while any link is unassessed. Estate roll-up is COUNTS-ONLY (the 4.1 pattern): no
 * single client or link crosses the boundary. Separate assurance dimension: it moves no posture score.
 */

// The named, ORDERED link-state ladder, worst (index 0) to best. The ordering is load-bearing and the rungs
// are never collapsed: `invalid` sits at/below `unattested-unavailable` (a tampered proof never reads cleaner
// than an honest unknown), and `verified-expired` sits below `verified-fresh` and never collapses into a
// generic "verified".
export const LINK_STATE_ORDER = [
  "invalid", //                 an attestation is present but fails verification (tampered / wrong key / revoked)
  "unattested-unavailable", //  no attestation for this link -> honest-unavailable, NEVER counted clean
  "verified-expired", //        the signature verifies BUT the signed expiresAt has passed (genuine but stale)
  "verified-stale", //          internal link: verified, but the ledger reValidatedAt is beyond the freshness window
  "verified-fresh", //          verified and current -- the ONLY clean rung
] as const;
export type LinkState = (typeof LINK_STATE_ORDER)[number];

const rung = (s: LinkState): number => LINK_STATE_ORDER.indexOf(s);

// The weakest-link floor over the ladder: the worst rung present. null when there are no links (an empty chain
// is honestly empty, NEVER fabricated verified-fresh).
export function worstLinkState(states: LinkState[]): LinkState | null {
  if (!states.length) return null;
  return states.reduce((w, s) => (rung(s) < rung(w) ? s : w));
}

export type LinkKind = "internal-client" | "external-attestation";
export type SupplyChainLinkRow = { id: string; label: string; kind: string; linkedClientId: string | null; sharedAttestation: unknown; expectedPublicKeyId: string | null };
export type SupplyChainLinkView = {
  id: string;
  label: string;
  kind: LinkKind;
  state: LinkState;
  reason: string; // content-free explanation of the state (crypto/lifecycle derived)
  attestedAt: string | null; // the attestation's signed issuedAt
  expiresAt: string | null; // the attestation's signed expiresAt
  publicKeyId: string | null; // the verifying key fingerprint (the pinned key, crypto-derived)
};

// Accept either a bare SharedAttestation or a full TrustBundle (unwrap its `.attestation`). Returns null when
// the stored blob is not a verifiable attestation, so the link reads unattested-unavailable rather than error.
function normalizeShared(raw: unknown): SharedAttestation | null {
  if (!raw || typeof raw !== "object") return null;
  const o = raw as Record<string, unknown>;
  const cand = (o.attestation && typeof o.attestation === "object" ? o.attestation : o) as Record<string, unknown>;
  if (!cand.body || !cand.signature || !cand.publicKey) return null;
  return {
    attestationId: (cand.attestationId as string) ?? (cand.id as string),
    kind: cand.kind as SharedAttestation["kind"],
    body: cand.body as AttestationBody,
    contentHash: cand.contentHash as string,
    signature: cand.signature as string,
    algorithm: cand.algorithm as string,
    postQuantum: Boolean(cand.postQuantum),
    publicKey: cand.publicKey as string,
    publicKeyId: cand.publicKeyId as string,
  };
}

// Verify ONE link, derive-on-read. Internal-client: read the linked client's latest active attestation and
// verify it (ledger cross-check is local); a genuine one is fresh-or-stale by its ledger recency. External:
// verify the supplied attestation OFFLINE under the pinned key; a genuine one is fresh-or-expired by its signed
// expiry. No attestation -> unattested-unavailable. The verdict is crypto-derived, never asserted.
export async function verifyLink(orgId: string, link: SupplyChainLinkRow, opts: { now?: Date } = {}): Promise<SupplyChainLinkView> {
  const now = opts.now ?? new Date();
  const kind: LinkKind = link.kind === "internal-client" ? "internal-client" : "external-attestation";
  const view = (state: LinkState, reason: string, shared: SharedAttestation | null): SupplyChainLinkView => ({
    id: link.id,
    label: link.label,
    kind,
    state,
    reason,
    attestedAt: shared?.body?.issuedAt ?? null,
    expiresAt: shared?.body?.expiresAt ?? null,
    publicKeyId: shared?.publicKeyId ?? null,
  });

  const internal = kind === "internal-client";
  let shared: SharedAttestation | null;
  if (internal) {
    if (!link.linkedClientId) return view("unattested-unavailable", "the link names no managed client", null);
    const row = await prisma.attestation.findFirst({
      where: { orgId, scopeKey: `client:${link.linkedClientId}`, kind: "client", status: "active" },
      orderBy: { issuedAt: "desc" },
      select: { id: true, kind: true, body: true, contentHash: true, signature: true, algorithm: true, postQuantum: true, publicKey: true, publicKeyId: true },
    });
    if (!row) return view("unattested-unavailable", "the linked client has issued no attestation yet", null);
    shared = sharedFromRow(row);
  } else {
    shared = normalizeShared(link.sharedAttestation);
    if (!shared) return view("unattested-unavailable", "no attestation has been supplied for this link", null);
  }

  // Independent verification. Internal links can use the local ledger cross-check; external links are
  // verified offline only, pinned to the supplier's published key.
  const v = await verifyAttestation(shared, { ledger: internal, expectedPublicKeyId: link.expectedPublicKeyId ?? undefined, now });

  // Map the verifier's honest states onto the ordered ladder, keeping every rung distinct. A revoked or
  // tampered attestation is `invalid` (never cleaner than an honest unknown); expiry is its own rung.
  if (v.status === "invalid" || v.status === "revoked") return view("invalid", v.reason, shared);
  // INDEPENDENT VERIFIABILITY REQUIRES AN IDENTITY ANCHOR. An external link with NO pinned key cannot be
  // verified as THAT supplier -- a self-consistent attestation is signed by SOME key, which is internal
  // consistency, not identity. So an unpinned external link never reads "verified"; it is honest-unavailable
  // (we cannot independently confirm whose posture it is), so it never lets the chain floor read fresh. (An
  // internal-client link is our OWN attestation, verified via the local ledger, so no external pin is needed.)
  if (!internal && !link.expectedPublicKeyId) return view("unattested-unavailable", "no pinned key: the supplier's identity cannot be independently established (pin the supplier's published signing-key fingerprint to verify this link)", shared);
  if (v.status === "expired") return view("verified-expired", v.reason, shared);
  if (v.status === "stale") return view("verified-stale", v.reason, shared);

  // genuine: internal links refine fresh-vs-stale from the ledger recency; external links are fresh (the signed
  // expiry has already been checked as not-passed -- offline freshness is the signed window).
  if (internal) {
    const f = await deriveAttestationFreshness(orgId, shared.body, now);
    return f.state === "stale" ? view("verified-stale", f.reason, shared) : view("verified-fresh", v.reason, shared);
  }
  return view("verified-fresh", v.reason, shared);
}

// The chain's freshness = the weakest-link floor. verified-fresh ONLY when every link is verified-fresh.
export function chainFreshness(links: SupplyChainLinkView[]): LinkState | null {
  return worstLinkState(links.map((l) => l.state));
}

export type SupplyChainAssuranceClientView = {
  scope: "client";
  scopeLabel: string;
  empty: boolean;
  links: SupplyChainLinkView[];
  chainState: LinkState | null;
  reliance: RelianceBlock;
};
export type SupplyChainAssuranceEstateView = {
  scope: "estate";
  empty: boolean;
  linkCount: number;
  byState: Record<LinkState, number>; // COUNTS ONLY, per rung -- no label, no client, no attestation detail
  chainState: LinkState | null;
  reliance: RelianceBlock;
};
export type SupplyChainAssuranceView = SupplyChainAssuranceClientView | SupplyChainAssuranceEstateView;

const LINK_SELECT = { id: true, label: true, kind: true, linkedClientId: true, sharedAttestation: true, expectedPublicKeyId: true } as const;

// The supply-chain-assurance view for a scope. CLIENT: this chain's links, each with its independent state +
// honest freshness. ESTATE: a COUNTS-ONLY portfolio roll-up (per-rung counts + the chain-freshness floor),
// reusing the 4.1 fleet-immunity counts-only pattern -- no single client or link's detail crosses the
// boundary. Read-only; moves no posture score.
export async function supplyChainAssuranceForScope(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<SupplyChainAssuranceView> {
  const now = opts.now ?? new Date();
  const reliance = relianceBlock();

  if (scope.kind === "client") {
    const rows = await prisma.supplyChainAssuranceLink.findMany({ where: { orgId, clientId: scope.clientId }, orderBy: { addedAt: "asc" }, select: LINK_SELECT });
    const links = await Promise.all(rows.map((r) => verifyLink(orgId, r, { now })));
    return { scope: "client", scopeLabel: scope.clientName, empty: links.length === 0, links, chainState: chainFreshness(links), reliance };
  }

  const rows = await prisma.supplyChainAssuranceLink.findMany({ where: { orgId }, orderBy: { addedAt: "asc" }, select: LINK_SELECT });
  const links = await Promise.all(rows.map((r) => verifyLink(orgId, r, { now })));
  const byState = Object.fromEntries(LINK_STATE_ORDER.map((s) => [s, 0])) as Record<LinkState, number>;
  for (const l of links) byState[l.state] += 1;
  return { scope: "estate", empty: links.length === 0, linkCount: links.length, byState, chainState: chainFreshness(links), reliance };
}
