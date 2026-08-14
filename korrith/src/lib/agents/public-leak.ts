import { createHash } from "node:crypto";

import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";

/*
 * Public-leak monitoring (GitGuardian-style), reusing the breach-exposure honest-unavailable-until-wired
 * provider pattern, not a new silo. It scans PUBLIC sources (public code hosts, paste sites) for the org's
 * own leaked secrets, keyed by the org's own asset identifiers (its domains). It is behind an INJECTABLE
 * provider that reads HONEST-UNAVAILABLE until a source is wired and disclosed, exactly like breach-intel.
 *
 * SECRET-NEVER-READ (load-bearing): a provider hit's secret is present ONLY transiently for fingerprinting;
 * the capability stores and reports ONLY a sha256 fingerprint plus metadata (source, location, asset, kind),
 * NEVER the secret value. A real hit is high-severity; honest-empty when the source is wired and finds
 * nothing; honest-unavailable (never a fabricated clean) until the source is configured.
 *
 * GO-LIVE GATE: like breach-intel, the public-leak source is wired only after operator + counsel disclose
 * the subprocessor; the code is ready, enabling is a deploy decision, not a code change.
 *
 * SCORE-DISCIPLINE: a confirmed public leak is an estate-only (platform) high-severity finding that surfaces
 * and feeds the graph and recommendations exactly like the existing secret-scan / breach-exposure findings;
 * it does not move the locked Layer-1 posture score (no new score path).
 */

export const PUBLIC_LEAK_AGENT = "public-leak";

// One raw provider hit. The secret is present ONLY transiently for fingerprinting; it is NEVER stored.
export type PublicLeakRawHit = {
  source: string; // the public source the secret was found on (e.g. "github-gist", "pastebin")
  location: string; // a non-secret locator (a URL or path), never the value
  asset: string; // the org asset identifier the match is tied to (a domain)
  kind: string; // the secret kind (aws-credential, github-token, ...)
  secret?: string; // transient, fingerprinted then discarded; never persisted in plaintext
};

// The single representation of a leaked secret that ever leaves this module: a sha256 fingerprint.
export type PublicLeakHit = { source: string; location: string; asset: string; kind: string; fingerprint: string };

function fingerprint(secret: string): string {
  return createHash("sha256").update(secret).digest("hex").slice(0, 32);
}

// The injectable provider. configured:false is the honest "no source configured" state (the repo default),
// distinct from a configured provider that returns nothing (empty). The real source is wired at the deploy
// boundary after subprocessor disclosure.
export type PublicLeakProvider = {
  id: string;
  configured: boolean;
  scan: (assets: string[]) => Promise<PublicLeakRawHit[]>;
};

export const unavailablePublicLeakProvider: PublicLeakProvider = {
  id: "none",
  configured: false,
  scan: async () => { throw new Error("no public-leak source configured"); },
};

export function isPublicLeakConfigured(env: NodeJS.ProcessEnv = process.env): boolean {
  return typeof env.PUBLIC_LEAK_FEED === "string" && env.PUBLIC_LEAK_FEED.trim().length > 0;
}

// The env-gated default provider: honest-unavailable until PUBLIC_LEAK_FEED is wired at the deploy boundary
// (after the subprocessor disclosure). The live adapter is bound at deploy; until then this is the no-op.
export function publicLeakProviderFromEnv(env: NodeJS.ProcessEnv = process.env): PublicLeakProvider {
  if (!isPublicLeakConfigured(env)) return unavailablePublicLeakProvider;
  return { id: env.PUBLIC_LEAK_FEED!.trim(), configured: true, scan: async () => { throw new Error("the live public-leak source adapter is not wired at this deploy boundary"); } };
}

export type PublicLeakStatus = "unavailable" | "empty" | "found";
export type PublicLeakResult = { status: PublicLeakStatus; hits: PublicLeakHit[]; reason: string };

// The org's own asset identifiers to search public sources for (its verified domains). Only the org's OWN
// identifiers are ever sent to the source, never a secret.
async function orgAssets(orgId: string): Promise<string[]> {
  const sites = await prisma.site.findMany({ where: { orgId, domain: { isNot: null } }, select: { domain: true } });
  const out = new Set<string>();
  for (const s of sites) if (s.domain) out.add(s.domain.name.split(":")[0].trim().toLowerCase());
  return [...out];
}

// Run the public-leak scan. Honest-unavailable until the source is wired (never a fabricated clean);
// honest-empty when wired and nothing is found; high-severity redacted findings on a real hit. The secret
// value is fingerprinted and discarded; only the fingerprint + metadata are stored or reported.
export async function runPublicLeakScan(orgId: string, opts: { provider?: PublicLeakProvider } = {}): Promise<PublicLeakResult> {
  const provider = opts.provider ?? publicLeakProviderFromEnv();

  if (!provider.configured) {
    const reason = "no public-leak source is configured, so no public source was queried; honest-unavailable, never a fabricated clean (claiming no leaked secret without searching would be a lie)";
    await recordPublicLeak(orgId, "unavailable", [], reason);
    return { status: "unavailable", hits: [], reason };
  }

  const assets = await orgAssets(orgId);
  let raw: PublicLeakRawHit[];
  try {
    raw = await provider.scan(assets);
  } catch (e) {
    const reason = `the public-leak source was unavailable: ${e instanceof Error ? e.message.slice(0, 160) : "scan failed"}`;
    await recordPublicLeak(orgId, "unavailable", [], reason);
    return { status: "unavailable", hits: [], reason };
  }

  // Fingerprint each hit and DISCARD the value. Only the fingerprint + metadata survive.
  const hits: PublicLeakHit[] = raw
    .filter((h) => h.secret && h.secret.trim().length > 0)
    .map((h) => ({ source: h.source, location: h.location, asset: h.asset, kind: h.kind, fingerprint: fingerprint(h.secret!) }));

  const status: PublicLeakStatus = hits.length > 0 ? "found" : "empty";
  const reason = status === "found" ? `${hits.length} leaked secret${hits.length === 1 ? "" : "s"} found on public sources` : "the public-leak source was queried and found no leaked secret for this org (honest-empty)";
  await recordPublicLeak(orgId, status, hits, reason);
  return { status, hits, reason };
}

// Record the run: an estate-only coverage event and, on a real hit, high-severity REDACTED findings. Never
// the secret value. Supersedes the prior set so a re-run reflects current state.
async function recordPublicLeak(orgId: string, status: PublicLeakStatus, hits: PublicLeakHit[], reason: string): Promise<void> {
  const ev = await recordEvent({
    orgId, source: PUBLIC_LEAK_AGENT, type: "public-leak.scanned", severity: "info", entityType: "platform", entityId: orgId,
    payload: { status, hitCount: hits.length, hits: hits.map((h) => ({ source: h.source, asset: h.asset, kind: h.kind, fingerprint: h.fingerprint })), reason },
  });
  const findings: CapabilityFindingInput[] = [];
  for (const h of hits) {
    findings.push({
      title: `Leaked secret found on a public source: ${h.kind} tied to ${h.asset} (${h.source})`.slice(0, 200),
      severity: "high",
      recommendation: `A ${h.kind} tied to ${h.asset} was found on the public source ${h.source} (${h.location}). The value is REDACTED (fingerprint ${h.fingerprint}); it is never read or stored. Rotate the credential immediately, revoke the exposed key, and request takedown of the public copy. Maps to NIST SP 800-53 IA-5 (authenticator management), CIS Control 16.`,
    });
  }
  await reconcileCapabilityFindings(orgId, { sourceAgent: PUBLIC_LEAK_AGENT, entityType: "platform", entityId: orgId }, { scanRan: status !== "unavailable", findings, scanEventId: ev.id });
}
