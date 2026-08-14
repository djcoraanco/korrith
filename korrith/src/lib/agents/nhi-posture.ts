import type { ActiveScope } from "@/lib/profile";
import { secretScanState } from "@/lib/agents/secret-scan";
import { identityAccessState, isIdpConnectorConfigured, idpConnectorFromEnv } from "@/lib/agents/identity-access";
import { AI_SAAS_RE } from "@/lib/agents/ai-bom";

/*
 * C3 -- NON-HUMAN IDENTITY (NHI) + SECRETS-SPRAWL POSTURE. A cross-producer COMPOSITION lens over the machine-
 * identity surface: exposed API keys / hardcoded credentials (secret-scan), non-AI OAuth application grants (the
 * IdP connector, if wired), and the IAM-dependent dimensions (dormant / over-privileged machine accounts, blast
 * radius, the full inventory). It COMPOSES existing producers -- it is not a deepening of any single one, so it
 * lives in its own module (identity-access is ONE of its inputs, not its container). Read-only; zero migration.
 *
 * HONEST SCAFFOLD (stated design): on current data MOST dimensions read honest-unavailable -- no IdP / cloud-IAM
 * producer is wired, so dormant / over-privilege / blast-radius / full-inventory are UNAVAILABLE by construction.
 * Only secret-scan (and OAuth-if-the-IdP-is-wired) is grounded today. C3 is ready to LIGHT UP when the producer
 * is wired; until then it reads honestly-unavailable rather than fabricating a machine-identity inventory.
 *
 * THE THREE-WAY HONESTY (carried from C1/Q2): a real observed count renders as a COUNT (0 = "producer ran, none
 * found", a genuine honest-empty); a NOT-WIRED dimension reads honest-unavailable ("no IAM producer wired") and
 * -- BY CONSTRUCTION -- carries NO value field, so it can never render a fabricated 0 or a fabricated inventory.
 *
 * C3 / X1 SEAM (locked): C3 = NON-AI machine identity ONLY. AI agents, MCP servers, and AI-SaaS OAuth grants are
 * X1's lane (ai-bom). The OAuth dimension EXCLUDES AI-SaaS grants via the SHARED AI_SAAS_RE, so C3 and X1
 * partition the same OAuth set without overlapping. No agent / MCP discovery is built here.
 *
 * SCORE-SAFE: a separate honest posture lens; it moves NO posture score (the score stays Layer-1-only).
 */

// The non-AI machine-identity kinds C3 covers (documented; the full inventory across these is honest-unavailable
// until a producer is wired). AI agents / MCP servers are deliberately NOT here -- that is X1's lane.
export const MACHINE_IDENTITY_KINDS = ["service-account", "api-key", "oauth-app", "token", "machine-credential"] as const;
export type MachineIdentityKind = (typeof MACHINE_IDENTITY_KINDS)[number];

// A posture dimension. AVAILABLE carries a real observed count (0 = honest-empty: producer ran, none found).
// UNAVAILABLE carries only a reason and NO value field -- so a not-wired dimension can NEVER emit a fabricated 0
// or a fabricated inventory. The three states (count / not-tracked / honest-empty) are typed apart.
export type NhiDimension = { state: "available"; count: number; detail: string } | { state: "unavailable"; reason: string };

export type NhiPosture = {
  scope: "estate" | "client";
  scopeLabel: string;
  // GROUNDED today (real observed signals):
  exposedKeysAndCreds: NhiDimension; // secret-scan: exposed API keys + hardcoded credentials
  oauthApps: NhiDimension; // NON-AI OAuth application grants (only when the IdP is wired); AI-SaaS is X1's lane
  // HONEST-UNAVAILABLE until a cloud-IAM / deep-IdP producer is wired (no fabricated value possible):
  dormantMachineAccounts: NhiDimension;
  overPrivilegedMachineIdentities: NhiDimension;
  blastRadius: NhiDimension;
  machineIdentityInventory: NhiDimension;
  // The C3/X1 seam, stated on the object so the boundary is legible.
  aiIdentitySeam: string;
};

const AI_SEAM = "AI agents, MCP servers and AI-SaaS OAuth grants are the AI-identity lane (ai-bom / X1); they are never counted here as non-AI machine identity.";
const iamNotWired = (what: string): NhiDimension => ({ state: "unavailable", reason: `no IdP / cloud-IAM producer is wired; this dimension assesses ${what} once connected (it lights up live from the real producer, no rework)` });

// The NHI posture for a scope. Machine-identity signals are ESTATE-scoped (secret-scan + identity-access record
// entityType "platform" -- the operator's own platform), so a CLIENT scope has no per-client machine-identity
// producer and every dimension reads honest-unavailable for it (never a fabricated per-client inventory). The
// ESTATE grounds the real signals and reads honest-unavailable for the not-wired IAM dimensions. No score.
export async function nhiPostureForScope(orgId: string, scope: ActiveScope): Promise<NhiPosture> {
  const isEstate = scope.kind === "estate";
  const scopeLabel = isEstate ? "estate" : scope.clientName;

  if (!isEstate) {
    const clientReason = "machine-identity signals are estate-scoped (the operator's own platform); no per-client machine-identity producer is wired for this client";
    return {
      scope: "client",
      scopeLabel,
      exposedKeysAndCreds: { state: "unavailable", reason: clientReason },
      oauthApps: { state: "unavailable", reason: clientReason },
      dormantMachineAccounts: iamNotWired("dormant / stale machine accounts (last-login recency)"),
      overPrivilegedMachineIdentities: iamNotWired("over-privileged / sprawling service accounts"),
      blastRadius: iamNotWired("the blast radius of a machine-credential compromise (what each identity can reach)"),
      machineIdentityInventory: iamNotWired(`the full machine-identity inventory (${MACHINE_IDENTITY_KINDS.join(", ")})`),
      aiIdentitySeam: AI_SEAM,
    };
  }

  // 1) GROUNDED -- exposed API keys + hardcoded credentials (secret-scan). status "found"/"clean" -> a real
  //    count (0 = honest-empty, the scanner ran and found none); "unavailable"/never-run -> honest-unavailable.
  const secret = await secretScanState(orgId);
  const exposedKeysAndCreds: NhiDimension =
    secret == null || secret.status === "unavailable"
      ? { state: "unavailable", reason: "the secret scanner has not run (or was unavailable); exposed API keys / hardcoded credentials are honest-unavailable, never a fabricated clean" }
      : { state: "available", count: secret.findingCount, detail: secret.status === "found" ? `${secret.findingCount} exposed key / hardcoded credential finding(s) (secret-scan, masked)` : "secret-scan ran and found none (honest-empty)" };

  // 2) GROUNDED-IF-WIRED -- NON-AI OAuth application grants. Only when the IdP connector is configured; the live
  //    read is AI-SaaS-filtered via the SHARED AI_SAAS_RE (X1's lane), so C3 counts non-AI grants only. A failed
  //    or unconfigured read stays honest-unavailable, never a fabricated clean.
  let oauthApps: NhiDimension = { state: "unavailable", reason: "no IdP / OAuth-app producer is wired; this dimension inventories NON-AI OAuth application grants once connected (AI-SaaS grants are X1's shadow-AI lane)" };
  if (isIdpConnectorConfigured()) {
    try {
      const posture = await idpConnectorFromEnv()();
      if (posture) {
        const nonAi = posture.grants.filter((g) => !AI_SAAS_RE.test(g.appName));
        oauthApps = { state: "available", count: nonAi.length, detail: `${nonAi.length} non-AI OAuth application grant(s) (AI-SaaS grants excluded -- X1's lane)` };
      }
    } catch {
      /* live IdP read failed -> stays honest-unavailable, never a fabricated clean grant set */
    }
  }

  // 3) HONEST-UNAVAILABLE until a cloud-IAM / deep-IdP producer is wired. Derived from the identity-access deep
  //    signals: a dimension whose backing signal is in unavailableSignals (or no scan has run) reads unavailable.
  //    It LIGHTS UP from the real producer count when wired -- the NhiDimension type forbids a fabricated value.
  const ident = await identityAccessState(orgId);
  const notWired = (label: string): boolean => ident == null || ident.unavailableSignals.some((s) => s.toLowerCase().includes(label));
  const dormantMachineAccounts: NhiDimension = notWired("account lifecycle")
    ? iamNotWired("dormant / stale machine accounts (last-login recency)")
    : { state: "available", count: ident!.dormantOverPrivileged, detail: "dormant + over-privileged machine accounts from the wired identity producer" };
  const overPrivilegedMachineIdentities: NhiDimension = notWired("service-account")
    ? iamNotWired("over-privileged / sprawling service accounts")
    : { state: "available", count: ident!.serviceAccountSprawl, detail: "service-account sprawl (interactive-login / over-privileged / stale) from the wired producer" };
  // Blast radius + the full inventory have NO producer today -> always unavailable (no field can feed them).
  const blastRadius: NhiDimension = iamNotWired("the blast radius of a machine-credential compromise (what each identity can reach)");
  const machineIdentityInventory: NhiDimension = iamNotWired(`the full machine-identity inventory (${MACHINE_IDENTITY_KINDS.join(", ")})`);

  return { scope: "estate", scopeLabel, exposedKeysAndCreds, oauthApps, dormantMachineAccounts, overPrivilegedMachineIdentities, blastRadius, machineIdentityInventory, aiIdentitySeam: AI_SEAM };
}
