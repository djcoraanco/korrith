import { externalAgentsForScope, externalCatalog, type ExternalAgent } from "@/lib/agents/control";
import { crowdsecState, type CrowdsecBreakdown } from "@/lib/agents/crowdsec";
import type { ActiveScope } from "@/lib/profile";

/*
 * Layer 2 capability coverage: ONE honest, scope-aware list of every external /
 * Layer 2 capability, derived from the same externalAgentsForScope state the
 * agents catalog reads. It is the single source the cybersecurity PANELS (client
 * and estate) and the assessment REPORT (PDF and PPTX) both consume, so a
 * capability can never appear in one surface and be missing from another.
 *
 * The parity contract this enforces: every capability is PRESENT on both
 * profiles. Where a capability is honestly assessable for the caller today
 * (crypto-probe reads the client's own transport; the estate's own software for
 * the estate) it shows the live state; where it is host-gated (an installable
 * client-host agent that is not built) it shows the explicit "roadmap" state.
 * A client never carries the estate's finding data: for the host-gated
 * capabilities externalAgentsForScope already returns the roadmap state with no
 * counts, so nothing estate-internal can leak through this list.
 */

export type CoverageState = "live" | "available" | "unavailable" | "roadmap" | "not-applicable" | "incomplete";

export type CapabilityCoverage = {
  id: string;
  name: string;
  watches: string;
  via: string | null;
  state: CoverageState;
  // A short, scope-safe honest line (the catalog note). For a client's
  // host-gated capabilities this is the roadmap note, never an estate count.
  detail: string;
  // The crowdsec origin/scenario breakdown, present ONLY on the crowdsec row when it is
  // live for the estate (derived from the decisions already fetched). null for every
  // other capability, and for a client (crowdsec stays host-gated roadmap). It flows to
  // the panel, the PDF and the PPTX through this shared model.
  crowdsec: CrowdsecBreakdown | null;
};

// The catalog ids, in catalog order. The source of truth for the parity tests:
// every id here must have a coverage entry on both profiles, a panel on both
// profiles, and a report section in both renderers. Computed lazily (a function,
// not a module-scope const) so this module performs no top-level access of
// control.ts's exports: model.ts imports this module and control.ts transitively
// imports model.ts, so an eager top-level read would TDZ during that import cycle.
export function capabilityIds(): string[] {
  return externalCatalog.map((a) => a.id);
}

function normalizeState(s: ExternalAgent["state"]): CoverageState {
  if (s === "live" || s === "enabled") return "live";
  if (s === "available") return "available";
  if (s === "unavailable") return "unavailable";
  if (s === "not-applicable") return "not-applicable";
  if (s === "incomplete") return "incomplete";
  return "roadmap"; // coming-soon
}

export async function capabilityCoverageForScope(orgId: string, scope: ActiveScope): Promise<CapabilityCoverage[]> {
  const agents = await externalAgentsForScope(orgId, scope);
  // The crowdsec breakdown is surfaced on the estate's crowdsec row when the read is
  // live (reachable), derived from the decisions already fetched. A client keeps the
  // host-gated roadmap state with no breakdown; an unavailable read carries none either.
  const cs = scope.kind === "estate" ? await crowdsecState(orgId) : null;
  const crowdsecBreakdown = cs && cs.status !== "unavailable" ? cs.breakdown : null;
  return agents.map((a) => ({
    id: a.id,
    name: a.name,
    watches: a.watches,
    via: a.via ?? null,
    state: normalizeState(a.state),
    detail: a.note ?? "",
    crowdsec: a.id === "crowdsec" ? crowdsecBreakdown : null,
  }));
}

// A short, honest label for a coverage state, shared by the panel and the report.
export function coverageStateLabel(state: CoverageState): string {
  if (state === "live") return "live";
  if (state === "available") return "ready";
  if (state === "unavailable") return "unavailable";
  if (state === "not-applicable") return "not applicable";
  if (state === "incomplete") return "did not complete";
  return "roadmap";
}
