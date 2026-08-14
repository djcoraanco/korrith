/*
 * The one shared domain-to-brand resolver. Every surface that shows a finding
 * (the estate activity feed, the finding detail page, the PDF and the PPTX) runs
 * a finding's scope through THIS resolver, so an asset like granierdominicana.com
 * always renders with its brand ("Granier") attached, never a bare domain the
 * operator has to recognise by hand, and an estate-scoped (host-internal) finding
 * always reads as the explicit "Estate (your own infrastructure)" label, never an
 * ambiguous bare "estate" or "platform".
 *
 * No fabrication: a client/site finding resolves to its real client name; a
 * platform/estate finding resolves to the estate label; an unresolved owner falls
 * back to the estate label (never a guessed brand).
 */

export const ESTATE_LABEL = "Estate (your own infrastructure)";

export type FindingAttribution = {
  // "client" for a client-owned (outside-in) finding; "estate" for the estate's
  // own host-internal infrastructure.
  kind: "client" | "estate";
  // The client/brand name when client-owned, null for the estate.
  brand: string | null;
  // The label every surface renders: the brand name, or the explicit estate label.
  label: string;
};

// Normalise a domain for comparison: strip a port, trim, lower-case.
export function normalizeDomain(d: string): string {
  return d.split(":")[0].trim().toLowerCase();
}

// Build an attribution from a finding's entity scope and an already-resolved brand
// name. A client/site finding with a known brand reads as that brand; everything
// else (platform, estate, or an unresolved owner) reads as the explicit estate label.
export function attributionFor(entityType: string, brand: string | null | undefined): FindingAttribution {
  // Phase D0 (inert): an asset-record-attributed finding owned by a client reads as that client's brand,
  // exactly like a client/site finding. With no brand (estate-owned or unresolved) it falls back to the
  // estate label, as before. The site/client behaviour is byte-identical; this only adds the asset case.
  if ((entityType === "client" || entityType === "site" || entityType === "asset-record") && brand) {
    return { kind: "client", brand, label: brand };
  }
  return { kind: "estate", brand: null, label: ESTATE_LABEL };
}

export type AttributionIndex = {
  // Resolve a finding by its (entityType, entityId).
  resolve: (entityType: string, entityId: string) => FindingAttribution;
  // Resolve a brand straight from a domain name (e.g. for a scan row).
  forDomain: (domain: string) => FindingAttribution;
};

// Build a reusable attribution index from the estate's clients and sites. One index
// per page load resolves every finding row without a per-row database lookup.
export function buildAttributionIndex(input: {
  clients: { id: string; name: string }[];
  sites: { id: string; clientId: string | null; domain?: { name: string | null } | null }[];
}): AttributionIndex {
  const clientName = new Map(input.clients.map((c) => [c.id, c.name]));
  const siteClient = new Map(input.sites.map((s) => [s.id, s.clientId ?? null]));
  const domainClient = new Map<string, string>();
  for (const s of input.sites) {
    const d = s.domain?.name;
    if (d && s.clientId) domainClient.set(normalizeDomain(d), s.clientId);
  }
  const brandFor = (id: string | null | undefined): string | null => (id ? clientName.get(id) ?? null : null);
  return {
    resolve: (entityType, entityId) => {
      if (entityType === "client") return attributionFor("client", brandFor(entityId));
      if (entityType === "site") return attributionFor("site", brandFor(siteClient.get(entityId) ?? null));
      return attributionFor(entityType, null);
    },
    forDomain: (domain) => attributionFor("site", brandFor(domainClient.get(normalizeDomain(domain)) ?? null)),
  };
}
