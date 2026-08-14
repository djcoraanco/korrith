/*
 * RDAP domain-intel provider: the free, IETF-standard registry RDAP (Registration Data Access Protocol)
 * behind the existing injectable WHOIS interface that brand-impersonation uses. It flips the registration-
 * date and registrar enrichment from honest-unavailable to live. No API key and no subprocessor: RDAP is a
 * public registry protocol reached via the IANA bootstrap or the rdap.org redirector.
 *
 * HONESTY (load-bearing): some TLDs and registries have no RDAP, and RDAP servers can be down, so a miss or
 * outage reads HONEST-PARTIAL (no registration date is added, never a fabricated date). It is config-gated
 * (RDAP_ENABLED / RDAP_ENDPOINT) so the gate and any local render stay hermetic and read honest-unavailable
 * by default. GROUNDING is unchanged: RDAP only ADDS the registration date/registrar to a lookalike that is
 * already flagged real (it resolves, has a cert in CT, or is registered); it never changes WHAT is flagged.
 * External-threat dimension: it moves no posture score.
 */

export const RDAP_DEFAULT_ENDPOINT = "https://rdap.org/domain";
export const RDAP_DEFAULT_TIMEOUT_MS = 8_000;

// The registry intel for a domain: the registration/creation date, the registrar, and the RDAP status
// codes. Any field may be null when the registry does not publish it (honest-partial).
export type RdapIntel = { registeredAt: string | null; registrar: string | null; status: string[] };

export type RdapProvider = {
  id: string;
  configured: boolean;
  // Look up one domain. Returns null on an RDAP miss or outage (honest-partial: no fabricated date). Only
  // the domain name leaves the boundary, to the public registry RDAP server.
  lookup: (domain: string) => Promise<RdapIntel | null>;
};

export const unavailableRdapProvider: RdapProvider = {
  id: "none",
  configured: false,
  lookup: async () => null,
};

// Parse an RDAP domain response: the "registration" event date, the registrar entity's name, and the
// status codes. Tolerant of partial data; returns null only when the payload is not an RDAP domain object.
export function parseRdapDomain(raw: string): RdapIntel | null {
  let obj: Record<string, unknown>;
  try { obj = JSON.parse(raw); } catch { return null; }
  if (!obj || typeof obj !== "object") return null;
  // An RDAP domain object carries events/entities/status; if none are present it is not a domain answer.
  const events = Array.isArray(obj.events) ? (obj.events as Array<Record<string, unknown>>) : [];
  const entities = Array.isArray(obj.entities) ? (obj.entities as Array<Record<string, unknown>>) : [];
  const statusArr = Array.isArray(obj.status) ? (obj.status as unknown[]).map(String) : [];
  if (events.length === 0 && entities.length === 0 && statusArr.length === 0 && !obj.ldhName) return null;

  const regEvent = events.find((e) => String(e.eventAction ?? "").toLowerCase() === "registration");
  const registeredAt = regEvent && typeof regEvent.eventDate === "string" && !Number.isNaN(new Date(regEvent.eventDate).getTime()) ? new Date(regEvent.eventDate).toISOString() : null;

  // The registrar is the entity whose roles include "registrar"; its name is in the jCard fn field.
  let registrar: string | null = null;
  for (const ent of entities) {
    const roles = Array.isArray(ent.roles) ? (ent.roles as unknown[]).map((r) => String(r).toLowerCase()) : [];
    if (!roles.includes("registrar")) continue;
    const vcard = Array.isArray(ent.vcardArray) ? (ent.vcardArray as unknown[])[1] : null;
    if (Array.isArray(vcard)) {
      for (const entry of vcard as unknown[]) {
        if (Array.isArray(entry) && entry[0] === "fn" && typeof entry[3] === "string") { registrar = entry[3]; break; }
      }
    }
    if (registrar) break;
  }
  return { registeredAt, registrar, status: statusArr };
}

// A ready-to-wire real RDAP provider built from an endpoint + timeout. Queries <endpoint>/<domain> (the
// rdap.org redirector by default routes to the authoritative registry via the IANA bootstrap). Returns
// null on a miss/outage (honest-partial), never a fabricated date.
export function makeRdapProvider(endpoint: string, timeoutMs: number): RdapProvider {
  return {
    id: "rdap",
    configured: true,
    lookup: async (domain) => {
      const host = domain.split(":")[0].trim().toLowerCase();
      if (!host) return null;
      try {
        const res = await fetch(`${endpoint}/${encodeURIComponent(host)}`, { headers: { accept: "application/rdap+json, application/json" }, signal: AbortSignal.timeout(timeoutMs), redirect: "follow" });
        if (!res.ok) return null; // 404 / no RDAP for this TLD -> honest-partial
        return parseRdapDomain(await res.text());
      } catch {
        return null; // outage -> honest-partial (no fabricated date)
      }
    },
  };
}

// Config-gated: RDAP is enabled when RDAP_ENABLED=1 or RDAP_ENDPOINT is set at the deploy boundary.
// Disabled by default so the gate stays hermetic and the enrichment reads honest-unavailable. Free, no key.
export function isRdapConfigured(): boolean {
  return process.env.RDAP_ENABLED === "1" || (typeof process.env.RDAP_ENDPOINT === "string" && process.env.RDAP_ENDPOINT.trim().length > 0);
}
export function rdapProviderFromEnv(): RdapProvider {
  if (!isRdapConfigured()) return unavailableRdapProvider;
  const endpoint = process.env.RDAP_ENDPOINT?.trim() || RDAP_DEFAULT_ENDPOINT;
  const timeoutMs = Number(process.env.RDAP_TIMEOUT_MS) > 0 ? Number(process.env.RDAP_TIMEOUT_MS) : RDAP_DEFAULT_TIMEOUT_MS;
  return makeRdapProvider(endpoint, timeoutMs);
}
