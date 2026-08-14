import { cookies } from "next/headers";

import { prisma } from "@/lib/prisma";

/*
 * White-label v1 profile resolution. The active profile is either the operator's
 * own estate (the Korrith mark) or one of its clients (the client's own logo
 * when set, otherwise the Korrith mark). The selection lives in a cookie; the
 * shell reads it server side to render the brand mark and the profile selector.
 * Everything here is real: the profile list is the org's clients from the spine,
 * and the mark is the Korrith icon or a logo the owner actually uploaded.
 */

export const PROFILE_COOKIE = "korrith_profile";

export type BrandMark = { kind: "korrith" | "client"; logo: string | null; label: string };
export type ProfileOption = { id: string; name: string; logo: string | null };

export type ResolvedProfile = {
  brand: BrandMark;
  activeId: string;
  profiles: ProfileOption[];
};

// The scope/authz principal (a subset of Tenant). NULL clientId => OPERATOR (cookie-driven scope, estate
// reachable); NON-NULL => CLIENT (pinned to its own clientId, cookie ignored, estate unreachable).
export type ScopePrincipal = { orgId: string; clientId: string | null };

export async function resolveProfile(principal: { orgId: string; orgName: string; clientId: string | null }): Promise<ResolvedProfile> {
  const { orgId, orgName } = principal;

  // CLIENT principal (client-login S1): only their OWN profile exists -- no estate option, no sibling
  // clients (a sibling in the selector would leak another client's name). The cookie is IGNORED; the
  // active profile is their identity. Nothing here lets a client see or switch to another scope.
  if (principal.clientId) {
    const c = await prisma.client.findFirst({
      where: { id: principal.clientId, orgId },
      select: { id: true, name: true, logo: true },
    });
    if (!c) {
      // A client whose own row is gone: an empty selector, the Korrith mark. Never the estate, never a sibling.
      return { brand: { kind: "korrith", logo: null, label: orgName }, activeId: principal.clientId, profiles: [] };
    }
    return {
      brand: { kind: c.logo ? "client" : "korrith", logo: c.logo ?? null, label: c.name },
      activeId: c.id,
      profiles: [{ id: c.id, name: c.name, logo: c.logo ?? null }],
    };
  }

  // OPERATOR principal: the estate plus every client, cookie-selected. Unchanged.
  const clients = await prisma.client.findMany({
    where: { orgId, status: { not: "archived" } },
    select: { id: true, name: true, logo: true },
    orderBy: { name: "asc" },
  });

  const profiles: ProfileOption[] = [
    { id: "estate", name: `${orgName} estate`, logo: null },
    ...clients.map((c) => ({ id: c.id, name: c.name, logo: c.logo ?? null })),
  ];

  const selected = (await cookies()).get(PROFILE_COOKIE)?.value || "estate";

  // Default to the estate (Korrith mark). Switch to a client only when the cookie
  // names a real client in this org; a client with no logo keeps the Korrith mark.
  let activeId = "estate";
  let brand: BrandMark = { kind: "korrith", logo: null, label: orgName };

  if (selected !== "estate") {
    const c = clients.find((x) => x.id === selected);
    if (c) {
      activeId = c.id;
      brand = { kind: c.logo ? "client" : "korrith", logo: c.logo ?? null, label: c.name };
    }
  }

  return { brand, activeId, profiles };
}

// The nav/scope kind for the active profile id. The active profile (estate vs a client) is the ONLY
// reliable scope signal: the brand mark's kind is "client" only when the client uploaded a logo, so a
// logo-less client must never be read as the estate. Used by the sidebar to hide estate-only modules.
export function scopeKindForActiveId(activeId: string): "estate" | "client" {
  return activeId === "estate" ? "estate" : "client";
}

// The active dashboard scope: the estate (our own infrastructure) or one client
// (an external assessment view). Read from the same cookie. A client id is only
// honored when it really belongs to the org.
export type ActiveScope =
  | { kind: "estate" }
  | { kind: "client"; clientId: string; clientName: string };

// PRINCIPAL-TYPED (client-login S1): the linchpin of the scope boundary.
//  - CLIENT principal (principal.clientId set): scope is HARDWIRED to their own client and the cookie is
//    IGNORED ENTIRELY. A client can never select the estate or another client -- their scope is their
//    identity. A missing/cross-org own-row yields an EMPTY own-scope (never estate, never a sibling).
//  - OPERATOR principal (clientId null): today's cookie-driven behavior (estate default, or a cookie-named
//    client validated against the org). The cookie is now an OPERATOR-ONLY affordance; a client never
//    consults it. This is safe precisely because only operators are trusted to switch scope.
export async function getActiveScope(principal: ScopePrincipal): Promise<ActiveScope> {
  if (principal.clientId) {
    const client = await prisma.client.findFirst({
      where: { id: principal.clientId, orgId: principal.orgId },
      select: { id: true, name: true },
    });
    return client
      ? { kind: "client", clientId: client.id, clientName: client.name }
      : { kind: "client", clientId: principal.clientId, clientName: "" };
  }
  const selected = (await cookies()).get(PROFILE_COOKIE)?.value || "estate";
  if (selected === "estate") return { kind: "estate" };
  const client = await prisma.client.findFirst({
    where: { id: selected, orgId: principal.orgId },
    select: { id: true, name: true },
  });
  if (!client) return { kind: "estate" };
  return { kind: "client", clientId: client.id, clientName: client.name };
}
