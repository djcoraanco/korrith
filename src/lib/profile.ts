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

export async function resolveProfile(orgId: string, orgName: string): Promise<ResolvedProfile> {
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

// The active dashboard scope: the estate (our own infrastructure) or one client
// (an external assessment view). Read from the same cookie. A client id is only
// honored when it really belongs to the org.
export type ActiveScope =
  | { kind: "estate" }
  | { kind: "client"; clientId: string; clientName: string };

export async function getActiveScope(orgId: string): Promise<ActiveScope> {
  const selected = (await cookies()).get(PROFILE_COOKIE)?.value || "estate";
  if (selected === "estate") return { kind: "estate" };
  const client = await prisma.client.findFirst({
    where: { id: selected, orgId },
    select: { id: true, name: true },
  });
  if (!client) return { kind: "estate" };
  return { kind: "client", clientId: client.id, clientName: client.name };
}
