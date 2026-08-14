"use server";

import { cookies } from "next/headers";
import { revalidatePath } from "next/cache";

import { requireOperator } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { PROFILE_COOKIE } from "@/lib/profile";

/*
 * Switch the active white-label profile. The target is validated against the
 * caller's own org (a client id is only honored when it really belongs to the
 * org), defaulting to the estate. The selection is stored in a cookie and the
 * shell is revalidated so the brand mark updates.
 */
export async function setProfileAction(formData: FormData) {
  const t = await requireOperator();
  const requested = String(formData.get("profileId") ?? "estate");

  let value = "estate";
  if (requested !== "estate") {
    const client = await prisma.client.findFirst({
      where: { id: requested, orgId: t.orgId },
      select: { id: true },
    });
    if (client) value = client.id;
  }

  (await cookies()).set(PROFILE_COOKIE, value, {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    maxAge: 60 * 60 * 24 * 365,
  });
  revalidatePath("/", "layout");
}
