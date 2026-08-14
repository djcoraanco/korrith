"use server";

import { revalidatePath } from "next/cache";

import { requireTenant } from "@/lib/tenant";
import { clearHostingerCache, getHostingerData } from "@/lib/hostinger";

/*
 * Owner-triggered refresh of the Hostinger host reads. Clears the short-lived
 * in-process cache and forces one immediate uncached re-read, then revalidates
 * the dashboard so the Infrastructure and security panel reflects reality at
 * once instead of waiting for the cache to expire.
 */
export async function refreshInfraAction() {
  const t = await requireTenant();
  if (t.role !== "owner") return;
  try {
    clearHostingerCache();
    await getHostingerData({ force: true });
  } catch {
    // A failed host read must not error the refresh: the panel shows its honest
    // unavailable state. The client re-renders in place either way.
  }
  revalidatePath("/dashboard");
}
