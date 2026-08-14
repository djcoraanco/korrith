"use server";

import { revalidatePath } from "next/cache";

import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { fetchKevCatalog } from "@/lib/agents/kev";

/*
 * Operator action: refresh the CISA KEV (Known Exploited Vulnerabilities) catalog now. Operator-only
 * (owner/admin on the estate console). Honest: it calls the same fetchKevCatalog the scheduler uses,
 * which keeps the last-good catalog on a fetch failure and records a KevFetchRun every run. The message
 * surfaces the precise outcome, never a fabricated success.
 */
export type RefreshKevState = { ok: boolean; message: string } | null;

export async function refreshKevAction(_prev: RefreshKevState): Promise<RefreshKevState> {
  const t = await requireTenant();
  const scope = await getActiveScope(t);
  if (scope.kind !== "estate" || (t.role !== "owner" && t.role !== "admin")) {
    return { ok: false, message: "Only an operator can refresh the KEV catalog." };
  }
  const res = await fetchKevCatalog();
  revalidatePath("/automation");
  if (res.status === "stale") return { ok: false, message: `${res.reason}. The last-good catalog (${res.total} entries) is kept and the status reads stale.` };
  if (res.status === "empty") return { ok: false, message: `${res.reason}. Nothing was stored; this is the honest empty state, never a fabricated catalog.` };
  return { ok: true, message: `${res.reason}.` };
}
