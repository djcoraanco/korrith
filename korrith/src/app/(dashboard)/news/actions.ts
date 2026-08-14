"use server";

import { revalidatePath } from "next/cache";

import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { fetchNewsForRegion, isNewsRegion, DEFAULT_REGION } from "@/lib/agents/news";

/*
 * Operator action: refresh the news feed for a region now. Operator-only (owner/admin on the estate
 * console). Honest: when news fetching is not configured it records a skipped run and reports it
 * plainly, never inventing a story. Calls the same fetchNewsForRegion the scheduler uses.
 */
export type RefreshNewsState = { ok: boolean; message: string } | null;

export async function refreshNewsAction(_prev: RefreshNewsState, formData: FormData): Promise<RefreshNewsState> {
  const t = await requireTenant();
  const scope = await getActiveScope(t);
  if (scope.kind !== "estate" || (t.role !== "owner" && t.role !== "admin")) {
    return { ok: false, message: "Only an operator can refresh the news feed." };
  }
  const raw = String(formData.get("region") ?? DEFAULT_REGION);
  const region = isNewsRegion(raw) ? raw : DEFAULT_REGION;
  const res = await fetchNewsForRegion(region);
  revalidatePath("/news");
  // Surface the PRECISE outcome so the operator knows exactly what happened, not a silent empty.
  if (res.status === "skipped") return { ok: false, message: `News fetching is not configured on this deployment (${res.reason}), so nothing was fetched. The feed shows the last captured items.` };
  if (res.status === "stale") return { ok: false, message: `${region}: ${res.reason}. The last captured items are kept and the feed reads stale (provider: ${res.providerId}).` };
  if (res.status === "empty") return { ok: false, message: `${region}: ${res.reason} (provider: ${res.providerId}). Nothing was stored; this is the honest empty state, never a fabricated story.` };
  return { ok: true, message: `${region}: ${res.reason} (provider: ${res.providerId}).` };
}
