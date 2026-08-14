import type { Severity } from "@prisma/client";

import { severityColor, severityKind, agentLabel } from "@/lib/insights";

/*
 * The Argus dashboard insight STREAM, shared by the estate dashboard and every client dashboard so
 * the two are identical and cannot drift (profile parity). Each listed insight links through to its
 * individual detail using the SAME finding/insight detail route the Cybersecurity page already links
 * to (/cybersecurity/finding/<id>), and keeps its row content (title, source tag, severity, time).
 *
 * Client-boundary safe BY CONSTRUCTION: nothing here is scope-aware. The caller passes already
 * scope-correct insights (the estate passes the org's insights; a client passes only its own, via
 * insightsForClient), so a client row can only ever link to that client's own insight, never the
 * estate's or another client's. The shared detail route then renders that insight for the active
 * profile, exactly as the Cybersecurity page's finding drill-down does.
 */

export type ArgusStreamItem = {
  c: "red" | "amber" | "blue" | "green" | "cyan" | string;
  title: string;
  meta: string;
  kind: string;
  time: string;
  // The scoped detail route for this insight (omitted only for a synthetic row with no insight).
  href?: string;
};

// The individual-detail route for one insight: the SAME route the Cybersecurity page links findings
// to, so a dashboard insight and a cybersecurity finding open the identical drill-down.
export function insightDetailHref(insightId: string): string {
  return `/cybersecurity/finding/${insightId}`;
}

const hhmm = (d: Date) => new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" }).format(d);

type StreamInsight = { id: string; severity: Severity; title: string; status: string; sourceAgent: string; createdAt: Date };

// Build the Argus stream rows from scope-correct insights. Each row links to its scoped detail.
export function buildArgusInsightStream(insights: StreamInsight[]): ArgusStreamItem[] {
  return insights.map((i) => ({
    c: severityColor(i.severity),
    kind: severityKind(i.severity),
    title: i.title,
    meta: `${agentLabel(i.sourceAgent)} · ${i.status}`,
    time: hhmm(i.createdAt),
    href: insightDetailHref(i.id),
  }));
}
