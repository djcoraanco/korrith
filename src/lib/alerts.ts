import { Prisma, type Alert, type Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import type { Scope } from "@/lib/report/model";

/*
 * Alerting. After a scheduled sweep, the latest posture snapshot is compared with
 * the previous one for the same scope and real threshold breaches are turned into
 * alerts: a certificate within the expiry threshold, a new high or critical
 * finding since the last sweep, or a posture-score drop beyond the threshold.
 * Every alert is recorded in-app (the Alert log) so it is visible in the product,
 * never only in a webhook. Dispatch goes to the configured channel (a webhook,
 * suited to the n8n in the stack); with no channel configured the alert is still
 * recorded and marked dispatched "none" honestly, and nothing crashes. De-dupe:
 * a condition fires once and stays active until it clears, then it may fire again.
 *
 * Thresholds are read from the environment with sane defaults and never hardcoded
 * secrets. Real data only: an alert fires only on a measured breach.
 */

export type AlertType = "cert_expiry" | "new_finding" | "score_drop";

type Thresholds = { certDays: number; scoreDrop: number };
function thresholds(): Thresholds {
  return {
    certDays: Number(process.env.KORRITH_ALERT_CERT_DAYS) || 14,
    scoreDrop: Number(process.env.KORRITH_ALERT_SCORE_DROP) || 10,
  };
}

type Breach = {
  type: AlertType;
  severity: Severity;
  title: string;
  detail: string;
  dedupeKey: string;
  payload: Record<string, unknown>;
};

// The dispatch channel. Returns the channel(s) the alert was sent through, or
// "none" when nothing is configured. Injectable so the pipeline is testable
// without a live webhook.
export type DispatchFn = (alert: {
  type: AlertType;
  severity: Severity;
  title: string;
  detail: string;
  scope: "estate" | "client";
  clientName: string | null;
  payload: Record<string, unknown>;
}) => Promise<string>;

// Whether an alert delivery channel is configured, read from the environment at
// call time (never hardcoded). True when a delivery webhook is set; otherwise
// alerts are recorded in-app only. The delivery pipe is intentionally unnamed in
// the product: this reports the state of the channel, not the provider behind it.
export function alertDeliveryConfigured(): boolean {
  return Boolean(process.env.KORRITH_ALERT_WEBHOOK || process.env.NOTIFY_WEBHOOK);
}

async function defaultDispatch(a: Parameters<DispatchFn>[0]): Promise<string> {
  const webhook = process.env.KORRITH_ALERT_WEBHOOK || process.env.NOTIFY_WEBHOOK;
  if (!webhook) return "none";
  try {
    const res = await fetch(webhook, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ kind: "alert", ...a }),
      signal: AbortSignal.timeout(4000),
    });
    return res.ok ? "webhook" : "webhook-failed";
  } catch {
    return "webhook-failed";
  }
}

function scopeKey(scope: Scope): string {
  return scope.kind === "client" ? `client:${scope.clientId}` : "estate";
}

// Evaluate the latest snapshot against the previous one for a scope and fire (or
// clear) alerts. Returns the alerts fired this run and how many were cleared.
export async function evaluateScopeAlerts(
  orgId: string,
  scope: Scope,
  opts: { dispatch?: DispatchFn } = {}
): Promise<{ fired: Alert[]; cleared: number }> {
  const dispatch = opts.dispatch ?? defaultDispatch;
  const rows = await prisma.sweepRun.findMany({
    where: scope.kind === "client" ? { orgId, scope: "client", clientId: scope.clientId } : { orgId, scope: "estate" },
    orderBy: { createdAt: "desc" },
    take: 2,
  });
  const latest = rows[0];
  if (!latest) return { fired: [], cleared: 0 };
  const previous = rows[1] ?? null;
  const th = thresholds();
  const key = scopeKey(scope);
  const clientName = scope.kind === "client" ? scope.clientName : null;
  const scopeLabel = scope.kind === "client" ? scope.clientName : "the estate";

  const breaches: Breach[] = [];

  // 1) Certificate within the expiry threshold (real measured days to expiry).
  if (latest.minCertDays != null && latest.minCertDays <= th.certDays) {
    breaches.push({
      type: "cert_expiry",
      severity: latest.minCertDays <= 3 ? "high" : "medium",
      title: `Certificate expiring in ${latest.minCertDays} day${latest.minCertDays === 1 ? "" : "s"} for ${scopeLabel}`,
      detail: `A TLS certificate in scope expires in ${latest.minCertDays} day${latest.minCertDays === 1 ? "" : "s"} (threshold ${th.certDays}). Renew it before it lapses.`,
      dedupeKey: `cert_expiry:${key}`,
      payload: { minCertDays: latest.minCertDays, threshold: th.certDays },
    });
  }

  // 2) A new high or critical finding since the last sweep.
  const latestHigh = latest.sevHigh + latest.sevCritical;
  const prevHigh = previous ? previous.sevHigh + previous.sevCritical : 0;
  if (latestHigh > prevHigh) {
    const added = latestHigh - prevHigh;
    breaches.push({
      type: "new_finding",
      severity: latest.sevCritical > (previous?.sevCritical ?? 0) ? "critical" : "high",
      title: `${added} new high/critical finding${added === 1 ? "" : "s"} for ${scopeLabel}`,
      detail: `The latest sweep raised ${added} new high or critical finding${added === 1 ? "" : "s"} (now ${latestHigh}, was ${prevHigh}). Review the priority queue.`,
      dedupeKey: `new_finding:${key}`,
      payload: { high: latest.sevHigh, critical: latest.sevCritical, previousHigh: prevHigh },
    });
  }

  // 3) A posture-score drop beyond the threshold.
  if (previous?.score != null && latest.score != null && previous.score - latest.score >= th.scoreDrop) {
    const drop = previous.score - latest.score;
    breaches.push({
      type: "score_drop",
      severity: drop >= 25 ? "high" : "medium",
      title: `Posture score dropped ${drop} points for ${scopeLabel}`,
      detail: `The posture score fell from ${previous.score} to ${latest.score} (drop ${drop}, threshold ${th.scoreDrop}). Investigate what regressed.`,
      dedupeKey: `score_drop:${key}`,
      payload: { from: previous.score, to: latest.score, drop, threshold: th.scoreDrop },
    });
  }

  const breachedKeys = new Set(breaches.map((b) => b.dedupeKey));

  // Fire each breach once: skip if an alert with the same dedupeKey is already
  // active (it has not cleared yet).
  const fired: Alert[] = [];
  for (const b of breaches) {
    const active = await prisma.alert.findFirst({ where: { orgId, dedupeKey: b.dedupeKey, status: "active" } });
    if (active) continue;
    const via = await dispatch({ type: b.type, severity: b.severity, title: b.title, detail: b.detail, scope: scope.kind, clientName, payload: b.payload });
    const alert = await prisma.alert.create({
      data: {
        orgId,
        scope: scope.kind,
        clientId: scope.kind === "client" ? scope.clientId : null,
        clientName,
        type: b.type,
        severity: b.severity,
        title: b.title,
        detail: b.detail,
        dedupeKey: b.dedupeKey,
        status: "active",
        dispatchedVia: via,
        payload: b.payload as Prisma.InputJsonValue,
      },
    });
    fired.push(alert);
  }

  // Clear any active alert for this scope whose condition no longer holds, so it
  // can fire again later when the condition recurs.
  const evaluatedKeys = (["cert_expiry", "new_finding", "score_drop"] as const).map((t) => `${t}:${key}`);
  const stale = evaluatedKeys.filter((k) => !breachedKeys.has(k));
  let cleared = 0;
  if (stale.length) {
    const r = await prisma.alert.updateMany({
      where: { orgId, status: "active", dedupeKey: { in: stale } },
      data: { status: "cleared", clearedAt: new Date() },
    });
    cleared = r.count;
  }

  return { fired, cleared };
}

// Recent alerts for a scope, for the in-app alerts log. A client scope sees only
// its own alerts; the estate sees all. Active alerts first, then recently cleared.
export async function recentAlerts(orgId: string, scope: Scope, limit = 8): Promise<Alert[]> {
  return prisma.alert.findMany({
    where: scope.kind === "client" ? { orgId, clientId: scope.clientId } : { orgId },
    orderBy: [{ status: "asc" }, { createdAt: "desc" }],
    take: limit,
  });
}
