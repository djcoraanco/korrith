import tls from "node:tls";
import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { createInsight } from "@/lib/insights";
import { createInitiative } from "@/lib/initiatives";
import { rankFinding } from "@/lib/argus-reasoning";
import type { Agent, AgentContext, AgentResult } from "@/lib/agents/types";

/*
 * cert-watch: the first capability agent. For each site domain it performs a TLS
 * check, computes the days to certificate expiry, emits an event every run, and
 * when the certificate is close to expiry raises an insight whose severity
 * scales with the days remaining, carrying a drafted recommendation. Argus
 * reasoning ranks the finding into the stream.
 */

const RED_DAYS = 7; // under this many days is critical
const AMBER_DAYS = 21; // under this many days is a watch

type CertResult = { validTo: Date };

// Read the leaf certificate's notAfter from a live TLS handshake. The domain
// name may carry an explicit port (host:port); otherwise 443 is used. We do not
// validate the chain here, we only need the certificate dates.
function tlsCheck(name: string, timeoutMs = 6000): Promise<CertResult> {
  const [host, portStr] = name.trim().split(":");
  const port = portStr ? Number(portStr) : 443;
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      // SAST suppression (justified, narrow): cert-watch reads the leaf certificate's expiry from a live
      // handshake, including on sites whose chain is already untrusted or expired (the very condition it
      // exists to warn about), so rejectUnauthorized must be off for this outbound assessment connection
      // only. Intentional cert-assessment pattern, not a real vulnerability; the rule still fires on new
      // unjustified occurrences elsewhere.
      // nosemgrep: korrith-tls-reject-unauthorized-disabled
      { host, port, servername: host, rejectUnauthorized: false, timeout: timeoutMs },
      () => {
        const cert = socket.getPeerCertificate();
        socket.end();
        if (!cert || !cert.valid_to) {
          reject(new Error("no certificate"));
          return;
        }
        const validTo = new Date(cert.valid_to);
        if (Number.isNaN(validTo.getTime())) {
          reject(new Error("invalid certificate date"));
          return;
        }
        resolve({ validTo });
      }
    );
    socket.on("timeout", () => {
      socket.destroy();
      reject(new Error("tls timeout"));
    });
    socket.on("error", (e) => reject(e));
  });
}

function daysBetween(from: Date, to: Date) {
  return Math.floor((to.getTime() - from.getTime()) / 86400000);
}

export const certWatchAgent: Agent = {
  id: "cert-watch",
  label: "cert-watch",
  watches: "TLS certificates on every site domain",
  cadenceMinutes: 1440,

  async run(ctx: AgentContext): Promise<AgentResult> {
    const domains = await prisma.domain.findMany({
      where: { orgId: ctx.orgId },
      include: { site: true },
    });

    let events = 0;
    let insights = 0;

    for (const domain of domains) {
      const site = domain.site;
      try {
        const { validTo } = await tlsCheck(domain.name);
        const days = daysBetween(new Date(), validTo);

        await prisma.domain.update({
          where: { id: domain.id },
          data: { tlsExpiresAt: validTo, lastCheckedAt: new Date() },
        });

        const evSeverity: Severity = days < RED_DAYS ? "critical" : days < AMBER_DAYS ? "medium" : "info";
        const event = await recordEvent({
          orgId: ctx.orgId,
          source: "cert-watch",
          type: "tls.checked",
          severity: evSeverity,
          entityType: "site",
          entityId: site.id,
          payload: { host: domain.name, daysToExpiry: days, validTo: validTo.toISOString() },
        });
        events++;

        if (days < AMBER_DAYS) {
          // Avoid duplicate open findings for the same site.
          const existing = await prisma.insight.findFirst({
            where: {
              orgId: ctx.orgId,
              sourceAgent: "cert-watch",
              entityType: "site",
              entityId: site.id,
              status: { in: ["open", "acknowledged"] },
            },
          });
          if (!existing) {
            const fallbackSeverity: Severity = days < RED_DAYS ? "critical" : "medium";
            const fallbackRec =
              days < 0
                ? `The certificate for ${domain.name} has expired. Replace it immediately.`
                : `The certificate for ${domain.name} expires in ${days} days. Renew or replace it before it lapses.`;

            // Argus reasoning ranks the finding and drafts the recommendation.
            const ranked = await rankFinding({
              cacheKey: `cert:${site.id}:${days}`,
              entityLabel: `${site.name} (${domain.name})`,
              finding: `TLS certificate expires in ${days} days`,
              recentEvents: [
                { type: "tls.checked", severity: evSeverity, payload: { daysToExpiry: days }, createdAt: new Date() },
              ],
              fallback: { severity: fallbackSeverity, recommendation: fallbackRec },
            });

            const insight = await createInsight({
              orgId: ctx.orgId,
              title: `TLS certificate for ${domain.name} expires in ${days} days`,
              severity: ranked.severity,
              sourceAgent: "cert-watch",
              entityType: "site",
              entityId: site.id,
              recommendation: ranked.recommendation,
              eventId: event.id,
              actorType: "argus",
            });
            insights++;

            // Argus proposes the fix; a human approves it in the approvals inbox.
            await createInitiative({
              orgId: ctx.orgId,
              title: `Renew TLS certificate for ${domain.name}`,
              proposedAction: ranked.recommendation,
              rationale: `The certificate for ${domain.name} expires in ${days} days. Renewing now avoids an outage and a trust warning.`,
              severity: ranked.severity,
              sourceAgent: "cert-watch",
              insightId: insight.id,
              playbookRef: "renew-certificate",
              actorType: "argus",
            });
          }
        }
      } catch (e) {
        const message = e instanceof Error ? e.message : String(e);
        await recordEvent({
          orgId: ctx.orgId,
          source: "cert-watch",
          type: "tls.error",
          severity: "low",
          entityType: "site",
          entityId: site.id,
          payload: { host: domain.name, error: message.slice(0, 200) },
        });
        events++;
      }
    }

    return {
      events,
      insights,
      summary: `cert-watch checked ${domains.length} domains, emitted ${events} events, raised ${insights} insights`,
    };
  },
};
