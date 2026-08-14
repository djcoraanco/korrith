import { Prisma, type PrismaClient } from "@prisma/client";

import { generateToken } from "@/lib/domain-verify";
import { createInsight } from "@/lib/insights";
import { runVulnScan } from "@/lib/agents/vuln-scan";
import { runSbom } from "@/lib/agents/sbom";
import { runSast } from "@/lib/agents/sast";
import { runConfigPosture } from "@/lib/agents/config-posture";
import { runSecretScan } from "@/lib/agents/secret-scan";
import { runCrowdsec } from "@/lib/agents/crowdsec";
import { runBackupVerify } from "@/lib/agents/backup-verify";

/*
 * Smoke fixtures, committed so they survive a container reset. A fresh DB plus
 * `npm run db:seed` yields a state the smoke gate (test/smoke.mjs) and pptx-parity
 * pass with no manual reconstruction. These are demo fixtures for the seed's
 * fictional .example clients (Northwind, Harbor Dental), never real customer data:
 *   - the demo domains grandfathered to verified, so they are in assessment scope;
 *   - a completed posture scan on northwind.example (real grade shape, a score and
 *     certificate data to render);
 *   - pending-domain sentinels: Northwind's own pending root (the verify-your-
 *     domain banner and domains page) and a cross-client additional-root on Harbor
 *     in the operator approval queue (so a client never sees another's domain);
 *   - sweep-history sentinels: own (Northwind), other (Harbor), estate;
 *   - a real SCA run on the estate's own software, so the vuln-scan card reads its
 *     honest live state (or "unavailable" if no scanner can run, never a fake clean
 *     bill).
 * Idempotent: re-running skips anything already present.
 */

function northwindPosture(): Record<string, unknown> {
  const now = Date.now();
  const day = 86_400_000;
  return {
    ip: "203.0.113.10",
    host: "northwind.example",
    headers: {
      grade: "F",
      score: 0,
      total: 6,
      missing: ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"],
      present: [],
      observed: { server: "nginx" },
    },
    tls: {
      grade: "A",
      protocol: "TLSv1.3",
      authorized: true,
      cert: { issuer: "Let's Encrypt", validFrom: new Date(now - 30 * day).toISOString(), validTo: new Date(now + 60 * day).toISOString(), daysRemaining: 60 },
      // Transport crypto, the same shape a live handshake records: the negotiated
      // cipher and the leaf certificate's public key. These feed the crypto-probe
      // quantum-readiness readout, rendered identically on the QR page, the PDF and
      // the deck. (A real Let's Encrypt leaf on this demo domain is EC P-256.)
      cipher: "TLS_AES_256_GCM_SHA384",
      key: { type: "EC", bits: 256, curve: "P-256" },
    },
    email: {
      tone: "amber",
      grade: "C",
      state: "partial",
      summary: "SPF only, no DMARC",
      evidence: {
        spf: { all: "softfail", record: "v=spf1 include:spf.titan.email ~all", present: true },
        dkim: { found: [], selectorsTried: ["google", "default", "selector1", "selector2"] },
        dmarc: { policy: null, record: null, present: false },
        resolved: true,
      },
    },
    dns: {
      tone: "amber",
      grade: "D",
      state: "weak",
      summary: "No DNSSEC, no CAA",
      evidence: { caa: { present: false, records: [] }, cname: { target: null, service: null, dangling: false }, dnssec: { ad: false, ds: false, signed: false }, resolved: true },
    },
    attack: {
      tone: "green",
      grade: "A",
      state: "clean",
      summary: "http/https only",
      evidence: {
        ports: { checked: true, results: [{ port: 80, risk: "info", status: "open", service: "http" }, { port: 443, risk: "info", status: "open", service: "https" }, { port: 3306, risk: "high", status: "closed", service: "mysql" }] },
        subdomains: { names: [], reason: "crt.sh timeout", source: "crt.sh", checked: false },
      },
    },
  };
}

async function pendingSentinel(prisma: PrismaClient, orgId: string, clientId: string, name: string, kind: "root-self-serve" | "additional-root"): Promise<void> {
  if (await prisma.domain.findUnique({ where: { name }, select: { id: true } })) return;
  const site = await prisma.site.create({ data: { orgId, clientId, name: `${name.replace(/\..*/, "")} sentinel`, url: `https://${name}`, status: "active" } });
  await prisma.domain.create({
    data: {
      orgId,
      siteId: site.id,
      name,
      verificationStatus: "pending",
      verificationToken: generateToken(),
      verificationMethod: null,
      isRoot: true,
      verificationKind: kind,
      rootApproval: kind === "additional-root" ? "pending-approval" : null,
    },
  });
}

async function sweepSentinel(prisma: PrismaClient, orgId: string, scope: "client" | "estate", clientId: string | null, clientName: string | null, dom: string): Promise<void> {
  if (await prisma.sweepRun.findFirst({ where: { orgId, domains: { has: dom } }, select: { id: true } })) return;
  await prisma.sweepRun.create({
    data: { orgId, scope, clientId, clientName, domains: [dom], triggeredByType: "user", triggeredByLabel: "Operator", score: 70, grade: "C", openFindings: 1, sevHigh: 0, minCertDays: 60 },
  });
}

export async function seedSmokeFixtures(prisma: PrismaClient, orgId: string): Promise<void> {
  const nw = await prisma.client.findFirst({ where: { orgId, name: "Northwind" }, select: { id: true } });
  const harbor = await prisma.client.findFirst({ where: { orgId, name: "Harbor Dental" }, select: { id: true } });
  if (!nw || !harbor) return;

  // 1) Grandfather the demo domains to verified (in assessment scope).
  const demoDomains = await prisma.domain.findMany({ where: { orgId, name: { in: ["northwind.example", "app.northwind.example", "harbor-dental.example"] } } });
  for (const d of demoDomains) {
    if (d.verificationStatus !== "verified") {
      await prisma.domain.update({
        where: { id: d.id },
        data: { verificationStatus: "verified", verificationMethod: "grandfathered", verifiedAt: new Date(), verificationEvidence: { method: "grandfathered", note: "seed demo fixture", timestamp: new Date().toISOString() } },
      });
    }
  }

  // 2) A completed posture scan on northwind.example, with the domain's TLS expiry
  //    set to match the scan so the website detail page shows a real days-to-expiry
  //    (a future cert, exercising the certExpiryLabel path, not "just now").
  const nwDomain = demoDomains.find((d) => d.name === "northwind.example");
  if (nwDomain) {
    const certExpiry = new Date(Date.now() + 60 * 86_400_000);
    if (nwDomain.tlsExpiresAt == null) {
      await prisma.domain.update({ where: { id: nwDomain.id }, data: { tlsExpiresAt: certExpiry, lastCheckedAt: new Date() } });
    }
    const existing = await prisma.event.findFirst({ where: { orgId, source: "site-posture", type: "posture.checked", entityId: nwDomain.siteId }, select: { id: true } });
    if (!existing) {
      await prisma.event.create({ data: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: nwDomain.siteId, severity: "info", payload: northwindPosture() as Prisma.InputJsonValue } });
    }
    // Materialise the posture FINDINGS that a live scan of those grades would
    // create, so a fresh seed (where the .example domains cannot be reached over
    // the network) still carries real, deep findings: a headers finding (grade F,
    // all six OWASP headers missing) and an email-auth finding (grade C, SPF only,
    // no DMARC). They are faithful to the seeded posture grades, not fabricated,
    // and give the report its full-depth detail (curated CVSS-style, control map).
    const hasPostureFinding = await prisma.insight.findFirst({ where: { orgId, sourceAgent: "site-posture", entityType: "site", entityId: nwDomain.siteId }, select: { id: true } });
    if (!hasPostureFinding) {
      await createInsight({
        orgId,
        title: "northwind.example security headers: grade F (0 of 6)",
        severity: "medium",
        sourceAgent: "site-posture",
        entityType: "site",
        entityId: nwDomain.siteId,
        recommendation: "Add Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy to northwind.example. These OWASP secure response headers harden the site against common web attacks. Present today: none.",
        actorType: "argus",
      });
      await createInsight({
        orgId,
        title: "northwind.example email auth: grade C (SPF only, no DMARC)",
        severity: "medium",
        sourceAgent: "site-posture",
        entityType: "site",
        entityId: nwDomain.siteId,
        recommendation: "Publish a DMARC record at _dmarc.northwind.example with p=quarantine or p=reject, and add DKIM. SPF is present but DMARC is absent, so mail can be spoofed as this domain.",
        actorType: "argus",
      });
    }
  }

  // 3) Pending-domain sentinels.
  await pendingSentinel(prisma, orgId, nw.id, "verify-sentinel.example", "root-self-serve");
  await pendingSentinel(prisma, orgId, harbor.id, "extra-root-sentinel.example", "additional-root");

  // 4) Sweep-history sentinels.
  await sweepSentinel(prisma, orgId, "client", nw.id, "Northwind", "own-sentinel.example");
  await sweepSentinel(prisma, orgId, "client", harbor.id, "Harbor Dental", "other-sentinel.example");
  await sweepSentinel(prisma, orgId, "estate", null, null, "estate-sentinel.example");

  // 5) A real SCA run on the estate's own software (honest live state).
  await runVulnScan(orgId).catch(() => {});

  // 6) A real secret-scan on the estate's own software (honest live state). In the
  //    sandbox gitleaks is absent, so this records the honest "unavailable" state,
  //    never a fake clean bill; on prod it reads its real found/clean state.
  await runSecretScan(orgId).catch(() => {});

  // 6b) A real SBOM + VEX run on the estate's own software (honest state). In the
  //     sandbox Trivy is absent, so this records the honest "unavailable" state,
  //     never a fabricated inventory; on prod it produces the real CycloneDX
  //     component inventory and the VEX cross-reference against the known CVEs.
  await runSbom(orgId).catch(() => {});

  // 6c) A real SAST run on the estate's own source code (honest state). In the
  //     sandbox Semgrep is absent, so this records the honest "unavailable" state,
  //     never a fake clean bill; on prod it scans the source with the vendored
  //     offline ruleset and records the real found/clean state.
  await runSast(orgId).catch(() => {});

  // 6d) A real CIS config-posture run on the estate's own config (honest state). In
  //     the sandbox Trivy is absent, so this records the honest "unavailable" state,
  //     never a fake clean bill; on prod it runs Trivy misconfiguration and records
  //     the real found/clean state, mapped to CIS Controls.
  await runConfigPosture(orgId).catch(() => {});

  // 7) A real crowdsec read of the estate's own CrowdSec (honest live state). In
  //    the sandbox there is no CrowdSec, so this records the honest "unavailable"
  //    state, never a fabricated threats-blocked count; on prod it reads the real
  //    found/clean state.
  await runCrowdsec(orgId).catch(() => {});

  // 8) A real backup-verify of the estate's off-box DB backup (honest state). In
  //    the sandbox there is no B2, so this records the honest "unavailable" state
  //    (never "verified"); on prod it fetches B2 read-only and restores into a
  //    disposable scratch database, never the prod database.
  await runBackupVerify(orgId).catch(() => {});
}
