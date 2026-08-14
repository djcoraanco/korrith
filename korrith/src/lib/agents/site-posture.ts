import tls from "node:tls";
import dns from "node:dns/promises";
import { Prisma, type Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { recordAudit } from "@/lib/audit";
import { createInsight } from "@/lib/insights";
import { probeEmail, gradeEmail, probeDns, gradeDns } from "@/lib/agents/dns-checks";
import { probeAttackSurface, gradeAttack, grabBanner } from "@/lib/agents/attack-surface";
import { assessExposedPort, type ExposedServiceAssessment } from "@/lib/agents/exposed-service";
import type { ExposedEvidence } from "@/lib/finding-evidence-schema";
import { signatureAlgFromDer } from "@/lib/crypto-probe";
import { setSweepCheck } from "@/lib/agents/sweep-status";
import { isDomainScannable } from "@/lib/domain-verify";
import type { Agent, AgentContext, AgentResult } from "@/lib/agents/types";

/*
 * site-posture: a real website posture agent. For a registered site's domain it
 * makes a live HTTPS request and a live TLS handshake and reports security
 * header coverage and TLS posture (protocol, chain trust, a basic grade). It
 * raises Insights tied to the scanned site, feeding the lifecycle and Argus.
 *
 * It coordinates with cert-watch: cert-watch owns certificate expiry, so this
 * agent does not touch expiry. It only adds header coverage and TLS grade.
 *
 * Real findings only. A site with no domain is skipped. An unreachable target
 * records an honest error event and raises nothing. Nothing is invented.
 */

// The OWASP Secure Headers Project core response headers. Header key -> label.
const HEADER_DEFS: [string, string][] = [
  ["strict-transport-security", "HSTS"],
  ["content-security-policy", "CSP"],
  ["x-frame-options", "X-Frame-Options"],
  ["x-content-type-options", "X-Content-Type-Options"],
  ["referrer-policy", "Referrer-Policy"],
  ["permissions-policy", "Permissions-Policy"],
];

// A letter grade for header coverage against the OWASP set: one grade step per
// missing header from the full set.
function headersGrade(presentCount: number, total: number): string {
  const missing = total - presentCount;
  if (missing <= 0) return "A";
  if (missing === 1) return "B";
  if (missing === 2) return "C";
  if (missing === 3) return "D";
  return "F";
}

type CertInfo = { validFrom: string | null; validTo: string | null; daysRemaining: number | null; issuer: string | null };
// Transport crypto captured from the live handshake, feeding the crypto-probe
// quantum-readiness readout: the negotiated cipher, and the leaf certificate's
// public-key type/size/curve. Null fields read as "not assessed" downstream.
type KeyInfo = { type: string | null; bits: number | null; curve: string | null };
type TlsPosture = {
  protocol: string | null;
  authorized: boolean;
  authError: string | null;
  cert: CertInfo | null;
  cipher: string | null;
  key: KeyInfo | null;
  // The leaf certificate's signature algorithm read from its DER (e.g. SHA256withRSA);
  // null when the OID is not recognized, read downstream as "not assessed" with the reason.
  sigAlg: string | null;
};

// Read the leaf certificate's signature algorithm from the live handshake's X509
// certificate (the same certificate the key/issuer/expiry come from), via its DER bytes.
function readSigAlg(socket: tls.TLSSocket): string | null {
  try {
    const x509 = socket.getPeerX509Certificate();
    return x509 ? signatureAlgFromDer(x509.raw) : null;
  } catch {
    return null;
  }
}

// Pull the leaf certificate's real validity window and issuer from the live
// handshake. cert-watch monitoring now runs inline on every posture scan: expiry,
// days remaining, chain validity and issuer. Null fields only when the handshake
// genuinely returned no certificate.
function readCert(socket: tls.TLSSocket): CertInfo | null {
  const c = socket.getPeerCertificate();
  if (!c || !c.valid_to) return null;
  const validTo = new Date(c.valid_to);
  const validFrom = c.valid_from ? new Date(c.valid_from) : null;
  const issuer = c.issuer && (c.issuer.O || c.issuer.CN) ? String(c.issuer.O || c.issuer.CN) : null;
  return {
    validFrom: validFrom && !Number.isNaN(validFrom.getTime()) ? validFrom.toISOString() : null,
    validTo: Number.isNaN(validTo.getTime()) ? null : validTo.toISOString(),
    daysRemaining: Number.isNaN(validTo.getTime()) ? null : Math.floor((validTo.getTime() - Date.now()) / 86400000),
    issuer,
  };
}

// The leaf certificate's public-key type/size from the live handshake, for the
// quantum-readiness readout: EC reports its curve, RSA its modulus size. Null
// fields stay null (read as "not assessed"), never guessed.
function readKey(socket: tls.TLSSocket): KeyInfo | null {
  const c = socket.getPeerCertificate() as { bits?: number; asn1Curve?: string; nistCurve?: string; modulus?: string } | null;
  if (!c) return null;
  const curve = c.nistCurve || c.asn1Curve || null;
  const bits = typeof c.bits === "number" ? c.bits : null;
  const type = curve ? "EC" : c.modulus || (bits && bits >= 1024) ? "RSA" : null;
  if (!curve && bits == null && !type) return null;
  return { type, bits, curve };
}

// Live TLS handshake to read the negotiated protocol, whether the chain is
// trusted, and the certificate window/issuer. rejectUnauthorized is off so we
// still learn the protocol and read the cert on an untrusted chain; authorized
// captures the real trust result.
function tlsPosture(host: string, timeoutMs = 8000): Promise<TlsPosture | null> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      // SAST suppression (justified, narrow): site-posture must complete the TLS handshake even on an
      // untrusted or expired chain in order to READ the protocol and certificate and report the real
      // trust result (socket.authorized below is the honest trust signal). Assessing sites with invalid
      // certificates is the purpose, so rejectUnauthorized must be off for this outbound assessment
      // connection only. Intentional cert-assessment pattern; the rule still fires on new unjustified uses.
      // nosemgrep: korrith-tls-reject-unauthorized-disabled
      { host, port: 443, servername: host, rejectUnauthorized: false, timeout: timeoutMs },
      () => {
        const protocol = socket.getProtocol();
        const authorized = socket.authorized;
        const authError = socket.authorizationError ? String(socket.authorizationError) : null;
        const cert = readCert(socket);
        const cipherInfo = socket.getCipher();
        const cipher = cipherInfo ? cipherInfo.standardName || cipherInfo.name || null : null;
        const key = readKey(socket);
        // Read the signature algorithm from the SAME leaf certificate (its DER), retained
        // here so crypto-inventory can render it instead of "not assessed". Null when the
        // OID is not recognized; never guessed.
        const sigAlg = readSigAlg(socket);
        socket.end();
        resolve({ protocol, authorized, authError, cert, cipher, key, sigAlg });
      }
    );
    socket.on("timeout", () => {
      socket.destroy();
      resolve(null);
    });
    socket.on("error", () => resolve(null));
  });
}

function tlsGrade(p: TlsPosture | null): string {
  if (!p || !p.protocol) return "F";
  if (!p.authorized) return "F";
  if (p.protocol === "TLSv1.3") return "A";
  if (p.protocol === "TLSv1.2") return "B";
  if (p.protocol === "TLSv1.1" || p.protocol === "TLSv1") return "D";
  return "F";
}

// Avoid duplicate open findings of the same category for a site.
async function hasOpenFinding(orgId: string, siteId: string, marker: string) {
  return prisma.insight.findFirst({
    where: {
      orgId,
      sourceAgent: "site-posture",
      entityType: "site",
      entityId: siteId,
      status: { in: ["open", "acknowledged"] },
      title: { contains: marker },
    },
  });
}

export type PostureResult = AgentResult & { skipped?: boolean; unreachable?: boolean };

// Build the exposed-service finding (ONE insight covering several services). Pure and exported so
// the exact text AND the structured evidence are unit-testable without a live scan (Stage 1-5
// pattern). S4 Stage 6 -- the FACT-RECOVERY payoff: the title/recommendation text is the generic
// one-liner UNCHANGED (byte-for-byte), but the evidence carries the FULL per-service assessment
// (product, version, EOL, CVEs with KEV/EPSS, credential posture) that site-posture computes and
// then discards from the text. Honest-null throughout: product/version null when not determined,
// eol null when not assessed, cves [] when none. Returns null when nothing is exposed.
export function buildExposedServiceInsight(
  host: string,
  exposed: { service: string; port: number; risk: string }[],
  assessed: ExposedServiceAssessment[]
): { title: string; severity: Severity; recommendation: string; evidence: Prisma.InputJsonValue } | null {
  if (exposed.length === 0) return null;
  const services = exposed.map((p) => `${p.service} (:${p.port})`).join(", ");
  const high = exposed.some((p) => p.risk === "high");
  const evidence: ExposedEvidence = {
    type: "exposed",
    services: assessed.map((a) => ({
      service: a.service,
      port: a.port,
      product: a.product,
      version: a.version,
      eol: a.eol.eolDate || a.eol.latestCycle ? { eolDate: a.eol.eolDate, latestCycle: a.eol.latestCycle } : null,
      cves: a.cves.map((c) => ({ id: c.id, severity: c.severity, onKev: c.onKev, epss: c.epss })),
      credentialPosture: a.credentialPosture,
    })),
  };
  return {
    title: `${host} exposed service${exposed.length > 1 ? "s" : ""}: ${services}`,
    severity: high ? "high" : "low",
    recommendation: `Restrict ${high ? "these services to a private network or VPN and never expose database or ftp ports publicly" : "SSH to a bastion or VPN"}, confirm a firewall rule limits access, and re-scan to verify the port is closed. Where a CVE or end-of-life version is flagged, patch or upgrade the service first. CIS Control 4 (secure configuration) and 12 (network infrastructure).`,
    evidence: evidence as unknown as Prisma.InputJsonValue,
  };
}

// Scan one site's domain and raise findings tied to that site.
export async function scanSitePosture(orgId: string, siteId: string): Promise<PostureResult> {
  const site = await prisma.site.findFirst({ where: { id: siteId, orgId }, include: { domain: true } });
  if (!site || !site.domain) {
    // Honest state: no domain means no scan target.
    return { events: 0, insights: 0, summary: "no domain on site", skipped: true };
  }
  // Authorization gate: never scan a domain whose ownership is not verified.
  if (!isDomainScannable(site.domain)) {
    return { events: 0, insights: 0, summary: `${site.domain.name} not verified (${site.domain.verificationStatus}); scan refused`, skipped: true };
  }
  const host = site.domain.name.split(":")[0].trim().toLowerCase();

  // Live header read.
  setSweepCheck("headers", "running");
  let headers: Headers;
  try {
    const res = await fetch(`https://${host}/`, {
      method: "GET",
      redirect: "follow",
      signal: AbortSignal.timeout(8000),
      headers: { "user-agent": "korrith-site-posture/1" },
    });
    headers = res.headers;
  } catch (e) {
    const error = e instanceof Error ? e.message : String(e);
    // The site did not answer over HTTPS: the header read failed and the rest of
    // the scan cannot proceed. Mark them honestly rather than silently.
    setSweepCheck("headers", "failed", "site unreachable");
    for (const k of ["tls", "spf", "dkim", "dmarc", "dnssec", "caa", "cname", "subdomains", "ports"]) setSweepCheck(k, "skipped", "site unreachable");
    await recordEvent({
      orgId,
      source: "site-posture",
      type: "posture.error",
      severity: "low",
      entityType: "site",
      entityId: siteId,
      payload: { host, error: error.slice(0, 200) },
    });
    return { events: 1, insights: 0, summary: `${host} unreachable`, unreachable: true };
  }

  const present: string[] = [];
  const missing: string[] = [];
  for (const [key, label] of HEADER_DEFS) {
    if (headers.get(key)) present.push(label);
    else missing.push(label);
  }
  // The actual response header values observed, so the finding detail can lead
  // with the real headers (the OWASP set with values, plus a few that disclose the
  // stack). Capped per value; never invented.
  const observed: Record<string, string> = {};
  for (const [key] of HEADER_DEFS) {
    const v = headers.get(key);
    if (v) observed[key] = v.slice(0, 200);
  }
  for (const extra of ["server", "x-powered-by", "x-aspnet-version", "via", "set-cookie"]) {
    const v = headers.get(extra);
    if (v) observed[extra] = (extra === "set-cookie" ? "present" : v.slice(0, 200));
  }

  setSweepCheck("headers", "done");
  setSweepCheck("tls", "running");
  const posture = await tlsPosture(host);
  setSweepCheck("tls", posture ? "done" : "failed", posture ? undefined : "tls handshake failed");
  const grade = tlsGrade(posture);
  const hGrade = headersGrade(present.length, HEADER_DEFS.length);

  // Resolve the host's IPv4 so host-linking can tell whether this site is served
  // from our own estate VPS. Best effort; null when DNS does not answer.
  let resolvedIp: string | null = null;
  try {
    const ips = await dns.resolve4(host);
    resolvedIp = ips[0] ?? null;
  } catch {
    resolvedIp = null;
  }

  // External DNS-based checks: email authentication (SPF/DKIM/DMARC) and DNS
  // hygiene (DNSSEC/CAA/dangling CNAME). Each carries its raw evidence and an
  // honest state when a lookup cannot run. Failures never throw the scan.
  setSweepCheck("spf", "running");
  setSweepCheck("dmarc", "running");
  setSweepCheck("dkim", "running");
  const emailEv = await probeEmail(host).catch(() => null);
  if (emailEv && emailEv.resolved) {
    setSweepCheck("spf", "done");
    setSweepCheck("dmarc", "done");
    setSweepCheck("dkim", "done", emailEv.dkim.found.length ? undefined : "selector unknown");
  } else {
    for (const k of ["spf", "dmarc", "dkim"]) setSweepCheck(k, "failed", "domain did not resolve");
  }

  setSweepCheck("dnssec", "running");
  setSweepCheck("caa", "running");
  setSweepCheck("cname", "running");
  const dnsEv = await probeDns(host).catch(() => null);
  if (dnsEv && dnsEv.resolved) {
    setSweepCheck("dnssec", "done");
    setSweepCheck("caa", "done");
    setSweepCheck("cname", "done");
  } else {
    for (const k of ["dnssec", "caa", "cname"]) setSweepCheck(k, "failed", "domain did not resolve");
  }
  const emailGrade = emailEv ? gradeEmail(emailEv) : null;
  const dnsGrade = dnsEv ? gradeDns(dnsEv) : null;

  // Attack surface: passive subdomain discovery plus a light port check. The
  // port check is authorized because `host` is this operator-registered site's
  // own domain (loaded from the DB above); we never scan an arbitrary domain.
  setSweepCheck("subdomains", "running");
  setSweepCheck("ports", "running");
  const attackEv = await probeAttackSurface(host, { allowPortScan: true }).catch(() => null);
  if (attackEv) {
    setSweepCheck("subdomains", attackEv.subdomains.checked ? "done" : "failed", attackEv.subdomains.checked ? attackEv.subdomains.source : (attackEv.subdomains.reason ?? "not reached"));
    setSweepCheck("ports", attackEv.ports.checked ? "done" : "skipped");
  } else {
    setSweepCheck("subdomains", "failed", "not reached");
    setSweepCheck("ports", "skipped");
  }
  const attackGrade = attackEv ? gradeAttack(attackEv) : null;

  // Exposed-service deepening: for each EXPOSED port (ftp/mysql/postgres/ssh), passively
  // read the banner and deepen it into a real assessment (service, version, EOL, known
  // CVEs fed through the same KEV/EPSS prioritization, and the authorization-gated
  // credential posture). Passive only: a banner read, no auth, no payloads. The active
  // weak-credential test stays off (no signed authorization on the asset by default).
  if (attackEv && attackGrade && attackGrade.exposed.length > 0) {
    const assessed = await Promise.all(
      attackGrade.exposed.map(async (p) => {
        const banner = await grabBanner(host, p.port).catch(() => null);
        return assessExposedPort(p.port, p.service, p.risk, banner, { authorizedForCredentialTest: false });
      })
    );
    attackEv.assessed = assessed;
  }

  // Inline cert-watch: persist the real certificate expiry on the domain so the
  // TLS check and the report read live values, and a near-expiry stays honest.
  if (posture?.cert?.validTo) {
    await prisma.domain
      .updateMany({ where: { orgId, siteId, name: host }, data: { tlsExpiresAt: new Date(posture.cert.validTo), lastCheckedAt: new Date() } })
      .catch(() => null);
  }

  // Always record the real posture as an event, even when nothing is wrong. The
  // email/dns blocks include both the grade and the raw evidence for drill-down.
  const postureEvent = await recordEvent({
    orgId,
    source: "site-posture",
    type: "posture.checked",
    severity: "info",
    entityType: "site",
    entityId: siteId,
    payload: {
      host,
      ip: resolvedIp,
      headers: { present, missing, score: present.length, total: HEADER_DEFS.length, grade: hGrade, observed },
      tls: { protocol: posture?.protocol ?? null, authorized: posture?.authorized ?? false, grade, cert: posture?.cert ?? null, cipher: posture?.cipher ?? null, key: posture?.key ?? null, certSigAlg: posture?.sigAlg ?? null },
      email: emailEv ? { grade: emailGrade!.grade, tone: emailGrade!.tone, state: emailGrade!.state, summary: emailGrade!.summary, evidence: emailEv } : { state: "not checked", grade: "?" },
      dns: dnsEv ? { grade: dnsGrade!.grade, tone: dnsGrade!.tone, state: dnsGrade!.state, summary: dnsGrade!.summary, evidence: dnsEv } : { state: "not checked", grade: "?" },
      attack: attackEv ? { grade: attackGrade!.grade, tone: attackGrade!.tone, state: attackGrade!.state, summary: attackGrade!.summary, evidence: attackEv } : { state: "not checked", grade: "?" },
    },
  });
  let events = 1;
  let insights = 0;

  // Header finding: graded against the OWASP set, consolidated, deduped, with
  // severity set by which headers are absent.
  if (missing.length > 0 && !(await hasOpenFinding(orgId, siteId, "security header"))) {
    const critical = missing.includes("HSTS") || missing.includes("CSP");
    const severity: Severity = critical ? "medium" : "low";
    await createInsight({
      orgId,
      title: `${host} security headers: grade ${hGrade} (${present.length} of ${HEADER_DEFS.length})`,
      severity,
      sourceAgent: "site-posture",
      entityType: "site",
      entityId: siteId,
      recommendation: `Add ${missing.join(", ")} to ${host}. These OWASP secure response headers harden the site against common web attacks. Present today: ${present.length ? present.join(", ") : "none"}.`,
      actorType: "argus",
    });
    insights += 1;
  }

  // TLS finding: weak protocol or an untrusted chain. Expiry stays with cert-watch.
  let tlsFinding: { title: string; severity: Severity; rec: string } | null = null;
  if (posture && !posture.authorized) {
    tlsFinding = {
      title: `${host} TLS certificate chain is not trusted`,
      severity: "high",
      rec: `The TLS chain for ${host} did not validate${posture.authError ? ` (${posture.authError})` : ""}. Install the full certificate chain so clients trust the connection.`,
    };
  } else if (grade === "D" || grade === "F") {
    tlsFinding = {
      title: `weak TLS protocol on ${host}`,
      severity: "high",
      rec: `${host} negotiated ${posture?.protocol ?? "an unknown protocol"} (grade ${grade}). Disable legacy TLS and require TLS 1.2 or 1.3.`,
    };
  }
  if (tlsFinding && !(await hasOpenFinding(orgId, siteId, "TLS"))) {
    await createInsight({
      orgId,
      title: tlsFinding.title,
      severity: tlsFinding.severity,
      sourceAgent: "site-posture",
      entityType: "site",
      entityId: siteId,
      recommendation: tlsFinding.rec,
      actorType: "argus",
    });
    insights += 1;
  }

  // Email authentication finding: weak (C or below) or an overly permissive SPF.
  if (emailEv && emailGrade && "CDF".includes(emailGrade.grade) && !(await hasOpenFinding(orgId, siteId, "email auth"))) {
    const gaps: string[] = [];
    if (!emailEv.spf.present) gaps.push("publish an SPF record (v=spf1) ending in -all");
    else if (emailEv.spf.all === "pass") gaps.push("tighten SPF: +all allows anyone to send as this domain");
    if (!emailEv.dmarc.present) gaps.push("publish a DMARC record at _dmarc with p=quarantine or p=reject");
    else if (emailEv.dmarc.policy === "none") gaps.push("move DMARC from p=none to p=quarantine then p=reject");
    if (emailEv.dkim.found.length === 0) gaps.push(`add DKIM (no record at common selectors: ${emailEv.dkim.selectorsTried.join(", ")})`);
    await createInsight({
      orgId,
      title: `${host} email auth: grade ${emailGrade.grade} (${emailGrade.summary})`,
      severity: emailGrade.grade === "F" ? "medium" : "low",
      sourceAgent: "site-posture",
      entityType: "site",
      entityId: siteId,
      recommendation: `Harden email authentication for ${host}: ${gaps.join("; ")}. This prevents spoofing of mail from your domain.`,
      actorType: "argus",
    });
    insights += 1;
  }

  // DNS hygiene finding: a dangling CNAME is the urgent case (takeover risk);
  // otherwise call out missing DNSSEC/CAA when the grade is C or below.
  if (dnsEv && dnsGrade) {
    if (dnsEv.cname.dangling && !(await hasOpenFinding(orgId, siteId, "subdomain takeover"))) {
      await createInsight({
        orgId,
        title: `${host} subdomain takeover risk: dangling CNAME to ${dnsEv.cname.service}`,
        severity: "high",
        sourceAgent: "site-posture",
        entityType: "site",
        entityId: siteId,
        recommendation: `${host} has a CNAME to ${dnsEv.cname.target} (${dnsEv.cname.service}) that does not resolve. Remove the dangling record or reclaim the target before an attacker claims it.`,
        actorType: "argus",
      });
      insights += 1;
    } else if (!dnsEv.cname.dangling && "CD".includes(dnsGrade.grade) && !(await hasOpenFinding(orgId, siteId, "DNS hygiene"))) {
      const gaps: string[] = [];
      if (!dnsEv.dnssec.signed) gaps.push("enable DNSSEC at the registrar and DNS provider");
      if (!dnsEv.caa.present) gaps.push("publish a CAA record to restrict which CAs may issue certificates");
      await createInsight({
        orgId,
        title: `${host} DNS hygiene: grade ${dnsGrade.grade} (${dnsGrade.summary})`,
        severity: "low",
        sourceAgent: "site-posture",
        entityType: "site",
        entityId: siteId,
        recommendation: `Improve DNS hygiene for ${host}: ${gaps.join("; ")}.`,
        actorType: "argus",
      });
      insights += 1;
    }
  }

  // Attack-surface finding: an exposed high-risk service (db/ftp) is urgent; ssh
  // exposed to the internet is a lower-severity note.
  if (attackEv && attackGrade && attackGrade.exposed.length > 0 && !(await hasOpenFinding(orgId, siteId, "exposed service"))) {
    // Text is the generic one-liner UNCHANGED; the discarded per-service assessment is recovered
    // into the structured evidence (S4 Stage 6). What is actually exposed (service, version, EOL,
    // CVEs) lives in that evidence block, so evidence and remediation stay distinct.
    const built = buildExposedServiceInsight(host, attackGrade.exposed, attackEv.assessed ?? []);
    if (built) {
      await createInsight({
        orgId,
        title: built.title,
        severity: built.severity,
        sourceAgent: "site-posture",
        entityType: "site",
        entityId: siteId,
        recommendation: built.recommendation,
        evidence: built.evidence,
        actorType: "argus",
      });
      insights += 1;
    }
  }

  // Subdomain-takeover findings (Part C): a real takeover-risk signal on a DISCOVERED
  // subdomain (a dangling CNAME to an unclaimed service, or an unclaimed-service page),
  // never a healthy CNAME. One finding per at-risk subdomain.
  for (const t of attackEv?.takeovers ?? []) {
    if (await hasOpenFinding(orgId, siteId, `subdomain takeover risk: ${t.name}`)) continue;
    await createInsight({
      orgId,
      title: `${t.name} subdomain takeover risk${t.service ? ` (${t.service})` : ""}`,
      severity: "high",
      sourceAgent: "site-posture",
      entityType: "site",
      entityId: siteId,
      recommendation: `${t.name} shows a takeover signal: ${t.reason}. Remove the dangling DNS record or reclaim the target service before an attacker claims it and serves content from your subdomain. Then re-scan to confirm.`,
      actorType: "argus",
    });
    insights += 1;
  }

  // Re-scan verification (a re-scan, not Layer 3): when this scan shows a Layer 1
  // check now passing, flip its open finding to resolved with the verifying scan
  // as evidence, and mark any approval done. Closes the loop without a human.
  await verifyRescanResolved(orgId, siteId, postureEvent.id, [
    { marker: "security header", passing: missing.length === 0 },
    { marker: "TLS", passing: Boolean(posture?.authorized) && grade !== "D" && grade !== "F" },
    { marker: "email auth", passing: Boolean(emailGrade) && !"CDF".includes(emailGrade?.grade ?? "X") },
    { marker: "subdomain takeover", passing: Boolean(dnsEv) && !dnsEv?.cname.dangling },
    { marker: "DNS hygiene", passing: Boolean(dnsGrade) && !dnsEv?.cname.dangling && !"CD".includes(dnsGrade?.grade ?? "X") },
    { marker: "exposed service", passing: Boolean(attackGrade) && (attackGrade?.exposed.length ?? 0) === 0 },
  ]);

  const eg = emailGrade ? emailGrade.grade : "?";
  const dg = dnsGrade ? dnsGrade.grade : "?";
  const ag = attackGrade ? attackGrade.grade : "?";
  return { events, insights, summary: `${host}: headers ${hGrade} (${present.length}/${HEADER_DEFS.length}), TLS ${grade}, email ${eg}, dns ${dg}, attack ${ag}` };
}

// Verify Layer 1 fixes by re-scan. For each check marked passing, resolve the
// matching open site-posture finding with the verifying scan event as evidence,
// and mark any approval done. Exported so the verification path is testable
// without a live network handshake. Returns how many findings were resolved.
export async function verifyRescanResolved(
  orgId: string,
  siteId: string,
  eventId: string,
  checks: { marker: string; passing: boolean }[]
): Promise<number> {
  let resolved = 0;
  const now = new Date();
  for (const { marker, passing } of checks) {
    if (passing) {
      // A check that now passes resolves its open finding, with the verifying scan
      // stored as the resolution proof (the real scan event and the date), never a
      // bare flag. Any approval raised from it is marked done.
      const open = await prisma.insight.findFirst({
        where: { orgId, sourceAgent: "site-posture", entityType: "site", entityId: siteId, status: { in: ["open", "acknowledged"] }, title: { contains: marker } },
        select: { id: true, title: true },
      });
      if (!open) continue;
      const evidence = {
        resolvedOn: now.toISOString(),
        verifyingScanEventId: eventId,
        check: marker,
        note: `Resolved by a passing re-scan: the ${marker} check graded clean on the sweep recorded as event ${eventId}.`,
      };
      await prisma.insight.update({ where: { id: open.id }, data: { status: "resolved", resolvedAt: now, eventId, resolutionEvidence: evidence } });
      await prisma.initiative.updateMany({ where: { orgId, insightId: open.id, status: { in: ["pending", "approved", "executing"] } }, data: { status: "done", decidedBy: "site-posture-rescan", decidedAt: now } });
      await recordAudit({ orgId, actorType: "argus", action: "insight.verified", entityType: "insight", entityId: open.id, after: { reason: "re-scan shows the check now passes", verifyingEvent: eventId, marker } });
      resolved += 1;
    } else {
      // A check that regressed reopens a previously-resolved finding, honestly,
      // rather than silently leaving it closed. Only when nothing is currently open
      // for that check (the normal finding-raising path already opens a fresh one
      // on a live fail, so this avoids a duplicate): the resolved instance is the
      // one that regressed, so it carries the real history of having been verified
      // and then failing again.
      const openAlready = await prisma.insight.findFirst({
        where: { orgId, sourceAgent: "site-posture", entityType: "site", entityId: siteId, status: { in: ["open", "acknowledged"] }, title: { contains: marker } },
        select: { id: true },
      });
      if (openAlready) continue;
      const closed = await prisma.insight.findFirst({
        where: { orgId, sourceAgent: "site-posture", entityType: "site", entityId: siteId, status: "resolved", title: { contains: marker } },
        orderBy: { resolvedAt: "desc" },
        select: { id: true },
      });
      if (!closed) continue;
      await prisma.insight.update({ where: { id: closed.id }, data: { status: "open", resolvedAt: null, resolutionEvidence: Prisma.DbNull, eventId } });
      await recordAudit({ orgId, actorType: "argus", action: "insight.reopened", entityType: "insight", entityId: closed.id, after: { reason: "the check is failing again on a later sweep", regressedEvent: eventId, marker } });
    }
  }
  return resolved;
}

export const sitePostureAgent: Agent = {
  id: "site-posture",
  label: "site-posture",
  watches: "security headers and TLS posture on every site domain",
  cadenceMinutes: 720,

  async run(ctx: AgentContext): Promise<AgentResult> {
    const domains = await prisma.domain.findMany({
      where: { orgId: ctx.orgId },
      select: { siteId: true },
    });
    let events = 0;
    let insights = 0;
    for (const d of domains) {
      try {
        const r = await scanSitePosture(ctx.orgId, d.siteId);
        events += r.events;
        insights += r.insights;
      } catch {
        // Never let one site break the run.
      }
    }
    return {
      events,
      insights,
      summary: `site-posture scanned ${domains.length} domains, raised ${insights} insights`,
    };
  },
};
