import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { recordEvent } from "@/lib/events";
import { domainReadoutFromTls, QR_BOUNDARY, QR_MIGRATION_TARGETS } from "@/lib/crypto-probe";

/*
 * crypto-inventory: a Layer 2 capability that produces a comprehensive cryptographic
 * inventory. It is the Layer 2 DEEPENING of the Layer 1 crypto-probe readout, not a
 * replacement: crypto-probe stays the per-domain outside-in handshake readout, and
 * this consolidates the transport, certificate/key, primitive and quantum-exposure
 * picture into one inventory.
 *
 * Separation of concerns (no duplication):
 *   - crypto-probe owns the per-domain quantum-readiness readout; crypto-inventory
 *     never re-raises it per domain.
 *   - vuln-scan owns CVEs; crypto-inventory never raises a CVE.
 *   - site-posture owns the Layer 1 TLS-protocol/chain grade and cert-watch owns
 *     expiry; crypto-inventory shows the TLS version and expiry in the INVENTORY
 *     (informational) but never raises a transport-grade or expiry FINDING. It raises
 *     only cryptographic-PRIMITIVE posture findings those agents do not own:
 *     undersized key, deprecated signature algorithm, missing/unreadable at-rest
 *     encryption, weak password hashing, and a single consolidated classical
 *     (pre-quantum) exposure finding routed to the de-named PQ partner.
 *
 * Profile parity. Sections 1 (transport), 2 (certificates and keys) and 4 (quantum
 * exposure) are OUTSIDE-IN: they read the same recorded TLS transport data
 * crypto-probe reads, scope-aware, so they run LIVE on current client profiles now,
 * not as roadmap. Section 3 (host-internal primitives: session signing, password
 * hashing, at-rest encryption) is host-internal, so it is read live on the estate
 * (this platform is its own first host) and shows the honest roadmap state for a
 * client until that client's host agent connects, at which point the IDENTICAL path
 * lights section 3 up for that client with no rework. Where a host-internal layer
 * cannot be read it is marked unavailable, never clean.
 */

export const CRYPTO_INVENTORY_AGENT = "crypto-inventory";

// Modern floors used only to FLAG a primitive, never to assert a CVE.
const RSA_MIN_BITS = 2048;
const STRONG_HASHES = /^(bcrypt|argon2|scrypt|pbkdf2)$/;

export type TransportRow = { domain: string; tlsVersion: string; cipher: string; keyExchange: string; quantumExposed: boolean };
export type CertRow = { domain: string; keyAlgorithm: string; signatureAlgorithm: string; issuer: string; expiry: string };
export type PrimitiveRow = { name: string; value: string; state: "read" | "unavailable" };
export type CryptoInventoryFinding = { title: string; severity: Severity; recommendation: string };

export type CryptoInventory = {
  scopeLabel: string;
  status: "live" | "available" | "unavailable";
  // Section 1: transport (outside-in, live both profiles).
  transport: TransportRow[];
  // Section 2: certificates and keys (outside-in, live both profiles).
  certificates: CertRow[];
  // Section 3: host-internal primitives. "read" on a host we are on (the estate),
  // "roadmap" for a client until its host agent connects.
  primitives: { state: "read" | "roadmap"; rows: PrimitiveRow[] };
  // Section 4: quantum exposure (outside-in, live both profiles).
  quantum: { classicalDomains: number; totalDomains: number; exposed: boolean; boundary: string; migrationTargets: typeof QR_MIGRATION_TARGETS };
  findings: CryptoInventoryFinding[];
  assessedDomains: number;
  totalDomains: number;
};

type Json = Record<string, unknown>;
function obj(v: unknown): Json | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : null;
}
function str(v: unknown): string | null {
  return typeof v === "string" && v ? v : null;
}

// Classify a password-hash PREFIX into its algorithm, reading only the scheme marker,
// never the hash material. Pure and exported for the test.
export function hashAlgorithmFromPrefix(prefix: string | null): string {
  if (!prefix) return "unknown";
  if (/^\$2[aby]\$/.test(prefix)) return "bcrypt";
  if (/^\$argon2/.test(prefix)) return "argon2";
  if (/^\$scrypt/.test(prefix) || /^scrypt/.test(prefix)) return "scrypt";
  if (/^\$pbkdf2/i.test(prefix)) return "pbkdf2";
  if (/^\$1\$/.test(prefix)) return "md5-crypt";
  if (/^sha1\$|^\$sha1/i.test(prefix)) return "sha1";
  if (/^md5/i.test(prefix)) return "md5";
  return "unknown";
}

// The host-internal primitives for a target we are ON (the estate is its own first
// host). Reads real signals where they exist and marks the rest unavailable, never
// clean. PII-free: the password hash material is never read, only its scheme marker.
async function estatePrimitives(orgId: string): Promise<PrimitiveRow[]> {
  const rows: PrimitiveRow[] = [];

  // Session/token signing: next-auth JWT sessions, encrypted as a JWE with a
  // symmetric key derived from AUTH_SECRET (AES-GCM). Symmetric, not quantum-exposed.
  // A real, verifiable configuration fact of this platform's auth layer.
  rows.push({ name: "session token signing", value: "next-auth JWT/JWE, symmetric AES-GCM (not quantum-exposed)", state: "read" });

  // Password hashing: read the scheme marker of a real stored hash (never the hash).
  const u = await prisma.user.findFirst({ where: { orgId, passwordHash: { not: null } }, select: { passwordHash: true } });
  if (u?.passwordHash) {
    const algo = hashAlgorithmFromPrefix(u.passwordHash.slice(0, 8));
    rows.push({ name: "password hashing", value: algo, state: "read" });
  } else {
    rows.push({ name: "password hashing", value: "no credential on record to read", state: "unavailable" });
  }

  // At-rest encryption: not readable from the application layer for either the
  // database volume or the off-box backups, so honestly unavailable, never clean.
  rows.push({ name: "database at-rest encryption", value: "not readable from the application layer", state: "unavailable" });
  rows.push({ name: "off-box backup at-rest encryption", value: "not readable from the application layer", state: "unavailable" });

  return rows;
}

// Build the cryptographic inventory for a scope. Sections 1/2/4 are outside-in (the
// scope's own domains, live on both profiles); section 3 is host-internal (estate
// read, client roadmap). Reuses the SAME recorded TLS transport data crypto-probe
// reads, so the two never re-probe or diverge.
export async function cryptoInventoryForScope(orgId: string, scope: ActiveScope): Promise<CryptoInventory> {
  const scopeLabel = scope.kind === "client" ? scope.clientName : "estate portfolio";
  const sites = await prisma.site.findMany({
    where: { orgId, ...(scope.kind === "client" ? { clientId: scope.clientId } : {}) },
    include: { domain: true },
    orderBy: { createdAt: "asc" },
  });
  const seen = new Set<string>();
  const targets: { siteId: string; domain: string }[] = [];
  for (const s of sites) {
    const name = s.domain?.name?.split(":")[0].trim().toLowerCase();
    if (!name || seen.has(name)) continue;
    seen.add(name);
    targets.push({ siteId: s.id, domain: name });
  }

  const latestBySite = new Map<string, unknown>();
  if (targets.length) {
    const events = await prisma.event.findMany({
      where: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: { in: targets.map((t) => t.siteId) } },
      orderBy: { createdAt: "desc" },
      select: { entityId: true, payload: true },
    });
    for (const e of events) if (!latestBySite.has(e.entityId)) latestBySite.set(e.entityId, e.payload);
  }

  const transport: TransportRow[] = [];
  const certificates: CertRow[] = [];
  let classicalDomains = 0;
  let assessed = 0;

  for (const tgt of targets) {
    const tls = obj(obj(latestBySite.get(tgt.siteId))?.tls) ?? null;
    const readout = domainReadoutFromTls(tgt.domain, tls);
    if (readout.status === "no-signal") continue;
    assessed++;
    const cipher = tls ? str(tls.cipher) : null;
    // Transport (section 1): the negotiated version, cipher and key-exchange family.
    transport.push({
      domain: tgt.domain,
      tlsVersion: readout.tlsVersion.value,
      cipher: cipher ?? "not assessed",
      keyExchange: readout.keyExchange.value,
      quantumExposed: true, // any live classical TLS key exchange is pre-quantum
    });
    classicalDomains++;
    // Certificates and keys (section 2): consolidated per certificate.
    const cert = tls ? obj(tls.cert) : null;
    const validTo = cert ? str(cert.validTo) : null;
    const days = cert && typeof cert.daysRemaining === "number" ? cert.daysRemaining : null;
    certificates.push({
      domain: tgt.domain,
      keyAlgorithm: readout.certificate.value,
      signatureAlgorithm: readout.signatureAlgorithm.value,
      issuer: (cert ? str(cert.issuer) : null) ?? "not assessed",
      expiry: validTo ? `${validTo.slice(0, 10)}${days != null ? ` (${days}d)` : ""}` : "not assessed",
    });
  }

  // Section 3: host-internal primitives. Read on the estate (its own first host);
  // roadmap for a client until its host agent connects.
  const primitives: CryptoInventory["primitives"] =
    scope.kind === "estate" ? { state: "read", rows: await estatePrimitives(orgId) } : { state: "roadmap", rows: [] };

  const findings = deriveCryptoFindings(transport, certificates, primitives, { classicalDomains, totalDomains: targets.length });

  // Status: live when there is any outside-in signal or host-internal read; available
  // when nothing is assessable yet. Never "clean" from an unread layer.
  const status: CryptoInventory["status"] = assessed > 0 || primitives.state === "read" ? "live" : "available";

  return {
    scopeLabel,
    status,
    transport,
    certificates,
    primitives,
    quantum: {
      classicalDomains,
      totalDomains: targets.length,
      exposed: classicalDomains > 0,
      boundary: QR_BOUNDARY,
      migrationTargets: QR_MIGRATION_TARGETS,
    },
    findings,
    assessedDomains: assessed,
    totalDomains: targets.length,
  };
}

// Derive the cryptographic-PRIMITIVE posture findings from the inventory. Pure and
// exported so the discipline (no transport-grade/expiry/CVE duplication, honest
// unavailable, de-named PQ routing) is tested directly.
export function deriveCryptoFindings(
  transport: TransportRow[],
  certificates: CertRow[],
  primitives: CryptoInventory["primitives"],
  quantum: { classicalDomains: number; totalDomains: number }
): CryptoInventoryFinding[] {
  const findings: CryptoInventoryFinding[] = [];

  // Undersized keys (RSA below the modern floor). cert-watch/site-posture do not own
  // key SIZE, so this is crypto-inventory's own primitive finding.
  for (const c of certificates) {
    const m = /^RSA\s+(\d+)/i.exec(c.keyAlgorithm);
    if (m && Number(m[1]) < RSA_MIN_BITS) {
      findings.push({
        title: `Undersized RSA key on ${c.domain} (${m[1]}-bit)`,
        severity: "high",
        recommendation: `The certificate public key on ${c.domain} is RSA ${m[1]}-bit, below the modern ${RSA_MIN_BITS}-bit floor. Reissue with a 2048-bit-or-stronger RSA key or an EC key. This is the consolidated cryptographic-primitive view and complements the Layer 1 transport grade (site-posture). Maps to NIST SP 800-57.`,
      });
    }
  }

  // Deprecated signature algorithms (SHA-1 / MD5). Not owned by another agent.
  for (const c of certificates) {
    if (/sha-?1|md5/i.test(c.signatureAlgorithm)) {
      findings.push({
        title: `Deprecated certificate signature algorithm on ${c.domain} (${c.signatureAlgorithm})`,
        severity: "medium",
        recommendation: `The certificate on ${c.domain} is signed with a deprecated algorithm (${c.signatureAlgorithm}). Reissue with a SHA-256-or-stronger signature. Maps to NIST SP 800-57.`,
      });
    }
  }

  // Section 3 (host-internal) primitive findings, only when section 3 was read.
  if (primitives.state === "read") {
    const hashRow = primitives.rows.find((r) => r.name === "password hashing");
    if (hashRow && hashRow.state === "read" && !STRONG_HASHES.test(hashRow.value)) {
      findings.push({
        title: `Weak password hashing algorithm (${hashRow.value})`,
        severity: "high",
        recommendation: `Stored credentials use ${hashRow.value}, which is not a strong adaptive password hash. Migrate to bcrypt, scrypt or argon2. Maps to NIST SP 800-63B, OWASP password storage.`,
      });
    }
    // At-rest encryption that could not be read is an honest assurance gap, never a
    // clean bill and never an assertion that it is missing.
    const atRest = primitives.rows.filter((r) => /at-rest/i.test(r.name) && r.state === "unavailable");
    if (atRest.length) {
      findings.push({
        title: `At-rest encryption status not readable (${atRest.length} layer${atRest.length === 1 ? "" : "s"})`,
        severity: "low",
        recommendation: `At-rest encryption could not be read from the application layer for ${atRest.map((r) => r.name.replace(/ at-rest encryption/i, "")).join(" and ")}, so it is neither asserted present nor clean. Confirm volume and off-box backup encryption at the host and storage layer. Maps to NIST SP 800-53 SC-28.`,
      });
    }
  }

  // A single CONSOLIDATED quantum-exposure finding (not per domain: crypto-probe owns
  // the per-domain readout). Routed to the de-named post-quantum partner.
  if (quantum.classicalDomains > 0) {
    findings.push({
      title: `Classical pre-quantum cryptography in use across ${quantum.classicalDomains} of ${quantum.totalDomains} domain${quantum.totalDomains === 1 ? "" : "s"} (harvest-now-decrypt-later)`,
      severity: "low",
      recommendation: `Every assessed domain negotiates classical (pre-quantum) key establishment (RSA / (EC)DHE) and classical certificate keys, so recorded traffic is exposed to harvest-now-decrypt-later. ${QR_BOUNDARY} Migration targets: ${QR_MIGRATION_TARGETS.keyEstablishment} for key establishment, ${QR_MIGRATION_TARGETS.signatures} for signatures.`,
    });
  }

  return findings;
}

const cleanText = (s: string) => s.replace(/\s*[—–]\s*/g, " - ").replace(/\s{2,}/g, " ").trim();

// The estate run: persists the estate's derived cryptographic-primitive findings as
// estate security findings (entityType "platform"), supersedes the prior set, and
// records a state event. The outside-in inventory is also read on demand per scope by
// the panels and the report (live on both profiles); this run is what feeds the estate
// findings index and approvals.
export async function runCryptoInventory(orgId: string): Promise<CryptoInventory> {
  const inv = await cryptoInventoryForScope(orgId, { kind: "estate" });

  // The event is recorded FIRST so its id is the proof stored on any finding the Layer
  // 2 verification loop resolves this sweep (e.g. an at-rest store now readable).
  const ev = await recordEvent({
    orgId,
    source: CRYPTO_INVENTORY_AGENT,
    type: "crypto-inventory.scanned",
    severity: "info",
    entityType: "platform",
    entityId: orgId,
    payload: {
      status: inv.status,
      transportCount: inv.transport.length,
      certCount: inv.certificates.length,
      classicalDomains: inv.quantum.classicalDomains,
      totalDomains: inv.totalDomains,
      primitives: inv.primitives.rows.map((r) => ({ name: r.name, value: r.value, state: r.state })),
      findingCount: inv.findings.length,
    },
  });

  const inputs: CapabilityFindingInput[] = inv.findings.map((f) => ({
    title: cleanText(f.title).slice(0, 200),
    severity: f.severity,
    recommendation: cleanText(f.recommendation),
  }));

  await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: CRYPTO_INVENTORY_AGENT, entityType: "platform", entityId: orgId },
    { scanRan: inv.status !== "unavailable", findings: inputs, scanEventId: ev.id }
  );

  return inv;
}
