import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";

/*
 * crypto-probe: a Layer 1 outside-in Quantum Readiness readout. It does NOT run a
 * separate scan; it reads the transport (TLS) data the site-posture check already
 * records per domain and derives a deterministic, transparent quantum-readiness
 * status. It is LIVE for every assessed domain in BOTH the estate and client
 * profiles (unlike the estate-only vuln-scan / secret-scan), scoped to the caller's
 * domains.
 *
 * Honesty (verbatim intent): Korrith ASSESSES quantum readiness and DOCUMENTS
 * exposure (harvest-now-decrypt-later framing). It does not deploy post-quantum
 * cryptography and never asserts cryptographic resistance. Remediation routes to a
 * specialized post-quantum remediation partner under SOW and E&O terms, never a
 * warranty. Quantum readiness is a separate
 * readiness dimension and does NOT move the security posture score.
 *
 * Every value is derived ONLY from real transport fields the TLS check records
 * (negotiated protocol, the negotiated cipher's key exchange, and the leaf
 * certificate's public-key type/size). A sub-signal that was not actually captured
 * reads an honest "not assessed", never a guess. The classical nature of the key
 * exchange is deterministic: all current public TLS (1.2/1.3) uses pre-quantum key
 * establishment (RSA / (EC)DHE), so the documented exposure holds wherever there
 * is any transport signal.
 */

export const QR_BOUNDARY =
  "Korrith assesses quantum readiness and documents harvest-now-decrypt-later exposure; it does not deploy post-quantum cryptography and makes no claim of quantum resistance. Remediation routes to a specialized post-quantum remediation partner under SOW and E&O terms, not a warranty.";

export const QR_MIGRATION_TARGETS = {
  keyEstablishment: "ML-KEM (FIPS 203)",
  signatures: "ML-DSA (FIPS 204) / SLH-DSA (FIPS 205)",
};

// The deterministic per-domain status: any live classical TLS is pre-quantum.
export const QR_STATUS_LINE =
  "classical key exchange, not quantum-resistant; harvest-now-decrypt-later exposure documented";

export type QrField = { value: string; assessed: boolean };

export type DomainQuantumReadout = {
  domain: string;
  tlsVersion: QrField;
  keyExchange: QrField;
  certificate: QrField;
  signatureAlgorithm: QrField;
  // "exposed" once there is any transport signal (classical TLS, documented
  // exposure); "no-signal" when the domain has no TLS reading yet.
  status: "exposed" | "no-signal";
  statusLine: string;
};

export type QuantumReadiness = {
  scopeLabel: string;
  totalDomains: number;
  assessedDomains: number;
  readouts: DomainQuantumReadout[];
  // The portfolio status: "exposed" when at least one domain has transport signal
  // (documented classical exposure), "insufficient" when none do yet.
  status: "exposed" | "insufficient";
  headline: string;
  migrationTargets: typeof QR_MIGRATION_TARGETS;
  boundary: string;
  // Whether there is enough transport signal to render the readout.
  enough: boolean;
};

type Json = Record<string, unknown>;
function obj(v: unknown): Json | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : null;
}
function str(v: unknown): string | null {
  return typeof v === "string" && v ? v : null;
}

const NOT_ASSESSED = "not assessed";

// Map a negotiated cipher name to its key-exchange family. TLS 1.3 suites
// (TLS_AES_*, TLS_CHACHA20_*) always use ephemeral (EC)DHE; TLS 1.2 suite names
// carry the KX prefix (ECDHE / DHE / RSA). All are classical (pre-quantum).
function keyExchangeFromCipher(cipher: string | null): string | null {
  if (!cipher) return null;
  const c = cipher.toUpperCase();
  if (/^TLS_(AES|CHACHA20)/.test(c)) return "ECDHE (TLS 1.3 ephemeral)";
  if (c.startsWith("ECDHE")) return "ECDHE";
  if (c.startsWith("DHE")) return "DHE";
  if (c.startsWith("RSA")) return "RSA (no forward secrecy)";
  return null;
}

// Derive one domain's quantum-readiness readout from its TLS posture block. Pure
// and exported so the derivation is tested against representative transport data.
// Known certificate signature-algorithm OIDs, encoded as the DER bytes (OID tag 0x06, the
// length, then the OID body) so they are matched PRECISELY in a certificate's DER. The
// real OID is read from the certificate, never guessed; an unrecognized OID returns null
// (the caller reads an honest "not assessed" with the reason).
const SIG_ALG_OIDS: { name: string; bytes: number[] }[] = [
  // RSA: 1.2.840.113549.1.1.X
  { name: "MD5withRSA", bytes: [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04] },
  { name: "SHA1withRSA", bytes: [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05] },
  { name: "RSASSA-PSS", bytes: [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a] },
  { name: "SHA256withRSA", bytes: [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b] },
  { name: "SHA384withRSA", bytes: [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c] },
  { name: "SHA512withRSA", bytes: [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d] },
  // ECDSA: 1.2.840.10045.4.3.X
  { name: "SHA1withECDSA", bytes: [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01] },
  { name: "SHA224withECDSA", bytes: [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x01] },
  { name: "SHA256withECDSA", bytes: [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02] },
  { name: "SHA384withECDSA", bytes: [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03] },
  { name: "SHA512withECDSA", bytes: [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04] },
  // EdDSA: 1.3.101.112 / 1.3.101.113
  { name: "Ed25519", bytes: [0x06, 0x03, 0x2b, 0x65, 0x70] },
  { name: "Ed448", bytes: [0x06, 0x03, 0x2b, 0x65, 0x71] },
];

// Read the certificate's signature algorithm from its DER bytes (the same certificate the
// key, issuer and expiry come from). Returns the friendly name (e.g. SHA256withRSA) or null
// when the OID is not recognized. Pure and exported for testing; never guesses.
export function signatureAlgFromDer(der: Uint8Array | null | undefined): string | null {
  if (!der || der.length === 0) return null;
  const buf = Buffer.from(der);
  for (const { name, bytes } of SIG_ALG_OIDS) {
    if (buf.indexOf(Buffer.from(bytes)) !== -1) return name;
  }
  return null;
}

// A certificate signature is weak when it uses a deprecated hash (SHA-1 or MD5).
export function isWeakSignatureAlg(sigAlg: string): boolean {
  return /sha-?1\b|sha1with|md5/i.test(sigAlg);
}

export function domainReadoutFromTls(domain: string, tls: unknown): DomainQuantumReadout {
  const t = obj(tls);
  const protocol = t ? str(t.protocol) : null;
  const cipher = t ? str(t.cipher) : null;
  const key = t ? obj(t.key) : null;
  const certSigAlg = t ? str(t.certSigAlg) : null;

  // No transport signal at all: an honest no-signal readout, every field unassessed.
  if (!protocol) {
    return {
      domain,
      tlsVersion: { value: NOT_ASSESSED, assessed: false },
      keyExchange: { value: NOT_ASSESSED, assessed: false },
      certificate: { value: NOT_ASSESSED, assessed: false },
      signatureAlgorithm: { value: NOT_ASSESSED, assessed: false },
      status: "no-signal",
      statusLine: "no transport signal yet; quantum readiness not assessed",
    };
  }

  // Key exchange: the specific captured cipher's KX when present; otherwise the
  // deterministic classical class (any live TLS key exchange is pre-quantum). This
  // is a known property, not a guess, so it is marked assessed.
  const kexFromCipher = keyExchangeFromCipher(cipher);
  const keyExchange: QrField = kexFromCipher
    ? { value: `${kexFromCipher}, classical (pre-quantum)`, assessed: true }
    : { value: "classical TLS key exchange (pre-quantum)", assessed: true };

  // Certificate public key from real fields: EC curve, or RSA modulus size.
  let certificate: QrField = { value: NOT_ASSESSED, assessed: false };
  if (key) {
    const curve = str(key.curve);
    const bits = typeof key.bits === "number" ? key.bits : null;
    const type = str(key.type);
    if (curve) certificate = { value: `EC ${curve}`, assessed: true };
    else if (type === "RSA" && bits) certificate = { value: `RSA ${bits}`, assessed: true };
    else if (type) certificate = { value: bits ? `${type} ${bits}` : type, assessed: true };
  }

  return {
    domain,
    tlsVersion: { value: protocol, assessed: true },
    keyExchange,
    certificate,
    // The signature algorithm read from the captured certificate. When it was not
    // captured/parseable, keep an honest "not assessed" WITH the reason, never a guess.
    signatureAlgorithm: certSigAlg ? { value: certSigAlg, assessed: true } : { value: `${NOT_ASSESSED} (not exposed by the handshake capture)`, assessed: false },
    status: "exposed",
    statusLine: QR_STATUS_LINE,
  };
}

// The quantum-readiness readout for a scope: the estate's whole portfolio, or one
// client's domains. Reads each in-scope domain's latest TLS posture and derives a
// per-domain readout plus an aggregate. Client scope sees ONLY that client's
// domains; the estate sees all. Degrades to an honest "not enough transport signal
// yet" when no domain has a TLS reading.
export async function quantumReadinessForScope(orgId: string, scope: ActiveScope): Promise<QuantumReadiness> {
  const scopeLabel = scope.kind === "client" ? scope.clientName : "estate portfolio";
  const sites = await prisma.site.findMany({
    where: { orgId, ...(scope.kind === "client" ? { clientId: scope.clientId } : {}) },
    include: { domain: true },
    orderBy: { createdAt: "asc" },
  });
  // One readout per unique domain (a site without a domain is not a transport target).
  const seen = new Set<string>();
  const targets: { siteId: string; domain: string }[] = [];
  for (const s of sites) {
    const name = s.domain?.name?.split(":")[0].trim().toLowerCase();
    if (!name || seen.has(name)) continue;
    seen.add(name);
    targets.push({ siteId: s.id, domain: name });
  }

  // One batched query for the latest posture event per target site (no N+1, so the
  // dashboard, agents page and report stay fast even on a large estate). Events come
  // back newest-first; the first seen per site is its latest.
  const latestBySite = new Map<string, unknown>();
  if (targets.length) {
    const events = await prisma.event.findMany({
      where: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: { in: targets.map((t) => t.siteId) } },
      orderBy: { createdAt: "desc" },
      select: { entityId: true, payload: true },
    });
    for (const e of events) if (!latestBySite.has(e.entityId)) latestBySite.set(e.entityId, e.payload);
  }
  const readouts: DomainQuantumReadout[] = targets.map((tgt) => {
    const tls = obj(latestBySite.get(tgt.siteId))?.tls ?? null;
    return domainReadoutFromTls(tgt.domain, tls);
  });

  const assessed = readouts.filter((r) => r.status === "exposed");
  const enough = assessed.length > 0;
  const headline = enough
    ? `${assessed.length} of ${readouts.length} domain${readouts.length === 1 ? "" : "s"} assessed: classical TLS in use, quantum-exposed (harvest-now-decrypt-later)`
    : "not enough transport signal yet";

  return {
    scopeLabel,
    totalDomains: readouts.length,
    assessedDomains: assessed.length,
    readouts,
    status: enough ? "exposed" : "insufficient",
    headline,
    migrationTargets: QR_MIGRATION_TARGETS,
    boundary: QR_BOUNDARY,
    enough,
  };
}
