import { Prisma } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import type { DiscoveredCryptoAsset, CbomAssetType } from "@/lib/agents/cbom";

/*
 * Q2 -- CBOM DISCOVERY BEYOND TLS. The market's hard part is discovery: crypto lives in source, dependencies,
 * configs and the cloud, not just in the outside-in TLS handshake. This module COMPOSES the ALREADY-RECORDED
 * findings of producers Korrith already runs -- SAST, SCA/SBOM, secret-scan, cloud-posture (CSPM),
 * config-posture -- and maps the crypto-relevant ones into the SAME CBOM asset shape, each tagged with its
 * `source`. It runs NO new scan and touches no score; it only READS what those producers already recorded.
 *
 * HONEST-UNAVAILABLE BY CONSTRUCTION (load-bearing): the sources Korrith cannot yet read -- host-agent crypto
 * readers (host trust-stores / certificates / host TLS) and cloud KMS (key rotation / algorithm) -- emit
 * EXPLICIT honest-unavailable rows, NEVER a fabricated clean and never a silent omission. A CBOM that cannot
 * see a source says so, so the credibility of the inventory is legible.
 *
 * SECRET-NEVER-READ (load-bearing): a hardcoded-key finding contributes the FACT of key material (masked),
 * never the key itself. secret-scan already masks; this reader carries only that a key exists, with no value.
 *
 * BOUNDARY: scope-aware. The estate reads the operator's OWN platform producers (its own code/config); a
 * client scope reads only that client's own entities, so no operator or cross-client crypto detail crosses.
 */

// The stable producer agent-ids (the `sourceAgent` recorded by each capability: SAST_AGENT, SBOM_AGENT,
// SECRET_SCAN_AGENT, CLOUD_POSTURE_AGENT, CONFIG_POSTURE_AGENT). Read-only reference to already-recorded rows.
const AGENT = { sast: "sast", sca: "sbom", secret: "secret-scan", cloud: "cloud-posture", config: "config-posture" } as const;

export type DiscoveryResult = { assets: DiscoveredCryptoAsset[]; unavailable: { name: string; reason: string }[] };

// The crypto sources Korrith cannot yet read. ALWAYS emitted as explicit honest-unavailable rows (never a
// fabricated clean, never a silent omission), so a CBOM that cannot see a source SAYS SO. Shared with the
// estate roll-up so the fleet view is honest about the same not-read sources.
export const UNWIRED_CRYPTO_SOURCES: { name: string; reason: string }[] = [
  { name: "host trust-stores, certificates and host TLS (host-agent crypto reader)", reason: "no host-agent crypto reader is wired yet; host-level crypto is honest-unavailable, never a fabricated clean" },
  { name: "cloud KMS keys (rotation and algorithm)", reason: "no cloud KMS reader is wired yet; KMS key crypto is honest-unavailable, never a fabricated clean" },
];

type InsightRow = { title: string; recommendation: string | null };

// The scope's insight filter: the estate reads its own platform-level producer findings; a client reads only
// its own sites + client entity (never the operator's platform code, never another client).
async function scopeWhere(orgId: string, scope: ActiveScope): Promise<Prisma.InsightWhereInput> {
  if (scope.kind === "estate") return { orgId, entityType: "platform", entityId: orgId };
  const sites = await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);
  return { orgId, OR: [{ entityType: "site", entityId: { in: siteIds.length ? siteIds : ["__none__"] } }, { entityType: "client", entityId: scope.clientId }] };
}

async function producerInsights(orgId: string, scope: ActiveScope, sourceAgent: string): Promise<InsightRow[]> {
  try {
    const where: Prisma.InsightWhereInput = { ...(await scopeWhere(orgId, scope)), sourceAgent, NOT: { status: "resolved" } };
    return await prisma.insight.findMany({ where, select: { title: true, recommendation: true }, take: 500 });
  } catch {
    return [];
  }
}

// Extract a coarse algorithm token from a crypto-relevant finding's text (for dedup + classification). Never
// the finding's raw excerpt (which could carry a masked secret); only the algorithm family.
const ALGO_RE = /\b(rsa|ecdsa|ecdhe|ecdh|md5|sha-?1|sha-?256|3des|des|rc4|aes|chacha20|dsa|dh|kyber|dilithium|ml-kem|ml-dsa|slh-dsa|ed25519|x25519|p-?256|p-?384|secp256|secp384)\b/i;
const CRYPTO_HINT = /\b(crypto|cipher|tls|ssl|certificate|rejectunauthorized|hardcoded|private key|key material|at[-\s]?rest|encrypt|kms|hash|signing|signature)\b/i;

function algoOf(text: string, fallback: string): { algorithm: string; primitive: string } {
  const m = text.match(ALGO_RE);
  const algo = m ? m[1].toUpperCase() : fallback;
  const primitive = /md5|sha-?1|sha-?256|hash/i.test(algo) ? "hash" : /rsa|dsa|ecdsa|ed25519/i.test(algo) ? "signature" : /ecdh|dh|x25519|kem/i.test(algo) ? "key-agree" : "";
  return { algorithm: algo, primitive };
}

const asset = (name: string, algorithm: string, source: DiscoveredCryptoAsset["source"], assetType: CbomAssetType, primitive: string): DiscoveredCryptoAsset => ({
  name, assetType, primitive, algorithm, domain: null, issuer: null, protocolVersion: null, source,
});

// Read the latest recorded SCA/SBOM event's components and surface the crypto LIBRARIES (openssl, libsodium,
// bcrypt, ...) as crypto assets. Defensive: any payload shape mismatch contributes nothing (never a crash).
const CRYPTO_LIB_RE = /openssl|boringssl|libressl|mbedtls|wolfssl|libsodium|libgcrypt|gnutls|nettle|bcrypt|scrypt|argon2|\bnacl\b|node-forge|jsrsasign|\bjose\b|tweetnacl|\bcrypto-js\b/i;
async function scaCryptoLibraries(orgId: string, scope: ActiveScope): Promise<DiscoveredCryptoAsset[]> {
  if (scope.kind !== "estate") return []; // the SBOM is the operator's own dependency tree (platform/estate)
  try {
    const ev = await prisma.event.findFirst({ where: { orgId, source: AGENT.sca }, orderBy: { createdAt: "desc" }, select: { payload: true } });
    const p = (ev?.payload ?? {}) as Record<string, unknown>;
    const comps = (Array.isArray(p.components) ? p.components : Array.isArray((p.sbom as Record<string, unknown>)?.components) ? (p.sbom as Record<string, unknown>).components : []) as { name?: string; version?: string }[];
    const out: DiscoveredCryptoAsset[] = [];
    for (const c of comps) {
      const nm = String(c?.name ?? "");
      if (!nm || !CRYPTO_LIB_RE.test(nm)) continue;
      const label = c?.version ? `${nm} ${c.version}` : nm;
      out.push(asset(`crypto library ${label}`, label, "sca", "algorithm", ""));
    }
    return out;
  } catch {
    return [];
  }
}

// Compose the already-recorded producer findings for a scope into discovered crypto assets + the honest-
// unavailable rows for the sources that are not yet wired. Read-only; no scan; no score.
export async function discoverCryptoAssets(orgId: string, scope: ActiveScope, _opts: { now?: Date } = {}): Promise<DiscoveryResult> {
  const assets: DiscoveredCryptoAsset[] = [];

  // SAST: weak-crypto call-sites, weak hashes, disabled certificate validation.
  for (const i of await producerInsights(orgId, scope, AGENT.sast)) {
    const text = `${i.title} ${i.recommendation ?? ""}`;
    if (!CRYPTO_HINT.test(text) && !ALGO_RE.test(text)) continue;
    const { algorithm, primitive } = algoOf(text, "weak crypto call-site");
    assets.push(asset(`source crypto: ${i.title}`.slice(0, 200), algorithm, "sast", "algorithm", primitive));
  }
  // secret-scan: hardcoded key material -- the FACT only, masked, never the value.
  for (const i of await producerInsights(orgId, scope, AGENT.secret)) {
    if (!/private key|\bkey\b|credential|token|secret/i.test(i.title)) continue;
    assets.push(asset("key material (masked, secret-never-read)", "key material (masked)", "secret", "algorithm", ""));
  }
  // cloud-posture (CSPM): at-rest encryption config + TLS policy (partial -- what it genuinely exposes today).
  for (const i of await producerInsights(orgId, scope, AGENT.cloud)) {
    const text = `${i.title} ${i.recommendation ?? ""}`;
    if (!/encrypt|at[-\s]?rest|\btls\b|cipher|\bkey\b|\bkms\b/i.test(text)) continue;
    const { algorithm, primitive } = algoOf(text, "cloud at-rest / transport encryption config");
    assets.push(asset(`cloud crypto config: ${i.title}`.slice(0, 200), algorithm, "cloud", "algorithm", primitive));
  }
  // config-posture: TLS ciphers, baked secrets in Dockerfile/compose/k8s (partial).
  for (const i of await producerInsights(orgId, scope, AGENT.config)) {
    const text = `${i.title} ${i.recommendation ?? ""}`;
    if (!/\btls\b|cipher|crypto|encrypt|secret|\bkey\b/i.test(text)) continue;
    const { algorithm, primitive } = algoOf(text, "config crypto setting");
    assets.push(asset(`config crypto: ${i.title}`.slice(0, 200), algorithm, "config", "algorithm", primitive));
  }
  // SCA/SBOM: crypto libraries + versions from the recorded dependency inventory.
  assets.push(...(await scaCryptoLibraries(orgId, scope)));

  // Honest-unavailable, ALWAYS: the sources Korrith cannot yet read. Never a fabricated clean, never silent.
  return { assets, unavailable: [...UNWIRED_CRYPTO_SOURCES] };
}
