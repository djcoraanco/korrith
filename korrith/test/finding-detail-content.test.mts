/*
 * Finding-detail intelligence S1 -- richer classification + per-type content. The high-value finding types
 * (CVE, os-patch, cms, nuclei, exposed-service, impersonation, supply-chain, ransomware) previously ALL
 * collapsed to "other" -> the WHY boilerplate. Each now classifies to its own type with correct, non-generic
 * per-type WHY / methodology / control-mapping. Deterministic templating only (S1); no evidence reading (S2).
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness: `npx tsx test/finding-detail-content.test.mts`.
 */
import { findingType, REMEDIATION, type FindingType } from "@/lib/cyber";
import { WHY, METHODOLOGY, CONTROL_MAP, findingMethodology } from "@/lib/cyber-detail";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const OLD_OTHER_WHY = "This finding affects the security posture of the asset it concerns; review the evidence and remediate.";

// A representative finding {sourceAgent, title} for every type, with the type it MUST classify to.
const CASES: { sourceAgent: string; title: string; expect: FindingType }[] = [
  // ---- newly distinguished (previously "other") ----
  { sourceAgent: "vuln-scan", title: "CVE-2024-1234: lodash@4.17.0 (prototype pollution)", expect: "vuln" },
  { sourceAgent: "os-patch", title: "5 OS packages have available security updates on web-01", expect: "patch" },
  { sourceAgent: "host-agent::os-patch::web-01", title: "3 OS packages have available security updates", expect: "patch" },
  { sourceAgent: "cms-scan", title: "WordPress core outdated on example.com (6.4, 6.6)", expect: "cms" },
  { sourceAgent: "cms-inventory", title: "Contact Form 7 plugin has known vulnerabilities on example.com", expect: "cms" },
  { sourceAgent: "nuclei-scan", title: "example.com passive scan: exposed phpMyAdmin panel", expect: "nuclei" },
  { sourceAgent: "site-posture", title: "example.com exposed services: mysql (:3306), phpMyAdmin (:80)", expect: "exposed" },
  { sourceAgent: "brand-impersonation-scan", title: "Brand impersonation: homoglyph lookalike examp1e.com targeting example.com", expect: "impersonation" },
  { sourceAgent: "supply-chain", title: "example.com loads a known-bad third-party script: evil-cdn.tld", expect: "supplychain" },
  { sourceAgent: "ransomware-posture", title: "Ransomware exfil-path exposure: 3 reachable data stores exposed", expect: "ransomware" },
  // ---- the original 11 must NOT regress ----
  { sourceAgent: "secret-scan", title: "Exposed AWS key in config", expect: "secret" },
  { sourceAgent: "crowdsec", title: "CrowdSec blocked 12 source IPs", expect: "intrusion" },
  { sourceAgent: "backup-verify", title: "Off-box backup is stale", expect: "backup" },
  { sourceAgent: "config-posture", title: "Insecure Dockerfile: runs as root", expect: "config" },
  { sourceAgent: "cloud-posture", title: "Public S3 bucket", expect: "cloud" },
  { sourceAgent: "site-posture", title: "example.com security headers: grade D", expect: "headers" },
  { sourceAgent: "site-posture", title: "example.com weak TLS protocol", expect: "tls" },
  { sourceAgent: "cert-watch", title: "Certificate expires in 5 days", expect: "cert" },
  { sourceAgent: "site-posture", title: "example.com email auth: no DMARC policy", expect: "dmarc" },
  { sourceAgent: "site-posture", title: "example.com DNSSEC not enabled", expect: "dnssec" },
  { sourceAgent: "site-posture", title: "host not linked for example.com", expect: "host" },
  // ---- deliberately KEPT "other" (flagged; not in S1 scope) ----
  { sourceAgent: "sast", title: "SQL injection in query builder", expect: "other" },
  { sourceAgent: "sbom", title: "GPL copyleft dependency", expect: "other" },
  { sourceAgent: "host-malware", title: "ClamAV signature out of date", expect: "other" },
  { sourceAgent: "identity-access", title: "3 privileged accounts without MFA", expect: "other" },
];

const NEW_TYPES: FindingType[] = ["vuln", "patch", "cms", "nuclei", "exposed", "impersonation", "supplychain", "ransomware"];

function main() {
  // ===== 1. CLASSIFICATION -- every finding resolves to its own type (new types NOT "other") =====
  for (const c of CASES) {
    const got = findingType({ sourceAgent: c.sourceAgent, title: c.title });
    assert(got === c.expect, `1: ${c.sourceAgent} "${c.title.slice(0, 40)}..." -> ${got} (expected ${c.expect})`);
  }
  // Explicit bite: each new type must NOT be "other" (the whole point).
  for (const t of NEW_TYPES) {
    const c = CASES.find((x) => x.expect === t)!;
    assert(findingType({ sourceAgent: c.sourceAgent, title: c.title }) !== "other", `1b: a ${t} finding no longer collapses to "other"`);
  }

  // ===== 2. WHY -- every new type has a specific, non-boilerplate explanation =====
  for (const t of NEW_TYPES) {
    assert(WHY[t] !== OLD_OTHER_WHY && WHY[t].length > 80, `2: WHY[${t}] is specific per-type framing, not the "other" boilerplate`);
  }
  assert(WHY.other === OLD_OTHER_WHY, "2b: WHY.other is unchanged (the genuine catch-all still exists for truly-generic findings)");

  // ===== 3. CONTROL_MAP -- every new type has REAL mappings (not the thin 2-entry generic) =====
  const genericOther = JSON.stringify(CONTROL_MAP.other);
  for (const t of NEW_TYPES) {
    assert(CONTROL_MAP[t].length >= 3 && JSON.stringify(CONTROL_MAP[t]) !== genericOther, `3: CONTROL_MAP[${t}] has real, type-specific controls (${CONTROL_MAP[t].length} entries), not the generic 2`);
    assert(CONTROL_MAP[t].every((e) => e.fw.length > 0 && /\d|\./.test(e.ctrl)), `3b: CONTROL_MAP[${t}] entries name a framework and a concrete control id`);
  }

  // ===== 4. METHODOLOGY -- findingMethodology returns the type-specific line (not the source fallback) =====
  for (const t of NEW_TYPES) {
    const c = CASES.find((x) => x.expect === t)!;
    const m = findingMethodology({ sourceAgent: c.sourceAgent, title: c.title }, "example.com");
    assert(m.length > 40 && m === METHODOLOGY[t].replace(/\{host\}/g, "example.com") && !/^Observed during/.test(m), `4: methodology for a ${t} finding is its own type-specific line (not the "Observed during ... scan" fallback)`);
  }

  // ===== 5. HONESTY -- no em/en dash in any new per-type string (project rule) =====
  const strings: string[] = [];
  for (const t of NEW_TYPES) {
    strings.push(WHY[t], METHODOLOGY[t], REMEDIATION[t]);
    for (const e of CONTROL_MAP[t]) strings.push(e.fw, e.ctrl);
  }
  for (const s of strings) assert(!/[—–]/.test(s), `5: no em/en dash in per-type content: ${JSON.stringify(s.slice(0, 48))}`);

  // ===== 6. COMPLETENESS -- the Record<FindingType> maps cover every new key (compile-forced, asserted live) =====
  for (const t of NEW_TYPES) {
    assert(typeof WHY[t] === "string" && typeof METHODOLOGY[t] === "string" && typeof REMEDIATION[t] === "string" && Array.isArray(CONTROL_MAP[t]), `6: all four maps carry an entry for ${t}`);
  }

  console.log(`\nFINDING-DETAIL CONTENT (S1) OK: ${passed} checks passed`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
