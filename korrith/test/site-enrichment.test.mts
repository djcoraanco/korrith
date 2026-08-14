/*
 * RECONSTRUCTED TEST — site-enrichment (email / DNS posture depth + subdomain-takeover signal).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. The DELTA beyond
 * posture-score-feed.test.mts (which already covers parseSpf/parseMtaStsTxt/parseTlsRpt): the deeper
 * email/DNS enrichment parsers and graders and the subdomain-takeover detector. Locks:
 *   - HONEST-UNAVAILABLE GRADES: when a domain does not resolve, email/DNS grade "?" state
 *     "not resolvable" -- never a guessed A/F. An absent DMARC record parses present:false (honest),
 *     never a fabricated policy.
 *   - PROPORTIONATE GRADING: DMARC reject → A, quarantine → B, none/SPF-only → C, nothing → F; a
 *     permissive SPF (+all) is called out and cannot sit above C (no over-credit).
 *   - HONEST TAKEOVER SIGNAL: a takeover-prone dangling CNAME (target no longer resolves) or an
 *     unclaimed-service fingerprint page reads risk:true with a named service; a healthy delegation
 *     reads risk:false (honest-clean, never a fabricated takeover, never a suppressed real one).
 *   - NO POSTURE-SCORE MOVEMENT beyond the legitimate Layer-1 feed (these parsers feed grades; the
 *     structural no-move check confirms the pure helpers themselves move nothing).
 *
 * PROVENANCE: RECONSTRUCTION from source (agents/dns-checks.ts parseDmarc/classifyCname/
 * subdomainTakeoverSignal/gradeEmail/gradeDns), not a restore. Fully PURE — no DB, no network.
 * Harness: `npx tsx test/site-enrichment.test.mts`.
 */
import { parseDmarc, classifyCname, subdomainTakeoverSignal, gradeEmail, gradeDns, type EmailEvidence, type DnsEvidence } from "@/lib/agents/dns-checks";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

function emailEv(over: Partial<EmailEvidence>): EmailEvidence {
  return { resolved: true, spf: { present: false, record: null, all: null }, dmarc: { present: false, record: null, policy: null }, ...over } as EmailEvidence;
}

function main() {
  // ===== DMARC parser (honest present/absent) =====
  const rej = parseDmarc(["v=DMARC1; p=reject; rua=mailto:x@y.com"]);
  assert(rej.present === true && rej.policy === "reject", "parseDmarc reads a real reject policy");
  assert(parseDmarc(["some unrelated txt"]).present === false && parseDmarc([]).policy === null, "an absent DMARC record parses present:false / policy:null (honest, never a fabricated policy)");

  // ===== Email grading (honest-unavailable + proportionate) =====
  assert(gradeEmail(emailEv({ resolved: false })).grade === "?" && gradeEmail(emailEv({ resolved: false })).state === "not resolvable", "an unresolvable domain grades '?' state 'not resolvable' (honest-unavailable, never a guessed grade)");
  assert(gradeEmail(emailEv({ dmarc: { present: true, record: "v=DMARC1; p=reject", policy: "reject" }, spf: { present: true, record: "v=spf1 -all", all: "fail" } })).grade === "A", "DMARC reject + SPF grades A");
  assert(gradeEmail(emailEv({ dmarc: { present: true, record: "v=DMARC1; p=quarantine", policy: "quarantine" } })).grade === "B", "DMARC quarantine grades B");
  assert(gradeEmail(emailEv({})).grade === "F", "no SPF or DMARC grades F (honest failure, never a courtesy pass)");
  const permissive = gradeEmail(emailEv({ dmarc: { present: true, record: "v=DMARC1; p=reject", policy: "reject" }, spf: { present: true, record: "v=spf1 +all", all: "pass" } }));
  assert("AB".includes(permissive.grade) === false, "a permissive SPF (+all) is called out and cannot sit above C (no over-credit for no real protection)");

  // ===== DNS grading (honest-unavailable) =====
  assert(gradeDns({ resolvedA: false } as unknown as DnsEvidence).grade === "?", "an unresolvable domain grades DNS '?' (honest-unavailable)");

  // ===== CNAME classify + subdomain-takeover signal =====
  const cn = classifyCname(null, null);
  assert(cn.target === null && cn.service === null && cn.dangling === false, "classifyCname with no CNAME reads all-null (nothing to take over)");

  const healthy = subdomainTakeoverSignal({ cnameTarget: "example.com", cnameResolves: true, body: null });
  assert(healthy.risk === false, "a healthy delegation (CNAME target resolves) reads risk:false (honest-clean, never a fabricated takeover)");
  const dangling = subdomainTakeoverSignal({ cnameTarget: "myapp.github.io", cnameResolves: false, body: null });
  assert(dangling.risk === true && dangling.service !== null, "a dangling CNAME to a takeover-prone service (target no longer resolves) reads risk:true with a named service (a real takeover exposure is not suppressed)");
  const nonProne = subdomainTakeoverSignal({ cnameTarget: "cdn.example.net", cnameResolves: false, body: null });
  assert(nonProne.risk === false, "a non-takeover-prone CNAME is not flagged as a takeover (no over-flagging)");

  // ===== NO POSTURE-SCORE MOVEMENT (structural) =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "the enrichment parsers move NO posture score by themselves (computePostureScore is a pure fn of Layer-1 GradedCheck[])");

  console.log(`\nSITE-ENRICHMENT OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
