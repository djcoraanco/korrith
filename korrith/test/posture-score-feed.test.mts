/*
 * RECONSTRUCTED TEST — Layer-1 posture score-feed + DNS/cert honest reads.
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Unlike the other
 * subsystems, site-posture / cert-watch ARE the legitimate Layer-1 score inputs, so the property
 * here is that they feed the score HONESTLY:
 *   - HONEST SCORE-FEED: only a real A-F graded check contributes to the posture score; a "?" /
 *     "n/a" / absent check is UNAVAILABLE and is EXCLUDED (never scored as a fabricated clean).
 *     With nothing assessed, the score is null (honest), never a fabricated 100.
 *   - DETERMINISTIC GRADE: the score -> letter/band mapping is fixed and explainable (67 -> D,
 *     not C).
 *   - DNS/EMAIL honest reads: SPF/DMARC/MTA-STS/TLS-RPT parse to honest-null/false when absent
 *     (never a fabricated "present").
 *   - CERT honesty: an expiry label and a weak-signature check read the real cert state.
 *
 * PROVENANCE: RECONSTRUCTION from source (posture-score.ts gradedChecksFromPayload/scoreGrade;
 * dns-checks.ts; utils.ts certExpiryLabel; crypto-probe.ts isWeakSignatureAlg), not a restore.
 * Pure -> DB-free, no network. Harness: `npx tsx test/posture-score-feed.test.mts`.
 */
import { gradedChecksFromPayload, computePostureScore, scoreGrade, scoreBand } from "@/lib/posture-score";
import { parseSpf, parseMtaStsTxt, parseTlsRpt } from "@/lib/agents/dns-checks";
import { certExpiryLabel } from "@/lib/utils";
import { isWeakSignatureAlg } from "@/lib/crypto-probe";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

function main() {
  // ===== HONEST SCORE-FEED (unavailable is excluded, never a fabricated clean) =====
  const mixed = { tls: { grade: "A" }, headers: { grade: "B" }, email: { grade: "?" }, dns: { grade: "n/a" }, attack: {} };
  const graded = gradedChecksFromPayload(mixed);
  assert(graded.length === 2 && graded.every((g) => g.key === "tls" || g.key === "headers"), "only the real A-F graded checks feed the score; '?' / 'n/a' / absent are excluded (honest-unavailable, never scored)");
  assert(computePostureScore(graded).score !== null, "a real graded check produces a real posture score");
  const unavailableOnly = gradedChecksFromPayload({ tls: { grade: "?" }, headers: { grade: "n/a" } });
  assert(computePostureScore(unavailableOnly).score === null, "with NOTHING assessed the score is null (honest), never a fabricated clean 100");
  assert(gradedChecksFromPayload(null).length === 0, "a null payload yields no graded checks (honest-empty)");

  // ===== DETERMINISTIC GRADE / BAND =====
  assert(scoreGrade(90) === "A" && scoreGrade(82) === "B" && scoreGrade(67) === "D" && scoreGrade(59) === "F", "scoreGrade is the fixed, explainable scale (67 reads D, not C)");
  assert(scoreBand(82) === "green" && scoreBand(67) === "amber" && scoreBand(40) === "red", "scoreBand is the fixed band mapping");

  // ===== DNS / EMAIL honest reads =====
  const spf = parseSpf(["v=spf1 include:_spf.google.com -all"]);
  assert(spf.present === true && spf.all === "fail", "a real SPF record with -all parses as present, fail-closed");
  const noSpf = parseSpf(["some unrelated txt record"]);
  assert(noSpf.present === false && noSpf.record === null && noSpf.all === null, "no SPF record reads honest-absent (present:false, all:null), never a fabricated policy");
  assert(parseSpf(["v=spf1 ~all"]).all === "softfail", "an SPF ~all parses as softfail (the real qualifier, not upgraded)");
  assert(parseMtaStsTxt(["v=STSv1; id=20260101"]) === true && parseMtaStsTxt([]) === false, "MTA-STS reads present only when a real record exists, else false");
  assert(parseTlsRpt(["v=TLSRPTv1; rua=mailto:rpt@example.com"]) === true && parseTlsRpt([]) === false, "TLS-RPT reads present only when a real record exists, else false");

  // ===== CERT honesty =====
  assert(/cert expires in \d+d/.test(certExpiryLabel(new Date(Date.now() + 30 * 86400000))), "a future cert reads an honest 'expires in Nd' label");
  assert(/cert expired \d+d ago/.test(certExpiryLabel(new Date(Date.now() - 5 * 86400000))), "an expired cert reads 'expired Nd ago' (never silently current)");
  assert(isWeakSignatureAlg("sha1WithRSAEncryption") === true && isWeakSignatureAlg("md5WithRSA") === true, "a SHA-1 / MD5 certificate signature is flagged weak");
  assert(isWeakSignatureAlg("sha256WithRSAEncryption") === false && isWeakSignatureAlg("ecdsa-with-SHA384") === false, "a modern SHA-256 / SHA-384 signature is not flagged weak");

  console.log(`\nPOSTURE SCORE-FEED OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
