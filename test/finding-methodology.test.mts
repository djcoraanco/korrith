/*
 * Finding methodology test (runs under tsx; pure, no DB, no network).
 *
 * The methodology line on a finding detail must reflect the finding's REAL source
 * engine, never a hardcoded "site-posture scan" default. The bug: findings routed to
 * the generic "other" finding type (SAST and vuln-scan) rendered
 * "Observed during the site-posture scan". This asserts each source maps to its real
 * engine, a non-site-posture finding never renders "site-posture", and the sources
 * that already set their own correct methodology (backup-verify, config-posture) are
 * unchanged.
 */
import { findingMethodology } from "@/lib/cyber-detail";

const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

function main() {
  // SAST: Semgrep static analysis, never site-posture.
  const sast = findingMethodology({ sourceAgent: "sast", title: "korrith-eval-use: src/x.ts:12" }, null);
  check(/Semgrep/.test(sast), `SAST methodology should name Semgrep, got: ${sast}`);
  check(!/site-posture/i.test(sast), `SAST methodology must not say site-posture, got: ${sast}`);

  // vuln-scan: Trivy and npm audit dependency scan, never site-posture.
  const vuln = findingMethodology({ sourceAgent: "vuln-scan", title: "CVE-2024-1: lodash 4.17.20 (Prototype Pollution)" }, null);
  check(/Trivy/.test(vuln) && /npm audit/i.test(vuln), `vuln-scan methodology should name Trivy and npm audit, got: ${vuln}`);
  check(!/site-posture/i.test(vuln), `vuln-scan methodology must not say site-posture, got: ${vuln}`);

  // site-posture Layer 1 checks KEEP their real site-posture methodology.
  const hdr = findingMethodology({ sourceAgent: "site-posture", title: "Missing secure response headers" }, "example.com");
  check(/response headers/i.test(hdr) && /example\.com/.test(hdr), `site-posture header methodology should describe the header check, got: ${hdr}`);

  // backup-verify and config-posture already set their own correct methodology: unchanged.
  const bk = findingMethodology({ sourceAgent: "backup-verify", title: "Off-box backup restore-test FAILED" }, null);
  check(/off-box DB backup|scratch database/i.test(bk) && !/site-posture/i.test(bk), `backup-verify methodology should be the restore-test, got: ${bk}`);
  const cfg = findingMethodology({ sourceAgent: "config-posture", title: "AVD-DS-0002: Image user should not be root (Dockerfile:1)" }, null);
  check(/Trivy misconfiguration/i.test(cfg) && !/site-posture/i.test(cfg), `config-posture methodology should be the misconfiguration scan, got: ${cfg}`);

  // secret-scan and crowdsec keep their correct type-based methodology, not site-posture.
  const sec = findingMethodology({ sourceAgent: "secret-scan", title: "aws-access-key: src/x.ts:3" }, null);
  check(/gitleaks/i.test(sec) && !/site-posture/i.test(sec), `secret-scan methodology should name gitleaks, got: ${sec}`);

  // An unknown source falls back to its own name, never site-posture.
  const unk = findingMethodology({ sourceAgent: "future-agent", title: "something" }, null);
  check(/future-agent/.test(unk) && !/site-posture/i.test(unk), `an unknown source must fall back to its own name, got: ${unk}`);

  if (problems.length) {
    console.error(`FINDING-METHODOLOGY FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Finding-methodology OK: each finding's methodology reflects its real source engine (SAST -> Semgrep, vuln-scan -> Trivy and npm audit, and so on), a non-site-posture finding never renders site-posture, and backup-verify and config-posture keep their own correct methodology.");
}

main();
