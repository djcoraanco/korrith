/*
 * Argus noise-suppression test (runs under tsx; pure, no DB, no network).
 *
 * Argus must stay high-signal: a proposal that merely restates a determination a
 * scanner already makes (site-posture grades TLS/headers; crypto-probe assesses the
 * certificate/transport), or generic onboarding/coverage filler, is suppressed at
 * generation. Genuinely novel cross-signal correlations are kept. This asserts the
 * isScannerDuplicateOrGeneric predicate on representative proposals.
 */
import { isScannerDuplicateOrGeneric } from "@/lib/argus";

const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

function main() {
  // Suppressed: scanner-duplicate determinations and generic single-site filler. These
  // are the classes that previously leaked through and piled up as auto-superseded.
  const drop: [string, string][] = [
    ["Verify TLS for app.northwind.example", "Confirm the site negotiates a modern TLS version."],
    ["Confirm HTTPS and certificate validity", "Ensure the certificate chain is trusted."],
    ["Check the certificate expiry on the active site", "The cert should be renewed before expiry."],
    ["Add and onboard at least one site", "The workspace has capacity for more monitored sites."],
    ["Onboard a site to begin monitoring", "Add a site so the scanners can assess it."],
    ["Confirm protections for the single active site", "Review the protections on the only active site."],
    // New classes finished in this pass.
    ["Verify domain ownership and DNS hardening", "Confirm the domain is verified and DNS records are hardened."],
    ["Confirm WAF and monitoring for the single active site", "Ensure a web application firewall and monitoring are in place."],
    ["Establish monitoring for the single active site", "Set up monitoring and alerting for the only active site."],
    ["Confirm security headers on the active site", "Ensure the security headers are present."],
    ["Verify the exposed services on the estate host", "Check which ports are exposed."],
    ["Confirm SPF, DKIM and DMARC for the domain", "Ensure the email authentication records are configured."],
  ];
  for (const [t, b] of drop) check(isScannerDuplicateOrGeneric(t, b), `should suppress as scanner-duplicate/generic: "${t}"`);

  // Kept: genuinely novel cross-signal correlations and real, specific actions.
  const keep: [string, string][] = [
    ["Exposed-ports ransomware correlation across Arida and Granier", "Both clients expose RDP and SMB, a ransomware initial-access pattern; correlate and prioritize."],
    ["Rotate the exposed AWS key found in two repositories", "The same access key appears in two repos; rotate and remove it."],
    ["Backup restore-test failed while a new admin appeared", "A failed recovery and a new privileged account in the same window warrant review."],
    ["Quantum-exposed certificates concentrate on the payment domains", "The classical-key certs cluster on the highest-value domains; sequence the migration there first."],
  ];
  for (const [t, b] of keep) check(!isScannerDuplicateOrGeneric(t, b), `should KEEP novel cross-signal proposal: "${t}"`);

  if (problems.length) {
    console.error(`ARGUS-NOISE FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Argus-noise OK: scanner-duplicate proposals (verify/confirm TLS/HTTPS/cert) and generic onboarding filler (add/onboard a site, single-active-site protections) are suppressed, while novel cross-signal correlations and specific actions are kept.");
}

main();
