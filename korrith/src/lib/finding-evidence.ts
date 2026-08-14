/*
 * Finding-detail intelligence S2 -- read the finding's real recorded evidence and render
 * finding-SPECIFIC "why it matters" facts plus ordered, grounded remediation steps.
 *
 * The evidence reality (see the S2 name-sweep): the high-value finding types (vuln, patch,
 * cms, nuclei, exposed, supplychain) do NOT carry a structured JSON evidence payload on the
 * Insight row. Their structured facts (CVE, package, version, fixedVersion, KEV/EPSS,
 * reachability, port, service, origins, ...) live embedded in the reader-authored `title`
 * and `recommendation`, which each reader writes in a fixed, deterministic format. So S2
 * reads those two strings with format-anchored extractors, each returning value-or-null.
 *
 * THE HONESTY MECHANISM. Every interpolated value comes from a real extracted field. Every
 * clause and every step is GATED on its fields being present via `fact()` (a non-empty,
 * non-nullish token) and the per-type builders only pushing a step when its facts exist.
 * When a fact is absent the unit is dropped, or the step states the absence honestly ("No
 * fixed version is published"); a value is NEVER invented. A regex that fails to match the
 * reader format returns null (gated off), never a wrong value. No LLM. No em/en dashes.
 */
import type { Severity } from "@prisma/client";
import { findingType } from "@/lib/cyber";
import type { ExposureGraph } from "@/lib/exposure-graph";
import type { FindingEvidence, VulnEvidence, PatchEvidence, CmsEvidence, NucleiEvidence, SupplyChainEvidence, ExposedEvidence } from "@/lib/finding-evidence-schema";

// S4 Stage 7: the finding may carry a structured evidence payload (Insight.evidence). When present
// and a recognized type, the detail extractors render from it directly; when absent (null -- old
// findings, un-adopted readers) they fall back to the text parse below, byte-identically.
export type FindingLike = { sourceAgent: string; title: string; recommendation?: string | null; evidence?: unknown };

// Validate an unknown evidence value into a recognized FindingEvidence, else null. Null (old
// findings), a non-object, or an unrecognized `type` all fall back to the text path -- never throws.
function coerceEvidence(x: unknown): FindingEvidence | null {
  if (!x || typeof x !== "object") return null;
  const t = (x as { type?: unknown }).type;
  return t === "vuln" || t === "patch" || t === "cms" || t === "nuclei" || t === "supplychain" || t === "exposed" ? (x as FindingEvidence) : null;
}

// A real fact: a non-empty string that is not a null-ish token. This is the gate primitive.
// An extractor returns fact(...) so a missing/blank/"undefined"/"null"/"NaN" capture becomes
// null, and every clause/step that needs it is dropped rather than rendered with a bad value.
export function fact(x: string | null | undefined): string | null {
  if (x == null) return null;
  const t = String(x).trim();
  if (!t) return null;
  if (/^(null|undefined|nan)$/i.test(t)) return null;
  return t;
}

// First capture group of a match, run through the fact() gate (value-or-null).
const cap = (s: string, re: RegExp): string | null => fact(s.match(re)?.[1] ?? null);

// EPSS is genuinely elevated well below 1.0; 10% probability is already a high-signal CVE.
const EPSS_HIGH_PROBABILITY = 0.1;

// ---- per-type extractors, each anchored to the reader's exact recorded format ----

// vuln-scan: title "${id}: ${pkg} ${ver} (${desc})"; recommendation
//   "${pkg} ${ver} is affected by ${id} (${sev}).[ CVSS x.]{ Upgrade ${pkg} to ${fixed}. |
//    No fixed version is published yet; track ${id} and mitigate.}[ Reachability context:
//    ${reach} (is the package used...).][ Exploitation context: ${kevEpssBadge}.] ..."
function vulnFacts(f: FindingLike) {
  const t = f.title;
  const r = f.recommendation ?? "";
  const head = t.match(/^(.+?):\s+(\S+)\s+(\S+)\s+\(/);
  return {
    cve: fact(head?.[1] ?? null),
    pkg: fact(head?.[2] ?? null),
    version: fact(head?.[3] ?? null),
    fixedVersion: cap(r, /\bUpgrade \S+ to (\S+?)\.(?:\s|$)/),
    noFix: /No fixed version is published yet/.test(r),
    onKev: /on CISA KEV/.test(r),
    epss: cap(r, /EPSS (\d\.\d{3})\b/),
    reachability: cap(r, /Reachability context:\s+(.+?)\s+\(is the package used/),
  };
}

// os-patch: title "${n} OS package(s) have available security updates..."; recommendation
//   "${n} of ${total} OS package(s) in the deployed ${osFamily} image have a published..."
function patchFacts(f: FindingLike) {
  return {
    updateCount: cap(f.title, /^(\d+)\s+OS package/),
    osFamily: cap(f.recommendation ?? "", /in the deployed (.+?) image have a published/),
  };
}

// cms-scan: outdated title "${kind} ${slug} outdated on ${host} (${ver}, latest ${latest})"
//   or "WordPress core outdated on ${host} (${ver}, latest ${latest})"; known-vuln title
//   "${kind} ${slug}[ ${ver}] has known vulnerabilities on ${host}" with rec listing CVEs.
function cmsFacts(f: FindingLike) {
  const t = f.title;
  const r = f.recommendation ?? "";
  const verLatest = t.match(/\((.+?), latest (.+?)\)/);
  const head = t.match(/^(.+?) (?:outdated on|has known vulnerabilities on)\b/);
  const name = head ? fact(head[1].replace(/\s+\d[\d.]*$/, "")) : null;
  return {
    name,
    version: fact(verLatest?.[1] ?? null),
    latest: fact(verLatest?.[2] ?? null) ?? cap(r, /Update \S+ to (\S+?),/),
    cves: cap(r, /has known vulnerabilities:\s*([^.]+?)\./),
  };
}

// nuclei-scan: title "${host} passive scan: ${name} [${templateId}]"; recommendation
//   "${remediation}[ Tracked CVE ${cve}...] Then re-scan to confirm."
function nucleiFacts(f: FindingLike) {
  const t = f.title;
  return {
    templateId: cap(t, /\[([a-z0-9._-]+)\]\s*$/i),
    name: cap(t, /passive scan:\s*(.+?)\s*\[/),
    cve: cap(f.recommendation ?? "", /Tracked CVE (CVE-\d{4}-\d{3,7}|GHSA-[a-z0-9._-]+)/i),
  };
}

// The exposed fact shape shared by the text and structured paths. The text path fills only
// service + port (all the one-line title can express); the structured path (S7) additionally
// fills the recovered product/version/eol/cves, which the exposed step renderer emits as extra
// steps. A text-path service leaves those undefined, so the extra steps never render for it.
type ExposedFactService = {
  service: string;
  port: string | number;
  product?: string | null;
  version?: string | null;
  eol?: { eolDate: string | null; latestCycle: string | null } | null;
  cves?: { id: string; onKev?: boolean }[];
};

// site-posture exposed: title "${host} exposed service(s): ${svc} (:${port})[, ...]".
function exposedFacts(f: FindingLike): { services: ExposedFactService[] } {
  const re = /([a-z0-9][a-z0-9.\-]*)\s+\(:(\d+)\)/gi;
  const services: ExposedFactService[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(f.title))) {
    const service = fact(m[1]);
    const port = fact(m[2]);
    if (service && port) services.push({ service, port });
  }
  return { services };
}

// ---- S4 Stage 7: structured mappers. Each maps a typed evidence payload into the SAME fact
// shape the text extractor returns, so the unchanged render code below produces byte-identical
// output for the parity types. Two enumerated recoveries produce a SUPERSET of the text (a
// KNOWN, real extra, never invented): supply-chain drift (the FULL added list vs the text
// regex's dot-truncated fragment) and exposed (the product/version/EOL/CVEs the one-line title
// discards). All other fields mirror the text exactly, including the text's per-shape quirks. ----

function vulnFactsFromEv(ev: VulnEvidence) {
  return {
    cve: ev.cve,
    pkg: ev.package,
    version: ev.version,
    fixedVersion: ev.fixedVersion,
    noFix: !ev.fixedVersion,
    onKev: ev.onKev,
    // The exact value the text carries: the reader wrote probability.toFixed(3) into the badge.
    epss: ev.epss ? ev.epss.probability.toFixed(3) : null,
    reachability: ev.reachability,
  };
}

function patchFactsFromEv(ev: PatchEvidence) {
  // osFamily is the REAL value or null; the render treats null and the text's "OS" fallback
  // identically (both suppress the family word), so parity holds.
  return { updateCount: String(ev.updateCount), osFamily: ev.osFamily };
}

function cmsFactsFromEv(ev: CmsEvidence) {
  const isCveShape = ev.cves.length > 0;
  return {
    name: ev.kind === "core" ? "WordPress core" : `${ev.kind} ${ev.slug}`,
    // Mirror the text exactly: the component-with-CVEs title carries no "(version, latest)", so
    // the text parse drops the version for that shape. Preserve that here (S7 is strict parity;
    // recovering the CVE-shape version is a later enhancement, like S8 does for exposed).
    version: isCveShape ? null : ev.version,
    latest: ev.latest,
    cves: ev.cves.length ? ev.cves.slice(0, 6).join(", ") : null,
  };
}

function nucleiFactsFromEv(ev: NucleiEvidence) {
  return { templateId: ev.templateId, name: ev.name, cve: ev.cve };
}

function supplyFactsFromEv(ev: SupplyChainEvidence) {
  if (ev.shape === "known-bad") return { knownBad: true, badOrigins: ev.origins.join(", "), drift: false, driftCount: null as string | null, driftAdded: null as string | null, missingCount: null as string | null, sriOrigins: null as string | null };
  if (ev.shape === "drift") return { knownBad: false, badOrigins: null as string | null, drift: true, driftCount: String(ev.added.length), driftAdded: ev.added.join(", "), missingCount: null as string | null, sriOrigins: null as string | null };
  return { knownBad: false, badOrigins: null as string | null, drift: false, driftCount: null as string | null, driftAdded: null as string | null, missingCount: String(ev.missingSriCount), sriOrigins: ev.origins.slice(0, 4).join(", ") };
}

function exposedFactsFromEv(ev: ExposedEvidence): { services: ExposedFactService[] } {
  return {
    services: ev.services.map((s) => ({
      service: s.service,
      port: s.port,
      product: s.product,
      version: s.version,
      eol: s.eol,
      // S8: carry onKev per CVE so the enriched exposed WHY can state the actively-exploited fact.
      cves: s.cves.map((c) => ({ id: c.id, onKev: c.onKev })),
    })),
  };
}

// supply-chain: known-bad title "... loads a known-bad third-party script: ${origin}";
//   missing-SRI title "... has ${n} third-party script(s) without Subresource Integrity";
//   drift title "... script set changed since the last sweep (${n} new)".
function supplyFacts(f: FindingLike) {
  const t = f.title;
  const r = f.recommendation ?? "";
  return {
    knownBad: /known-bad third-party script/.test(t),
    badOrigins: cap(r, /Remove the script from (.+?) immediately/),
    drift: /script set changed/.test(t),
    driftCount: cap(t, /\((\d+) new\)/),
    driftAdded: cap(r, /newly added third-party script\(s\):\s*([^.]+?)\./),
    missingCount: cap(t, /has (\d+) third-party script/),
    sriOrigins: cap(r, /attribute to the third-party script\(s\) from (.+?) so\b/),
  };
}

// ---- finding-SPECIFIC "why it matters" facts (prepended to the S1 per-type framing) ----

// Returns the finding-specific fact sentences (each ending with a trailing space so it
// composes directly before the S1 WHY[type] base), or "" when no fact could be read.
export function findingWhyDetail(insight: FindingLike): string {
  const ev = coerceEvidence(insight.evidence);
  const type = ev?.type ?? findingType(insight);
  let s = "";
  switch (type) {
    case "vuln": {
      const v = ev ? vulnFactsFromEv(ev as VulnEvidence) : vulnFacts(insight);
      if (v.cve && v.pkg && v.version) s += `${v.cve} affects ${v.pkg} ${v.version}. `;
      if (v.onKev) s += "It is actively exploited in the wild (CISA KEV), so patch urgently. ";
      else if (v.epss && Number(v.epss) >= EPSS_HIGH_PROBABILITY) s += `Its exploit probability is high (EPSS ${Math.round(Number(v.epss) * 100)}%). `;
      if (v.reachability) s += `Reachability context: ${v.reachability}. `;
      break;
    }
    case "patch": {
      const p = ev ? patchFactsFromEv(ev as PatchEvidence) : patchFacts(insight);
      if (p.updateCount) s += `${p.updateCount} ${p.osFamily && p.osFamily !== "OS" ? `${p.osFamily} ` : ""}OS package${p.updateCount === "1" ? "" : "s"} have a published security update available. `;
      break;
    }
    case "cms": {
      const c = ev ? cmsFactsFromEv(ev as CmsEvidence) : cmsFacts(insight);
      if (c.name) s += `${c.name}${c.version ? ` ${c.version}` : ""} is behind the current release${c.latest ? ` (latest ${c.latest})` : ""}. `;
      if (c.cves) s += `Known CVEs affect it: ${c.cves}. `;
      break;
    }
    case "nuclei": {
      const n = ev ? nucleiFactsFromEv(ev as NucleiEvidence) : nucleiFacts(insight);
      if (n.name) s += `A passive check matched: ${n.name}${n.templateId ? ` (${n.templateId})` : ""}. `;
      if (n.cve) s += `A version-matched CVE applies: ${n.cve}. `;
      break;
    }
    case "exposed": {
      const e = ev ? exposedFactsFromEv(ev as ExposedEvidence) : exposedFacts(insight);
      if (e.services.length) s += `${e.services.map((x) => `${x.service} (port ${x.port})`).join(", ")} ${e.services.length > 1 ? "are" : "is"} reachable from the public internet. `;
      // S8 CAPSTONE (structured only): surface the recovered per-service facts in the WHY, matching
      // the richness of the S7 steps. Every clause is gated on its real field; a text-path service
      // (service + port only) carries none of these, so it appends NOTHING (byte-identical fallback).
      for (const x of e.services.slice(0, 6)) {
        if (x.product) s += `${x.product}${x.version ? ` ${x.version}` : ""} is exposed. `;
        if (x.eol?.eolDate) s += `It is end-of-life (since ${x.eol.eolDate}), so it no longer receives security patches. `;
        if (x.cves && x.cves.length) {
          const ids = x.cves.slice(0, 4).map((c) => c.id).join(", ");
          const more = x.cves.length > 4 ? `, and ${x.cves.length - 4} more` : "";
          s += `Known CVEs affect it: ${ids}${more}. `;
          if (x.cves.some((c) => c.onKev)) s += "One or more are actively exploited (CISA KEV). ";
        }
      }
      break;
    }
    case "supplychain": {
      const u = ev ? supplyFactsFromEv(ev as SupplyChainEvidence) : supplyFacts(insight);
      if (u.knownBad) s += `A loaded script${u.badOrigins ? ` from ${u.badOrigins}` : ""} matches a known-compromised list. `;
      else if (u.drift) s += `The third-party script set changed since the last sweep${u.driftCount ? ` (${u.driftCount} new)` : ""}. `;
      else if (u.missingCount) s += `${u.missingCount} third-party script${u.missingCount === "1" ? "" : "s"} load without Subresource Integrity. `;
      break;
    }
    default:
      break;
  }
  return s;
}

// ---- ordered, grounded remediation steps ----

// Returns a numbered remediation step list for this finding, facts interpolated from real
// extracted fields and verbs fixed, or null when the type has no S2 step template (the page
// then renders the reader's recommendation prose alone). The non-deterministic types
// (impersonation, ransomware, intrusion, backup) return a single verify step and NEVER a
// fabricated ordered plan with invented facts; their S1 prose remains the substance.
export function findingRemediationSteps(insight: FindingLike): string[] | null {
  const ev = coerceEvidence(insight.evidence);
  const type = ev?.type ?? findingType(insight);
  const steps: string[] = [];
  switch (type) {
    case "vuln": {
      const v = ev ? vulnFactsFromEv(ev as VulnEvidence) : vulnFacts(insight);
      if (v.onKev) steps.push("Actively exploited (CISA KEV); prioritise this patch above routine work.");
      if (v.fixedVersion && v.pkg && v.version) steps.push(`Upgrade ${v.pkg} from ${v.version} to ${v.fixedVersion}.`);
      else if (v.fixedVersion && v.pkg) steps.push(`Upgrade ${v.pkg} to ${v.fixedVersion}.`);
      else steps.push(`No fixed version is published; remove or replace ${v.pkg ?? "the affected package"}${v.reachability ? ` (reachability: ${v.reachability})` : ""}.`);
      steps.push("Redeploy the affected service.");
      steps.push(v.cve ? `Re-scan to confirm ${v.cve} clears.` : "Re-scan to confirm the finding clears.");
      break;
    }
    case "patch": {
      const p = ev ? patchFactsFromEv(ev as PatchEvidence) : patchFacts(insight);
      steps.push(p.updateCount ? `Apply the ${p.updateCount} available ${p.osFamily && p.osFamily !== "OS" ? `${p.osFamily} ` : ""}security updates, or rebuild from an updated base image.` : "Apply the available OS security updates, or rebuild from an updated base image.");
      steps.push("Redeploy the container.");
      steps.push("Re-scan to confirm the OS patch posture.");
      break;
    }
    case "cms": {
      const c = ev ? cmsFactsFromEv(ev as CmsEvidence) : cmsFacts(insight);
      if (c.name && c.version && c.latest) steps.push(`Update ${c.name} from ${c.version} to ${c.latest}.`);
      else if (c.name && c.latest) steps.push(`Update ${c.name} to ${c.latest}.`);
      else if (c.name) steps.push(`Update ${c.name} to the latest release.`);
      else steps.push("Update the CMS component to the latest release.");
      if (c.cves) steps.push(`This closes the known CVEs: ${c.cves}.`);
      steps.push("Re-scan to confirm.");
      break;
    }
    case "nuclei": {
      const n = ev ? nucleiFactsFromEv(ev as NucleiEvidence) : nucleiFacts(insight);
      steps.push(n.name ? `Remove or restrict the matched resource: ${n.name}${n.templateId ? ` (${n.templateId})` : ""}.` : n.templateId ? `Remove or restrict the matched resource (${n.templateId}).` : "Remove or restrict the exposed surface.");
      if (n.cve) steps.push(`Patch the affected software to close ${n.cve}.`);
      steps.push("Re-scan to confirm.");
      break;
    }
    case "exposed": {
      const e = ev ? exposedFactsFromEv(ev as ExposedEvidence) : exposedFacts(insight);
      if (e.services.length) for (const x of e.services.slice(0, 6)) steps.push(`Restrict ${x.service} on port ${x.port} to a private network or VPN.`);
      else steps.push("Restrict the exposed service to a private network or VPN.");
      // S7 RECOVERY (structured only): the EOL/CVE remediation steps the one-line text cannot
      // express. A text-path service carries no eol/cves fields, so this emits nothing for the
      // text path (byte-identical fallback). Every value is a real evidence fact, gated on presence.
      for (const x of e.services.slice(0, 6)) {
        if (x.eol?.eolDate) steps.push(`Upgrade ${x.product ?? x.service}${x.version ? ` ${x.version}` : ""} (end of life since ${x.eol.eolDate}) to a supported release.`);
        if (x.cves && x.cves.length) steps.push(`Patch ${x.product ?? x.service} to close the known CVE${x.cves.length > 1 ? "s" : ""}: ${x.cves.map((c) => c.id).join(", ")}.`);
      }
      steps.push("Confirm a firewall rule limits access.");
      steps.push("Re-scan to verify the port is closed.");
      break;
    }
    case "supplychain": {
      const u = ev ? supplyFactsFromEv(ev as SupplyChainEvidence) : supplyFacts(insight);
      if (u.knownBad) {
        steps.push(u.badOrigins ? `Remove the known-bad script from ${u.badOrigins} immediately.` : "Remove the known-bad third-party script immediately.");
        steps.push("Audit the page for injected skimmer code and rotate any payment-page credentials.");
      } else if (u.drift) {
        steps.push(u.driftAdded ? `Review the newly added third-party script(s): ${u.driftAdded}.` : "Review the newly added third-party script(s).");
        steps.push("Pin the intended scripts with Subresource Integrity, or self-host them.");
      } else {
        steps.push(`Add Subresource Integrity to the ${u.missingCount ? `${u.missingCount} ` : ""}unprotected third-party script(s)${u.sriOrigins ? ` from ${u.sriOrigins}` : ""}, or self-host them.`);
      }
      steps.push("Re-scan to confirm.");
      break;
    }
    case "impersonation":
    case "ransomware":
    case "intrusion":
    case "backup":
      // Non-deterministic types: no fabricated ordered plan with invented facts. The S1
      // per-type prose (rendered from the recommendation) is the substance; add one verify step.
      return ["Confirm the exposure described above, apply the remediation, then re-scan to verify it clears."];
    default:
      return null;
  }
  return steps.length ? steps : null;
}

/*
 * Finding-detail intelligence S3 -- exposure-graph coordinated-remediation citation +
 * reasoning-vs-fact epistemic labels.
 *
 * (1) When THIS finding is a member of one or more exposure-graph attack paths, we CITE
 * that path: its title, the OTHER findings on the chain (named), and the path's own
 * pre-computed coordinated-remediation text (the deterministic "Break the cheapest link
 * first..." string), returned VERBATIM, never regenerated or embellished. Membership is
 * matched by real member finding id (AttackPath.findingIds), never inferred. A finding on
 * no path yields [] (no citation shown, honestly).
 *
 * (2) Every detail-page content class carries an epistemic label so a reader never mistakes
 * Argus reasoning for a measured fact. FACT = scan/advisory facts (the S2 extracted
 * CVE/version/port/CVSS/KEV/EPSS, the severity grade, the control mappings, provenance).
 * REASONING = grounded but interpretive Argus output (the coordinated-remediation framing,
 * the exposure-graph path correlation, the corroboration-tier severity provenance).
 */

export type PathCitation = {
  pathId: string;
  title: string;
  severity: Severity;
  remediation: string; // the path's pre-computed coordinated remediation, cited verbatim
  otherMembers: { findingId: string; label: string; severity: Severity | null }[];
};

// Pure: the exposure-graph paths THIS finding is on, with the other members named from the
// graph nodes. Match is by real member finding id; the remediation is the path's own text,
// returned verbatim (never rebuilt). A finding on no path yields an empty array.
export function pathCitationsForFinding(graph: Pick<ExposureGraph, "paths" | "nodes">, findingId: string): PathCitation[] {
  const nodeFor = (id: string) => graph.nodes.find((n) => n.findingId === id) ?? null;
  return graph.paths
    .filter((p) => p.findingIds.includes(findingId))
    .map((p) => ({
      pathId: p.id,
      title: p.title,
      severity: p.severity,
      remediation: p.remediation,
      otherMembers: p.findingIds
        .filter((id) => id !== findingId)
        .map((id) => {
          const n = nodeFor(id);
          return { findingId: id, label: n?.label ?? id, severity: n?.severity ?? null };
        }),
    }));
}

// The epistemic status of a class of detail-page content: a measured/advisory FACT, or
// grounded-but-interpretive Argus REASONING.
export type Epistemic = "fact" | "reasoning";

// The reader-facing label for each epistemic status. No em/en dashes.
export const EPISTEMIC_LABEL: Record<Epistemic, string> = {
  fact: "grounded fact",
  reasoning: "Argus reasoning",
};

// Which detail-page section carries which epistemic status. The S2 extracted facts, the
// severity grade, the control mappings and provenance are FACT; the coordinated-remediation
// framing and the exposure-graph path logic, and the corroboration-tier severity provenance,
// are Argus REASONING. Relabeling either way would itself be a dishonesty.
export const SECTION_EPISTEMIC = {
  methodology: "fact",
  remediationSteps: "fact",
  controlMapping: "fact",
  provenance: "fact",
  attackPath: "reasoning",
  severityProvenance: "reasoning",
} satisfies Record<string, Epistemic>;

// Finding-detail polish (#1): a compact, readable view of a finding's STRUCTURED evidence (the S4
// typed payload) for the Evidence section, or null when there is no recognized structured payload
// (a text-path / null-evidence finding -- the page then shows the unchanged "no structured evidence
// block" line). Every row is a real recorded fact; an absent value is omitted, never invented. No
// em/en dashes. The middot separator matches the existing exposed-service evidence block.
export function structuredEvidenceRows(evidence: unknown): { k: string; v: string }[] | null {
  const ev = coerceEvidence(evidence);
  if (!ev) return null;
  const rows: { k: string; v: string }[] = [];
  const add = (k: string, v: string | null | undefined) => {
    if (v != null && v !== "") rows.push({ k, v });
  };
  switch (ev.type) {
    case "vuln": {
      add("advisory", ev.cve);
      add("package", ev.package);
      add("affected", ev.version);
      add("fixed version", ev.fixedVersion ?? "none published");
      if (ev.cvss != null) add("cvss", String(ev.cvss));
      add("reachability", ev.reachability);
      add("exploitation", ev.onKev
        ? `on CISA KEV (exploited in the wild)${ev.epss ? `; EPSS ${ev.epss.probability.toFixed(3)}` : ""}`
        : ev.epss ? `EPSS ${ev.epss.probability.toFixed(3)} (${Math.round(ev.epss.percentile * 100)}th percentile)` : null);
      break;
    }
    case "patch": {
      add("os family", ev.osFamily);
      add("updates", `${ev.updateCount} of ${ev.totalOsPackages} packages`);
      if (ev.updates.length) add("packages", `${ev.updates.slice(0, 12).map((u) => `${u.name} ${u.installed} to ${u.fixed}`).join(", ")}${ev.updates.length > 12 ? `, +${ev.updates.length - 12} more` : ""}`);
      break;
    }
    case "cms": {
      add("component", `${ev.kind} ${ev.slug}`);
      add("version", ev.version);
      add("latest", ev.latest);
      if (ev.cves.length) add("cves", ev.cves.slice(0, 8).join(", "));
      break;
    }
    case "nuclei": {
      add("template", ev.templateId);
      add("matched", ev.name);
      add("cve", ev.cve);
      break;
    }
    case "supplychain": {
      if (ev.shape === "known-bad") add("known-bad origins", ev.origins.join(", "));
      else if (ev.shape === "drift") {
        add("new scripts", String(ev.added.length));
        add("added", ev.added.slice(0, 8).join(", "));
        if (ev.removed.length) add("removed", ev.removed.slice(0, 8).join(", "));
      } else {
        add("without SRI", `${ev.missingSriCount} script(s)`);
        add("origins", ev.origins.slice(0, 8).join(", "));
      }
      break;
    }
    case "exposed": {
      for (const s of ev.services.slice(0, 8)) {
        const parts: string[] = [s.product ? `${s.product}${s.version ? ` ${s.version}` : ""}` : "version not disclosed"];
        if (s.eol?.eolDate) parts.push(`end of life ${s.eol.eolDate}`);
        if (s.cves.length) parts.push(`${s.cves.length} CVE(s): ${s.cves.slice(0, 4).map((c) => c.id).join(", ")}`);
        add(`${s.service} :${s.port}`, parts.join(" · "));
      }
      break;
    }
  }
  return rows.length ? rows : null;
}
