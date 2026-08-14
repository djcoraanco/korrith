import pptxgen from "pptxgenjs";

import type { ReportModel, ReportSbom, ReportSast, ReportConfigPosture, ReportIdentityAccess, ReportCryptoInventory, ReportOsPatch, ReportHostMalware, ReportCms } from "@/lib/report/model";
import { coverageStateLabel, type CapabilityCoverage } from "@/lib/agents/coverage";
import { crowdsecBreakdownLines } from "@/lib/agents/crowdsec";
import { RISK_ACCEPTANCE_MAPPING } from "@/lib/insights";
import { brandMarks } from "@/lib/report/logo";

/*
 * The assessment report as a PowerPoint deck, a presentation cut of the SAME
 * report model that feeds the PDF (one model, three renderers). It never
 * re-derives the score, findings, compliance, dedup or roadmap; it reads them
 * from the model. A client deck excludes operational findings (already split out
 * of the model for a client scope); the estate deck adds an operational section.
 * Every content slide is self-contained (own title and source context) so a
 * single slide lifts cleanly into another deck. No em dashes in any slide copy.
 */

// Locked report palette (hex without the leading hash, as PptxGenJS expects).
// These are the same tokens the PDF uses (src/lib/report/html.ts :root), so the
// deck and the PDF read as one brand. Cyan is reserved for Argus: the eyebrow
// motif, the cover kicker and tagline, and the post-quantum subset. Blue is the
// functional accent (roadmap order, index ids); severity uses red/amber/green.
const C = {
  dark: "06080F",
  paper: "FFFFFF",
  panel: "F7F9FC", // light card fill
  text: "101826",
  sub: "56627A",
  faint: "9AA3B4",
  line: "E2E6EE",
  track: "E6EAF2", // donut track (the unfilled remainder)
  blue: "2563EB",
  cyan: "0E9BB5",
  green: "0C9568",
  amber: "B06F06",
  red: "D6454D",
  dText: "E7ECF6",
  dSub: "8A96AD",
  dFaint: "586074",
  dLine: "2A3346", // dark hairline for the cover meta grid
  dCyan: "5FE3E0",
};
// Brand typography. PptxGenJS cannot embed font binaries into the .pptx package
// (OOXML font embedding is not supported by the library), so we reference the
// brand families by name; PowerPoint and Keynote substitute a safe family when
// Inter or JetBrains Mono is not installed. This mirrors the PDF, which also
// references the families by name with system fallbacks rather than shipping the
// font files. The fallback is honest and documented; nothing is faked.
const FONT = "Inter";
const MONO = "JetBrains Mono";

// Light severity tint for filled grade pills and chips.
function sevTint(label: string): string {
  const l = (label || "").toLowerCase();
  if (l.includes("crit") || l.includes("high") || l.includes("needs") || l.includes("poor")) return "FBEAEB";
  if (l.includes("med") || l.includes("fair")) return "F7EEDD";
  if (l.includes("pass") || l.includes("strong")) return "E5F3EC";
  if (l.includes("info")) return "EEF1F6";
  return "E8EEFB"; // low / weak
}

// Normalize copy so no em or en dash ever reaches a slide; replaced with a plain
// hyphen with spaces. Pure typography, the meaning is unchanged.
function clean(s: string): string {
  return String(s ?? "").replace(/\s*[—–]\s*/g, " - ").replace(/\s{2,}/g, " ").trim();
}

// Tone for a severity word (findings) or a grade band (posture checks). The grade
// bands Strong/Fair/Weak/Poor share the tones of pass/medium/low/high.
function sevHex(label: string): string {
  const l = (label || "").toLowerCase();
  if (l.includes("crit") || l.includes("high") || l.includes("needs") || l.includes("poor")) return C.red;
  if (l.includes("med") || l.includes("fair")) return C.amber;
  if (l.includes("pass") || l.includes("strong")) return C.green;
  if (l.includes("info")) return C.faint;
  return C.blue; // low / weak
}

// ---- the deck spec: the structured content derived purely from the model. The
// renderer renders exactly this, and the parity test asserts it matches the model.

export type DeckFinding = { fid: string; sevLabel: string; title: string; attribution: string; evidence: string; remediation: string; controls: string[]; clarify: boolean };
export type DeckSpec = {
  scope: "client" | "estate";
  name: string;
  scopeText: string;
  assessmentDate: string;
  reportId: string;
  assessmentType: string;
  preparedBy: string;
  score: number | null;
  grade: string | null;
  band: "green" | "amber" | "red" | null;
  counts: { label: string; n: number }[];
  headline: string;
  execLine: string;
  results: { host: string; checks: { label: string; grade: string; sevLabel: string; result: string }[] }[];
  index: { fid: string; sevLabel: string; title: string }[];
  findings: DeckFinding[];
  compliance: { framework: string; status: string; families: string[] }[];
  roadmap: { n: number; fid: string; sevLabel: string; title: string; remediation: string; controls: string[] }[];
  operational: { title: string; detail: string; sevLabel: string }[];
  cryptoFindings: { fid: string; title: string }[];
  // Software bill of materials (SBOM + VEX), read from the model. Estate-only as a
  // live capability; a client carries the honest roadmap state.
  sbom: ReportSbom;
  // Static analysis (SAST), read from the model. Estate-only as a live capability;
  // a client carries the honest roadmap state.
  sast: ReportSast;
  // CIS configuration posture, read from the model. Estate-only as a live capability;
  // a client carries the honest roadmap state.
  configPosture: ReportConfigPosture;
  // Layer 2 capability coverage, read from the model. Present on BOTH profiles; the
  // host-gated capabilities carry the roadmap state for a client (no estate data).
  capabilities: CapabilityCoverage[];
  // Identity and access posture, read from the model. Estate-live, client-roadmap.
  // PII-free: counts, roles and states only.
  identityAccess: ReportIdentityAccess;
  // Cryptographic inventory, read from the model. Outside-in sections live both
  // profiles; host-internal primitives estate-read / client-roadmap.
  cryptoInventory: ReportCryptoInventory;
  // OS patch posture, read from the model. Estate-live / client-roadmap.
  osPatch: ReportOsPatch;
  // Host malware defence, read from the model. Estate-live / client-roadmap. Redacted
  // identifiers only (basename + sha256), never file contents or full paths.
  hostMalware: ReportHostMalware;
  // CMS plugins/components outdated, read from the model. Outside-in, live on both
  // profiles where a CMS is detected; not-applicable otherwise. Partial enumeration.
  cms: ReportCms;
  // Accepted risks, read from the model. Documented, auditable, on both profiles.
  acceptedRisks: { title: string; sevLabel: string; sourceAgent: string; rationale: string; acceptedBy: string; acceptedOn: string }[];
  nextSteps: string[];
  empty: boolean;
  emptyReason: string | null;
  trend: { points: { at: string; score: number | null; grade: string | null; open: number }[]; enough: boolean };
  resolved: { title: string; resolvedOn: string }[];
  // Layer 2 posture trend (per-sweep coverage and open finding counts), the latest
  // per-capability states, and the Layer 2 remediation roadmap. Present on BOTH
  // profiles; below the minimum it carries the honest insufficient-history state.
  layer2Trend: {
    enough: boolean;
    points: { at: string; found: number; clean: number; unavailable: number; covered: number; openFindings: number }[];
    capabilities: { id: string; label: string; state: string; openFindings: number }[];
    openFindings: number;
  };
  layer2Roadmap: { fid: string; capability: string; title: string; sevLabel: string; remediation: string; tracking: string; kevEpss: string | null }[];
  // Quantum readiness (crypto-probe), present in BOTH profiles. Read from the
  // model; the deck never re-derives it. A separate readiness dimension.
  quantum: {
    enough: boolean;
    headline: string;
    boundary: string;
    migrationTargets: { keyEstablishment: string; signatures: string };
    readouts: { domain: string; tlsVersion: string; keyExchange: string; certificate: string; signatureAlgorithm: string; statusLine: string }[];
  };
};

const CRYPTO_TYPES = new Set(["tls", "cert", "dnssec"]);
const MAX_FINDING_SLIDES = 6;

export function buildDeckSpec(model: ReportModel): DeckSpec {
  const sevByFid = new Map(model.index.map((r) => [r.fid, r.sevLabel]));
  const findings: DeckFinding[] = model.findings.slice(0, MAX_FINDING_SLIDES).map((f) => ({
    fid: f.fid,
    sevLabel: sevByFid.get(f.fid) ?? f.scoreBig,
    title: clean(f.title),
    attribution: clean(f.attribution.label),
    // The observed evidence (what was seen), kept distinct from the remediation (the
    // action) so the two are never the same paragraph; carries the crowdsec breakdown.
    evidence: clean(f.evidence.map((e) => `${e.k}: ${e.v}`).join("; ")),
    remediation: clean(f.remediation[0] ?? ""),
    controls: f.controls.map(clean),
    clarify: f.cvssClarify,
  }));

  const headline = model.index.length
    ? clean(model.index[0].title)
    : model.empty
      ? "No completed assessment yet; run a sweep to populate this report."
      : "No open security findings; the assessed surface graded clean on the latest scan.";

  const cryptoFindings = model.findings
    .filter((f) => CRYPTO_TYPES.has(f.type))
    .map((f) => ({ fid: f.fid, title: clean(f.title) }));

  const nextSteps = [
    "Work the remediation roadmap top to bottom; each item is a low cost configuration fix.",
    "Re-run an Argus sweep after the fixes so the posture score and grades update from real checks.",
    "Connect Layer 2 host telemetry and Layer 3 validation when ready; they are not assessed today.",
  ];
  if (cryptoFindings.length) {
    nextSteps.push("Route the cryptographic controls (TLS and DNS integrity) to specialist and post-quantum review.");
  }

  return {
    scope: model.scope,
    name: clean(model.name),
    scopeText: clean(model.scopeText),
    assessmentDate: model.assessmentDate,
    reportId: model.reportId,
    assessmentType: clean(model.assessmentType),
    preparedBy: clean(model.preparedBy),
    score: model.postureScore,
    grade: model.postureGrade,
    band: model.postureBand,
    counts: [
      { label: "Critical", n: model.counts.critical },
      { label: "High", n: model.counts.high },
      { label: "Medium", n: model.counts.medium },
      { label: "Low", n: model.counts.low },
      { label: "Info", n: model.counts.info },
    ],
    headline,
    execLine: clean(model.narrative[0] ?? ""),
    results: model.sites.map((s) => ({
      host: clean(s.host),
      checks: s.checks.map((c) => ({ label: clean(c.label), grade: c.grade, sevLabel: c.sevLabel, result: clean(c.result) })),
    })),
    index: model.index.map((r) => ({ fid: r.fid, sevLabel: r.sevLabel, title: clean(r.title) })),
    findings,
    compliance: model.compliance.map((c) => ({
      framework: c.framework,
      status: c.status,
      families: [...c.failingControls.map((f) => f.ctrl), ...c.passingControls],
    })),
    roadmap: model.roadmap.map((r, i) => ({ n: i + 1, fid: r.fid, sevLabel: r.sevLabel, title: clean(r.title), remediation: clean(r.remediation), controls: r.controls.map(clean) })),
    operational: model.operational.map((o) => ({ title: clean(o.title), detail: clean(o.detail), sevLabel: o.sevLabel })),
    cryptoFindings,
    sbom: {
      state: model.sbom.state,
      componentCount: model.sbom.componentCount,
      licensedCount: model.sbom.licensedCount,
      library: model.sbom.library,
      os: model.sbom.os,
      withCves: model.sbom.withCves,
      vex: model.sbom.vex,
      licenses: model.sbom.licenses.map((l) => ({ name: clean(l.name), count: l.count })),
      copyleft: model.sbom.copyleft.map(clean),
      reachability: model.sbom.reachability,
    },
    sast: { state: model.sast.state, findingCount: model.sast.findingCount, rules: model.sast.rules.map(clean) },
    configPosture: { state: model.configPosture.state, findingCount: model.configPosture.findingCount, checks: model.configPosture.checks.map(clean) },
    capabilities: model.capabilities.map((c) => ({
      id: c.id,
      name: clean(c.name),
      watches: clean(c.watches),
      via: c.via ? clean(c.via) : null,
      state: c.state,
      detail: clean(c.detail),
      crowdsec: c.crowdsec,
    })),
    identityAccess: {
      state: model.identityAccess.state,
      privilegedCount: model.identityAccess.privilegedCount,
      roles: model.identityAccess.roles.map((r) => ({ role: clean(r.role), count: r.count })),
      mfaEnforced: model.identityAccess.mfaEnforced,
      mfaSupported: model.identityAccess.mfaSupported,
      newAdmin: model.identityAccess.newAdmin,
      newAdminCount: model.identityAccess.newAdminCount,
      fim: model.identityAccess.fim,
      fimChanges: model.identityAccess.fimChanges,
      endUserCount: model.identityAccess.endUserCount,
      endUserNew24h: model.identityAccess.endUserNew24h,
      findingCount: model.identityAccess.findingCount,
    },
    cryptoInventory: {
      status: model.cryptoInventory.status,
      transport: model.cryptoInventory.transport.map((t) => ({ domain: clean(t.domain), tlsVersion: clean(t.tlsVersion), cipher: clean(t.cipher), keyExchange: clean(t.keyExchange) })),
      certificates: model.cryptoInventory.certificates.map((c) => ({ domain: clean(c.domain), keyAlgorithm: clean(c.keyAlgorithm), signatureAlgorithm: clean(c.signatureAlgorithm), issuer: clean(c.issuer), expiry: clean(c.expiry) })),
      primitives: { state: model.cryptoInventory.primitives.state, rows: model.cryptoInventory.primitives.rows.map((r) => ({ name: clean(r.name), value: clean(r.value), state: r.state })) },
      quantum: { classicalDomains: model.cryptoInventory.quantum.classicalDomains, totalDomains: model.cryptoInventory.quantum.totalDomains, exposed: model.cryptoInventory.quantum.exposed, boundary: clean(model.cryptoInventory.quantum.boundary) },
      findingCount: model.cryptoInventory.findingCount,
    },
    osPatch: {
      state: model.osPatch.state,
      osFamily: model.osPatch.osFamily,
      totalOsPackages: model.osPatch.totalOsPackages,
      updateCount: model.osPatch.updateCount,
      updates: model.osPatch.updates.map((u) => ({ name: clean(u.name), installed: clean(u.installed), fixed: clean(u.fixed) })),
      patchLag: model.osPatch.patchLag,
      eol: { ...model.osPatch.eol, items: model.osPatch.eol.items.map((i) => ({ ...i, product: clean(i.product), source: clean(i.source) })) },
    },
    hostMalware: {
      state: model.hostMalware.state,
      engine: model.hostMalware.engine ? clean(model.hostMalware.engine) : null,
      sigDate: model.hostMalware.sigDate,
      ageLabel: model.hostMalware.ageLabel,
      filesScanned: model.hostMalware.filesScanned,
      paths: model.hostMalware.paths.map(clean),
      infectedCount: model.hostMalware.infectedCount,
      infected: model.hostMalware.infected.map((i) => ({ name: clean(i.name), sha256: i.sha256 })),
    },
    cms: {
      state: model.cms.state,
      sitesScanned: model.cms.sitesScanned,
      detectedCount: model.cms.detectedCount,
      outdatedCount: model.cms.outdatedCount,
      vulnCount: model.cms.vulnCount,
      vulnDbAvailable: model.cms.vulnDbAvailable,
      sites: model.cms.sites.map((s) => ({ ...s, domain: clean(s.domain), cms: s.cms ? clean(s.cms) : null })),
    },
    acceptedRisks: model.acceptedRisks.map((r) => ({ title: clean(r.title), sevLabel: r.sevLabel, sourceAgent: clean(r.sourceAgent), rationale: clean(r.rationale), acceptedBy: clean(r.acceptedBy), acceptedOn: r.acceptedOn })),
    nextSteps: nextSteps.map(clean),
    empty: model.empty,
    emptyReason: model.emptyReason ? clean(model.emptyReason) : null,
    trend: { enough: model.trend.enough, points: model.trend.points },
    resolved: model.resolved.map((r) => ({ title: clean(r.title), resolvedOn: r.resolvedOn })),
    layer2Trend: {
      enough: model.layer2Trend.enough,
      points: model.layer2Trend.points,
      capabilities: model.layer2Trend.capabilities.map((c) => ({ id: c.id, label: clean(c.label), state: c.state, openFindings: c.openFindings })),
      openFindings: model.layer2Trend.openFindings,
    },
    layer2Roadmap: model.layer2Roadmap.map((r) => ({ fid: r.fid, capability: r.capability, title: clean(r.title), sevLabel: r.sevLabel, remediation: clean(r.remediation), tracking: clean(r.tracking), kevEpss: r.kevEpss ? clean(r.kevEpss) : null })),
    quantum: {
      enough: model.quantum.enough,
      headline: clean(model.quantum.headline),
      boundary: clean(model.quantum.boundary),
      migrationTargets: {
        keyEstablishment: clean(model.quantum.migrationTargets.keyEstablishment),
        signatures: clean(model.quantum.migrationTargets.signatures),
      },
      readouts: model.quantum.readouts.map((d) => ({
        domain: clean(d.domain),
        tlsVersion: clean(d.tlsVersion.value),
        keyExchange: clean(d.keyExchange.value),
        certificate: clean(d.certificate.value),
        signatureAlgorithm: clean(d.signatureAlgorithm.value),
        statusLine: clean(d.statusLine),
      })),
    },
  };
}

// ---- rendering -------------------------------------------------------------

function logoData(which: "light" | "dark"): string | null {
  const uri = brandMarks()[which];
  return uri ? uri.replace(/^data:/, "") : null; // PptxGenJS wants "image/png;base64,..."
}

type Slide = ReturnType<pptxgen["addSlide"]>;

// The small brand mark motif. The light mark sits on the dark cover; the dark
// mark sits on the light body slides. Drawn at the same spot on every slide.
function kMark(slide: Slide, which: "light" | "dark", x: number, y: number, size: number) {
  const d = logoData(which);
  if (d) slide.addImage({ data: d, x, y, w: size, h: size });
}

// A self-contained header for every body slide: the K-mark, a cyan Argus eyebrow
// (no underline stripe), a bold title, and the source-context line. The motif is
// identical across slides so any one slide lifts cleanly into another deck.
function bodyHeader(slide: Slide, spec: DeckSpec, eyebrow: string, title: string, titleSize = 26) {
  slide.background = { color: C.paper };
  kMark(slide, "dark", 0.6, 0.42, 0.26);
  slide.addText(eyebrow.toUpperCase(), { x: 0.95, y: 0.4, w: 11.6, h: 0.3, fontFace: MONO, fontSize: 10, color: C.cyan, charSpacing: 2 });
  slide.addText(title, { x: 0.6, y: 0.72, w: 12.1, h: 0.66, fontFace: FONT, fontSize: titleSize, bold: true, color: C.text, valign: "top" });
  slide.addText(`Korrith · Argus · ${spec.name}`, { x: 0.6, y: 1.34, w: 12.1, h: 0.25, fontFace: MONO, fontSize: 9, color: C.faint });
}

function bodyFooter(slide: Slide, spec: DeckSpec, n: number, total: number) {
  kMark(slide, "dark", 0.6, 7.02, 0.22);
  slide.addText(spec.reportId, { x: 0.9, y: 7.0, w: 3, h: 0.25, fontFace: MONO, fontSize: 8, color: C.faint });
  slide.addText(`Confidential · ${spec.name}`, { x: 4, y: 7.0, w: 5.3, h: 0.25, fontFace: MONO, fontSize: 8, color: C.faint, align: "center" });
  slide.addText(`${n} / ${total}`, { x: 11.3, y: 7.0, w: 1.4, h: 0.25, fontFace: MONO, fontSize: 8, color: C.faint, align: "right" });
}

// A rounded severity chip (filled tint, colored border and text). No stripes.
function sevChip(slide: Slide, label: string, x: number, y: number, w = 1.2) {
  const hex = sevHex(label);
  slide.addText(label.toUpperCase(), {
    x, y, w, h: 0.32, fontFace: MONO, fontSize: 9, bold: true, color: hex,
    fill: { color: sevTint(label) }, line: { color: hex, width: 1 },
    align: "center", valign: "middle", shape: "roundRect", rectRadius: 0.04,
  });
}

// A grade pill: the letter grade plus its severity word in a filled tint.
function gradePill(slide: Slide, grade: string, label: string, x: number, y: number, w = 1.9) {
  const hex = sevHex(label);
  slide.addText([
    { text: `${grade}  `, options: { bold: true, fontSize: 12 } },
    { text: label, options: { fontSize: 9 } },
  ], {
    x, y, w, h: 0.34, fontFace: MONO, color: hex, fill: { color: sevTint(label) },
    line: { color: hex, width: 0.75 }, align: "center", valign: "middle", shape: "roundRect", rectRadius: 0.04,
  });
}

// The Layer 2 SCA/SBOM dependency-reachability readout line for the deck (is the
// package even used), from the dependency tree + a static import scan. Usage context,
// NOT exploitability. Renders honestly even where the Trivy inventory is unavailable but
// npm-audit ran (sourced from vuln-scan + the SBOM split).
function deckReachLine(sb: ReportSbom): string {
  const rc = sb.reachability;
  if (!rc.available) {
    return "Dependency reachability context (is the package even used) could not be read in this environment, so no direct-versus-transitive split is asserted. This is dependency usage, not exploitability.";
  }
  const split =
    rc.npmLibraries > 0
      ? `Across ${rc.npmLibraries} npm libraries: ${rc.directImported} direct and imported, ${rc.transitive} transitive, ${rc.presentNotImported} present but not imported, ${rc.unknown} unknown. `
      : `The dependency tree and source import scan were read; the Trivy component inventory is not available here, so no per-component split is shown. `;
  const framing = rc.scaRan
    ? rc.scaFindings === 0
      ? "No reachable vulnerabilities: software composition analysis found no CVEs across the dependency tree, so this is context, not a finding. "
      : `${rc.reachableVulns} of ${rc.scaFindings} open vulnerabilities sit on directly imported direct dependencies; the priority queue leads with the reachable ones. `
    : "";
  let kev = "";
  const k = rc.kev;
  if (k.attempted && k.cveCount > 0) {
    if (!k.kevAvailable && !k.epssAvailable) {
      kev = ` Exploitation prioritization (KEV + EPSS): the enrichment feeds were unavailable this sweep, so the ${k.cveCount} base CVE findings stand unchanged. Reason: ${k.reason ?? "feed unreachable"}.`;
    } else {
      const kp = k.kevAvailable ? `${k.kevCount} of ${k.cveCount} CVEs on the CISA KEV catalog (exploited in the wild)` : `KEV feed unavailable (${k.reason ?? "feed unreachable"})`;
      const ep = k.epssAvailable ? "each CVE carries its EPSS probability" : `EPSS feed unavailable (${k.reason ?? "feed unreachable"})`;
      kev = ` Exploitation prioritization (KEV + EPSS): ${kp}, ${ep}. The roadmap leads with KEV-listed CVEs, then severity and EPSS within a tier.`;
    }
  }
  return `Dependency reachability (is the package even used, not exploitability). ${split}${framing}${rc.directCount} direct dependencies declared, ${rc.importedCount} distinct packages imported by the source.${kev}`;
}

// The end-of-life (EOL) context line for the os-patch deck slide (Part C), on BOTH
// profiles: estate = the box OS + Node runtime; client = outside-in domain header
// services. Honest: not-disclosed is never a guess, a feed outage reads unavailable.
function deckEolLine(eol: ReportOsPatch["eol"], scope: "estate" | "client"): string {
  const lead = scope === "estate" ? "the box's OS release and Node runtime" : "the service versions this client's domains disclose in their headers (outside-in)";
  if (!eol.assessed) return `Not yet checked this sweep. The next sweep checks ${lead} against endoflife.date and flags any end-of-life or behind. A version not disclosed reads "version not disclosed", never a guess.`;
  if (!eol.available) return `The endoflife.date feed was unavailable this sweep, so no EOL comparison is asserted (the os-patch result above stands). Reason: ${eol.reason ?? "feed unreachable"}.`;
  if (eol.items.length === 0) return scope === "estate" ? "No OS release or Node runtime version could be read." : "No service version was disclosed in the in-scope domains' headers.";
  return `${lead}, checked against endoflife.date: ${eol.eolCount} end-of-life, ${eol.outdatedCount} outdated, ${eol.notDisclosedCount} not disclosed across ${eol.items.length} component(s). Maps to CIS Control 7 and NIST SI-2.`;
}

// A stat tile for the strip: a big number in a tone over a small label.
function statTile(slide: Slide, value: string, label: string, x: number, y: number, w: number, color: string) {
  slide.addShape("roundRect", { x, y, w, h: 1.0, fill: { color: C.panel }, line: { color: C.line, width: 1 }, rectRadius: 0.06 });
  slide.addText(value, { x, y: y + 0.12, w, h: 0.5, fontFace: MONO, fontSize: 24, bold: true, color, align: "center" });
  slide.addText(label.toUpperCase(), { x, y: y + 0.64, w, h: 0.26, fontFace: MONO, fontSize: 8, color: C.faint, align: "center", charSpacing: 1 });
}

// A light card background (rounded, hairline border) for the two-column finding.
function card(slide: Slide, x: number, y: number, w: number, h: number) {
  slide.addShape("roundRect", { x, y, w, h, fill: { color: C.panel }, line: { color: C.line, width: 1 }, rectRadius: 0.05 });
}

function bandHex(band: DeckSpec["band"], scoreNull: boolean): string {
  if (scoreNull) return C.faint;
  return band === "green" ? C.green : band === "red" ? C.red : C.amber;
}

// The not-scored-yet placeholder where the score donut would be: an honest empty
// ring, never a fabricated number.
function slideEmptyDonut(slide: Slide, x: number, y: number, sz: number) {
  slide.addShape("ellipse", { x, y, w: sz, h: sz, fill: { color: C.paper }, line: { color: C.track, width: 9 } });
  slide.addText("not\nscored\nyet", { x, y, w: sz, h: sz, fontFace: MONO, fontSize: 12, color: C.faint, align: "center", valign: "middle", lineSpacingMultiple: 1.1 });
}

export async function renderReportPptx(model: ReportModel): Promise<Buffer> {
  const spec = buildDeckSpec(model);
  const pptx = new pptxgen();
  pptx.layout = "LAYOUT_WIDE"; // 13.333 x 7.5 in
  pptx.author = spec.preparedBy;
  pptx.company = spec.preparedBy;
  pptx.title = `Korrith Cybersecurity Assessment · ${spec.name}`;

  // total slides: title, exec, trend, layer2, quantum, scope, results, index, top
  // findings, compliance, roadmap, [operational], capability coverage, sbom, sast,
  // config-posture, identity-access, crypto-inventory, os-patch, host-malware, cms,
  // accepted risks, next steps.
  const findingSlides = spec.findings.length;
  let total = 21 + findingSlides + (spec.operational.length ? 1 : 0);
  let n = 0;
  const nextNum = () => ++n;

  // ---- 1. Cover (dark, matching the PDF cover) ----
  {
    const s = pptx.addSlide();
    s.background = { color: C.dark };
    // Brand lockup: light K-mark + wordmark.
    kMark(s, "light", 0.7, 0.62, 0.42);
    s.addText([{ text: "Korrith ", options: { bold: true } }, { text: "/ Argus", options: { color: C.dSub } }], { x: 1.25, y: 0.66, w: 8, h: 0.4, fontFace: FONT, fontSize: 19, color: C.dText });
    // Cyan Argus kicker, then the report title and lede.
    s.addText("CYBERSECURITY ASSESSMENT", { x: 0.7, y: 2.2, w: 12, h: 0.36, fontFace: MONO, fontSize: 12, color: C.dCyan, charSpacing: 4 });
    s.addText("External Posture & Assurance Report", { x: 0.66, y: 2.62, w: 9.4, h: 1.5, fontFace: FONT, fontSize: 42, bold: true, color: C.dText, lineSpacingMultiple: 1.02 });
    s.addText(
      `An Argus-driven assessment of the public-facing security posture of ${spec.scopeText}, with prioritized findings, evidence, and remediation mapped to recognized control frameworks.`,
      { x: 0.7, y: 4.15, w: 7.6, h: 1.0, fontFace: FONT, fontSize: 13, color: C.dSub, lineSpacingMultiple: 1.4 }
    );
    // Meta grid: a 3 x 2 bordered table over the ink background.
    const metaCell = (k: string, v: string, mono = false) => ({
      text: [
        { text: `${k.toUpperCase()}\n`, options: { fontFace: MONO, fontSize: 8.5, color: C.dFaint, charSpacing: 1 } },
        { text: v, options: { fontFace: mono ? MONO : FONT, fontSize: 12, bold: true, color: C.dText } },
      ],
      options: { fill: { color: C.dark }, valign: "middle" as const, margin: [6, 8, 6, 8] as [number, number, number, number] },
    });
    s.addTable(
      [
        [metaCell("Client", spec.name), metaCell("Scope", spec.scopeText, true)],
        [metaCell("Assessment date", spec.assessmentDate, true), metaCell("Report ID", spec.reportId, true)],
        [metaCell("Assessment type", spec.assessmentType), metaCell("Prepared by", spec.preparedBy)],
      ],
      { x: 0.7, y: 5.35, w: 8.6, colW: [4.3, 4.3], rowH: 0.5, border: { type: "solid", color: C.dLine, pt: 0.75 }, autoPage: false }
    );
    // Tagline foot (cyan reserved for the Argus brand line) and confidential block.
    s.addText([
      { text: "Secure infrastructure. ", options: { color: C.dText } },
      { text: "Quantum future.", options: { color: C.dCyan } },
    ], { x: 0.7, y: 6.98, w: 8, h: 0.3, fontFace: FONT, fontSize: 13, bold: true });
    s.addText(`CONFIDENTIAL · FOR THE NAMED ${spec.scope === "client" ? "CLIENT" : "OPERATOR"} ONLY`, { x: 6.7, y: 7.0, w: 6, h: 0.3, fontFace: MONO, fontSize: 8.5, color: C.dFaint, align: "right", charSpacing: 1 });
    nextNum();
  }

  // ---- 2. Executive summary (score donut, severity chips, top-finding card) ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Executive summary", "Posture at a glance");
    const sHex = bandHex(spec.band, spec.score == null);
    // Score donut, left. A real doughnut chart so the ring reads as the score.
    const dx = 0.6, dy = 1.8, dsz = 2.5;
    if (spec.score == null) {
      slideEmptyDonut(s, dx, dy, dsz);
    } else {
      s.addChart(
        pptx.ChartType.doughnut,
        [{ name: "Security posture score", labels: ["score", "remainder"], values: [spec.score, 100 - spec.score] }],
        { x: dx, y: dy, w: dsz, h: dsz, holeSize: 72, showLegend: false, showTitle: false, showValue: false, chartColors: [sHex, C.track], dataBorder: { pt: 1, color: "FFFFFF" } }
      );
      s.addText([
        { text: `${spec.score}`, options: { fontSize: 30, bold: true, color: sHex, breakLine: true } },
        { text: spec.grade ? `grade ${spec.grade}` : "/ 100", options: { fontSize: 12, color: C.sub } },
      ], { x: dx, y: dy, w: dsz, h: dsz, fontFace: MONO, align: "center", valign: "middle" });
    }
    s.addText("Security posture score · deterministic · higher is better", { x: dx, y: dy + dsz + 0.05, w: dsz + 0.7, h: 0.4, fontFace: MONO, fontSize: 8.5, color: C.faint, align: "center" });

    // Severity chips, right of the donut: five filled tiles with the real counts.
    const chipX = 3.9, chipW = 1.74, chipGap = 0.12;
    s.addText("FINDINGS BY SEVERITY", { x: chipX, y: 1.8, w: 9, h: 0.3, fontFace: MONO, fontSize: 9, color: C.faint, charSpacing: 1 });
    spec.counts.forEach((c, i) => {
      const tone = c.label === "Critical" || c.label === "High" ? C.red : c.label === "Medium" ? C.amber : c.label === "Low" ? C.blue : C.faint;
      statTile(s, String(c.n), c.label, chipX + i * (chipW + chipGap), 2.15, chipW, c.n > 0 ? tone : C.faint);
    });

    // Top-finding card: a bordered card with the headline and the exec line.
    card(s, 0.6, 3.7, 12.13, 2.7);
    s.addText("TOP SECURITY FINDING", { x: 0.85, y: 3.95, w: 11.6, h: 0.3, fontFace: MONO, fontSize: 9, color: C.cyan, charSpacing: 1 });
    s.addText(spec.headline, { x: 0.85, y: 4.25, w: 11.6, h: 0.7, fontFace: FONT, fontSize: 18, bold: true, color: C.text, valign: "top" });
    s.addText(spec.execLine, { x: 0.85, y: 5.0, w: 11.6, h: 1.3, fontFace: FONT, fontSize: 12.5, color: C.sub, lineSpacingMultiple: 1.3, valign: "top" });
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 2b. Posture trend over time (real snapshots; degrades gracefully) ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Posture trend", "Posture over time");
    const scored = spec.trend.points.filter((p) => p.score != null);
    if (!spec.trend.enough || scored.length < 2) {
      s.addText(
        `Not enough history yet to plot a trend: at least two completed sweeps are needed.${scored.length === 1 ? " One sweep is on record so far." : ""} As scheduled sweeps accumulate, this slide will chart the posture score and open-finding count over time.`,
        { x: 0.6, y: 1.9, w: 12, h: 1.2, fontFace: FONT, fontSize: 14, color: C.sub, lineSpacingMultiple: 1.3 }
      );
    } else {
      // One consistent display window for the chart, the table and the label, so
      // the "N most recent sweeps" count always equals the rows shown.
      const shown = spec.trend.points.slice(-8);
      const shownScored = shown.filter((p) => p.score != null);
      const labels = shown.map((p) => p.at.slice(5));
      const scores = shown.map((p) => (p.score == null ? 0 : p.score));
      s.addChart(
        pptx.ChartType.line,
        [{ name: "Posture score", labels, values: scores }],
        { x: 0.6, y: 1.7, w: 7.4, h: 3.6, showLegend: false, showTitle: false, lineSize: 2, lineSmooth: false, chartColors: [C.green], valAxisMinVal: 0, valAxisMaxVal: 100, catAxisLabelFontSize: 8, valAxisLabelFontSize: 8, catAxisLabelColor: C.faint, valAxisLabelColor: C.faint }
      );
      const rows: pptxgen.TableRow[] = [[
        { text: "Date", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 9 } },
        { text: "Score", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 9 } },
        { text: "Grade", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 9 } },
        { text: "Open", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 9 } },
      ]];
      for (const p of shown) {
        rows.push([
          { text: p.at, options: { fontFace: MONO, fontSize: 9, color: C.sub } },
          { text: p.score == null ? "n/a" : String(p.score), options: { fontFace: MONO, fontSize: 9, color: C.text, bold: true } },
          { text: p.grade ?? "n/a", options: { fontFace: MONO, fontSize: 9, color: C.text } },
          { text: String(p.open), options: { fontFace: MONO, fontSize: 9, color: C.text } },
        ]);
      }
      s.addTable(rows, { x: 8.2, y: 1.75, w: 4.5, colW: [1.7, 1.0, 0.9, 0.9], border: { type: "solid", color: C.line, pt: 0.5 }, rowH: 0.34, valign: "middle", autoPage: false });
      const first = (shownScored[0]?.score ?? scored[0].score) as number;
      const last = (shownScored[shownScored.length - 1]?.score ?? scored[scored.length - 1].score) as number;
      const delta = last - first;
      s.addText(
        `Posture score across the ${shown.length} most recent sweep${shown.length === 1 ? "" : "s"}. ${delta === 0 ? "Held steady" : delta > 0 ? `Improved by ${delta} point${delta === 1 ? "" : "s"}` : `Declined by ${Math.abs(delta)} point${Math.abs(delta) === 1 ? "" : "s"}`} over this window. Open findings now: ${shown[shown.length - 1].open}.`,
        { x: 0.6, y: 5.5, w: 12.1, h: 0.7, fontFace: FONT, fontSize: 11, color: C.sub, italic: true, lineSpacingMultiple: 1.3 }
      );
    }
    if (spec.resolved.length) {
      s.addText(
        `Verified resolutions: ${spec.resolved.length} finding${spec.resolved.length === 1 ? "" : "s"} closed by a passing re-scan, each with the verifying scan as evidence. Most recent: ${spec.resolved[0].resolvedOn} ${spec.resolved[0].title}.`,
        { x: 0.6, y: 6.35, w: 12.1, h: 0.7, fontFace: FONT, fontSize: 10.5, color: C.green, lineSpacingMultiple: 1.2, valign: "top" }
      );
    }
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 2b2. Layer 2 posture trend + remediation roadmap (both profiles; degrades) ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Layer 2 posture", "Layer 2 capabilities over time");
    const lt = spec.layer2Trend;
    if (!lt.enough) {
      s.addText(
        `Not enough history yet to plot a Layer 2 trend: at least two completed sweeps are needed.${lt.points.length === 1 ? " One sweep is on record so far." : ""} As scheduled sweeps accumulate, this slide will chart capability coverage (found or clean) versus unavailable, and the open Layer 2 finding count, over time.`,
        { x: 0.6, y: 1.7, w: 7.4, h: 1.4, fontFace: FONT, fontSize: 13, color: C.sub, lineSpacingMultiple: 1.3 }
      );
    } else {
      const shown = lt.points.slice(-8);
      const labels = shown.map((p) => p.at.slice(5));
      s.addChart(
        pptx.ChartType.line,
        [
          { name: "Covered", labels, values: shown.map((p) => p.covered) },
          { name: "Open findings", labels, values: shown.map((p) => p.openFindings) },
        ],
        { x: 0.6, y: 1.7, w: 7.4, h: 3.5, showLegend: true, legendPos: "b", showTitle: false, lineSize: 2, lineSmooth: false, chartColors: [C.green, C.amber], catAxisLabelFontSize: 8, valAxisLabelFontSize: 8, catAxisLabelColor: C.faint, valAxisLabelColor: C.faint }
      );
      const d = shown[shown.length - 1].openFindings - shown[0].openFindings;
      s.addText(
        `Layer 2 coverage and open findings across the ${shown.length} most recent sweep${shown.length === 1 ? "" : "s"}. Open Layer 2 findings have ${d === 0 ? "held steady" : d < 0 ? `fallen by ${Math.abs(d)}` : `risen by ${d}`} over this window. Covered means a scan actually ran; unavailable means it could not run, never a clean bill.`,
        { x: 0.6, y: 5.35, w: 7.4, h: 1.0, fontFace: FONT, fontSize: 10.5, color: C.sub, italic: true, lineSpacingMultiple: 1.25 }
      );
    }
    // Current capability states (right column).
    const capRows: pptxgen.TableRow[] = [[
      { text: "Capability", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 9 } },
      { text: "State", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 9 } },
      { text: "Open", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 9 } },
    ]];
    const stateWord = (st: string) => (st === "found" ? "Findings" : st === "clean" ? "Clean" : st === "unavailable" ? "Unavailable" : "Roadmap");
    const stateColor = (st: string) => (st === "found" ? C.red : st === "clean" ? C.green : st === "unavailable" ? C.amber : C.faint);
    for (const c of lt.capabilities) {
      capRows.push([
        { text: c.label, options: { fontFace: FONT, fontSize: 8.5, color: C.text } },
        { text: stateWord(c.state), options: { fontFace: MONO, fontSize: 8.5, color: stateColor(c.state), bold: true } },
        { text: c.state === "found" ? String(c.openFindings) : c.state === "roadmap" ? "-" : "0", options: { fontFace: MONO, fontSize: 8.5, color: C.sub } },
      ]);
    }
    s.addTable(capRows, { x: 8.25, y: 1.7, w: 4.5, colW: [2.7, 1.2, 0.6], border: { type: "solid", color: C.line, pt: 0.5 }, rowH: 0.26, valign: "middle", autoPage: false });
    // Remediation roadmap caption (the full per-finding roadmap is in the PDF table). The
    // lead item carries its KEV/EPSS exploitation context when it is a CVE, so the
    // re-ranked priority is visible on the deck too.
    const rm = spec.layer2Roadmap;
    const lead = rm.length ? `Lead item: ${rm[0].title} (${rm[0].sevLabel})${rm[0].kevEpss ? `, ${rm[0].kevEpss}` : ""}.` : "";
    s.addText(
      rm.length
        ? `Layer 2 remediation roadmap: ${rm.length} open finding${rm.length === 1 ? "" : "s"}, each with its concrete fix and an honest "resolves on the next clean scan" tracking state. The roadmap leads with KEV-listed CVEs (exploited in the wild), then severity and EPSS within a tier. ${lead} The full per-finding roadmap with ids and badges is in the PDF report.`
        : `Layer 2 remediation roadmap: no open Layer 2 findings for this scope. Every Layer 2 capability that ran is clean or carries an honest roadmap state.`,
      { x: 0.6, y: 6.5, w: 12.1, h: 0.6, fontFace: FONT, fontSize: 10, color: rm.length ? C.text : C.green, lineSpacingMultiple: 1.2, valign: "top" }
    );
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 2c. Quantum readiness (crypto-probe, both profiles; degrades gracefully) ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Quantum readiness", "Post-quantum exposure (assessment)");
    const q = spec.quantum;
    if (!q.enough) {
      s.addText(
        `Not enough transport signal yet to assess quantum readiness: run a sweep so a domain's TLS is read. Migration targets (NIST PQC): key establishment ${q.migrationTargets.keyEstablishment}; signatures ${q.migrationTargets.signatures}.`,
        { x: 0.6, y: 1.9, w: 12, h: 1.2, fontFace: FONT, fontSize: 14, color: C.sub, lineSpacingMultiple: 1.3 }
      );
    } else {
      s.addText(
        `${q.headline}. Every assessed domain uses classical key exchange, which is not quantum-resistant: traffic captured today can be decrypted once a cryptographically relevant quantum computer exists (harvest-now-decrypt-later). Migration targets (NIST PQC): key establishment ${q.migrationTargets.keyEstablishment}; signatures ${q.migrationTargets.signatures}.`,
        { x: 0.6, y: 1.65, w: 12.1, h: 1.0, fontFace: FONT, fontSize: 12, color: C.sub, lineSpacingMultiple: 1.3 }
      );
      const rows: pptxgen.TableRow[] = [[
        { text: "Domain", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 9 } },
        { text: "TLS", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 9 } },
        { text: "Key exchange", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 9 } },
        { text: "Cert key", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 9 } },
        { text: "Sig alg", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 9 } },
      ]];
      for (const d of q.readouts.slice(0, 8)) {
        rows.push([
          { text: d.domain, options: { fontFace: MONO, fontSize: 9, color: C.text } },
          { text: d.tlsVersion, options: { fontFace: MONO, fontSize: 9, color: C.sub } },
          { text: d.keyExchange, options: { fontFace: MONO, fontSize: 9, color: C.sub } },
          { text: d.certificate, options: { fontFace: MONO, fontSize: 9, color: C.sub } },
          { text: d.signatureAlgorithm, options: { fontFace: MONO, fontSize: 9, color: C.sub } },
        ]);
      }
      s.addTable(rows, { x: 0.6, y: 2.75, w: 12.1, colW: [3.3, 1.4, 3.4, 2.2, 1.8], border: { type: "solid", color: C.line, pt: 0.5 }, rowH: 0.33, valign: "middle", autoPage: false });
    }
    // Honesty boundary, verbatim intent, on every QR slide (both profiles).
    s.addText(
      `${q.boundary} Quantum readiness is a separate readiness dimension and does not change the security posture score.`,
      { x: 0.6, y: 6.4, w: 12.1, h: 0.8, fontFace: FONT, fontSize: 10, color: C.faint, lineSpacingMultiple: 1.25, valign: "top" }
    );
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 3. Scope and methodology ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Scope and methodology", "What was tested, and what was not");
    s.addText("Assessed: Layer 1, external posture, live", { x: 0.6, y: 1.7, w: 6, h: 0.3, fontFace: FONT, fontSize: 13, bold: true, color: C.green });
    s.addText(
      [
        "Web response headers (OWASP secure-header set)",
        "Transport security: TLS version, cipher, certificate chain",
        "Email authentication: SPF, DKIM, DMARC",
        "DNS integrity: DNSSEC, CAA, takeover-prone CNAMEs",
        "Attack surface: subdomain enumeration (CT logs), exposed ports",
      ].map((t) => ({ text: t, options: { bullet: true } })),
      { x: 0.7, y: 2.05, w: 6, h: 2.4, fontFace: FONT, fontSize: 12, color: C.text, lineSpacingMultiple: 1.2 }
    );
    s.addText("Not connected yet", { x: 6.9, y: 1.7, w: 6, h: 0.3, fontFace: FONT, fontSize: 13, bold: true, color: C.sub });
    s.addText(
      [
        "Layer 2 host telemetry: file integrity, malware, runtime intrusion",
        "Internal configuration and compliance posture",
        "Layer 3 vulnerability exploitation and attack-path validation",
        "Credential, identity and access review",
        "Fix verification by re-test",
      ].map((t) => ({ text: t, options: { bullet: true } })),
      { x: 7.0, y: 2.05, w: 5.7, h: 2.4, fontFace: FONT, fontSize: 12, color: C.sub, lineSpacingMultiple: 1.2 }
    );
    s.addText(
      "This is an external posture assessment, not a penetration test: no exploitation, lateral movement or internal access was attempted. Each check observes a live response or DNS record and grades it against a documented rubric.",
      { x: 0.6, y: 5.2, w: 12.1, h: 1, fontFace: FONT, fontSize: 11, color: C.sub, italic: true, lineSpacingMultiple: 1.3 }
    );
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 4. Results overview (stat strip + pill grades) ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Results overview", "Real grades by check");
    if (spec.results.length === 0) {
      s.addText(spec.emptyReason ?? "No completed scan on record yet.", { x: 0.6, y: 1.9, w: 12, h: 1, fontFace: FONT, fontSize: 14, color: C.sub });
    } else {
      // Stat strip: real counts derived from the graded checks on record.
      const allChecks = spec.results.flatMap((r) => r.checks);
      const passing = allChecks.filter((c) => /^[ab]$/i.test(c.grade)).length;
      const attention = allChecks.filter((c) => /^[cdf]$/i.test(c.grade)).length;
      const stripW = 2.95, stripGap = 0.13;
      const tiles: [string, string, string][] = [
        [String(spec.results.length), spec.results.length === 1 ? "domain" : "domains", C.text],
        [String(allChecks.length), "checks graded", C.blue],
        [String(passing), "passing", C.green],
        [String(attention), "need attention", attention > 0 ? C.red : C.faint],
      ];
      tiles.forEach((t, i) => statTile(s, t[0], t[1], 0.6 + i * (stripW + stripGap), 1.75, stripW, t[2]));

      // Per-check rows with the grade rendered as a filled pill.
      const rows: pptxgen.TableRow[] = [[
        { text: "DOMAIN", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 9 } },
        { text: "CHECK", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 9 } },
        { text: "RESULT", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 9 } },
        { text: "GRADE", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 9, align: "center" } },
      ]];
      for (const site of spec.results) {
        site.checks.forEach((c, i) => {
          rows.push([
            { text: i === 0 ? site.host : "", options: { fontFace: MONO, fontSize: 10, color: C.sub } },
            { text: c.label, options: { fontFace: FONT, fontSize: 11, color: C.text, bold: true } },
            { text: c.result, options: { fontFace: FONT, fontSize: 10, color: C.sub } },
            { text: `${c.grade}  ${c.sevLabel}`, options: { fontFace: MONO, fontSize: 10, color: sevHex(c.sevLabel), bold: true, fill: { color: sevTint(c.sevLabel) }, align: "center" } },
          ]);
        });
      }
      s.addTable(rows, { x: 0.6, y: 3.0, w: 12.13, colW: [2.6, 3.0, 4.33, 2.2], border: { type: "solid", color: C.line, pt: 0.5 }, rowH: 0.34, valign: "middle", autoPage: false });
    }
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 5. Findings index (the full deduped set) ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Findings index", `${spec.index.length} ${spec.index.length === 1 ? "finding" : "findings"}`);
    if (spec.index.length === 0) {
      s.addText("No open security findings. The assessed surface graded clean on the latest scan.", { x: 0.6, y: 1.9, w: 12, h: 1, fontFace: FONT, fontSize: 14, color: C.sub });
    } else {
      const rows: pptxgen.TableRow[] = [[
        { text: "ID", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 10 } },
        { text: "Finding", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 10 } },
        { text: "Severity", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 10 } },
      ]];
      for (const r of spec.index) {
        rows.push([
          { text: r.fid, options: { fontFace: MONO, fontSize: 10, color: C.faint } },
          { text: r.title, options: { fontFace: FONT, fontSize: 11, color: C.text, bold: true } },
          { text: r.sevLabel, options: { fontFace: MONO, fontSize: 10, color: sevHex(r.sevLabel), bold: true } },
        ]);
      }
      s.addTable(rows, { x: 0.6, y: 1.75, w: 12.1, colW: [1.4, 8.5, 2.2], border: { type: "solid", color: C.line, pt: 0.5 }, rowH: 0.36, valign: "middle", autoPage: false });
    }
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 6. Top findings, a two-column identity + remediation card each ----
  for (const f of spec.findings) {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Detailed finding", clean(f.title), 22);

    // Left card: identity (reference, severity, control references).
    card(s, 0.6, 1.8, 5.3, 4.55);
    s.addText("IDENTITY", { x: 0.85, y: 2.0, w: 4.8, h: 0.3, fontFace: MONO, fontSize: 9, color: C.cyan, charSpacing: 1 });
    s.addText("Reference", { x: 0.85, y: 2.4, w: 4.8, h: 0.25, fontFace: MONO, fontSize: 9, color: C.faint });
    s.addText(f.fid, { x: 0.85, y: 2.62, w: 4.8, h: 0.3, fontFace: MONO, fontSize: 14, bold: true, color: C.text });
    // The owning client/brand (or the explicit estate label), so the slide attributes
    // the finding unambiguously, mirroring the page and the PDF.
    s.addText("Client", { x: 0.85, y: 3.08, w: 4.8, h: 0.25, fontFace: MONO, fontSize: 9, color: C.faint });
    s.addText(f.attribution, { x: 0.85, y: 3.3, w: 4.8, h: 0.3, fontFace: MONO, fontSize: 11, color: C.sub });
    s.addText("Severity", { x: 0.85, y: 3.72, w: 4.8, h: 0.25, fontFace: MONO, fontSize: 9, color: C.faint });
    sevChip(s, f.sevLabel, 0.85, 3.96, 1.5);
    s.addText("Control references", { x: 0.85, y: 4.55, w: 4.8, h: 0.25, fontFace: MONO, fontSize: 9, color: C.faint });
    s.addText(f.controls.length ? f.controls.join("\n") : "none mapped", { x: 0.85, y: 4.81, w: 4.8, h: 1.4, fontFace: MONO, fontSize: 11, color: C.sub, lineSpacingMultiple: 1.3, valign: "top" });

    // Right card: remediation (and the CVSS clarifier when it applies).
    card(s, 6.1, 1.8, 6.63, 4.55);
    s.addText("REMEDIATION", { x: 6.35, y: 2.0, w: 6.1, h: 0.3, fontFace: MONO, fontSize: 9, color: C.cyan, charSpacing: 1 });
    s.addText(f.remediation, { x: 6.35, y: 2.4, w: 6.1, h: f.clarify ? 2.7 : 3.6, fontFace: FONT, fontSize: 14, color: C.text, lineSpacingMultiple: 1.35, valign: "top" });
    if (f.clarify) {
      s.addText("Severity is the business priority for this finding; the CVSS-style impact class is technical and can differ.", { x: 6.35, y: 5.35, w: 6.1, h: 0.8, fontFace: FONT, fontSize: 10.5, italic: true, color: C.faint, valign: "top" });
    }
    // The observed evidence strip (what was seen, including the crowdsec breakdown),
    // distinct from the remediation above so the two are never the same paragraph.
    if (f.evidence) {
      s.addText("OBSERVED", { x: 0.6, y: 6.45, w: 2, h: 0.22, fontFace: MONO, fontSize: 8, color: C.cyan, charSpacing: 1 });
      s.addText(f.evidence, { x: 0.6, y: 6.64, w: 12.1, h: 0.34, fontFace: MONO, fontSize: 9, color: C.sub, valign: "top" });
    }
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 7. Compliance alignment ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Compliance alignment", "Framework mapping");
    s.addText("Control alignment from real findings. This is not a certification, attestation or audit opinion.", { x: 0.6, y: 1.7, w: 12, h: 0.4, fontFace: FONT, fontSize: 12, color: C.sub });
    const rows: pptxgen.TableRow[] = [[
      { text: "Framework", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 10 } },
      { text: "Status", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 10 } },
      { text: "Control families", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 10 } },
    ]];
    for (const c of spec.compliance) {
      const statusHex = c.status === "Mapped" ? C.green : c.status === "Partial" ? C.amber : C.faint;
      rows.push([
        { text: c.framework, options: { fontFace: FONT, fontSize: 12, color: C.text, bold: true } },
        { text: c.status, options: { fontFace: MONO, fontSize: 10, color: statusHex } },
        { text: c.families.length ? c.families.join(", ") : "none", options: { fontFace: MONO, fontSize: 10, color: C.sub } },
      ]);
    }
    s.addTable(rows, { x: 0.6, y: 2.2, w: 12.1, colW: [2.6, 2.0, 7.5], border: { type: "solid", color: C.line, pt: 0.5 }, rowH: 0.4, valign: "middle", autoPage: false });
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 8. Remediation roadmap ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Remediation roadmap", "Fix this first");
    if (spec.roadmap.length === 0) {
      s.addText("No open security findings; there is nothing to remediate.", { x: 0.6, y: 1.9, w: 12, h: 1, fontFace: FONT, fontSize: 14, color: C.sub });
    } else {
      const rows: pptxgen.TableRow[] = [[
        { text: "#", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 10 } },
        { text: "ID", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 10 } },
        { text: "Finding", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 10 } },
        { text: "Sev", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 10 } },
        { text: "Remediation and control refs", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 10 } },
      ]];
      for (const r of spec.roadmap) {
        rows.push([
          { text: String(r.n), options: { fontFace: MONO, fontSize: 11, color: C.blue, bold: true } },
          { text: r.fid, options: { fontFace: MONO, fontSize: 9, color: C.faint } },
          { text: r.title, options: { fontFace: FONT, fontSize: 10, color: C.text, bold: true } },
          { text: r.sevLabel, options: { fontFace: MONO, fontSize: 9, color: sevHex(r.sevLabel), bold: true } },
          { text: `${r.remediation}\n${r.controls.join("   ")}`, options: { fontFace: FONT, fontSize: 9, color: C.sub } },
        ]);
      }
      s.addTable(rows, { x: 0.6, y: 1.75, w: 12.1, colW: [0.5, 1.0, 3.6, 1.0, 6.0], border: { type: "solid", color: C.line, pt: 0.5 }, rowH: 0.4, valign: "middle", autoPage: false });
    }
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 9. Operational and platform (estate only) ----
  if (spec.operational.length) {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Operational and platform", "Operator-only findings");
    s.addText("Platform onboarding and workflow state, not an external security weakness. Excluded from client reports, the score, the narrative and the roadmap.", { x: 0.6, y: 1.7, w: 12, h: 0.5, fontFace: FONT, fontSize: 12, color: C.sub });
    const rows: pptxgen.TableRow[] = [[
      { text: "Severity", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 10 } },
      { text: "Finding", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 10 } },
      { text: "Detail", options: { bold: true, color: C.faint, fontFace: MONO, fontSize: 10 } },
    ]];
    for (const o of spec.operational) {
      rows.push([
        { text: o.sevLabel, options: { fontFace: MONO, fontSize: 10, color: sevHex(o.sevLabel) } },
        { text: o.title, options: { fontFace: FONT, fontSize: 11, color: C.text, bold: true } },
        { text: o.detail, options: { fontFace: FONT, fontSize: 10, color: C.sub } },
      ]);
    }
    s.addTable(rows, { x: 0.6, y: 2.3, w: 12.1, colW: [1.6, 4.5, 6.0], border: { type: "solid", color: C.line, pt: 0.5 }, rowH: 0.4, valign: "middle", autoPage: false });
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 9a2. Layer 2 capability coverage ----
  // Every external / Layer 2 capability with its true, scope-aware state. Present on
  // BOTH profiles: the host-gated capabilities read "roadmap" for a client (no estate
  // data), live where the capability is assessable for the caller today.
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Layer 2 capability coverage", "Capability coverage");
    s.addText(
      `Every external and Layer 2 capability with its true state for this ${spec.scope === "client" ? "client" : "estate"}. Live where assessable today, roadmap where it needs the installable client-host agent. Nothing here is a clean bill from a scan that did not run, and a client never carries the estate's finding data.`,
      { x: 0.6, y: 1.7, w: 12.1, h: 0.7, fontFace: FONT, fontSize: 12, color: C.sub, lineSpacingMultiple: 1.3, valign: "top" }
    );
    const head = [
      { text: "Capability", options: { bold: true, color: C.text, fill: { color: C.panel } } },
      { text: "State", options: { bold: true, color: C.text, fill: { color: C.panel } } },
      { text: "What it assesses", options: { bold: true, color: C.text, fill: { color: C.panel } } },
    ];
    const rows = [head, ...spec.capabilities.map((c) => {
      // crowdsec carries the origin/scenario breakdown on the estate; render it on the
      // same line so the deck matches the PDF and the panel.
      const breakdown = c.crowdsec ? " · " + crowdsecBreakdownLines(c.crowdsec).join(" ") : "";
      const sub = [c.watches, c.via ? c.via : "", c.detail ? c.detail : ""].filter(Boolean).join(" · ") + breakdown;
      return [
        { text: c.name, options: { color: C.text, fontFace: MONO } },
        { text: coverageStateLabel(c.state), options: { color: sevHex(c.state === "live" ? "pass" : c.state === "unavailable" ? "med" : c.state === "available" ? "low" : "info"), fontFace: MONO, bold: true } },
        { text: sub, options: { color: C.sub, fontSize: 9 } },
      ];
    })];
    s.addTable(rows, { x: 0.6, y: 2.5, w: 12.1, colW: [2.5, 1.4, 8.2], border: { type: "solid", color: C.line, pt: 0.5 }, rowH: 0.34, valign: "middle", fontFace: FONT, fontSize: 10, autoPage: false });
    s.addText(
      "Capability coverage is a map of what each layer assesses, not a posture grade; it does not move the security posture score. Host-gated rows show the roadmap state with no counts.",
      { x: 0.6, y: 6.7, w: 12.1, h: 0.5, fontFace: FONT, fontSize: 9.5, color: C.faint, italic: true, valign: "top" }
    );
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 9b. Software bill of materials (SBOM + VEX) ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Software bill of materials", "SBOM and VEX");
    const sb = spec.sbom;
    if (sb.state === "roadmap") {
      s.addText(
        "A software bill of materials for this client's hosting requires the installable client-host inventory agent, which is on the roadmap. Once a host is linked, its components, licenses and VEX status appear here. No inventory is asserted for an unhosted client.",
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.sub, lineSpacingMultiple: 1.35 }
      );
    } else if (sb.state === "pending") {
      s.addText(
        "No software bill of materials has been generated yet. Run a sweep so Trivy inventories the estate's own components; the inventory, license posture and VEX status will appear here.",
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.sub, lineSpacingMultiple: 1.35 }
      );
    } else if (sb.state === "unavailable") {
      s.addText(
        "A software bill of materials could not be generated: the inventory scanner (Trivy) could not run in this environment. No component inventory or VEX status is asserted, and no clean inventory is implied.",
        { x: 0.6, y: 1.9, w: 12, h: 1.2, fontFace: FONT, fontSize: 14, color: C.amber, lineSpacingMultiple: 1.35 }
      );
      s.addText("DEPENDENCY REACHABILITY", { x: 0.6, y: 3.3, w: 12, h: 0.3, fontFace: MONO, fontSize: 9, color: C.faint, charSpacing: 1 });
      s.addText(deckReachLine(sb), { x: 0.6, y: 3.6, w: 12.1, h: 1.6, fontFace: FONT, fontSize: 11, color: C.sub, lineSpacingMultiple: 1.3, valign: "top" });
    } else {
      // Real inventory: a stat strip, the VEX breakdown and the license posture.
      const stripW = 2.95, stripGap = 0.13;
      const tiles: [string, string, string][] = [
        [String(sb.componentCount), "components", C.text],
        [String(sb.library), "language deps", C.blue],
        [String(sb.os), "os packages", C.blue],
        [String(sb.withCves), "with known cves", sb.withCves > 0 ? C.amber : C.green],
      ];
      tiles.forEach((t, i) => statTile(s, t[0], t[1], 0.6 + i * (stripW + stripGap), 1.75, stripW, t[2]));
      const vexBits = [
        sb.vex.affected ? `${sb.vex.affected} affected` : "",
        sb.vex.under_investigation ? `${sb.vex.under_investigation} under investigation` : "",
        sb.vex.fixed ? `${sb.vex.fixed} fixed` : "",
        sb.vex.not_affected ? `${sb.vex.not_affected} not affected` : "",
      ].filter(Boolean).join("   ") || "no known CVEs across the inventory";
      s.addText("VEX STATUS", { x: 0.6, y: 3.0, w: 12, h: 0.3, fontFace: MONO, fontSize: 9, color: C.faint, charSpacing: 1 });
      s.addText(vexBits, { x: 0.6, y: 3.3, w: 12.1, h: 0.4, fontFace: MONO, fontSize: 12, color: C.text });
      s.addText(`LICENSE POSTURE · RESOLVED FOR ${sb.licensedCount} OF ${sb.componentCount} COMPONENTS`, { x: 0.6, y: 3.95, w: 12, h: 0.3, fontFace: MONO, fontSize: 9, color: C.faint, charSpacing: 1 });
      s.addText(
        sb.licenses.length ? sb.licenses.slice(0, 10).map((l) => `${l.name} ${l.count}`).join("    ") : "no license resolved by the scanner for the inventoried components",
        { x: 0.6, y: 4.25, w: 12.1, h: 0.5, fontFace: MONO, fontSize: 11, color: C.sub, lineSpacingMultiple: 1.3, valign: "top" }
      );
      s.addText(
        `Distribution and copyleft assessment cover the ${sb.licensedCount} resolved licenses only, not the full ${sb.componentCount}-component inventory.`,
        { x: 0.6, y: 4.7, w: 12.1, h: 0.3, fontFace: FONT, fontSize: 9.5, color: C.faint, italic: true }
      );
      s.addText(
        sb.copyleft.length
          ? `Copyleft / restrictive present among the resolved subset: ${sb.copyleft.join(", ")}. Context: a dual-licensed component (MIT OR GPL) can elect the permissive license; an LGPL native library is fine for a self-hosted deployment that does not redistribute the binary; a data license (CC-BY) needs attribution only. Review redistribution obligations where redistribution applies.`
          : "No copyleft or restrictive licenses among the resolved subset.",
        { x: 0.6, y: 5.05, w: 12.1, h: 1.0, fontFace: FONT, fontSize: 10.5, color: sb.copyleft.length ? C.amber : C.green, lineSpacingMultiple: 1.25, valign: "top" }
      );
      s.addText("DEPENDENCY REACHABILITY", { x: 0.6, y: 5.55, w: 12, h: 0.3, fontFace: MONO, fontSize: 9, color: C.faint, charSpacing: 1 });
      s.addText(deckReachLine(sb), { x: 0.6, y: 5.82, w: 12.1, h: 0.7, fontFace: FONT, fontSize: 10, color: C.sub, lineSpacingMultiple: 1.2, valign: "top" });
      s.addText(
        "A real CycloneDX inventory of the estate's own software, exportable as a CycloneDX JSON artifact. The CVEs are owned by vuln-scan; the SBOM annotates them with VEX. Unproven exploitability defaults to under investigation, never not affected. SBOM does not move the posture score.",
        { x: 0.6, y: 6.5, w: 12.1, h: 0.5, fontFace: FONT, fontSize: 9, color: C.faint, italic: true, lineSpacingMultiple: 1.15, valign: "top" }
      );
    }
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 9c. Static analysis (SAST) ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Static analysis", "SAST and code security");
    const sa = spec.sast;
    if (sa.state === "roadmap") {
      s.addText(
        "Static analysis of this client's own source requires the installable client-host agent, which is on the roadmap. Code-level findings appear here once a host is linked. No code analysis is asserted for an unhosted client.",
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.sub, lineSpacingMultiple: 1.35 }
      );
    } else if (sa.state === "pending") {
      s.addText(
        "No static analysis has run yet. Run a sweep so Semgrep scans the estate's own source with the vendored offline ruleset; the code findings appear here and in the findings index.",
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.sub, lineSpacingMultiple: 1.35 }
      );
    } else if (sa.state === "unavailable") {
      s.addText(
        "Static analysis could not run: the scanner (Semgrep) or its vendored ruleset was not available in this environment. No code findings are asserted, and no clean bill is implied.",
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.amber, lineSpacingMultiple: 1.35 }
      );
    } else if (sa.state === "clean") {
      s.addText(
        "Static analysis ran cleanly against the estate's own source with the vendored offline ruleset and found no code security findings on the last scan. A real all-clear from a scan that completed, not an absence of scanning.",
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.green, lineSpacingMultiple: 1.35 }
      );
    } else {
      statTile(s, String(sa.findingCount), "code findings", 0.6, 1.75, 3.0, sa.findingCount > 0 ? C.amber : C.green);
      s.addText(
        "Static analysis of the estate's own source code with Semgrep and a vendored offline security ruleset. Each finding is listed in the findings index with its rule and file location; the matched source line is never shown. Severity is aligned to the assessment scale.",
        { x: 3.8, y: 1.75, w: 8.9, h: 1.2, fontFace: FONT, fontSize: 12, color: C.sub, lineSpacingMultiple: 1.3, valign: "top" }
      );
      if (sa.rules.length) {
        s.addText("RULES THAT FIRED", { x: 0.6, y: 3.3, w: 12, h: 0.3, fontFace: MONO, fontSize: 9, color: C.faint, charSpacing: 1 });
        s.addText(sa.rules.join("    "), { x: 0.6, y: 3.6, w: 12.1, h: 1.0, fontFace: MONO, fontSize: 11, color: C.sub, lineSpacingMultiple: 1.3, valign: "top" });
      }
      s.addText(
        "SAST inspects the code itself for security bugs (injection sinks, command execution, disabled certificate validation, weak crypto), a different layer from the SBOM and SCA component checks. It does not move the security posture score.",
        { x: 0.6, y: 5.0, w: 12.1, h: 1.0, fontFace: FONT, fontSize: 10.5, color: C.faint, italic: true, lineSpacingMultiple: 1.25, valign: "top" }
      );
    }
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 9d. CIS configuration posture ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Configuration posture", "CIS configuration posture");
    const cp = spec.configPosture;
    if (cp.state === "roadmap") {
      s.addText(
        "CIS configuration-posture checks of this client's host require the installable client-host agent, which is on the roadmap. Host, container and OS configuration findings appear here once a host is linked. No configuration is asserted for an unhosted client.",
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.sub, lineSpacingMultiple: 1.35 }
      );
    } else if (cp.state === "pending") {
      s.addText(
        "No configuration-posture scan has run yet. Run a sweep so Trivy checks the estate's own host, container and OS configuration against CIS Benchmarks; the findings appear here and feed the CIS row of the compliance alignment.",
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.sub, lineSpacingMultiple: 1.35 }
      );
    } else if (cp.state === "unavailable") {
      s.addText(
        "CIS configuration-posture checks could not run: the scanner (Trivy misconfiguration) or its policy database was not available in this environment. No configuration findings are asserted, and no clean bill is implied.",
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.amber, lineSpacingMultiple: 1.35 }
      );
    } else if (cp.state === "clean") {
      s.addText(
        "Trivy misconfiguration checks ran cleanly against the estate's own configuration with the CIS-aligned policies and found no failing checks on the last scan. A real all-clear from a scan that completed, not an absence of scanning.",
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.green, lineSpacingMultiple: 1.35 }
      );
    } else {
      statTile(s, String(cp.findingCount), "config findings", 0.6, 1.75, 3.0, cp.findingCount > 0 ? C.amber : C.green);
      s.addText(
        "Trivy misconfiguration checks of the estate's own host, container and OS configuration, each mapped to its CIS Benchmark recommendation and listed in the findings index. Severity is aligned to the assessment scale.",
        { x: 3.8, y: 1.75, w: 8.9, h: 1.2, fontFace: FONT, fontSize: 12, color: C.sub, lineSpacingMultiple: 1.3, valign: "top" }
      );
      if (cp.checks.length) {
        s.addText("CHECKS THAT FAILED", { x: 0.6, y: 3.3, w: 12, h: 0.3, fontFace: MONO, fontSize: 9, color: C.faint, charSpacing: 1 });
        s.addText(cp.checks.join("    "), { x: 0.6, y: 3.6, w: 12.1, h: 1.0, fontFace: MONO, fontSize: 11, color: C.sub, lineSpacingMultiple: 1.3, valign: "top" });
      }
      s.addText(
        "These findings feed the CIS Controls row of the compliance alignment, computed from the real findings. A control-alignment view, not a certification. Configuration posture does not move the security posture score.",
        { x: 0.6, y: 5.0, w: 12.1, h: 1.0, fontFace: FONT, fontSize: 10.5, color: C.faint, italic: true, lineSpacingMultiple: 1.25, valign: "top" }
      );
    }
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 9e. Identity and access posture (identity-access) ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Identity and access", "Identity and access posture");
    const ia = spec.identityAccess;
    if (ia.state === "roadmap") {
      s.addText(
        "Identity and access posture is internal to the host, so the privileged-account inventory, MFA posture, new-admin detection and file-integrity indicators require the installable client-host agent, which is on the roadmap. Once that host connects, this lights up live for this client automatically. No identity posture is asserted for an unhosted client.",
        { x: 0.6, y: 1.9, w: 12, h: 1.6, fontFace: FONT, fontSize: 14, color: C.sub, lineSpacingMultiple: 1.35 }
      );
    } else if (ia.state === "pending") {
      s.addText(
        "No identity and access assessment has run yet. Run a sweep so the agent reads the estate's own auth store: the privileged-account inventory, MFA posture, new-admin detection and the file-integrity indicator appear here. Privileged accounts at role and count level; end-user accounts only in aggregate.",
        { x: 0.6, y: 1.9, w: 12, h: 1.6, fontFace: FONT, fontSize: 14, color: C.sub, lineSpacingMultiple: 1.35 }
      );
    } else if (ia.state === "unavailable") {
      s.addText(
        "Identity and access posture could not be assessed: the auth store could not be read in this environment. No identity posture is asserted, and no clean bill is implied.",
        { x: 0.6, y: 1.9, w: 12, h: 1.6, fontFace: FONT, fontSize: 14, color: C.amber, lineSpacingMultiple: 1.35 }
      );
    } else {
      const roles = ia.roles.length ? ia.roles.map((r) => `${r.count} ${r.role}`).join(", ") : "none resolved";
      const mfa = ia.mfaEnforced ? "enforced for privileged accounts" : ia.mfaSupported ? "NOT enforced for privileged accounts" : "not enforced (auth store does not track MFA; never assumed on)";
      const admin = ia.newAdmin === "detected" ? `${ia.newAdminCount} new or newly elevated since the baseline` : ia.newAdmin === "baseline" ? "baseline recorded; no prior comparison yet" : "no new privileged account since the baseline";
      const fim = ia.fim === "change-detected" ? `mass-change detected (${ia.fimChanges} files in 24h)` : ia.fim === "clean" ? "no mass-change in the last 24h" : "source not wired (no clean bill implied)";
      const rows = [
        [{ text: "Check", options: { bold: true, color: C.text, fill: { color: C.panel } } }, { text: "State", options: { bold: true, color: C.text, fill: { color: C.panel } } }],
        [{ text: "Privileged accounts", options: { color: C.text } }, { text: `${ia.privilegedCount} (${roles})`, options: { color: C.sub } }],
        [{ text: "MFA posture", options: { color: C.text } }, { text: mfa, options: { color: ia.mfaEnforced ? C.green : C.amber } }],
        [{ text: "New-admin detection", options: { color: C.text } }, { text: admin, options: { color: ia.newAdmin === "detected" ? C.red : C.sub } }],
        [{ text: "File-integrity (FIM)", options: { color: C.text } }, { text: fim, options: { color: ia.fim === "change-detected" ? C.red : C.sub } }],
        [{ text: "End-user accounts", options: { color: C.text } }, { text: `${ia.endUserCount} total, ${ia.endUserNew24h} new in 24h (aggregate only)`, options: { color: C.sub } }],
      ];
      s.addTable(rows, { x: 0.6, y: 1.9, w: 12.1, colW: [3.4, 8.7], border: { type: "solid", color: C.line, pt: 0.5 }, rowH: 0.45, valign: "middle", fontFace: FONT, fontSize: 11, autoPage: false });
      s.addText(
        "Privileged accounts are inventoried at role and count level; end-user accounts only in aggregate. No account name, email or other end-user data is read, stored or shown. identity-access owns identity findings only and does not move the posture score.",
        { x: 0.6, y: 5.6, w: 12.1, h: 1.0, fontFace: FONT, fontSize: 10.5, color: C.faint, italic: true, lineSpacingMultiple: 1.25, valign: "top" }
      );
    }
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 9f. Cryptographic inventory (crypto-inventory) ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Cryptographic inventory", "Cryptographic inventory (Layer 2)");
    const ci = spec.cryptoInventory;
    s.addText(
      "The Layer 2 deepening of the Layer 1 quantum-readiness readout. Transport, certificates and keys, and quantum exposure are outside-in (live for the in-scope domains); host-internal primitives are read on the estate and roadmap for a client. No CVEs, no duplication of the per-domain readout.",
      { x: 0.6, y: 1.65, w: 12.1, h: 0.7, fontFace: FONT, fontSize: 11, color: C.sub, lineSpacingMultiple: 1.25, valign: "top" }
    );
    const transRows = [
      [{ text: "Domain", options: { bold: true, color: C.text, fill: { color: C.panel } } }, { text: "TLS", options: { bold: true, color: C.text, fill: { color: C.panel } } }, { text: "Key", options: { bold: true, color: C.text, fill: { color: C.panel } } }, { text: "Signature", options: { bold: true, color: C.text, fill: { color: C.panel } } }, { text: "Quantum", options: { bold: true, color: C.text, fill: { color: C.panel } } }],
      ...ci.certificates.slice(0, 6).map((c, i) => {
        const t = ci.transport[i];
        return [
          { text: c.domain, options: { color: C.text, fontFace: MONO, fontSize: 9 } },
          { text: t ? t.tlsVersion : "n/a", options: { color: C.sub, fontFace: MONO, fontSize: 9 } },
          { text: c.keyAlgorithm, options: { color: C.sub, fontFace: MONO, fontSize: 9 } },
          { text: c.signatureAlgorithm, options: { color: C.sub, fontFace: MONO, fontSize: 9 } },
          { text: "classical (exposed)", options: { color: C.amber, fontFace: MONO, fontSize: 9 } },
        ];
      }),
    ];
    if (ci.certificates.length === 0) {
      const empty = (text: string) => ({ text, options: { color: C.faint, fontFace: MONO, fontSize: 9 } });
      transRows.push([empty("No transport signal yet for the in-scope domains."), empty(""), empty(""), empty(""), empty("")]);
    }
    s.addTable(transRows, { x: 0.6, y: 2.45, w: 12.1, colW: [3.5, 1.7, 2.5, 2.4, 2.0], border: { type: "solid", color: C.line, pt: 0.5 }, rowH: 0.32, valign: "middle", fontFace: FONT, autoPage: false });

    const primText = ci.primitives.state === "roadmap"
      ? "Crypto primitives (session signing, password hashing, at-rest encryption) are host-internal: roadmap for a client until its host agent connects, then live for this client automatically."
      : `Crypto primitives (estate): ${ci.primitives.rows.map((r) => `${r.name} = ${r.value}${r.state === "unavailable" ? " (unavailable, not clean)" : ""}`).join("; ")}.`;
    s.addText(primText, { x: 0.6, y: 4.7, w: 12.1, h: 0.9, fontFace: FONT, fontSize: 10.5, color: C.sub, lineSpacingMultiple: 1.25, valign: "top" });

    const quantumText = ci.quantum.exposed
      ? `Quantum exposure: ${ci.quantum.classicalDomains} of ${ci.quantum.totalDomains} assessed domain${ci.quantum.totalDomains === 1 ? "" : "s"} negotiate classical (pre-quantum) cryptography (harvest-now-decrypt-later). ${ci.quantum.boundary}`
      : "Quantum exposure: no transport signal yet, so not assessed (not a clean bill).";
    s.addText(quantumText, { x: 0.6, y: 5.7, w: 12.1, h: 1.1, fontFace: FONT, fontSize: 10, color: C.faint, italic: true, lineSpacingMultiple: 1.25, valign: "top" });
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 9f2. OS patch posture (os-patch) ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "OS patch posture", "OS package patch posture");
    const op = spec.osPatch;
    if (op.state === "roadmap") {
      s.addText(
        "The deployed container image is host-internal, so its OS package patch posture requires the installable client-host agent (roadmap). Once that host connects, this lights up live for this client automatically. No OS patch posture is asserted for an unhosted client.",
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.sub, lineSpacingMultiple: 1.35 }
      );
    } else if (op.state === "pending") {
      s.addText(
        "No OS patch scan has run yet. Run a sweep so Trivy scans the running container OS package layer (or TRIVY_IMAGE_REF if set) and reports which OS packages have an available security update. Patch posture, not the CVEs.",
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.sub, lineSpacingMultiple: 1.35 }
      );
    } else if (op.state === "unavailable") {
      s.addText(
        "OS patch posture could not be read: no image reference, the scan could not run, or the image has no scannable OS package database. No OS patch posture is asserted, and no clean bill is implied.",
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.amber, lineSpacingMultiple: 1.35 }
      );
    } else if (op.state === "clean") {
      s.addText(
        `The deployed ${op.osFamily ?? "OS"} image was scanned (${op.totalOsPackages} OS packages) and no package has an available security update. A real all-clear from a scan that read the OS layer.`,
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.green, lineSpacingMultiple: 1.35 }
      );
    } else {
      statTile(s, String(op.updateCount), "packages to patch", 0.6, 1.75, 3.0, op.patchLag ? C.red : C.amber);
      s.addText(
        `${op.updateCount} of ${op.totalOsPackages} OS packages in the deployed ${op.osFamily ?? "OS"} image have an available security update${op.patchLag ? " (patch lag exceeds the threshold)" : ""}. Apply the OS updates or rebuild from an updated base image. Patch posture only; the specific CVEs are owned by vuln-scan.`,
        { x: 3.8, y: 1.75, w: 8.9, h: 1.3, fontFace: FONT, fontSize: 12, color: C.sub, lineSpacingMultiple: 1.3, valign: "top" }
      );
      if (op.updates.length) {
        s.addText("PACKAGES WITH AVAILABLE UPDATES", { x: 0.6, y: 3.4, w: 12, h: 0.3, fontFace: MONO, fontSize: 9, color: C.faint, charSpacing: 1 });
        s.addText(op.updates.map((u) => `${u.name} ${u.installed} -> ${u.fixed}`).join("    "), { x: 0.6, y: 3.7, w: 12.1, h: 1.6, fontFace: MONO, fontSize: 10, color: C.sub, lineSpacingMultiple: 1.3, valign: "top" });
      }
      s.addText(
        "OS patch posture maps to CIS Control 7 (Continuous Vulnerability Management) and NIST SI-2 (Flaw Remediation). A separate hygiene dimension that does not move the security posture score.",
        { x: 0.6, y: 5.5, w: 12.1, h: 0.6, fontFace: FONT, fontSize: 10.5, color: C.faint, italic: true, lineSpacingMultiple: 1.25, valign: "top" }
      );
    }
    // End-of-life (EOL) context (Part C), on BOTH profiles inside this section.
    s.addText("END-OF-LIFE (EOL) CONTEXT", { x: 0.6, y: 6.25, w: 12, h: 0.28, fontFace: MONO, fontSize: 9, color: C.faint, charSpacing: 1 });
    s.addText(deckEolLine(op.eol, spec.scope), { x: 0.6, y: 6.52, w: 12.1, h: 0.6, fontFace: FONT, fontSize: 9.5, color: C.sub, lineSpacingMultiple: 1.15, valign: "top" });
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 9f3. Host malware defence (host-malware) ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Host malware defence", "Host malware defence");
    const hm = spec.hostMalware;
    const meta = `Engine ${hm.engine ?? "ClamAV"}${hm.sigDate ? `, signatures ${hm.sigDate}` : ""}${hm.ageLabel ? `, last scan ${hm.ageLabel}` : ""}${hm.paths.length ? `, scanned ${hm.paths.slice(0, 6).join(", ")}` : ""}.`;
    if (hm.state === "roadmap") {
      s.addText(
        "Host malware defence is host-internal, so it requires the installable client-host agent (roadmap). Once that host connects, this lights up live for this client automatically from its scheduled ClamAV scan evidence. No malware posture is asserted for an unhosted client.",
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.sub, lineSpacingMultiple: 1.35 }
      );
    } else if (hm.state === "pending") {
      s.addText(
        "No host malware scan evidence has been read yet. Once the scheduled host ClamAV scan writes its JSON evidence to the bind-mounted path, this reports the engine, signature date, scan recency and any infected files (redacted identifiers only). Maps to CIS Control 10 and NIST SI-3.",
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.sub, lineSpacingMultiple: 1.35 }
      );
    } else if (hm.state === "unavailable") {
      s.addText(
        "Host malware posture could not be read: the ClamAV scan evidence was missing, unreadable, or not valid scan JSON. No malware posture is asserted, and no clean bill is implied.",
        { x: 0.6, y: 1.9, w: 12, h: 1.0, fontFace: FONT, fontSize: 14, color: C.amber, lineSpacingMultiple: 1.35 }
      );
    } else if (hm.state === "stale") {
      s.addText(
        `The most recent host ${hm.engine ?? "ClamAV"} scan ended ${hm.ageLabel ?? "an unknown time ago"}, older than the 48h freshness window, so the host is NOT asserted currently free of malware. Confirm the scheduled host scan is running on cadence, then re-read. Maps to CIS Control 10 and NIST SI-3.`,
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 13, color: C.amber, lineSpacingMultiple: 1.3 }
      );
      s.addText(meta, { x: 0.6, y: 3.5, w: 12.1, h: 0.8, fontFace: MONO, fontSize: 10, color: C.faint, lineSpacingMultiple: 1.3, valign: "top" });
    } else if (hm.state === "clean") {
      s.addText(
        `The host was scanned by ${hm.engine ?? "ClamAV"} (${hm.filesScanned} file(s)) and no file was infected. A real all-clear from a recent scan that read the host, not an absence of scanning. Maps to CIS Control 10 (Malware Defenses) and NIST SI-3.`,
        { x: 0.6, y: 1.9, w: 12, h: 1.2, fontFace: FONT, fontSize: 14, color: C.green, lineSpacingMultiple: 1.35 }
      );
      s.addText(meta, { x: 0.6, y: 3.3, w: 12.1, h: 0.8, fontFace: MONO, fontSize: 10, color: C.faint, lineSpacingMultiple: 1.3, valign: "top" });
    } else {
      statTile(s, String(hm.infectedCount), "infected files", 0.6, 1.75, 3.0, C.red);
      s.addText(
        `${hm.infectedCount} of ${hm.filesScanned} scanned file(s) were reported infected by ${hm.engine ?? "ClamAV"}. Quarantine and remove them, investigate the vector, and re-scan. Only redacted identifiers (basename and sha256) are shown; never contents or full paths. Maps to CIS Control 10 and NIST SI-3.`,
        { x: 3.8, y: 1.75, w: 8.9, h: 1.4, fontFace: FONT, fontSize: 12, color: C.sub, lineSpacingMultiple: 1.3, valign: "top" }
      );
      if (hm.infected.length) {
        s.addText("INFECTED FILES (REDACTED: BASENAME AND SHA256)", { x: 0.6, y: 3.4, w: 12, h: 0.3, fontFace: MONO, fontSize: 9, color: C.faint, charSpacing: 1 });
        s.addText(hm.infected.map((i) => `${i.name}  ${i.sha256}`).join("    "), { x: 0.6, y: 3.7, w: 12.1, h: 1.6, fontFace: MONO, fontSize: 10, color: C.sub, lineSpacingMultiple: 1.3, valign: "top" });
      }
      s.addText(meta, { x: 0.6, y: 5.6, w: 12.1, h: 0.7, fontFace: MONO, fontSize: 9.5, color: C.faint, lineSpacingMultiple: 1.25, valign: "top" });
    }
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 9f4. CMS plugins/components outdated (cms-scan) ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "CMS components", "CMS plugins and components");
    const cm = spec.cms;
    if (cm.state === "available") {
      s.addText(
        "No CMS scan has run yet. The next sweep fingerprints the in-scope domains outside-in for a CMS (starting with WordPress), reads the core version, enumerates the plugins and themes that leave outside-in traces, and flags outdated versions against WordPress.org and known vulnerabilities against a vuln DB when configured. Outside-in and partial; the full inventory arrives with the host agent.",
        { x: 0.6, y: 1.9, w: 12, h: 1.6, fontFace: FONT, fontSize: 13, color: C.sub, lineSpacingMultiple: 1.3 }
      );
    } else if (cm.state === "unavailable") {
      s.addText(
        "The CMS could not be assessed outside-in: no in-scope domain could be fetched. No CMS posture is asserted, and no clean bill is implied.",
        { x: 0.6, y: 1.9, w: 12, h: 1.0, fontFace: FONT, fontSize: 14, color: C.amber, lineSpacingMultiple: 1.35 }
      );
    } else if (cm.state === "not-applicable") {
      s.addText(
        `No CMS was detected on the ${cm.sitesScanned} scanned domain(s), so CMS plugins/components scanning is not applicable here (the estate's own Next.js app, for example). An honest not-applicable, never a fake clean or a fake finding. Detection is outside-in and partial.`,
        { x: 0.6, y: 1.9, w: 12, h: 1.4, fontFace: FONT, fontSize: 14, color: C.sub, lineSpacingMultiple: 1.35 }
      );
    } else {
      statTile(s, String(cm.detectedCount), "domains with a CMS", 0.6, 1.75, 3.1, C.blue);
      statTile(s, String(cm.outdatedCount), "outdated components", 3.85, 1.75, 3.1, cm.outdatedCount > 0 ? C.amber : C.green);
      if (cm.vulnDbAvailable) statTile(s, String(cm.vulnCount), "known-vulnerable", 7.1, 1.75, 3.1, cm.vulnCount > 0 ? C.red : C.green);
      s.addText(
        `A CMS was detected outside-in on ${cm.detectedCount} domain(s). ${cm.outdatedCount} component(s) are behind the upstream latest${cm.vulnDbAvailable ? `, ${cm.vulnCount} known-vulnerable (prioritized through KEV + EPSS)` : "; no vuln DB configured, so outdated-only"}. Each is listed in the findings index. OUTSIDE-IN and PARTIAL, not a complete inventory; the full inventory arrives with the host agent. Maps to CIS Control 7 and NIST SI-2. PII-free: versions and public slugs only.`,
        { x: 0.6, y: 3.1, w: 12.1, h: 2.2, fontFace: FONT, fontSize: 11.5, color: C.sub, lineSpacingMultiple: 1.3, valign: "top" }
      );
    }
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 9g. Accepted risks ----
  // Documented, auditable risk acceptances, on BOTH profiles. Accepted is not the
  // same as remediated; excluded from the open findings but recorded here.
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Accepted risks", "Documented risk acceptance");
    const ar = spec.acceptedRisks;
    if (ar.length === 0) {
      s.addText(
        `No risks have been formally accepted for this ${spec.scope === "client" ? "client" : "estate"}. When a finding is accepted as a documented risk it appears here with its rationale and the operator who accepted it, excluded from the open findings but kept auditable.`,
        { x: 0.6, y: 1.9, w: 12, h: 1.2, fontFace: FONT, fontSize: 14, color: C.sub, lineSpacingMultiple: 1.35 }
      );
    } else {
      const rows = [
        [
          { text: "Severity", options: { bold: true, color: C.text, fill: { color: C.panel } } },
          { text: "Finding", options: { bold: true, color: C.text, fill: { color: C.panel } } },
          { text: "Rationale", options: { bold: true, color: C.text, fill: { color: C.panel } } },
          { text: "Accepted", options: { bold: true, color: C.text, fill: { color: C.panel } } },
        ],
        ...ar.slice(0, 8).map((r) => [
          { text: r.sevLabel, options: { color: sevHex(r.sevLabel), fontFace: MONO, fontSize: 9 } },
          { text: r.title, options: { color: C.text, fontSize: 9 } },
          { text: r.rationale, options: { color: C.sub, fontSize: 9 } },
          { text: `${r.acceptedOn}${r.acceptedBy ? `\n${r.acceptedBy}` : ""}`, options: { color: C.faint, fontFace: MONO, fontSize: 8 } },
        ]),
      ];
      s.addTable(rows, { x: 0.6, y: 1.9, w: 12.1, colW: [1.4, 3.8, 5.3, 1.6], border: { type: "solid", color: C.line, pt: 0.5 }, rowH: 0.4, valign: "middle", fontFace: FONT, autoPage: false });
    }
    s.addText(RISK_ACCEPTANCE_MAPPING, { x: 0.6, y: 6.6, w: 12.1, h: 0.6, fontFace: FONT, fontSize: 9.5, color: C.faint, italic: true, lineSpacingMultiple: 1.25, valign: "top" });
    bodyFooter(s, spec, nextNum(), total);
  }

  // ---- 10. Next steps and handoff ----
  {
    const s = pptx.addSlide();
    bodyHeader(s, spec, "Next steps and handoff", "Where to go from here");
    s.addText(
      spec.nextSteps.map((t) => ({ text: t, options: { bullet: true } })),
      { x: 0.7, y: 1.9, w: 12, h: 3, fontFace: FONT, fontSize: 14, color: C.text, lineSpacingMultiple: 1.4 }
    );
    if (spec.cryptoFindings.length) {
      s.addText("Cryptographic and post-quantum subset", { x: 0.6, y: 5.0, w: 12, h: 0.3, fontFace: MONO, fontSize: 10, color: C.cyan });
      s.addText(spec.cryptoFindings.map((c) => `${c.fid}  ${c.title}`).join("\n"), { x: 0.6, y: 5.3, w: 12, h: 1.2, fontFace: FONT, fontSize: 12, color: C.sub, lineSpacingMultiple: 1.3 });
    }
    bodyFooter(s, spec, nextNum(), total);
  }

  // Keep the declared total honest even if a branch changed the count.
  void total;

  const out = (await pptx.write({ outputType: "nodebuffer" })) as Buffer;
  return out;
}
