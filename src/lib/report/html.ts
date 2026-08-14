import type { ReportModel, ReportSite, ReportFinding, EvLine, RoadmapStep } from "@/lib/report/model";
import { POSTURE_SCORE_LABEL, type CheckContribution } from "@/lib/posture-score";
import { brandMarks } from "@/lib/report/logo";
import { RISK_ACCEPTANCE_MAPPING } from "@/lib/insights";
import { crowdsecBreakdownLines } from "@/lib/agents/crowdsec";

/*
 * Renders the Korrith assessment report as a single standalone HTML document that
 * matches the approved KorrithReport.html spec exactly: the locked palette (dark
 * cover, light body), the Inter / JetBrains Mono pairing, A4 pages, and the nine
 * section types. It is fed only by the real ReportModel, so every value shown is
 * read from a real scan or is an explicit honest state.
 *
 * Fonts are referenced by family with system fallbacks rather than an external
 * stylesheet link, so the report renders with no outbound network request (clean
 * console for the smoke test) and prints identically under headless Chromium.
 * The dark cover carries the light-stroke Korrith mark; every light body page
 * carries the dark-stroke mark in its running footer, contrasting the document.
 */

function esc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

// Fallback drawn mark, used only if the real brand asset cannot be read. Light
// body palette (dark strokes), for the footer.
function darkMarkSvg(size = 12): string {
  return `<svg width="${size}" height="${size}" viewBox="0 0 48 48" fill="none" aria-hidden="true" style="flex:none;vertical-align:middle">
    <path d="M24 3 L42 13 V35 L24 45 L6 35 V13 Z" stroke="var(--blue)" stroke-width="1.6" fill="rgba(37,99,235,0.05)"/>
    <circle cx="24" cy="24" r="9.5" stroke="var(--sub)" stroke-width="1.3" fill="none"/>
    <circle cx="24" cy="24" r="4" fill="none" stroke="var(--cyan)" stroke-width="1.8"/>
    <circle cx="24" cy="24" r="1.6" fill="var(--cyan)"/>
  </svg>`;
}

// The real dark brand mark for the footer (the light body), or the drawn fallback.
function footMark(): string {
  return brandMarks().dark ? `<span class="kmark kmark-dark" style="width:12px;height:12px"></span>` : darkMarkSvg(11);
}

function foot(model: ReportModel, page: number, total: number): string {
  return `<div class="foot"><span class="mono" style="display:flex;align-items:center;gap:6px">${footMark()} ${esc(model.reportId)}</span><span><b>${esc(model.footBrand)}</b> · External Posture Assessment · Confidential</span><span class="mono">${String(page).padStart(2, "0")} / ${String(total).padStart(2, "0")}</span></div>`;
}

// Fallback light mark for the dark cover (light strokes), if the asset is absent.
function coverMarkSvg(): string {
  return `<svg class="mark" viewBox="0 0 48 48" fill="none" aria-hidden="true">
    <path d="M24 3 L42 13 V35 L24 45 L6 35 V13 Z" stroke="var(--d-blue)" stroke-width="1.5" fill="rgba(77,139,255,0.06)"/>
    <circle cx="24" cy="24" r="9.5" stroke="var(--d-sub)" stroke-width="1.2" fill="none"/>
    <circle cx="24" cy="24" r="4" fill="none" stroke="var(--d-cyan)" stroke-width="1.6"/>
    <circle cx="24" cy="24" r="1.6" fill="var(--d-cyan)"/>
    <path d="M24 14.5 A9.5 9.5 0 0 1 33.5 24" stroke="var(--d-cyan)" stroke-width="1.6" fill="none" stroke-linecap="round"/>
  </svg>`;
}

// The real light brand mark for the dark cover, or the drawn fallback.
function coverMark(): string {
  return brandMarks().light ? `<span class="kmark kmark-light mark" style="display:block"></span>` : coverMarkSvg();
}

// A small stylesheet defining the brand marks once as CSS backgrounds, so the
// base64 asset is embedded a single time rather than per page.
function brandStyle(): string {
  const m = brandMarks();
  if (!m.light && !m.dark) return "";
  return `<style>.kmark{display:inline-block;background-size:contain;background-repeat:no-repeat;background-position:center;flex:none;vertical-align:middle}${m.light ? `.kmark-light{background-image:url(${m.light})}` : ""}${m.dark ? `.kmark-dark{background-image:url(${m.dark})}` : ""}</style>`;
}

function gauge(score: number | null, grade: string | null): string {
  if (score == null) {
    return `<div class="gauge-wrap" data-report-gauge>
      <svg width="170" height="170" viewBox="0 0 170 170">
        <circle cx="85" cy="85" r="68" fill="none" stroke="var(--hair)" stroke-width="13"/>
        <text x="85" y="92" text-anchor="middle" font-family="JetBrains Mono" font-size="20" fill="var(--faint)">n/a</text>
      </svg>
      <div class="gauge-label">${esc(POSTURE_SCORE_LABEL)}</div>
      <div class="gauge-cap">Not scored yet</div>
    </div>`;
  }
  const circ = 2 * Math.PI * 68; // ~427
  const offset = Math.round(circ * (1 - score / 100));
  const tone = score >= 80 ? "var(--green)" : score >= 50 ? "var(--amber)" : "var(--red)";
  return `<div class="gauge-wrap" data-report-gauge data-report-score="${score}">
    <svg width="170" height="170" viewBox="0 0 170 170">
      <circle cx="85" cy="85" r="68" fill="none" stroke="var(--hair)" stroke-width="13"/>
      <circle cx="85" cy="85" r="68" fill="none" stroke="${tone}" stroke-width="13" stroke-linecap="round" stroke-dasharray="${Math.round(circ)}" stroke-dashoffset="${offset}" transform="rotate(-90 85 85)"/>
      <text x="85" y="80" text-anchor="middle" font-family="JetBrains Mono" font-size="44" font-weight="600" fill="var(--text)">${score}</text>
      <text x="85" y="103" text-anchor="middle" font-family="JetBrains Mono" font-size="10" letter-spacing="2" fill="var(--faint)">/ 100</text>
    </svg>
    <div class="gauge-label">${esc(POSTURE_SCORE_LABEL)}</div>
    <div class="gauge-cap">Deterministic · higher is better${grade ? ` · grade ${esc(grade)}` : ""}</div>
  </div>`;
}

// The "how this is scored" breakdown table for the report: each assessed check,
// its grade, fixed weight, and the points it contributes to the score.
function scoreBreakdown(model: ReportModel): string {
  if (model.postureScore == null || model.postureBreakdown.length === 0) return "";
  const multiHost = new Set(model.postureBreakdown.map((b) => b.host)).size > 1;
  const rows = model.postureBreakdown
    .map(
      (b: CheckContribution) =>
        `<tr>${multiHost ? `<td class="mono" style="color:var(--faint)">${esc(b.host ?? "")}</td>` : ""}<td class="ck">${esc(b.label)}</td><td class="mono">${esc(b.grade)}</td><td class="mono" style="color:var(--sub)">${b.subScore}</td><td class="mono" style="color:var(--sub)">${b.weight}%</td><td class="mono">+${b.contribution.toFixed(1)}</td></tr>`
    )
    .join("");
  return `<div class="scorebox">
    <div class="bar">How the ${esc(POSTURE_SCORE_LABEL.toLowerCase())} is computed</div>
    <table class="ltable" style="margin-top:0">
      <thead><tr>${multiHost ? "<th>Host</th>" : ""}<th>Check</th><th style="width:54px">Grade</th><th style="width:64px">Sub-score</th><th style="width:60px">Weight</th><th style="width:60px">Adds</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
    ${
      model.perDomainScores.length > 1
        ? `<div class="score-domains">Per domain: ${model.perDomainScores.map((d) => `${esc(d.domain)} ${d.score == null ? "n/a" : d.score}`).join(" · ")}</div>`
        : ""
    }
    <div class="score-note">Grade to sub-score: A 100, B 85, C 70, D 55, F 20. ${esc(model.scoreAggregateNote)} Each check counts once per unique domain, with no fractional split across duplicate site rows. Score = ${model.postureScore} / 100, higher is better.</div>
  </div>`;
}

// Findings closed by a real passing re-scan, with the verifying scan as proof.
function resolvedBlock(model: ReportModel): string {
  if (!model.resolved.length) return "";
  const rows = model.resolved
    .map(
      (r) =>
        `<tr><td class="mono" style="color:var(--green)">resolved ${esc(r.resolvedOn)}</td><td>${esc(r.title)}</td><td class="mono" style="color:var(--sub);font-size:10.5px">${esc(r.note)}</td></tr>`
    )
    .join("");
  return `<div style="margin-top:18px">
    <div class="bar"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" style="vertical-align:-2px"><path d="M5 12.5l4.5 4.5L19 7" stroke="var(--green)" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg> Verified resolutions</div>
    <p class="lead" style="font-size:12px">These findings were closed automatically by a passing re-scan; each carries the verifying scan as evidence, not a manual dismissal.</p>
    <table class="ltable" style="margin-top:6px"><thead><tr><th style="width:120px">Resolved</th><th>Finding</th><th>Verification</th></tr></thead><tbody>${rows}</tbody></table>
  </div>`;
}

// Posture trend over time, from real sweep snapshots. Below two scored points it
// renders an honest insufficient-history note instead of a misleading line, so a
// brand-new client's report degrades gracefully.
function trendSection(model: ReportModel): string {
  const pts = model.trend.points;
  const scored = pts.filter((p) => p.score != null);
  if (!model.trend.enough || scored.length < 2) {
    return `<div class="eyebrow">Posture trend</div>
    <h2 class="sec">Posture over time</h2>
    <p class="lead">Not enough history yet to plot a trend: at least two completed sweeps are needed.${scored.length === 1 ? " One sweep is on record so far." : ""} As scheduled sweeps accumulate, this section will chart the posture score and open-finding count over time.</p>
    ${resolvedBlock(model)}`;
  }
  const W = 620;
  const H = 150;
  const PAD = 8;
  // One consistent display window: the chart, the "N most recent sweeps" count, the
  // peak label and the table all describe the SAME points, so the label can never
  // claim more sweeps than the rows show or a peak from a row that is not listed.
  const shown = pts.slice(-8);
  const shownScored = shown.filter((p) => p.score != null);
  const n = shown.length;
  const x = (i: number) => (n === 1 ? W / 2 : PAD + (i * (W - 2 * PAD)) / (n - 1));
  const yScore = (v: number) => PAD + (1 - v / 100) * (H - 2 * PAD);
  const maxOpen = Math.max(1, ...shown.map((p) => p.open));
  const yOpen = (v: number) => PAD + (1 - v / maxOpen) * (H - 2 * PAD);
  const scoreLine = shown
    .map((p, i) => (p.score == null ? null : `${x(i).toFixed(1)},${yScore(p.score).toFixed(1)}`))
    .filter(Boolean)
    .join(" ");
  const openLine = shown.map((p, i) => `${x(i).toFixed(1)},${yOpen(p.open).toFixed(1)}`).join(" ");
  const first = (shownScored[0]?.score ?? scored[0].score) as number;
  const last = (shownScored[shownScored.length - 1]?.score ?? scored[scored.length - 1].score) as number;
  const delta = last - first;
  const rows = shown
    .map(
      (p) =>
        `<tr><td class="mono" style="color:var(--sub)">${esc(p.at)}</td><td class="mono">${p.score == null ? "n/a" : p.score}</td><td class="mono">${esc(p.grade ?? "n/a")}</td><td class="mono">${p.open}</td></tr>`
    )
    .join("");
  return `<div class="eyebrow">Posture trend</div>
    <h2 class="sec">Posture over time</h2>
    <p class="lead">The posture score and open-finding count across the ${n} most recent sweep${n === 1 ? "" : "s"} on record. The score has ${delta === 0 ? "held steady" : delta > 0 ? `improved by ${delta} point${delta === 1 ? "" : "s"}` : `declined by ${Math.abs(delta)} point${Math.abs(delta) === 1 ? "" : "s"}`} over this window.</p>
    <svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" preserveAspectRatio="none" style="margin:6px 0 10px">
      <line x1="${PAD}" y1="${yScore(50).toFixed(1)}" x2="${W - PAD}" y2="${yScore(50).toFixed(1)}" stroke="var(--hair)" stroke-width="1" stroke-dasharray="3 4"/>
      <polyline points="${openLine}" fill="none" stroke="var(--sub)" stroke-width="1.4" stroke-linejoin="round"/>
      <polyline points="${scoreLine}" fill="none" stroke="${delta < 0 ? "var(--red)" : "var(--green)"}" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round"/>
    </svg>
    <div class="score-note">Solid line: posture score (0 to 100, higher is better). Faint line: open-finding count (peak ${maxOpen}). Real sweep snapshots only.</div>
    <table class="ltable" style="margin-top:10px"><thead><tr><th>Sweep date</th><th style="width:64px">Score</th><th style="width:54px">Grade</th><th style="width:90px">Open findings</th></tr></thead><tbody>${rows}</tbody></table>
    ${resolvedBlock(model)}`;
}

// Layer 2 posture: a compact trend over the per-sweep Layer 2 snapshots, the current
// per-capability states, and the remediation roadmap (each open Layer 2 finding with
// its concrete fix and the honest "resolves on the next clean scan" tracking state).
// Below the minimum it renders an honest insufficient-history note. Degrades
// gracefully on both profiles.
function STATE_WORD(s: string): string {
  return s === "found" ? "Findings open" : s === "clean" ? "Clean" : s === "unavailable" ? "Unavailable" : "Roadmap";
}
function layer2Section(model: ReportModel): string {
  const t = model.layer2Trend;
  const capRows = t.capabilities
    .map((c) => {
      const cls = c.state === "found" ? "sev-high" : c.state === "clean" ? "sev-pass" : c.state === "unavailable" ? "sev-med" : "sev-low";
      const openLbl = c.state === "found" ? `${c.openFindings} open` : c.state === "unavailable" ? "gap" : c.state === "roadmap" ? "not yet wired" : "0";
      return `<tr><td>${esc(c.label)}</td><td><span class="sevchip ${cls}">${STATE_WORD(c.state)}</span></td><td class="mono">${esc(openLbl)}</td></tr>`;
    })
    .join("");
  const capTable = t.capabilities.length
    ? `<table class="ltable" style="margin-top:8px"><thead><tr><th>Capability</th><th style="width:120px">State</th><th style="width:110px">Open</th></tr></thead><tbody>${capRows}</tbody></table>`
    : `<p class="lead">No Layer 2 capability has recorded a state for this scope yet.</p>`;

  let trendBlock: string;
  if (!t.enough) {
    trendBlock = `<p class="lead">Not enough history yet to plot a Layer 2 trend: at least two completed sweeps are needed.${t.points.length === 1 ? " One sweep is on record so far." : ""} As scheduled sweeps accumulate, this section will chart how many capabilities are covered (found or clean) versus unavailable, and the open Layer 2 finding count, over time.</p>`;
  } else {
    const shown = t.points.slice(-8);
    const rows = shown
      .map((p) => `<tr><td class="mono" style="color:var(--sub)">${esc(p.at)}</td><td class="mono">${p.covered}</td><td class="mono">${p.found}</td><td class="mono">${p.clean}</td><td class="mono">${p.unavailable}</td><td class="mono">${p.openFindings}</td></tr>`)
      .join("");
    const firstOpen = shown[0].openFindings;
    const lastOpen = shown[shown.length - 1].openFindings;
    const d = lastOpen - firstOpen;
    trendBlock = `<p class="lead">Layer 2 coverage and open findings across the ${shown.length} most recent sweep${shown.length === 1 ? "" : "s"}. The open Layer 2 finding count has ${d === 0 ? "held steady" : d < 0 ? `fallen by ${Math.abs(d)}` : `risen by ${d}`} over this window. Covered means a scan actually ran (found or clean); unavailable means the scan could not run, never a clean bill.</p>
    <table class="ltable" style="margin-top:8px"><thead><tr><th>Sweep date</th><th style="width:70px">Covered</th><th style="width:70px">Found</th><th style="width:60px">Clean</th><th style="width:84px">Unavailable</th><th style="width:96px">Open findings</th></tr></thead><tbody>${rows}</tbody></table>`;
  }

  const roadmap = model.layer2Roadmap;
  const roadmapBlock = roadmap.length
    ? `<h3 style="margin-top:14px;font-size:13px">Layer 2 remediation roadmap</h3>
       <p class="lead">Each open Layer 2 finding with its concrete remediation step and how it closes. The verification loop resolves each one automatically on the next clean scan, with the verifying scan stored as proof.</p>
       <table class="ltable" style="margin-top:6px"><thead><tr><th style="width:52px">ID</th><th>Finding</th><th style="width:64px">Severity</th><th>Remediation and tracking</th></tr></thead><tbody>${roadmap
        .map((r) => `<tr><td class="mono">${esc(r.fid)}</td><td>${esc(r.title)}<div class="mono" style="color:var(--sub);font-size:10px;margin-top:2px">${esc(r.capability)}</div>${r.kevEpss ? `<div class="mono" style="font-size:10px;margin-top:2px;color:${/on CISA KEV/.test(r.kevEpss) ? "var(--red)" : "var(--sub)"}">${esc(r.kevEpss)}</div>` : ""}</td><td><span class="sevchip ${r.sevClass}">${esc(r.sevLabel)}</span></td><td style="font-size:10.5px">${esc(r.remediation)}<div style="color:var(--green);margin-top:3px">${esc(r.tracking)}</div></td></tr>`)
        .join("")}</tbody></table>`
    : `<h3 style="margin-top:14px;font-size:13px">Layer 2 remediation roadmap</h3><p class="lead">No open Layer 2 findings for this scope: every Layer 2 capability that ran is clean or carries an honest roadmap state.</p>`;

  return `<div class="eyebrow">Layer 2 posture</div>
    <h2 class="sec">Layer 2 capabilities over time</h2>
    ${trendBlock}
    <h3 style="margin-top:14px;font-size:13px">Current capability states</h3>
    ${capTable}
    ${roadmapBlock}`;
}

// The Layer 2 SCA/SBOM dependency-reachability readout (is the package even used), from
// the dependency tree + a static import scan. This is usage context, NOT exploitability
// (a call-path proof is a separate Layer 3 analysis). Sourced from vuln-scan (SCA) and
// the SBOM split, so it renders honestly even where the Trivy inventory is unavailable
// but npm-audit ran. Used in the generated and unavailable SBOM branches.
function sbomReachBlock(sb: ReportModel["sbom"]): string {
  const rc = sb.reachability;
  if (!rc.available) {
    return `<div class="comp-note" style="margin-top:12px">Dependency reachability context (is the package even used) could not be read in this environment, so no direct-versus-transitive split is asserted. This is dependency usage, not an exploitability verdict.</div>`;
  }
  const splitLine =
    rc.npmLibraries > 0
      ? `Across ${rc.npmLibraries} npm library components: <b>${rc.directImported}</b> direct and imported, ${rc.transitive} transitive, ${rc.presentNotImported} present but not imported, ${rc.unknown} reachability unknown. `
      : `The dependency tree and the source import scan were read; the Trivy component inventory is not available in this environment, so no per-component direct-versus-transitive split is shown. `;
  const framing = rc.scaRan
    ? rc.scaFindings === 0
      ? `No reachable vulnerabilities: software composition analysis found no CVEs across the dependency tree, so the dependency counts here are context on the dependency surface, not a finding. `
      : `${rc.reachableVulns} of the ${rc.scaFindings} open vulnerabilities sit on directly imported direct dependencies; the priority queue leads with the reachable ones ahead of transitive findings of the same severity. `
    : "";
  return `<div style="margin-top:12px"><b>Dependency reachability.</b> Is the package even used, from the real dependency tree and a static import scan of the estate's own source. This is usage context, not an exploitability verdict (proving a flaw is reachable on a call path is a separate Layer 3 analysis). ${splitLine}${framing}${rc.directCount} direct dependencies are declared and ${rc.importedCount} distinct packages are imported by the source.</div>${kevEpssBlock(rc.kev)}`;
}

// The end-of-life (EOL) context inside the os-patch section, on BOTH profiles: estate is
// the box's OS release and Node runtime; a client is the outside-in service versions its
// domains disclose in headers. Honest: not-disclosed is never a guess, a feed outage
// reads unavailable, and the base os-patch result is never dropped. Part C.
function osEolBlock(eol: ReportModel["osPatch"]["eol"], scope: "estate" | "client"): string {
  const lead = scope === "estate"
    ? "the box's own OS release and Node runtime"
    : "the service versions this client's domains disclose in their Server and X-Powered-By headers (web server, PHP, framework)";
  if (!eol.assessed) {
    return `<div class="comp-note" style="margin-top:14px"><b>End-of-life (EOL) context.</b> Not yet checked for this ${scope}. The next sweep checks ${lead} against endoflife.date and flags any that are end-of-life or behind. This is a deterministic lifecycle check; a version that is not disclosed reads "version not disclosed", never a guess.</div>`;
  }
  if (!eol.available) {
    return `<div class="comp-note" style="margin-top:14px"><b>End-of-life (EOL) context.</b> The endoflife.date feed was unavailable this sweep, so no EOL comparison is asserted (the os-patch result above stands). Reason: ${esc(eol.reason ?? "feed unreachable")}.</div>`;
  }
  const rows = eol.items
    .map((i) => {
      const cls = i.status === "eol" ? "sev-high" : i.status === "outdated" ? "sev-med" : i.status === "not-disclosed" || i.status === "unknown" ? "sev-na" : "sev-pass";
      const label = i.status === "eol" ? `END OF LIFE${i.eolDate ? ` (since ${esc(i.eolDate)})` : ""}` : i.status === "outdated" ? `outdated (latest ${esc(i.latestCycle ?? "?")})` : i.status === "not-disclosed" ? "version not disclosed" : i.status === "unknown" ? "no EOL data" : "current";
      return `<tr><td class="ft">${esc(i.product)}${i.version ? ` ${esc(i.version)}` : ""}${i.domain ? `<div class="mono" style="font-size:10px;color:var(--faint);margin-top:2px">${esc(i.domain)}</div>` : ""}</td><td class="mono" style="font-size:10px;color:var(--faint)">${esc(i.source)}</td><td><span class="sevchip ${cls}">${label}</span></td></tr>`;
    })
    .join("");
  const summary = eol.items.length
    ? `<b>${eol.eolCount}</b> end-of-life, <b>${eol.outdatedCount}</b> outdated, ${eol.notDisclosedCount} not disclosed across ${eol.items.length} ${scope === "estate" ? "runtime/OS component(s)" : "disclosed service(s)"}.`
    : scope === "estate" ? "No OS release or Node runtime version could be read." : "No service version was disclosed in the in-scope domains' headers.";
  return `<div style="margin-top:14px"><b>End-of-life (EOL) context.</b> ${esc(scope === "estate" ? "The box's own OS release and Node runtime, checked against endoflife.date." : "The service versions this client's domains disclose in their headers, checked outside-in against endoflife.date.")} ${summary} A deterministic lifecycle check; a version that is not disclosed reads "version not disclosed", never a guess.</div>
    ${eol.items.length ? `<table class="ftable"><thead><tr><th>Component</th><th>Source</th><th style="width:160px">Lifecycle</th></tr></thead><tbody>${rows}</tbody></table>` : ""}
    <div class="comp-note" style="margin-top:8px">EOL context maps to CIS Control 7 (Continuous Vulnerability Management) and NIST SP 800-53 SI-2. It extends the os-patch posture above and does not move the security posture score.</div>`;
}

// The KEV + EPSS prioritization readout: which CVEs are exploited in the wild (CISA KEV)
// and the EPSS probabilities, with honest availability. Renders nothing when there were
// no CVEs to enrich, an honest unavailable note when a feed was unreachable, and the real
// counts when the feeds were read. Used in the SBOM/SCA section.
function kevEpssBlock(kev: ReportModel["sbom"]["reachability"]["kev"]): string {
  if (!kev.attempted || kev.cveCount === 0) return "";
  if (!kev.kevAvailable && !kev.epssAvailable) {
    return `<div class="comp-note" style="margin-top:8px"><b>Exploitation prioritization (KEV + EPSS).</b> The enrichment feeds were unavailable this sweep, so no exploited-in-the-wild or EPSS context is asserted. The ${kev.cveCount} base CVE finding${kev.cveCount === 1 ? "" : "s"} stand unchanged. Reason: ${esc(kev.reason ?? "feed unreachable")}.</div>`;
  }
  const kevPart = kev.kevAvailable
    ? `<b>${kev.kevCount}</b> of the ${kev.cveCount} CVE finding${kev.cveCount === 1 ? "" : "s"} ${kev.kevCount === 1 ? "is" : "are"} on the CISA KEV catalog (exploited in the wild)`
    : `the CISA KEV feed was unavailable this sweep (${esc(kev.reason ?? "feed unreachable")})`;
  const epssPart = kev.epssAvailable
    ? "and each CVE carries its EPSS probability and percentile"
    : `and the EPSS feed was unavailable this sweep (${esc(kev.reason ?? "feed unreachable")})`;
  return `<div class="comp-note" style="margin-top:8px"><b>Exploitation prioritization (KEV + EPSS).</b> ${kevPart} ${epssPart}. The remediation roadmap leads with KEV-listed CVEs, then severity and EPSS within a tier. A CVE absent from EPSS reads as no EPSS data, never zero risk.</div>`;
}

// Quantum readiness (crypto-probe): a Layer 1 outside-in readout from real
// transport data, present in BOTH profiles. Honest "not assessed" per sub-signal
// and a degrade-gracefully empty state. A separate readiness dimension; it does
// not move the posture score (stated in copy). Never asserts cryptographic safety.
function quantumSection(model: ReportModel): string {
  const q = model.quantum;
  const targets = `Migration targets (NIST PQC): key establishment ${esc(q.migrationTargets.keyEstablishment)}; signatures ${esc(q.migrationTargets.signatures)}.`;
  const boundary = `<p class="lead" data-qr-boundary style="font-size:11px;color:var(--sub)">${esc(q.boundary)} Quantum readiness is a separate readiness dimension and does not change the security posture score.</p>`;
  if (!q.enough) {
    return `<div class="eyebrow">Quantum readiness</div>
    <h2 class="sec">Post-quantum exposure (assessment)</h2>
    <p class="lead">Not enough transport signal yet to assess quantum readiness: run a sweep so a domain's TLS is read. ${esc(targets)}</p>
    ${boundary}`;
  }
  const rows = q.readouts
    .map(
      (d) =>
        `<tr><td class="mono">${esc(d.domain)}</td><td class="mono">${esc(d.tlsVersion.value)}</td><td class="mono">${esc(d.keyExchange.value)}</td><td class="mono">${esc(d.certificate.value)}</td><td class="mono">${esc(d.signatureAlgorithm.value)}</td><td class="mono" style="color:${d.status === "exposed" ? "var(--amber)" : "var(--faint)"}">${esc(d.statusLine)}</td></tr>`
    )
    .join("");
  return `<div class="eyebrow">Quantum readiness</div>
    <h2 class="sec">Post-quantum exposure (assessment)</h2>
    <p class="lead">${esc(q.headline)}. Every domain assessed uses classical key exchange, which is not quantum-resistant: traffic captured today can be decrypted once a cryptographically relevant quantum computer exists (harvest-now-decrypt-later). ${esc(targets)}</p>
    <table class="ltable" style="margin-top:10px"><thead><tr><th>Domain</th><th>TLS</th><th>Key exchange</th><th>Certificate key</th><th>Signature alg</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table>
    ${boundary}`;
}

function evidenceBlock(lines: EvLine[]): string {
  if (!lines.length) return `<span class="muted">no evidence captured</span>`;
  return lines
    .map((l) => `<div><span class="ek${l.cls === "miss" ? " miss" : ""}">${esc(l.k)}</span><span class="${l.cls ?? ""}">${esc(l.v)}</span></div>`)
    .join("");
}

function findingCard(f: ReportFinding): string {
  const sevRow = `<div class="f-row"><div class="f-k">Severity</div><div class="f-v"><b>${esc(f.severityLine.split(".")[0])}.</b> <span class="muted">${esc(f.severityLine.slice(f.severityLine.indexOf(".") + 1).trim())}</span></div></div>`;
  // Curated CVSS-style vector on its own row, labelled exactly as on the page.
  const cvssClarifier = f.cvssClarify
    ? `<div class="muted" style="font-size:10.5px;margin-top:2px">Severity is the business priority for this finding; the CVSS-style line is the technical impact class for this finding type, and they can differ.</div>`
    : "";
  const cvssRow = f.cvssVector
    ? `<div class="f-row"><div class="f-k">CVSS-style</div><div class="f-v"><span class="mono">${esc(f.cvssVector)}</span><div class="muted" style="font-size:11px;margin-top:2px">${esc(f.cvssBand ?? "")}</div><div class="muted" style="font-size:10.5px;margin-top:2px">Curated assessment for this class of finding, not a scanned CVE score.</div>${cvssClarifier}</div></div>`
    : "";
  // Affected asset, to the same depth as the detail page. A host-internal finding (an
  // estate/platform finding such as crowdsec, SAST or SCA) has no external domain,
  // endpoint or IP, so it reads ONE honest line attributed to the estate, never three
  // bare n/a fields and no dangling "not scored yet" posture row.
  const affectedRow = f.affected.hostInternal
    ? `<div class="f-row"><div class="f-k">Affected asset</div><div class="f-v">
      <div class="mono" style="font-size:11px">${esc(f.attribution.label)}</div>
      <div class="muted" style="font-size:11px;margin-top:2px">Host-internal finding on the estate's own infrastructure (${esc(f.affected.scope)}); no external domain, endpoint or IP applies.</div>
    </div></div>`
    : `<div class="f-row"><div class="f-k">Affected asset</div><div class="f-v">
      <div class="mono" style="font-size:11px">${esc(f.affected.host ? f.affected.host : "n/a")} · ${esc(f.affected.endpoint)}</div>
      <div class="muted" style="font-size:11px;margin-top:2px">ip (observed): <span class="mono">${esc(f.affected.ip)}</span> · ${esc(f.affected.scope)}</div>
      <div class="muted" style="font-size:11px;margin-top:2px">site security posture score: ${esc(f.affected.postureScore)}</div>
    </div></div>`;
  const methodRow = f.method ? `<div class="f-row"><div class="f-k">Method</div><div class="f-v">${esc(f.method)}</div></div>` : "";
  const evRow = f.evidence.length ? `<div class="f-row"><div class="f-k">Evidence</div><div class="f-v ev">${evidenceBlock(f.evidence)}</div></div>` : "";
  const steps = f.remediation.map((s) => `<li>${esc(s)}</li>`).join("");
  const remRow = `<div class="f-row"><div class="f-k">Remediation</div><div class="f-v"><ol class="steps">${steps}</ol></div></div>`;
  const ctrlRow = `<div class="f-row"><div class="f-k">Controls</div><div class="f-v ctrlmap">${f.controls.map((c) => `<span class="ctrl">${esc(c)}</span>`).join("")}</div></div>`;
  const refRow = f.references.length
    ? `<div class="f-row"><div class="f-k">References</div><div class="f-v refs">${f.references.map((r) => `<span class="ref"><b>${esc(r.label)}</b> ${esc(r.control)}</span>`).join("")}</div></div>`
    : "";
  const histRow = `<div class="f-row"><div class="f-k">History</div><div class="f-v"><span class="muted">first seen</span> ${esc(f.history.firstSeen)} · <span class="muted">asset scans</span> ${esc(f.history.scans)} · <span class="muted">prior occurrences</span> ${esc(f.history.prior)}</div></div>`;
  const verifyRow = `<div class="f-row"><div class="f-k">Verification</div><div class="f-v verify"><span class="vstate">${esc(f.verifyLabel)}</span>${f.verifyNote ? " " + esc(f.verifyNote) : ""}</div></div>`;
  // The owning client/brand (or the explicit estate label) as a prominent chip on
  // the finding card, so the report attributes every finding unambiguously.
  const attrChip = `<span class="attr-chip ${f.attribution.kind === "estate" ? "attr-estate" : "attr-client"}">${esc(f.attribution.label)}</span>`;
  return `<div class="finding">
    <div class="f-head">
      <div class="f-rail ${f.rail}"></div>
      <div>
        <div class="f-attr">${attrChip}</div>
        <div class="f-title">${esc(f.title)}</div>
        <div class="f-tags">${esc(f.tags)}</div>
      </div>
      <div class="f-score"><div class="cvss" style="color:${f.scoreColorVar}">${esc(f.scoreBig)}</div><div class="cvss-l">${esc(f.scoreLabel)}</div></div>
    </div>
    <div class="f-body">
      ${sevRow}
      ${cvssRow}
      ${affectedRow}
      ${methodRow}
      ${evRow}
      <div class="f-row"><div class="f-k">Why it matters</div><div class="f-v">${esc(f.why)}</div></div>
      ${remRow}
      ${ctrlRow}
      ${refRow}
      ${histRow}
      ${verifyRow}
    </div>
  </div>`;
}

function postureTable(site: ReportSite): string {
  const rows = site.checks
    .map((c) => {
      const chip = c.grade === "n/a" ? `<span class="gradechip g-na">n/a</span>` : `<div class="gradechip g-${esc(c.grade.toUpperCase())}">${esc(c.grade.toUpperCase())}</div>`;
      return `<tr><td>${chip}</td><td class="ck">${esc(c.label)}</td><td class="desc">${esc(c.result)}</td><td><span class="sevchip ${c.sevClass}">${esc(c.sevLabel)}</span></td></tr>`;
    })
    .join("");
  return `<table class="ltable"><thead><tr><th style="width:32px">Grade</th><th>Check</th><th>Result</th><th style="width:64px">Band</th></tr></thead><tbody>${rows}</tbody></table>`;
}

function rawBlock(site: ReportSite, date: string): string {
  const lines = site.raw
    .map((l) => `<span class="ck">${esc(l.k.padEnd(10))}</span> ${l.cls ? `<span class="${l.cls}">${esc(l.v)}</span>` : esc(l.v)}`)
    .join("\n");
  return `<div class="appbox">
    <div class="bar">Raw scan record · ${esc(site.host)} · ${esc(date)}</div>
    <pre>${lines}</pre>
  </div>`;
}

export function renderReportHtml(model: ReportModel): string {
  const pages: string[] = [];

  // ---- exec summary ----
  const sevTiles = [
    { cls: "crit", n: model.counts.critical, t: "Critical" },
    { cls: "high", n: model.counts.high, t: "High" },
    { cls: "med", n: model.counts.medium, t: "Medium" },
    { cls: "low", n: model.counts.low, t: "Low" },
    { cls: "info", n: model.counts.info, t: "Info" },
  ]
    .map((s) => `<div class="sev ${s.cls}"><div class="n">${s.n}</div><div class="t">${s.t}</div><div class="bar"></div></div>`)
    .join("");
  const gd = (["A", "B", "C", "D", "F"] as const)
    .map((g) => `<div class="gd ${g}"><div class="g">${g}</div><div class="c">${model.gradeDist[g] ?? 0}</div></div>`)
    .join("");
  const execLead = model.empty
    ? esc(model.emptyReason ?? "No completed assessment yet.")
    : `${esc(model.name)} was assessed from the outside in across the in-scope ${model.domains.length === 1 ? "domain" : "domains"}. The figures below are derived from the real reconciled findings and the per-check grades captured on the latest scan. None of the findings are actively exploited; all are configuration gaps with clear, low-cost fixes.`;
  const narrativeHtml = model.narrative.map((p) => `<p>${esc(p)}</p>`).join("");

  pages.push(`<section class="page" data-report-section="exec">
    <div class="eyebrow">Executive summary</div>
    <h2 class="sec">Posture at a glance</h2>
    <p class="lead">${execLead}</p>
    <div class="exec-top">
      ${gauge(model.postureScore, model.postureGrade)}
      <div>
        <div class="sev-grid">${sevTiles}</div>
        <div class="gradedist">${gd}</div>
      </div>
    </div>
    ${scoreBreakdown(model)}
    <div class="narrative">
      <div class="by"><svg width="13" height="13" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="9" stroke="var(--cyan)" stroke-width="1.6"/><circle cx="12" cy="12" r="3.4" fill="var(--cyan)"/></svg> Argus assessment</div>
      ${narrativeHtml}
    </div>
    {{FOOT}}
  </section>`);

  // ---- posture trend over time (real snapshots; degrades gracefully) ----
  pages.push(`<section class="page" data-report-section="trend">
    ${trendSection(model)}
    {{FOOT}}
  </section>`);

  // ---- Layer 2 posture trend + remediation roadmap (both profiles; degrades) ----
  pages.push(`<section class="page" data-report-section="layer2">
    ${layer2Section(model)}
    {{FOOT}}
  </section>`);

  // ---- quantum readiness (crypto-probe, both profiles; degrades gracefully) ----
  pages.push(`<section class="page" data-report-section="quantum">
    ${quantumSection(model)}
    {{FOOT}}
  </section>`);

  // ---- scope & methodology (mandatory, fixed honest copy) ----
  pages.push(`<section class="page" data-report-section="scope">
    <div class="eyebrow">Scope &amp; methodology</div>
    <h2 class="sec">What was tested, and what was not</h2>
    <p class="lead">This is an external posture assessment. It evaluates the public-facing surface of the in-scope ${model.domains.length === 1 ? "domain" : "domains"} using active reconnaissance and configuration analysis. It is not a penetration test: no exploitation, lateral movement, or internal access was attempted.</p>
    <div class="cols2">
      <div class="scard assessed">
        <h3><svg width="15" height="15" viewBox="0 0 24 24" fill="none"><path d="M5 12.5l4.5 4.5L19 7" stroke="var(--green)" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg> Assessed</h3>
        <div class="h-sub">Layer 1 · external posture, live</div>
        <ul class="clist">
          <li><span class="dot g"></span> Web response headers (OWASP secure-header set) <span class="lyr">HTTP</span></li>
          <li><span class="dot g"></span> Transport security: TLS version, cipher, certificate chain <span class="lyr">TLS</span></li>
          <li><span class="dot g"></span> Email authentication: SPF, DKIM, DMARC <span class="lyr">DNS-TXT</span></li>
          <li><span class="dot g"></span> DNS integrity: DNSSEC, CAA, takeover-prone CNAMEs <span class="lyr">DNS</span></li>
          <li><span class="dot g"></span> Attack surface: subdomain enumeration (CT logs), exposed ports <span class="lyr">SURFACE</span></li>
        </ul>
      </div>
      <div class="scard notassessed">
        <h3><svg width="15" height="15" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="9" stroke="var(--faint)" stroke-width="1.8"/><path d="M9 12h6" stroke="var(--faint)" stroke-width="1.8" stroke-linecap="round"/></svg> Not assessed</h3>
        <div class="h-sub">Pending later layers</div>
        <ul class="clist">
          <li><span class="dot n"></span> Host telemetry: file integrity, malware, runtime intrusion <span class="lyr">LAYER 2</span></li>
          <li><span class="dot n"></span> Internal configuration &amp; compliance posture <span class="lyr">LAYER 2</span></li>
          <li><span class="dot n"></span> Vulnerability exploitation &amp; attack-path validation <span class="lyr">LAYER 3</span></li>
          <li><span class="dot n"></span> Credential, identity, and access review <span class="lyr">LAYER 2</span></li>
          <li><span class="dot n"></span> Fix verification by re-test <span class="lyr">LAYER 3</span></li>
        </ul>
      </div>
    </div>
    <div class="authbox">
      <b>Authorization.</b> Active checks were limited to the operator-registered in-scope ${model.domains.length === 1 ? "domain" : "domains"} and their own infrastructure. Subdomain discovery used passive certificate-transparency logs. Port checks were connect-only on common ports against authorized targets. No arbitrary hosts were scanned. <b>Method.</b> Each check observes a live response or DNS record and grades it against a documented rubric; findings carry the raw evidence used to grade them.
    </div>
    {{FOOT}}
  </section>`);

  // ---- results overview: posture by check + findings index ----
  let resultsBody: string;
  if (model.empty) {
    resultsBody = `<p class="lead">No completed scan is on record for this ${model.scope === "client" ? "client" : "estate"}, so there are no per-check grades to report. ${esc(model.emptyReason ?? "")}</p>`;
  } else {
    const tables = model.sites
      .map((s) => `${model.sites.length > 1 ? `<div class="mono" style="font-size:11px;color:var(--sub);margin-top:16px">${esc(s.host)}</div>` : ""}${postureTable(s)}`)
      .join("");
    const indexRows = model.index.length
      ? model.index
          .map(
            (r) =>
              `<tr><td class="fid">${esc(r.fid)}</td><td class="ft">${esc(r.title)}</td><td><span class="sevchip ${r.sevClass}">${esc(r.sevLabel)}</span></td><td class="mono" style="font-size:10px;color:${r.statusGreen ? "var(--green)" : "var(--sub)"}">${esc(r.status)}</td></tr>`
          )
          .join("")
      : `<tr><td colspan="4" class="desc" style="text-align:center;padding:18px">No open findings. The in-scope surface graded clean on the latest scan.</td></tr>`;
    resultsBody = `<h2 class="sec">Posture by check</h2>
      ${tables}
      <div class="rule"></div>
      <div class="eyebrow">Findings index</div>
      <h2 class="sec">${model.index.length} ${model.index.length === 1 ? "finding" : "findings"}</h2>
      <table class="ftable"><thead><tr><th style="width:74px">ID</th><th>Finding</th><th style="width:86px">Severity</th><th style="width:96px">Status</th></tr></thead><tbody>${indexRows}</tbody></table>`;
  }
  pages.push(`<section class="page" data-report-section="results">
    <div class="eyebrow">Results overview</div>
    ${resultsBody}
    {{FOOT}}
  </section>`);

  // ---- prioritized remediation roadmap ("fix this first") ----
  const roadmapBody = model.roadmap.length
    ? `<ol class="roadmap">${model.roadmap
        .map(
          (s: RoadmapStep) => `<li class="rm">
        <div class="rm-top"><span class="sevchip ${s.sevClass}">${esc(s.sevLabel)}</span><span class="rm-fid mono">${esc(s.fid)}</span><span class="rm-title">${esc(s.title)}</span></div>
        <div class="rm-rem">${esc(s.remediation)}</div>
        <div class="rm-ctrl">${s.controls.map((c) => `<span class="ctrl">${esc(c)}</span>`).join("")}</div>
      </li>`
        )
        .join("")}</ol>`
    : `<p class="lead">No open security findings: there is nothing to remediate. The in-scope surface graded clean on the latest scan.</p>`;
  pages.push(`<section class="page" data-report-section="roadmap">
    <div class="eyebrow">Remediation roadmap</div>
    <h2 class="sec">Fix this first</h2>
    <p class="lead">A consolidated, severity-ranked action plan derived from the real findings. Work top to bottom; each item carries its one-line remediation and the control families it satisfies, and maps to its detailed finding by id.</p>
    ${roadmapBody}
    {{FOOT}}
  </section>`);

  // ---- detailed findings ----
  // Chunk the cards across pages (two per page) so no findings page overflows A4
  // or orphans a card across a break; the section starts cleanly and continuation
  // pages are labelled. break-inside:avoid keeps each card whole.
  if (model.empty || !model.findings.length) {
    pages.push(`<section class="page" data-report-section="findings">
    <div class="eyebrow">Detailed findings</div>
    <h2 class="sec">Findings</h2>
    <p class="lead">${
      model.empty
        ? "No findings to detail until an assessment has completed."
        : "No open findings. The in-scope surface graded clean on the latest scan; transport and surface checks that passed are retained in the posture-by-check table."
    }</p>
    {{FOOT}}
  </section>`);
  } else {
    const FINDINGS_PER_PAGE = 2;
    const chunks: ReportFinding[][] = [];
    for (let i = 0; i < model.findings.length; i += FINDINGS_PER_PAGE) chunks.push(model.findings.slice(i, i + FINDINGS_PER_PAGE));
    chunks.forEach((chunk, ci) => {
      const head =
        ci === 0
          ? `<div class="eyebrow">Detailed findings</div><h2 class="sec">${model.findings.length} detailed ${model.findings.length === 1 ? "finding" : "findings"}</h2>`
          : `<div class="eyebrow">Detailed findings (continued)</div>`;
      const tail =
        ci === chunks.length - 1 && model.findingsTruncated > 0
          ? `<p class="lead" style="margin-top:14px">${model.findingsTruncated} further finding${model.findingsTruncated === 1 ? "" : "s"} ${model.findingsTruncated === 1 ? "is" : "are"} listed in the findings index above; the ${model.findings.length} highest-severity ${model.findings.length === 1 ? "finding is" : "findings are"} detailed here.</p>`
          : "";
      pages.push(`<section class="page" data-report-section="findings">
    ${head}
    ${chunk.map(findingCard).join("")}
    ${tail}
    {{FOOT}}
  </section>`);
    });
  }

  // ---- compliance mapping (computed from real findings) ----
  const statusColor = (s: string) => (s === "Mapped" ? "var(--green)" : s === "Partial" ? "var(--amber)" : "var(--faint)");
  const compCards = model.compliance
    .map((c) => {
      const failing = c.failingControls.length
        ? `<div class="comp-controls"><span class="cc-h" style="color:var(--red)">failing</span> ${c.failingControls
            .map((fc) => `<span class="fam">${esc(fc.ctrl)} <span style="color:var(--faint)">${fc.findings.map((x) => esc(model.fidById[x.id] ?? "")).filter(Boolean).join(",")}</span></span>`)
            .join("")}</div>`
        : "";
      const passing = c.passingControls.length
        ? `<div class="comp-controls"><span class="cc-h" style="color:var(--green)">passing</span> ${c.passingControls.map((p) => `<span class="fam">${esc(p)}</span>`).join("")}</div>`
        : "";
      return `<div class="comp"><div class="top"><div class="nm">${esc(c.framework)}</div><div class="st" style="color:${statusColor(c.status)}">${esc(c.status)}</div></div><div class="meta">${esc(c.coverage)}</div>${failing}${passing}</div>`;
    })
    .join("");
  pages.push(`<section class="page" data-report-section="compliance">
    <div class="eyebrow">Compliance alignment</div>
    <h2 class="sec">Framework mapping</h2>
    <p class="lead">${esc(model.complianceLead)}</p>
    <div class="comp-grid">${compCards}</div>
    <div class="comp-note">Status legend: <b>Mapped</b>: a control of this framework was directly tested in this assessment. <b>Partial</b>: some control families are touched by findings, but coverage is not a direct test of the framework. <b>Not in scope</b>: no control families touched, or outside the boundary of an external posture assessment. Codes shown with a finding id (F-NN) are failing; the rest passed. No statement here constitutes a certification, attestation, or audit opinion.</div>
    {{FOOT}}
  </section>`);

  // ---- operational & platform findings (estate report only) ----
  // A client never sees estate internals; the estate roll-up keeps its
  // operational findings here, clearly separated from the security findings.
  if (model.scope === "estate" && model.operational.length) {
    const opRows = model.operational
      .map(
        (o) =>
          `<tr><td><span class="sevchip ${o.sevLabel === "Critical" || o.sevLabel === "High" ? "sev-high" : o.sevLabel === "Medium" ? "sev-med" : "sev-low"}">${esc(o.sevLabel)}</span></td><td class="ft">${esc(o.title)}</td><td class="desc">${esc(o.detail)}</td></tr>`
      )
      .join("");
    pages.push(`<section class="page" data-report-section="operational">
    <div class="eyebrow">Operational &amp; platform</div>
    <h2 class="sec">Operational findings</h2>
    <p class="lead">These describe the platform's own onboarding and workflow state (registration, domain linking, automation), not an external security weakness. They are shown for the operator only and are excluded from client reports and from the security score, narrative, and roadmap above.</p>
    <table class="ftable"><thead><tr><th style="width:86px">Severity</th><th>Finding</th><th>Detail</th></tr></thead><tbody>${opRows}</tbody></table>
    {{FOOT}}
  </section>`);
  }

  // ---- Layer 2 capability coverage ----
  // Every external / Layer 2 capability with its true, scope-aware state, from the
  // same builder the live panels read. Present on BOTH profiles: the host-gated
  // capabilities read "roadmap" for a client (no estate data), live where the
  // capability is assessable for the caller today. So the report carries the full
  // capability map on every profile rather than silently dropping the host-gated set.
  {
    const stateLabel: Record<string, { t: string; cls: string }> = {
      live: { t: "Live", cls: "sev-pass" },
      available: { t: "Ready", cls: "sev-low" },
      unavailable: { t: "Unavailable", cls: "sev-med" },
      roadmap: { t: "Roadmap", cls: "sev-na" },
      "not-applicable": { t: "N/A", cls: "sev-na" },
    };
    const rows = model.capabilities
      .map((c) => {
        const s = stateLabel[c.state] ?? stateLabel.roadmap;
        const sub = [esc(c.watches), c.via ? esc(c.via) : "", c.detail ? esc(c.detail) : ""].filter(Boolean).join(" · ");
        // crowdsec carries an origin/scenario breakdown (community intel vs local
        // detections, top scenarios) on the estate; render it as honest extra lines.
        const breakdown = c.crowdsec
          ? `<div class="mono" style="font-size:10px;color:var(--sub);margin-top:3px;line-height:1.55">${crowdsecBreakdownLines(c.crowdsec).map((l) => esc(l)).join("<br>")}</div>`
          : "";
        return `<tr><td class="ft">${esc(c.name)}<div class="mono" style="font-size:10px;color:var(--faint);margin-top:3px;line-height:1.5">${sub}</div>${breakdown}</td><td><span class="sevchip ${s.cls}">${s.t}</span></td></tr>`;
      })
      .join("");
    pages.push(`<section class="page" data-report-section="capabilities">
    <div class="eyebrow">Layer 2 capability coverage</div>
    <h2 class="sec">Capability coverage</h2>
    <p class="lead">Every external and Layer 2 capability with its true state for this ${model.scope === "client" ? "client" : "estate"}. Live where the capability is assessable for ${model.scope === "client" ? "this client" : "the estate"} today, ready where it is set up but has not run, unavailable where a scan could not complete (never a clean bill), and roadmap where it needs the installable client-host agent that is not built yet. Nothing here is hidden on a client: the host-gated capabilities are shown honestly as roadmap rather than dropped.</p>
    <table class="ftable"><thead><tr><th>Capability</th><th style="width:120px">State</th></tr></thead><tbody>${rows}</tbody></table>
    <div class="comp-note" style="margin-top:12px">Capability coverage is a map of what each layer assesses, not a posture grade; it does not move the security posture score. A client never carries the estate's finding data: host-gated rows show the roadmap state with no counts.</div>
    {{FOOT}}
  </section>`);
  }

  // ---- software bill of materials (SBOM + VEX) ----
  // Estate-only as a live capability; a client sees the honest roadmap framing with
  // no estate inventory data. Always rendered so the profile parity is explicit.
  {
    const sb = model.sbom;
    let body: string;
    // (sbomReachBlock is defined just above the section pushes.)
    if (sb.state === "roadmap") {
      body = `<p class="lead">A software bill of materials for this client's hosting requires the installable client-host inventory agent, which is on the roadmap. Once a host is linked, its components, licenses and VEX status appear here. No inventory is asserted for an unhosted client.</p>`;
    } else if (sb.state === "pending") {
      body = `<p class="lead">No software bill of materials has been generated yet. Run a sweep so Trivy inventories the estate's own components; the inventory, license posture and VEX status will appear here.</p>`;
    } else if (sb.state === "unavailable") {
      body = `<p class="lead">A software bill of materials could not be generated: the inventory scanner (Trivy) could not run in this environment. No component inventory or VEX status is asserted, and no clean inventory is implied.</p>
        ${sbomReachBlock(sb)}`;
    } else {
      const vexBits = [
        sb.vex.affected ? `${sb.vex.affected} affected` : "",
        sb.vex.under_investigation ? `${sb.vex.under_investigation} under investigation` : "",
        sb.vex.fixed ? `${sb.vex.fixed} fixed` : "",
        sb.vex.not_affected ? `${sb.vex.not_affected} not affected` : "",
      ].filter(Boolean).join(", ") || "no known CVEs across the inventory";
      const licenseBits = sb.licenses.length
        ? sb.licenses.slice(0, 10).map((l) => `${esc(l.name)} <span style="color:var(--faint)">${l.count}</span>`).join(", ")
        : "no license resolved by the scanner for the inventoried components";
      const copyleft = sb.copyleft.length
        ? `<div class="comp-note" style="margin-top:8px">Copyleft / restrictive licenses present among the resolved subset: <b>${esc(sb.copyleft.join(", "))}</b>. Context, not a blanket alarm: a dual-licensed component (MIT OR GPL) can elect the permissive license with no copyleft obligation; an LGPL native library is acceptable for a self-hosted deployment that does not redistribute the binary; a data license (CC-BY) requires attribution only. Review redistribution obligations where redistribution applies. A licensing note, not an external security weakness.</div>`
        : `<div class="comp-note" style="margin-top:8px">No copyleft or restrictive licenses among the resolved subset.</div>`;
      body = `<p class="lead">A real CycloneDX inventory of the estate's own software, with a VEX status on every component carrying a known CVE. The CVEs are owned by vuln-scan; the SBOM annotates them. Unproven exploitability defaults to under investigation, never not affected.</p>
        <table class="ftable"><thead><tr><th>Inventory</th><th>Count</th></tr></thead><tbody>
          <tr><td class="ft">Components inventoried</td><td>${sb.componentCount}</td></tr>
          <tr><td class="ft">Language dependencies</td><td>${sb.library}</td></tr>
          <tr><td class="ft">OS packages</td><td>${sb.os}</td></tr>
          <tr><td class="ft">Components with known CVEs</td><td>${sb.withCves}</td></tr>
          <tr><td class="ft">VEX status</td><td>${esc(vexBits)}</td></tr>
        </tbody></table>
        ${sbomReachBlock(sb)}
        <div style="margin-top:12px"><b>License posture.</b> Licenses resolved for ${sb.licensedCount} of ${sb.componentCount} components; the distribution below and the copyleft assessment cover that resolved subset only, not the full inventory. ${licenseBits}</div>
        ${copyleft}
        <div class="comp-note" style="margin-top:12px">The complete bill of materials is exportable as a CycloneDX JSON artifact an auditor or client can consume. SBOM is a separate inventory dimension and does not move the security posture score.</div>`;
    }
    pages.push(`<section class="page" data-report-section="sbom">
    <div class="eyebrow">Software bill of materials</div>
    <h2 class="sec">SBOM &amp; VEX</h2>
    ${body}
    {{FOOT}}
  </section>`);
  }

  // ---- static application security testing (SAST) ----
  // Estate-only as a live capability; a client sees the honest roadmap framing. The
  // individual findings also appear in the findings index; this is the rollup.
  {
    const sa = model.sast;
    let body: string;
    if (sa.state === "roadmap") {
      body = `<p class="lead">Static analysis of this client's own source requires the installable client-host agent, which is on the roadmap. Code-level findings appear here once a host is linked. No code analysis is asserted for an unhosted client.</p>`;
    } else if (sa.state === "pending") {
      body = `<p class="lead">No static analysis has run yet. Run a sweep so Semgrep scans the estate's own source with the vendored offline ruleset; the code findings appear here and in the findings index.</p>`;
    } else if (sa.state === "unavailable") {
      body = `<p class="lead">Static analysis could not run: the scanner (Semgrep) or its vendored ruleset was not available in this environment. No code findings are asserted, and no clean bill is implied.</p>`;
    } else if (sa.state === "clean") {
      body = `<p class="lead">Static analysis ran cleanly against the estate's own source with the vendored offline ruleset and found no code security findings on the last scan. This is a real all-clear from a scan that completed, not an absence of scanning.</p>`;
    } else {
      const rules = sa.rules.length ? `<div style="margin-top:10px"><b>Rules that fired.</b> ${sa.rules.map((r) => `<code>${esc(r)}</code>`).join(", ")}</div>` : "";
      body = `<p class="lead">Static analysis of the estate's own source code with Semgrep and a vendored offline security ruleset found <b>${sa.findingCount}</b> code security finding${sa.findingCount === 1 ? "" : "s"}. Each is listed individually in the findings index with its rule and file location; the matched source line is never shown. Severity is aligned to the assessment scale.</p>${rules}
        <div class="comp-note" style="margin-top:12px">SAST inspects the code itself for security bugs (injection sinks, command execution, disabled certificate validation, weak crypto), a different layer from the SBOM and SCA component checks. It is a separate dimension and does not move the security posture score.</div>`;
    }
    pages.push(`<section class="page" data-report-section="sast">
    <div class="eyebrow">Static analysis</div>
    <h2 class="sec">SAST &amp; code security</h2>
    ${body}
    {{FOOT}}
  </section>`);
  }

  // ---- CIS configuration posture ----
  // Estate-only as a live capability; a client sees the honest roadmap framing. The
  // individual findings also feed the CIS row of the compliance panel.
  {
    const cp = model.configPosture;
    let body: string;
    if (cp.state === "roadmap") {
      body = `<p class="lead">CIS configuration-posture checks of this client's host require the installable client-host agent, which is on the roadmap. Host, container and OS configuration findings appear here once a host is linked. No configuration is asserted for an unhosted client.</p>`;
    } else if (cp.state === "pending") {
      body = `<p class="lead">No configuration-posture scan has run yet. Run a sweep so Trivy checks the estate's own host, container and OS configuration against CIS Benchmarks; the findings appear here, in the findings index, and in the CIS row of the compliance alignment.</p>`;
    } else if (cp.state === "unavailable") {
      body = `<p class="lead">CIS configuration-posture checks could not run: the scanner (Trivy misconfiguration) or its policy database was not available in this environment. No configuration findings are asserted, and no clean bill is implied.</p>`;
    } else if (cp.state === "clean") {
      body = `<p class="lead">Trivy misconfiguration checks ran cleanly against the estate's own configuration with the CIS-aligned policies and found no failing checks on the last scan. A real all-clear from a scan that completed, not an absence of scanning.</p>`;
    } else {
      const checks = cp.checks.length ? `<div style="margin-top:10px"><b>Checks that failed.</b> ${cp.checks.map((c) => `<code>${esc(c)}</code>`).join(", ")}</div>` : "";
      body = `<p class="lead">Trivy misconfiguration checks of the estate's own host, container and OS configuration found <b>${cp.findingCount}</b> failing check${cp.findingCount === 1 ? "" : "s"}, each mapped to its CIS Benchmark recommendation and listed individually in the findings index. Severity is aligned to the assessment scale.</p>${checks}
        <div class="comp-note" style="margin-top:12px">These findings feed the CIS Controls row of the compliance alignment, computed from the real findings. This remains a control-alignment view, not a certification or audit opinion. Configuration posture is a separate dimension and does not move the security posture score.</div>`;
    }
    pages.push(`<section class="page" data-report-section="config-posture">
    <div class="eyebrow">Configuration posture</div>
    <h2 class="sec">CIS configuration posture</h2>
    ${body}
    {{FOOT}}
  </section>`);
  }

  // ---- identity and access posture (identity-access) ----
  // Host-internal, so estate-live and client-roadmap. Always rendered so the profile
  // parity is explicit. PII-free: counts, roles and states only, never an account.
  {
    const ia = model.identityAccess;
    let body: string;
    if (ia.state === "roadmap") {
      body = `<p class="lead">Identity and access posture is internal to the host, so the privileged-account inventory, MFA posture, new-admin detection and file-integrity indicators require the installable client-host agent, which is on the roadmap. Once that host connects, this assessment lights up live for this client automatically. No identity posture is asserted for an unhosted client.</p>`;
    } else if (ia.state === "pending") {
      body = `<p class="lead">No identity and access assessment has run yet. Run a sweep so the agent reads the estate's own auth store: the privileged-account inventory, MFA posture, new-admin detection against the stored baseline, and the file-integrity indicator appear here. Privileged accounts are reported at role and count level; end-user accounts only in aggregate.</p>`;
    } else if (ia.state === "unavailable") {
      body = `<p class="lead">Identity and access posture could not be assessed: the auth store could not be read in this environment. No identity posture is asserted, and no clean bill is implied.</p>`;
    } else {
      const roles = ia.roles.length ? ia.roles.map((r) => `${r.count} ${esc(r.role)}`).join(", ") : "none resolved";
      const mfa = ia.mfaEnforced ? "enforced for privileged accounts" : ia.mfaSupported ? "NOT enforced for privileged accounts" : "not enforced (the auth store does not track MFA, so it is treated as not enforced, never assumed on)";
      const admin = ia.newAdmin === "detected" ? `<b>${ia.newAdminCount}</b> new or newly elevated privileged account${ia.newAdminCount === 1 ? "" : "s"} since the stored baseline` : ia.newAdmin === "baseline" ? "baseline recorded on this run; no prior comparison exists yet" : "no new privileged account since the stored baseline";
      const fim = ia.fim === "change-detected" ? `mass-change detected (${ia.fimChanges} files changed in 24h)` : ia.fim === "clean" ? "no mass-change in the last 24 hours" : "source not wired, so a mass-change burst cannot be detected and no clean bill is implied";
      body = `<p class="lead">Identity and access posture of the estate's own auth store. Privileged accounts are inventoried at role and count level; end-user accounts only in aggregate. No account name, email or other end-user data is read, stored or shown.</p>
        <table class="ftable"><thead><tr><th>Check</th><th>State</th></tr></thead><tbody>
          <tr><td class="ft">Privileged accounts</td><td>${ia.privilegedCount} (${roles})</td></tr>
          <tr><td class="ft">MFA posture</td><td>${esc(mfa)}</td></tr>
          <tr><td class="ft">New-admin detection</td><td>${admin}</td></tr>
          <tr><td class="ft">File-integrity (FIM)</td><td>${esc(fim)}</td></tr>
          <tr><td class="ft">End-user accounts</td><td>${ia.endUserCount} total, ${ia.endUserNew24h} new in 24h (aggregate only)</td></tr>
        </tbody></table>
        <div class="comp-note" style="margin-top:12px">identity-access owns identity and access findings only and never duplicates secret-scan or SAST findings. It is a separate dimension and does not move the security posture score. The new-admin baseline is the prior privileged-account set, stored as opaque internal ids that are never personal data and never shown.</div>`;
    }
    pages.push(`<section class="page" data-report-section="identity-access">
    <div class="eyebrow">Identity and access</div>
    <h2 class="sec">Identity and access posture</h2>
    ${body}
    {{FOOT}}
  </section>`);
  }

  // ---- cryptographic inventory (crypto-inventory) ----
  // The Layer 2 deepening of the Layer 1 quantum readout. Outside-in sections live on
  // both profiles; host-internal primitives estate-read / client-roadmap. The partner
  // is never named (the de-named PQ boundary wording is used).
  {
    const ci = model.cryptoInventory;
    const transportRows = ci.transport.length
      ? ci.transport.map((t) => `<tr><td class="mono">${esc(t.domain)}</td><td class="mono">${esc(t.tlsVersion)}</td><td class="mono">${esc(t.cipher)}</td><td class="mono">${esc(t.keyExchange)}</td></tr>`).join("")
      : `<tr><td colspan="4" class="desc">No transport signal yet for the in-scope domains.</td></tr>`;
    const certRows = ci.certificates.length
      ? ci.certificates.map((c) => `<tr><td class="mono">${esc(c.domain)}</td><td class="mono">${esc(c.keyAlgorithm)}</td><td class="mono">${esc(c.signatureAlgorithm)}</td><td class="mono">${esc(c.issuer)}</td><td class="mono">${esc(c.expiry)}</td></tr>`).join("")
      : `<tr><td colspan="5" class="desc">No certificate signal yet for the in-scope domains.</td></tr>`;
    const primBody = ci.primitives.state === "roadmap"
      ? `<p class="lead">Crypto primitives (session token signing, password hashing and at-rest encryption) are internal to the host, so they require the installable client-host agent, which is on the roadmap. Once that host connects, this section lights up live for this client automatically. No primitive is asserted until then.</p>`
      : `<table class="ftable"><thead><tr><th>Primitive</th><th>Value</th></tr></thead><tbody>${ci.primitives.rows.map((r) => `<tr><td class="ft">${esc(r.name)}</td><td>${esc(r.value)}${r.state === "unavailable" ? " (unavailable, not clean)" : ""}</td></tr>`).join("")}</tbody></table>`;
    const quantumBody = ci.quantum.exposed
      ? `<p>${ci.quantum.classicalDomains} of ${ci.quantum.totalDomains} assessed domain${ci.quantum.totalDomains === 1 ? "" : "s"} negotiate classical (pre-quantum) cryptography, so recorded traffic is exposed to harvest-now-decrypt-later. ${esc(ci.quantum.boundary)}</p>`
      : `<p>No transport signal yet, so quantum exposure is not assessed (not a clean bill).</p>`;
    pages.push(`<section class="page" data-report-section="crypto-inventory">
    <div class="eyebrow">Cryptographic inventory</div>
    <h2 class="sec">Cryptographic inventory (Layer 2)</h2>
    <p class="lead">The consolidated cryptographic inventory, the Layer 2 deepening of the Layer 1 quantum-readiness readout. Transport, certificates and keys, and quantum exposure are outside-in (live for the in-scope domains); host-internal primitives are read on the estate and roadmap for a client. It does not raise CVEs (vuln-scan owns those) and does not duplicate the per-domain readout.</p>
    <div class="eyebrow" style="margin-top:14px">Transport</div>
    <table class="ftable"><thead><tr><th>Domain</th><th>TLS</th><th>Cipher</th><th>Key exchange</th></tr></thead><tbody>${transportRows}</tbody></table>
    <div class="eyebrow" style="margin-top:14px">Certificates and keys</div>
    <table class="ftable"><thead><tr><th>Domain</th><th>Key</th><th>Signature</th><th>Issuer</th><th>Expiry</th></tr></thead><tbody>${certRows}</tbody></table>
    <div class="eyebrow" style="margin-top:14px">Crypto primitives</div>
    ${primBody}
    <div class="eyebrow" style="margin-top:14px">Quantum exposure</div>
    ${quantumBody}
    <div class="comp-note" style="margin-top:12px">crypto-inventory raises cryptographic-primitive posture findings only (undersized key, deprecated signature algorithm, weak hashing, unreadable at-rest encryption, classical pre-quantum exposure). It never raises a CVE and never duplicates the Layer 1 transport grade or the per-domain quantum readout. It is a separate dimension and does not move the security posture score.</div>
    {{FOOT}}
  </section>`);
  }

  // ---- OS patch posture (os-patch) ----
  // Estate-live / client-roadmap (the image is host-internal). Patch status only,
  // never the CVEs (vuln-scan owns those). Always rendered so the parity is explicit.
  {
    const op = model.osPatch;
    let body: string;
    if (op.state === "roadmap") {
      body = `<p class="lead">The deployed container image is internal to the host, so its OS package patch posture requires the installable client-host agent, which is on the roadmap. Once that host connects, this lights up live for this client automatically. No OS patch posture is asserted for an unhosted client.</p>`;
    } else if (op.state === "pending") {
      body = `<p class="lead">No OS patch scan has run yet. Run a sweep so Trivy scans the running container OS package layer (or TRIVY_IMAGE_REF if set) and reports which OS packages have an available security update. This is patch posture, not the CVEs.</p>`;
    } else if (op.state === "unavailable") {
      body = `<p class="lead">OS patch posture could not be read: the deployed image OS package layer was not available (no image reference, the scan could not run, or the image has no scannable OS package database). No OS patch posture is asserted, and no clean bill is implied.</p>`;
    } else if (op.state === "clean") {
      body = `<p class="lead">The deployed ${esc(op.osFamily ?? "OS")} image was scanned (${op.totalOsPackages} OS packages) and no package has an available security update. A real all-clear from a scan that read the OS layer, not an absence of scanning.</p>`;
    } else {
      const rows = op.updates.length
        ? op.updates.map((u) => `<tr><td class="ft">${esc(u.name)}</td><td class="mono">${esc(u.installed)}</td><td class="mono">${esc(u.fixed)}</td></tr>`).join("")
        : "";
      body = `<p class="lead">${op.updateCount} of ${op.totalOsPackages} OS package${op.totalOsPackages === 1 ? "" : "s"} in the deployed ${esc(op.osFamily ?? "OS")} image have an available security update${op.patchLag ? " (patch lag exceeds the threshold)" : ""}. Apply the OS security updates or rebuild from an updated base image, then re-scan. This is patch posture (the package update status); the specific CVEs are owned by vuln-scan and not duplicated here.</p>
        <table class="ftable"><thead><tr><th>Package</th><th>Installed</th><th>Fixed</th></tr></thead><tbody>${rows}</tbody></table>
        <div class="comp-note" style="margin-top:12px">OS patch posture maps to CIS Control 7 (Continuous Vulnerability Management) and NIST SP 800-53 SI-2 (Flaw Remediation). It is a separate hygiene dimension and does not move the security posture score.</div>`;
    }
    pages.push(`<section class="page" data-report-section="os-patch">
    <div class="eyebrow">OS patch posture</div>
    <h2 class="sec">OS package patch posture</h2>
    ${body}
    ${osEolBlock(op.eol, model.scope)}
    {{FOOT}}
  </section>`);
  }

  // ---- host malware defence (host-malware) ----
  // Estate-live / client-roadmap (host-internal). Redacted identifiers only (basename +
  // sha256), never file contents or full paths. Always rendered so the parity is explicit.
  {
    const hm = model.hostMalware;
    const meta = hm.engine || hm.sigDate || hm.ageLabel
      ? `<div class="comp-note" style="margin-top:8px">Engine: <b>${esc(hm.engine ?? "ClamAV")}</b>${hm.sigDate ? ` &middot; signatures dated ${esc(hm.sigDate)}` : ""}${hm.ageLabel ? ` &middot; last scan ${esc(hm.ageLabel)}` : ""}${hm.paths.length ? ` &middot; scanned ${esc(hm.paths.slice(0, 6).join(", "))}` : ""}.</div>`
      : "";
    let body: string;
    if (hm.state === "roadmap") {
      body = `<p class="lead">Host malware defence is internal to the host, so it requires the installable client-host agent, which is on the roadmap. Once that host connects, this lights up live for this client automatically from its scheduled ClamAV scan evidence. No malware posture is asserted for an unhosted client.</p>`;
    } else if (hm.state === "pending") {
      body = `<p class="lead">No host malware scan evidence has been read yet. Once the scheduled host ClamAV scan writes its JSON evidence to the bind-mounted path, this reports the engine, signature date, scan recency and any infected files (redacted identifiers only). This is malware defence, mapped to CIS Control 10 and NIST SI-3.</p>`;
    } else if (hm.state === "unavailable") {
      body = `<p class="lead">Host malware posture could not be read: the ClamAV scan evidence was missing, unreadable, or not valid scan JSON. No malware posture is asserted, and no clean bill is implied.</p>${meta}`;
    } else if (hm.state === "stale") {
      body = `<p class="lead">The most recent host ${esc(hm.engine ?? "ClamAV")} scan ended ${esc(hm.ageLabel ?? "an unknown time ago")}, older than the 48h freshness window, so the host is NOT asserted currently free of malware. Confirm the scheduled host scan is running on cadence, then re-read. This is malware defence, mapped to CIS Control 10 and NIST SI-3.</p>${meta}`;
    } else if (hm.state === "clean") {
      body = `<p class="lead">The host was scanned by ${esc(hm.engine ?? "ClamAV")} (${hm.filesScanned} file${hm.filesScanned === 1 ? "" : "s"}) and no file was infected. A real all-clear from a recent scan that read the host, not an absence of scanning. Maps to CIS Control 10 (Malware Defenses) and NIST SP 800-53 SI-3.</p>${meta}`;
    } else {
      const rows = hm.infected.length
        ? hm.infected.map((i) => `<tr><td class="ft">${esc(i.name)}</td><td class="mono" style="font-size:10px">${esc(i.sha256)}</td></tr>`).join("")
        : "";
      body = `<p class="lead">${hm.infectedCount} infected file${hm.infectedCount === 1 ? "" : "s"} of ${hm.filesScanned} scanned were reported by ${esc(hm.engine ?? "ClamAV")}. Quarantine and remove the infected files, investigate the infection vector, and re-scan. Only redacted identifiers (the file basename and sha256) are shown; never the file contents or full path. Maps to CIS Control 10 (Malware Defenses) and NIST SP 800-53 SI-3.</p>
        <table class="ftable"><thead><tr><th>File (basename)</th><th>sha256</th></tr></thead><tbody>${rows}</tbody></table>${meta}`;
    }
    pages.push(`<section class="page" data-report-section="host-malware">
    <div class="eyebrow">Host malware defence</div>
    <h2 class="sec">Host malware defence</h2>
    ${body}
    {{FOOT}}
  </section>`);
  }

  // ---- CMS plugins/components outdated (cms-scan) ----
  // Outside-in, so live on BOTH profiles where a CMS is detected on an in-scope domain;
  // not-applicable on the estate's own Next.js app. Partial enumeration, never a full
  // inventory. PII-free (versions and public slugs only). Always rendered for parity.
  {
    const cm = model.cms;
    let body: string;
    if (cm.state === "available") {
      body = `<p class="lead">No CMS scan has run yet for this ${model.scope === "client" ? "client" : "estate"}. The next sweep fingerprints the in-scope domains outside-in for a CMS (starting with WordPress), reads the core version, and enumerates the plugins and themes that leave outside-in traces, then flags outdated versions against WordPress.org and known vulnerabilities against a vuln database when one is configured. This is an outside-in, partial view; the full inventory arrives with the host agent.</p>`;
    } else if (cm.state === "unavailable") {
      body = `<p class="lead">The CMS could not be assessed outside-in: no in-scope domain could be fetched. No CMS posture is asserted, and no clean bill is implied.</p>`;
    } else if (cm.state === "not-applicable") {
      body = `<p class="lead">No CMS was detected on the ${cm.sitesScanned} scanned domain${cm.sitesScanned === 1 ? "" : "s"}, so CMS plugins/components scanning is not applicable here (the estate's own Next.js app, for example). This is an honest not-applicable, never a fake clean or a fake finding. The detection is outside-in and partial.</p>`;
    } else {
      const rows = cm.sites
        .filter((s) => s.status === "detected")
        .map((s) => `<tr><td class="ft">${esc(s.domain)}</td><td class="mono">${esc(s.cms ?? "wordpress")}${s.coreVersion ? ` ${esc(s.coreVersion)}` : ""}${s.coreOutdated ? ` (outdated, latest ${esc(s.coreLatest ?? "?")})` : s.coreLatest ? " (current)" : ""}</td><td class="mono">${s.outdated} outdated</td><td class="mono">${s.vulns} known-vulnerable</td></tr>`)
        .join("");
      body = `<p class="lead">A CMS was detected outside-in on <b>${cm.detectedCount}</b> in-scope domain${cm.detectedCount === 1 ? "" : "s"}. Across them, <b>${cm.outdatedCount}</b> component${cm.outdatedCount === 1 ? "" : "s"} (core, plugins, themes) ${cm.outdatedCount === 1 ? "is" : "are"} behind the upstream latest${cm.vulnDbAvailable ? `, and <b>${cm.vulnCount}</b> ${cm.vulnCount === 1 ? "is" : "are"} known-vulnerable` : ""}. ${cm.vulnDbAvailable ? "Known CVEs are prioritized through KEV + EPSS." : "No vuln database is configured, so only the outdated status is reported, not known CVEs."} This is an OUTSIDE-IN, PARTIAL enumeration of the components that leave public traces, not a complete inventory; the full inventory arrives with the host agent.</p>
        <table class="ftable"><thead><tr><th>Domain</th><th>CMS / core</th><th>Outdated</th><th>Known-vulnerable</th></tr></thead><tbody>${rows}</tbody></table>
        <div class="comp-note" style="margin-top:12px">Each outdated component and known vulnerability is listed individually in the findings index with its remediation. Maps to CIS Control 7 (Continuous Vulnerability Management) and NIST SP 800-53 SI-2. PII-free: only versions and public slugs.</div>`;
    }
    pages.push(`<section class="page" data-report-section="cms">
    <div class="eyebrow">CMS components</div>
    <h2 class="sec">CMS plugins and components</h2>
    ${body}
    {{FOOT}}
  </section>`);
  }

  // ---- accepted risks ----
  // Documented, auditable risk acceptances, in their own labeled section on BOTH
  // profiles. Accepted is not the same as remediated: it is excluded from the open
  // findings index above but shown here in full with the rationale.
  {
    const ar = model.acceptedRisks;
    const body = ar.length
      ? `<p class="lead">These findings were formally accepted as documented risks. Each is excluded from the open findings and the score above, but is recorded here with its rationale and remains auditable. Accepted is not the same as remediated.</p>
        <table class="ftable"><thead><tr><th style="width:86px">Severity</th><th>Finding</th><th>Rationale</th><th style="width:96px">Accepted</th></tr></thead><tbody>
        ${ar.map((r) => `<tr><td><span class="sevchip ${r.sevLabel === "Critical" || r.sevLabel === "High" ? "sev-high" : r.sevLabel === "Medium" ? "sev-med" : "sev-low"}">${esc(r.sevLabel)}</span></td><td class="ft">${esc(r.title)}<div class="mono" style="font-size:10px;color:var(--faint);margin-top:2px">${esc(r.sourceAgent)}</div></td><td class="desc">${esc(r.rationale)}</td><td class="mono" style="font-size:10px">${esc(r.acceptedOn)}${r.acceptedBy ? `<br>${esc(r.acceptedBy)}` : ""}</td></tr>`).join("")}
        </tbody></table>
        <div class="comp-note" style="margin-top:12px">${esc(RISK_ACCEPTANCE_MAPPING)}</div>`
      : `<p class="lead">No risks have been formally accepted for this ${model.scope === "client" ? "client" : "estate"}. When a finding is accepted as a documented risk, it appears here with its rationale and the operator who accepted it, excluded from the open findings but kept auditable.</p>
        <div class="comp-note" style="margin-top:12px">${esc(RISK_ACCEPTANCE_MAPPING)}</div>`;
    pages.push(`<section class="page" data-report-section="accepted-risks">
    <div class="eyebrow">Accepted risks</div>
    <h2 class="sec">Documented risk acceptance</h2>
    ${body}
    {{FOOT}}
  </section>`);
  }

  // ---- appendix: raw record + scan history ----
  let appendixBody: string;
  if (model.empty || !model.sites.length) {
    appendixBody = `<p class="lead">No raw scan record yet. Once a sweep completes, the exact grading inputs captured by the scanner appear here.</p>`;
  } else {
    const raws = model.sites.map((s) => rawBlock(s, model.assessmentDate)).join("");
    const histRows = model.sites
      .flatMap((s) => s.history)
      .slice(0, 16)
      .map((h) => `<tr><td>${esc(h.host)}</td><td>${esc(h.headers)}</td><td>${esc(h.tls)}</td><td>${esc(h.when)}</td></tr>`)
      .join("");
    appendixBody = `<p class="lead">The complete grading inputs captured for ${model.sites.length === 1 ? esc(model.sites[0].host) : "the in-scope sites"} on this assessment, exactly as recorded by the scanner.</p>
      ${raws}
      <div style="margin-top:18px">
        <div class="bar" style="font-family:'JetBrains Mono',monospace;font-size:9px;letter-spacing:.1em;text-transform:uppercase;color:var(--faint);padding-bottom:8px;border-bottom:1px solid var(--hair)">Scan history</div>
        <table class="hist"><thead><tr><th>Domain</th><th>Headers</th><th>TLS</th><th>When</th></tr></thead><tbody>${histRows || `<tr><td colspan="4">no prior scans on record</td></tr>`}</tbody></table>
      </div>`;
  }
  pages.push(`<section class="page" data-report-section="appendix">
    <div class="eyebrow">Appendix</div>
    <h2 class="sec">Raw evidence &amp; scan history</h2>
    ${appendixBody}
    <div class="authbox" style="margin-top:22px">
      <b>About this report.</b> Generated by Korrith from a live external posture assessment. All values are read from real checks; where a check could not complete, the report states the honest gap rather than a substitute value. Host-level and exploitation findings appear once Layer 2 and Layer 3 are connected. This document is confidential and intended solely for the named ${model.scope === "client" ? "client" : "operator"}.
    </div>
    {{FOOT}}
  </section>`);

  // Cover is page 1 (no footer); the body pages number 02..NN of the total.
  const total = pages.length + 1;
  const body =
    cover(model) +
    pages.map((p, i) => p.replace("{{FOOT}}", foot(model, i + 2, total))).join("\n");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<link rel="icon" href="data:,">
<title>Korrith Cybersecurity Assessment Report · ${esc(model.name)}</title>
<style>${STYLE}</style>
${brandStyle()}
</head>
<body data-report-ready="1">
${body}
</body>
</html>`;
}

function cover(model: ManifestCover): string {
  const metaCells = [
    ["Client", esc(model.name)],
    ["Scope", `<span class="mono">${esc(model.scopeText)}</span>`],
    ["Assessment date", `<span class="mono">${esc(model.assessmentDate)}</span>`],
    ["Report ID", `<span class="mono">${esc(model.reportId)}</span>`],
    ["Assessment type", esc(model.assessmentType)],
    ["Prepared by", esc(model.preparedBy)],
  ]
    .map(([k, v]) => `<div><div class="k">${k}</div><div class="v">${v}</div></div>`)
    .join("");
  return `<section class="page cover" data-report-section="cover">
  <div class="cover-bg"></div>
  <div class="cover-grid"></div>
  <div class="cover-inner">
    <div class="cover-top">
      ${coverMark()}
      <div class="brandname">Korrith <span>/ Argus</span></div>
    </div>
    <div class="cover-kicker">Cybersecurity Assessment</div>
    <h1 class="cover-title">External Posture &amp; Assurance Report</h1>
    <p class="cover-sub">An Argus-driven assessment of the public-facing security posture of ${esc(model.scopeText)}, with prioritized findings, evidence, and remediation mapped to recognized control frameworks.</p>
    <div class="cover-meta">${metaCells}</div>
    <div class="cover-foot">
      <div class="tagline">Secure infrastructure. <span>Quantum future.</span></div>
      <div class="confidential">Confidential<br>For the named ${model.scope === "client" ? "client" : "operator"} only<br>© ${new Date().getFullYear()} ${esc(model.preparedBy)}</div>
    </div>
  </div>
</section>`;
}

type ManifestCover = Pick<ReportModel, "name" | "scopeText" | "assessmentDate" | "reportId" | "assessmentType" | "preparedBy" | "scope">;

// The locked report palette and layout, copied verbatim from the approved spec.
// The only deviation is the font-family declarations, which add system fallbacks
// and drop the external Google Fonts link so the report needs no network.
const STYLE = `
  :root{
    --ink:#eceff5; --panel:#ffffff; --line:rgba(20,30,55,0.12); --hair:rgba(20,30,55,0.07);
    --text:#101826; --sub:#56627a; --faint:#9aa3b4;
    --blue:#2563eb; --cyan:#0e9bb5;
    --green:#0c9568; --amber:#b06f06; --red:#d6454d;
    --d-ink:#06080f; --d-panel:#0b0f18; --d-line:rgba(110,130,170,0.18);
    --d-text:#e7ecf6; --d-sub:#8a96ad; --d-faint:#586074;
    --d-blue:#4d8bff; --d-cyan:#5fe3e0;
  }
  *{box-sizing:border-box;margin:0;padding:0}
  html{ -webkit-print-color-adjust:exact; print-color-adjust:exact; }
  body{
    font-family:'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif; color:var(--text);
    background:#aeb4c0;
    background-image:radial-gradient(60% 60% at 50% 0%, rgba(37,99,235,0.10), transparent 60%);
    padding:40px 0;
  }
  .mono{font-family:'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  .page{
    width:210mm; min-height:297mm; background:var(--panel);
    margin:0 auto 28px; position:relative;
    box-shadow:0 18px 50px rgba(10,16,30,0.28);
    padding:22mm 20mm 20mm;
    display:flex; flex-direction:column;
  }
  .page.cover{ background:var(--d-ink); color:var(--d-text); padding:0; overflow:hidden; }
  .foot{
    position:absolute; left:20mm; right:20mm; bottom:12mm;
    display:flex; justify-content:space-between; align-items:center;
    font-family:'JetBrains Mono',ui-monospace,monospace; font-size:8px; letter-spacing:.06em;
    color:var(--faint); text-transform:uppercase;
    border-top:1px solid var(--hair); padding-top:7px;
  }
  .foot b{color:var(--sub); font-weight:500}
  .cover-bg{position:absolute; inset:0;
    background-image:radial-gradient(42% 52% at 8% 6%, rgba(77,139,255,0.22), transparent 60%),radial-gradient(48% 58% at 96% 96%, rgba(95,227,224,0.15), transparent 62%);}
  .cover-grid{position:absolute; inset:0; opacity:.5;
    background-image:linear-gradient(var(--d-line) 1px, transparent 1px),linear-gradient(90deg, var(--d-line) 1px, transparent 1px);
    background-size:38px 38px; mask-image:radial-gradient(70% 70% at 50% 40%, #000 30%, transparent 78%);}
  .cover-inner{position:relative; z-index:2; height:297mm; padding:24mm 20mm; display:flex; flex-direction:column}
  .cover-top{display:flex; align-items:center; gap:12px}
  .mark{width:38px;height:38px;flex:none}
  .brandname{font-weight:800; font-size:19px; letter-spacing:-.01em}
  .brandname span{color:var(--d-sub); font-weight:500}
  .cover-kicker{margin-top:auto; font-family:'JetBrains Mono',ui-monospace,monospace; font-size:11px; letter-spacing:.32em; text-transform:uppercase; color:var(--d-cyan)}
  .cover-title{font-size:52px; line-height:1.02; font-weight:800; letter-spacing:-.025em; margin-top:16px; max-width:15ch}
  .cover-sub{margin-top:18px; font-size:14px; color:var(--d-sub); max-width:46ch; line-height:1.6}
  .cover-meta{margin-top:34px; display:grid; grid-template-columns:repeat(2,1fr); gap:0; border:1px solid var(--d-line); border-radius:12px; overflow:hidden}
  .cover-meta div{padding:14px 16px; border-right:1px solid var(--d-line); border-bottom:1px solid var(--d-line)}
  .cover-meta div:nth-child(2n){border-right:none}
  .cover-meta div:nth-last-child(-n+2){border-bottom:none}
  .cover-meta .k{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; letter-spacing:.14em; text-transform:uppercase; color:var(--d-faint)}
  .cover-meta .v{font-size:14px; font-weight:600; margin-top:5px}
  .cover-meta .v .mono{font-size:12.5px; font-weight:500}
  .cover-foot{margin-top:26px; display:flex; justify-content:space-between; align-items:flex-end}
  .tagline{font-size:13px; font-weight:600}
  .tagline span{color:var(--d-cyan)}
  .confidential{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; letter-spacing:.14em; text-transform:uppercase; color:var(--d-faint); text-align:right; line-height:1.7}
  .eyebrow{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9.5px; letter-spacing:.2em; text-transform:uppercase; color:var(--blue); display:flex; align-items:center; gap:9px}
  .eyebrow::before{content:""; width:16px; height:1.5px; background:var(--blue)}
  h2.sec{font-size:23px; font-weight:700; letter-spacing:-.02em; margin:11px 0 2px}
  .lead{color:var(--sub); font-size:12.5px; line-height:1.6; max-width:64ch}
  .rule{height:1px; background:var(--line); margin:18px 0}
  .exec-top{display:grid; grid-template-columns:200px 1fr; gap:26px; margin-top:22px; align-items:center}
  .gauge-wrap{text-align:center}
  .gauge-label{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; letter-spacing:.16em; text-transform:uppercase; color:var(--faint); margin-top:8px}
  .gauge-cap{font-size:11px; color:var(--sub); margin-top:3px}
  .sev-grid{display:grid; grid-template-columns:repeat(5,1fr); gap:10px}
  .sev{border:1px solid var(--line); border-radius:11px; padding:13px 12px; background:#fff}
  .sev .n{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:30px; font-weight:600; line-height:1}
  .sev .t{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; letter-spacing:.12em; text-transform:uppercase; color:var(--sub); margin-top:8px}
  .sev .bar{height:3px; border-radius:2px; margin-top:10px; background:var(--hair)}
  .sev.crit .n{color:var(--red)} .sev.crit .bar{background:var(--red)}
  .sev.high .n{color:var(--red)} .sev.high .bar{background:var(--red)}
  .sev.med .n{color:var(--amber)} .sev.med .bar{background:var(--amber)}
  .sev.low .n{color:var(--blue)} .sev.low .bar{background:var(--blue)}
  .sev.info .n{color:var(--faint)} .sev.info .bar{background:var(--faint)}
  .narrative{margin-top:22px; border:1px solid var(--line); border-left:3px solid var(--cyan); border-radius:10px; padding:16px 18px; background:linear-gradient(90deg, rgba(14,155,181,0.05), transparent 60%)}
  .narrative .by{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; letter-spacing:.14em; text-transform:uppercase; color:var(--cyan); margin-bottom:8px; display:flex; align-items:center; gap:7px}
  .narrative p{font-size:12.5px; line-height:1.62; color:var(--text)}
  .narrative p+p{margin-top:9px}
  .gradedist{display:flex; gap:8px; margin-top:20px}
  .gd{flex:1; border:1px solid var(--line); border-radius:9px; padding:11px 0; text-align:center}
  .gd .g{font-family:'JetBrains Mono',ui-monospace,monospace; font-weight:600; font-size:17px}
  .gd .c{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:11px; color:var(--sub); margin-top:4px}
  .gd.A .g{color:var(--green)} .gd.B .g{color:var(--green)}
  .gd.C .g{color:var(--amber)} .gd.D .g{color:var(--amber)} .gd.F .g{color:var(--red)}
  .cols2{display:grid; grid-template-columns:1fr 1fr; gap:18px; margin-top:22px}
  .scard{border:1px solid var(--line); border-radius:12px; padding:17px 18px; background:#fff}
  .scard h3{font-size:13px; font-weight:700; display:flex; align-items:center; gap:8px; margin-bottom:4px}
  .scard.assessed h3{color:var(--green)}
  .scard.notassessed h3{color:var(--sub)}
  .scard .h-sub{font-size:11px; color:var(--faint); margin-bottom:12px}
  .clist{list-style:none}
  .clist li{font-size:12px; padding:7px 0; border-top:1px solid var(--hair); display:flex; gap:9px; align-items:flex-start; line-height:1.45}
  .clist li:first-child{border-top:none}
  .dot{width:6px;height:6px;border-radius:50%;flex:none;margin-top:5px}
  .dot.g{background:var(--green)} .dot.n{background:var(--faint)}
  .clist .lyr{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; color:var(--faint); margin-left:auto; letter-spacing:.06em; white-space:nowrap}
  .authbox{margin-top:18px; border:1px dashed var(--line); border-radius:10px; padding:14px 16px; font-size:11.5px; color:var(--sub); line-height:1.6}
  .authbox b{color:var(--text); font-weight:600}
  .ltable{width:100%; border-collapse:collapse; margin-top:14px; font-size:12px}
  .ltable th{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; letter-spacing:.1em; text-transform:uppercase; color:var(--faint); text-align:left; padding:0 10px 9px; font-weight:500}
  .ltable td{padding:11px 10px; border-top:1px solid var(--hair); vertical-align:middle}
  .ltable .ck{font-weight:600}
  .ltable .desc{color:var(--sub); font-size:11px}
  .gradechip{font-family:'JetBrains Mono',ui-monospace,monospace; font-weight:600; font-size:12px; width:24px; height:24px; display:inline-flex; align-items:center; justify-content:center; border-radius:6px}
  .g-A{color:var(--green); background:rgba(12,149,104,.1)} .g-B{color:var(--green); background:rgba(12,149,104,.1)}
  .g-C{color:var(--amber); background:rgba(176,111,6,.1)} .g-D{color:var(--amber); background:rgba(176,111,6,.1)}
  .g-F{color:var(--red); background:rgba(214,69,77,.1)}
  .g-na{color:var(--faint); background:var(--hair); font-size:9px; width:auto; padding:0 8px}
  .ftable{width:100%; border-collapse:collapse; margin-top:14px; font-size:11.5px}
  .ftable th{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; letter-spacing:.1em; text-transform:uppercase; color:var(--faint); text-align:left; padding:0 10px 9px; font-weight:500}
  .ftable td{padding:10px; border-top:1px solid var(--hair)}
  .ftable .fid{font-family:'JetBrains Mono',ui-monospace,monospace; color:var(--faint); font-size:10px}
  .ftable .ft{font-weight:600}
  .ftable .desc{color:var(--sub)}
  .sevchip{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; letter-spacing:.08em; text-transform:uppercase; padding:3px 8px; border-radius:5px; font-weight:600; white-space:nowrap}
  .sev-high{color:var(--red); background:rgba(214,69,77,.1)}
  .sev-med{color:var(--amber); background:rgba(176,111,6,.1)}
  .sev-low{color:var(--blue); background:rgba(37,99,235,.1)}
  .sev-pass{color:var(--green); background:rgba(12,149,104,.1)}
  .sev-na{color:var(--faint); background:var(--hair)}
  .finding{border:1px solid var(--line); border-radius:14px; overflow:hidden; margin-top:18px; break-inside:avoid}
  .f-head{padding:15px 18px; border-bottom:1px solid var(--line); display:flex; align-items:flex-start; gap:14px}
  .f-head .f-rail{width:3px; align-self:stretch; border-radius:2px; flex:none}
  .f-rail.high{background:var(--red)} .f-rail.med{background:var(--amber)} .f-rail.low{background:var(--blue)} .f-rail.pass{background:var(--green)}
  .f-title{font-size:15px; font-weight:700; letter-spacing:-.01em}
  .f-attr{margin-bottom:6px}
  .attr-chip{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; padding:2px 7px; border-radius:3px; border:1px solid var(--line); letter-spacing:.03em}
  .attr-chip.attr-client{color:var(--blue); background:rgba(59,130,246,.08)}
  .attr-chip.attr-estate{color:var(--faint)}
  .f-tags{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9.5px; color:var(--faint); margin-top:6px; letter-spacing:.04em}
  .f-score{margin-left:auto; text-align:right; flex:none}
  .f-score .cvss{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:22px; font-weight:600}
  .f-score .cvss-l{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:8px; letter-spacing:.12em; text-transform:uppercase; color:var(--faint); margin-top:2px}
  .f-body{padding:4px 18px 16px}
  .f-row{display:grid; grid-template-columns:104px 1fr; gap:14px; padding:12px 0; border-top:1px solid var(--hair); align-items:start}
  .f-row:first-child{border-top:none}
  .f-k{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; letter-spacing:.1em; text-transform:uppercase; color:var(--faint); padding-top:2px}
  .f-v{font-size:12px; line-height:1.6; color:var(--text)}
  .f-v.mono{font-family:'JetBrains Mono',ui-monospace,monospace}
  .f-v .muted{color:var(--sub)}
  .ev{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:10.5px; line-height:1.7}
  .ev .ek{color:var(--faint); display:inline-block; min-width:78px}
  .ev .miss{color:var(--red)} .ev .ok{color:var(--green)} .ev .warn{color:var(--amber)}
  .steps{padding-left:0; list-style:none; counter-reset:s}
  .steps li{counter-increment:s; position:relative; padding:4px 0 4px 26px; font-size:12px; line-height:1.55}
  .steps li::before{content:counter(s); position:absolute; left:0; top:3px; width:17px; height:17px; border-radius:5px; background:rgba(37,99,235,.1); color:var(--blue); font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; font-weight:600; display:flex; align-items:center; justify-content:center}
  .refs{display:flex; flex-wrap:wrap; gap:6px}
  .ref{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9.5px; padding:4px 9px; border:1px solid var(--line); border-radius:6px; color:var(--sub)}
  .ref b{color:var(--blue); font-weight:600}
  .ctrlmap{display:flex; flex-wrap:wrap; gap:6px}
  .ctrl{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9.5px; padding:4px 9px; border-radius:6px; background:var(--ink); color:var(--text)}
  .verify{font-size:11px; color:var(--sub); display:flex; align-items:center; gap:8px; flex-wrap:wrap}
  .vstate{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; letter-spacing:.08em; text-transform:uppercase; padding:3px 8px; border-radius:5px; background:rgba(176,111,6,.1); color:var(--amber)}
  .roadmap{list-style:none; counter-reset:rm; margin-top:18px}
  .rm{counter-increment:rm; position:relative; padding:13px 0 13px 34px; border-top:1px solid var(--hair)}
  .rm:first-child{border-top:none}
  .rm::before{content:counter(rm); position:absolute; left:0; top:13px; width:22px; height:22px; border-radius:6px; background:rgba(37,99,235,.1); color:var(--blue); font-family:'JetBrains Mono',ui-monospace,monospace; font-size:11px; font-weight:600; display:flex; align-items:center; justify-content:center}
  .rm-top{display:flex; align-items:center; gap:8px; flex-wrap:wrap}
  .rm-fid{font-size:10px; color:var(--faint)}
  .rm-title{font-size:13px; font-weight:600}
  .rm-rem{font-size:11.5px; color:var(--sub); line-height:1.5; margin-top:5px}
  .rm-ctrl{display:flex; flex-wrap:wrap; gap:5px; margin-top:7px}
  .comp-grid{display:grid; grid-template-columns:repeat(2,1fr); gap:12px; margin-top:20px}
  .comp{border:1px solid var(--line); border-radius:11px; padding:15px 16px}
  .comp .top{display:flex; justify-content:space-between; align-items:center}
  .comp .nm{font-weight:700; font-size:13px}
  .comp .st{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:8.5px; letter-spacing:.1em; text-transform:uppercase; padding:3px 8px; border-radius:5px; background:var(--ink); color:var(--sub)}
  .comp .meta{font-size:11px; color:var(--sub); margin-top:9px; line-height:1.5}
  .comp .fams{margin-top:11px; display:flex; flex-wrap:wrap; gap:5px}
  .comp-controls{margin-top:9px; display:flex; flex-wrap:wrap; gap:5px; align-items:center}
  .cc-h{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:8.5px; letter-spacing:.1em; text-transform:uppercase}
  .fam{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; padding:3px 7px; border-radius:5px; border:1px solid var(--line); color:var(--sub)}
  .comp-note{margin-top:18px; font-size:11px; color:var(--faint); line-height:1.6; border-top:1px solid var(--hair); padding-top:14px}
  .scorebox{margin-top:20px; border:1px solid var(--line); border-radius:11px; overflow:hidden}
  .scorebox .bar{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; letter-spacing:.1em; text-transform:uppercase; color:var(--faint); padding:9px 14px; border-bottom:1px solid var(--hair); background:#fbfcfe}
  .scorebox .ltable{margin:0; padding:0 6px}
  .scorebox .ltable th{padding:9px 10px 7px; vertical-align:top}
  .scorebox .ltable td{padding:8px 10px; vertical-align:top; word-break:break-word}
  .score-note{font-size:10.5px; color:var(--faint); line-height:1.55; padding:10px 14px 13px; border-top:1px solid var(--hair)}
  .score-domains{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:10px; color:var(--sub); padding:9px 14px; border-top:1px solid var(--hair)}
  .appbox{margin-top:16px; border:1px solid var(--line); border-radius:11px; background:#fbfcfe; overflow:hidden}
  .appbox .bar{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; letter-spacing:.1em; text-transform:uppercase; color:var(--faint); padding:9px 14px; border-bottom:1px solid var(--hair); background:#fff}
  .appbox pre{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:10px; line-height:1.75; padding:13px 14px; color:var(--text); white-space:pre-wrap}
  .appbox .ck{color:var(--faint)}
  .appbox .miss{color:var(--red)} .appbox .ok{color:var(--green)} .appbox .warn{color:var(--amber)}
  .hist{width:100%; border-collapse:collapse; font-size:11px; margin-top:6px}
  .hist th{font-family:'JetBrains Mono',ui-monospace,monospace; font-size:9px; letter-spacing:.1em; text-transform:uppercase; color:var(--faint); text-align:left; padding:0 12px 8px; font-weight:500}
  .hist td{font-family:'JetBrains Mono',ui-monospace,monospace; padding:8px 12px; border-top:1px solid var(--hair); color:var(--sub)}
  @media print{
    body{background:#fff; padding:0}
    /* Each section is its own sheet with the .page padding for consistent margins
       on every page. Tables repeat their header if they ever break, and rows,
       finding cards, roadmap items and compliance cards never split across a
       break, so nothing is orphaned or touches an edge. */
    .page{box-shadow:none; margin:0; width:auto; min-height:auto; page-break-after:always; break-after:page}
    .page:last-child{page-break-after:auto; break-after:auto}
    thead{display:table-header-group}
    tr{break-inside:avoid}
    .finding,.rm,.comp{break-inside:avoid}
  }
`;
