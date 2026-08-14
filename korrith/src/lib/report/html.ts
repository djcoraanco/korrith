import type { ReportModel, ReportSite, ReportFinding, EvLine, RoadmapStep } from "@/lib/report/model";
import { POSTURE_SCORE_LABEL, type CheckContribution } from "@/lib/posture-score";
import { brandMarks, brandLogos } from "@/lib/report/logo";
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
  return `<div class="foot"><span class="mono" style="display:flex;align-items:center;gap:6px">${footMark()} ${esc(model.reportId)}</span><span><b>${esc(model.footBrand)}</b> · ${esc(model.footAssessment)} · Confidential</span><span class="mono">${String(page).padStart(2, "0")} / ${String(total).padStart(2, "0")}</span></div>`;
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

// The cover brand: the full white Korrith WORDMARK logo (the real brand asset, light-on-dark), or a
// fallback of the compact white mark plus the text brandname, or the drawn mark. The wordmark already
// carries the Korrith name, so the fallback alone adds the text.
function coverMark(): string {
  const logo = brandLogos().light;
  if (logo) return `<img class="cover-logo" alt="Korrith" src="${logo}"/>`;
  const mark = brandMarks().light ? `<span class="kmark kmark-light mark" style="display:block"></span>` : coverMarkSvg();
  return `${mark}<div class="brandname">Korrith <span>/ Argus</span></div>`;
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

// Q1 -- per-client PQC regulatory-deadline clock. The LOAD-BEARING render rule (anti-FUD, visual): status
// dominates, not the date. An APPLICABLE framework renders amber with its date + days-remaining + cited source;
// a NOT-APPLICABLE one renders faint/neutral with its basis (no countdown); an UNKNOWN one renders distinctly
// as "unknown -- not asserted", its date shown only as reference text, NEVER a countdown and NEVER a
// must-comply. So an unknown framework can never be mistaken for a deadline the client must meet -- in the PDF
// as much as on screen. Moves no posture score (stated in copy).
function pqcDeadlineClockSection(model: ReportModel): string {
  const c = model.pqcDeadlineClock;
  const boundary = `<p class="lead" data-pqc-boundary style="font-size:11px;color:var(--sub)">Applicability is computed from each client's own recorded basis. A framework with no recorded basis reads <strong>unknown &mdash; not asserted</strong>: it is shown, never rendered as a countdown or a deadline you must meet. This is a regulatory-deadline reprioritization overlay; it does not change the security posture score.</p>`;
  if (c.scope === "client") {
    const rows = c.frameworks
      .map((f) => {
        const color = f.status === "applicable" ? "var(--amber)" : f.status === "unknown" ? "var(--sub)" : "var(--faint)";
        const statusCell =
          f.status === "applicable"
            ? `<span class="mono" style="color:var(--amber)">applicable${f.daysRemaining != null ? ` &middot; ${f.daysRemaining} days` : ""}</span>`
            : f.status === "unknown"
            ? `<span class="mono" style="color:var(--sub);font-style:italic">unknown &mdash; not asserted</span>`
            : `<span class="mono" style="color:var(--faint)">not applicable</span>`;
        // Applicable: a live deadline (date + source). Unknown/not-applicable: the date is REFERENCE only, never a countdown.
        const dateCell =
          f.status === "applicable" && f.date
            ? `<span class="mono" style="color:${color}">by ${esc(f.date)}</span><div style="font-size:9px;color:var(--faint)">${esc(f.source)}</div>`
            : f.date
            ? `<span class="mono" style="color:var(--faint)">ref: ${esc(f.date)} (not a deadline for this client)</span>`
            : `<span class="muted">&mdash;</span>`;
        return `<tr><td>${esc(f.name)}</td><td>${statusCell}</td><td>${dateCell}</td><td style="font-size:10px;color:var(--sub)">${esc(f.basis)}</td></tr>`;
      })
      .join("");
    const head =
      c.applicableCount > 0
        ? `<p class="lead"><strong>${c.applicableCount}</strong> framework${c.applicableCount === 1 ? "" : "s"} bind this client on a recorded basis (below, amber, with a dated deadline and its cited source). The rest are not-applicable or unknown &mdash; an unknown framework is not a deadline this client must meet.</p>`
        : `<p class="lead">No PQC regulatory deadline binds this client on a recorded basis. This is honest &mdash; not a fabricated urgency, and <strong>not an all-clear</strong>: the unknown-basis frameworks below are unknown, not cleared.</p>`;
    return `<div class="eyebrow">Post-quantum</div>
    <h2 class="sec">PQC regulatory-deadline clock</h2>
    ${head}
    <table class="ltable" data-pqc-clock style="margin-top:10px"><thead><tr><th>Framework</th><th style="width:150px">Status</th><th style="width:190px">Deadline</th><th>Basis</th></tr></thead><tbody>${rows}</tbody></table>
    ${boundary}`;
  }
  const rows = c.frameworkCounts
    .map(
      (f) =>
        `<tr><td>${esc(f.name)}</td><td class="mono" style="color:${f.applicable > 0 ? "var(--amber)" : "var(--faint)"}">${f.applicable}</td><td class="mono" style="color:var(--faint)">${f.notApplicable}</td><td class="mono" style="color:${f.unknown > 0 ? "var(--sub)" : "var(--faint)"}">${f.unknown}</td><td class="mono" style="font-size:10px;color:var(--faint)">${f.date ? esc(f.date) : "&mdash;"}</td></tr>`
    )
    .join("");
  return `<div class="eyebrow">Post-quantum</div>
    <h2 class="sec">PQC regulatory-deadline clock</h2>
    <p class="lead">Per-framework applicability across active clients, <strong>counts only</strong> &mdash; no single client's flags or detail cross the boundary. An <em>unknown</em> count (FIPS 140-2, CNSA 2.0) is applicability that is not recorded, not a must-comply.</p>
    <table class="ltable" data-pqc-clock style="margin-top:10px"><thead><tr><th>Framework</th><th style="width:96px">Applicable</th><th style="width:110px">Not applicable</th><th style="width:90px">Unknown</th><th style="width:110px">Deadline</th></tr></thead><tbody>${rows}</tbody></table>
    ${boundary}`;
}

// Q3b + Q3c -- post-quantum READINESS. HONESTY CONSTRAINT (load-bearing): the own attestation is NEVER
// rendered as PQ-ready / quantum-safe. It reads classical (Ed25519), PQ pending, blocked on a runtime primitive
// -- neutral copy, no "PQ-ready" claim, and postQuantum is stated false. Code-signing reads honest-unavailable
// with its LMS/XMSS citation, never a fabricated clean. Read-only; moves no posture score (stated in copy).
function pqcReadinessSection(model: ReportModel): string {
  const oa = model.pqcReadiness.ownAttestation;
  const cs = model.pqcReadiness.codeSigning;
  const ownAttBlock = !oa.available
    ? `<p class="lead" data-pqc-readiness-own>Own attestation: no attestation key has been issued yet (honest-unavailable). When issued it is classically signed (Ed25519); post-quantum signing is pending, never fabricated.</p>`
    : `<p class="lead" data-pqc-readiness-own>Own attestation signing: <strong>${esc(oa.currentAlgorithm)} (classical)</strong>. Post-quantum: <strong>pending &mdash; not yet</strong> (postQuantum = ${oa.postQuantum}). ${esc(oa.blockedOn)}.</p>
    <p class="lead" style="font-size:11px;color:var(--sub)">Target primitives (pending): ${esc(oa.targets.join(", "))}. Swap points (readiness information, not performed): ${oa.swapPoints.map((s) => `<span class="mono">${esc(s.location)}</span>`).join("; ")}.</p>`;
  const provLine = cs.provenanceObserved
    ? `<p class="lead" style="font-size:11px;color:var(--sub)">Build provenance observed (not the signing algorithm): ${cs.provenanceObserved.verified} verified, ${cs.provenanceObserved.weak} weak, ${cs.provenanceObserved.missing} missing.</p>`
    : "";
  return `<div class="eyebrow">Post-quantum</div>
    <h2 class="sec">Post-quantum readiness</h2>
    ${ownAttBlock}
    <p class="lead" data-pqc-readiness-code style="color:var(--amber)">Code / firmware signing: honest-unavailable. ${esc(cs.reason)}.</p>
    ${provLine}
    <p class="lead" style="font-size:11px;color:var(--sub)">Recommendation (${esc(cs.citation.source)}): ${esc(cs.citation.recommended)} &mdash; ${esc(cs.citation.label)}.</p>
    <p class="lead" data-pqc-readiness-boundary style="font-size:11px;color:var(--sub)">These are readiness descriptors, not a post-quantum claim: the attestation you rely on is classically signed today and says so. A read-only descriptor; it does not change the security posture score.</p>`;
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
  // Layer 3 Phase 2: a "confirmed live" marker on a finding a gated, non-destructive probe actively
  // validated. It raises confidence, never severity.
  const validationRow = f.validated ? `<div class="f-row"><div class="f-k">Validation</div><div class="f-v"><b>Confirmed live</b> (actively validated by a gated, non-destructive probe; reachability only, no exploitation).</div></div>` : "";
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
      ${validationRow}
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

  pages.push(`<section class="page" data-report-section="pqc-deadline-clock">
    ${pqcDeadlineClockSection(model)}
    {{FOOT}}
  </section>`);

  pages.push(`<section class="page" data-report-section="pqc-readiness">
    ${pqcReadinessSection(model)}
    {{FOOT}}
  </section>`);

  // ---- impersonation kill chain (Phase 3.1; external-threat intelligence, client-facing, both profiles) ----
  {
    const imp = model.impersonation;
    const impSevChip = (s: string) => (s === "critical" || s === "high" ? "sev-high" : s === "medium" ? "sev-med" : "sev-low");
    let body: string;
    if (imp.empty) {
      body = `<p class="lead">No confirmed impersonation lookalikes in scope this assessment. Honest-empty: a generated permutation is a candidate, never a finding, until a real signal confirms it, and a run that could not complete reads honest-unavailable, not a clean bill.</p>`;
    } else if (imp.scope === "client") {
      const rows = imp.domains
        .map((d) => `<tr><td class="mono">${esc(d.candidate)}</td><td>${esc(d.technique)}</td><td class="mono" style="color:${d.armed ? "var(--amber)" : "var(--sub)"}">${esc(d.stage)}${d.armed ? " · armed" : ""}${d.probeNote ? `<div style="font-size:9.5px;color:var(--amber)">${esc(d.probeNote)}</div>` : ""}</td><td><span class="sevchip ${impSevChip(d.sevLabel.toLowerCase())}">${esc(d.sevLabel)}</span></td></tr>`)
        .join("");
      body = `<p class="lead">${esc(imp.headline)}</p>
        <table class="ltable"><thead><tr><th>Lookalike domain</th><th>Technique</th><th>Kill-chain stage</th><th style="width:86px">Severity</th></tr></thead><tbody>${rows}</tbody></table>`;
    } else {
      const rows = imp.rollup
        .map((r) => `<tr><td>${esc(r.clientName)}</td><td class="mono">${r.domainCount}</td><td class="mono" style="color:${r.armedCount > 0 ? "var(--amber)" : "var(--sub)"}">${r.armedCount}</td></tr>`)
        .join("");
      body = `<p class="lead">${esc(imp.headline)}</p>
        <table class="ltable"><thead><tr><th>Client</th><th>Confirmed lookalikes</th><th>Armed</th></tr></thead><tbody>${rows}</tbody></table>
        <div class="comp-note" style="margin-top:10px">A per-client counts-only roll-up: no single client's lookalike detail is shown across the boundary.</div>`;
    }
    // D6 -- takedown / removal-request workflow. THE LOAD-BEARING RULE in the PDF: a request renders "removed"
    // ONLY when `removed` is true (its state is `actioned`, with a confirmation reference); a submitted /
    // acknowledged request renders its raw state, NEVER "removed"/"resolved".
    const td = model.takedown;
    const takedownBlock = td.scope === "estate"
      ? `<div class="comp-note" data-report-takedown="1" style="margin-top:10px">Takedown / removal requests: ${td.candidateCount} armed lookalike candidate${td.candidateCount === 1 ? "" : "s"} across the portfolio (counts only; a client's request detail never crosses the boundary). A takedown send is a deliberate human-authorized action; Korrith prepares and tracks, it does not transmit in a client's name.</div>`
      : td.empty
        ? `<div class="comp-note" data-report-takedown="1" style="margin-top:10px">Takedown / removal requests: none &mdash; honest-empty (no armed lookalike to request removal of), not a fabricated all-clear.</div>`
        : `<div data-report-takedown="1" style="margin-top:12px"><h3 style="font-size:13px">Takedown / removal requests</h3>
           <p class="comp-note">Prepared removal requests for confirmed lookalikes. A send is a deliberate human-authorized action; Korrith prepares and tracks, it does not transmit. A request reads submitted until removal is CONFIRMED by a re-scan; it is never shown removed before then.</p>
           <table class="ltable" data-report-takedown-table><thead><tr><th>Target</th><th style="width:220px">Lifecycle state</th></tr></thead><tbody>${td.requests.map((r) => `<tr data-report-takedown-state="${esc(r.state)}"><td class="mono">${esc(r.targetLabel)}</td><td class="mono" style="color:${r.removed ? "var(--green)" : "var(--sub)"}">${r.removed ? `removed &mdash; confirmed (ref ${esc(r.confirmationRef ?? "")})` : `${esc(r.state)}${r.state === "submitted" || r.state === "acknowledged" ? " (not removed)" : ""}`}</td></tr>`).join("")}</tbody></table></div>`;
    // D7 -- 5-stage underground-chain positioning. HONEST PARTIAL COVERAGE: each stage renders its own state;
    // a feed-gated / not-covered stage is NEVER rendered as covered, and the tally never claims full coverage.
    const uc = model.undergroundChain;
    const ucStateLabel: Record<string, string> = { live: "detecting now", roadmap: "roadmap — not yet wired", "feed-gated": "feed-gated — honest-unavailable (not covered)", "not-covered": "not covered by design" };
    const undergroundBlock = `<div data-report-underground="1" style="margin-top:12px">
      <h3 style="font-size:13px">Underground chain &mdash; 5-stage coverage</h3>
      <p class="comp-note">${esc(uc.tally)} Korrith correlates reputable, disclosed sources and does not crawl dark-web markets (so brokerage is not covered by design). A feed-gated stage needs a breach-intel feed (a disclosed subprocessor) not currently wired.</p>
      <table class="ltable" data-report-underground-table><thead><tr><th style="width:24px">#</th><th>Stage</th><th style="width:230px">Coverage</th></tr></thead><tbody>${uc.stages.map((s, i) => `<tr data-report-stage-state="${esc(s.state)}"><td class="mono">${i + 1}</td><td>${esc(s.label)}${s.capability ? `<div style="font-size:9px;color:var(--faint)">${esc(s.capability)}</div>` : ""}</td><td class="mono" style="color:${s.state === "live" ? "var(--green)" : s.state === "not-covered" ? "var(--faint)" : "var(--amber)"}">${esc(ucStateLabel[s.state] ?? s.state)}${s.state === "live" && s.findings != null ? ` &middot; ${s.findings}` : ""}</td></tr>`).join("")}</tbody></table>
    </div>`;
    pages.push(`<section class="page" data-report-section="impersonation">
      <div class="eyebrow">External threat</div>
      <h2 class="sec">Impersonation kill chain</h2>
      ${body}
      ${undergroundBlock}
      ${takedownBlock}
      <div class="comp-note" style="margin-top:12px">Observation-only external-threat intelligence: each stage is confirmed only on real probe evidence, an unverified stage reads unknown (never absent), and this moves no posture score.</div>
      {{FOOT}}
    </section>`);
  }

  // ---- credential-exposure lifecycle (Phase 3.2; continuous breach assurance, client-facing, both profiles) ----
  {
    const ce = model.credentialExposure;
    const ceSevChip = (s: string) => (s === "critical" || s === "high" ? "sev-high" : s === "medium" ? "sev-med" : "sev-low");
    // Honest stage label: exposed / unverified / proven-live / re-proven-closed render DISTINCTLY; a closure is
    // shown only when it was genuinely earned. Never a fabricated closed.
    const ceStage = (it: { stage: string; check: string; unverified: boolean }) =>
      it.stage === "proven-live" ? { text: "proven live · armed", color: "var(--red)" }
      : it.stage === "re-proven-closed" ? { text: "re-proven-closed", color: "var(--green)" }
      : it.unverified ? { text: "exposed · unverified (not checked)", color: "var(--amber)" }
      : it.check === "checked-not-live" ? { text: "exposed · checked, not currently live", color: "var(--sub)" }
      : { text: "exposed · validation proposed", color: "var(--amber)" };
    let body: string;
    if (ce.empty) {
      body = `<p class="lead">No credential exposures in scope this assessment. Honest-empty: with no breach-intel source wired the surface reads honest-unavailable, not a clean bill; a closure is asserted only when a leaked credential is re-proven dead on a real gated re-check.</p>`;
    } else if (ce.scope === "client") {
      const rows = ce.items
        .map((it) => { const s = ceStage(it); return `<tr><td class="mono">${esc(it.title)}</td><td class="mono" style="color:${s.color}">${esc(s.text)}</td><td><span class="sevchip ${ceSevChip(it.sevLabel.toLowerCase())}">${esc(it.sevLabel)}</span></td></tr>`; })
        .join("");
      body = `<p class="lead">${esc(ce.headline)}</p>
        <table class="ltable"><thead><tr><th>Exposure</th><th>Lifecycle stage</th><th style="width:86px">Severity</th></tr></thead><tbody>${rows}</tbody></table>
        ${ce.validatorAvailable ? "" : `<div class="comp-note" style="margin-top:10px">No breach-intel/validator wired: the "prove if live" path cannot run, so un-checked exposures read unverified (unknown), never closed.</div>`}`;
    } else {
      const rows = ce.rollup
        .map((r) => `<tr><td>${esc(r.clientName)}</td><td class="mono">${r.total}</td><td class="mono" style="color:${r.provenLive > 0 ? "var(--red)" : "var(--sub)"}">${r.provenLive}</td><td class="mono" style="color:var(--green)">${r.closed}</td><td class="mono" style="color:var(--amber)">${r.unverified}</td></tr>`)
        .join("");
      const pat = ce.patterns.map((p) => `${esc(p.exposureType)} ×${p.count}`).join(" · ");
      body = `<p class="lead">${esc(ce.headline)}</p>
        <table class="ltable"><thead><tr><th>Client</th><th>Exposures</th><th>Proven live</th><th>Re-proven-closed</th><th>Unverified</th></tr></thead><tbody>${rows}</tbody></table>
        ${pat ? `<div class="comp-note" style="margin-top:10px">Estate-wide exposure patterns (counts only): ${esc(pat)}.</div>` : ""}
        <div class="comp-note" style="margin-top:6px">A per-client counts-only roll-up: no single client's leaked credential, fingerprint, or finding detail is shown across the boundary.</div>`;
    }
    pages.push(`<section class="page" data-report-section="credential-exposure">
      <div class="eyebrow">External threat</div>
      <h2 class="sec">Credential-exposure lifecycle</h2>
      ${body}
      <div class="comp-note" style="margin-top:12px">Continuous breach assurance: a leaked credential is tracked exposed &rarr; proven-live (still accepted) &rarr; re-proven-closed (proven dead on a real gated re-check). The secret is never stored (fingerprint only), the "prove if live" path is authorization-gated, and this moves no posture score.</div>
      {{FOOT}}
    </section>`);
  }

  // ---- adversary's-eye dossier (Phase 3.3; composition + grounded reasoning, both profiles) ----
  {
    const d = model.dossier;
    // Confidence renders honestly: proven/corroborated vs a lower-confidence HYPOTHESIS (never a confirmed breach).
    const confChip = (c: string) => c === "proven" ? `<span class="sevchip sev-high">proven</span>` : c === "corroborated" ? `<span class="sevchip sev-med">corroborated</span>` : `<span class="sevchip sev-low">hypothesis · lower confidence</span>`;
    let body: string;
    if (d.empty) {
      body = `<p class="lead">An external attacker sees no correlatable way in from the current real signal. Honest-empty: the dossier composes only genuine outside-in findings and reasons a path only when real signal supports one; it never invents a breach narrative.</p>`;
    } else if (d.scope === "client") {
      const pathBlock = d.path
        ? `<div class="dossier-path">
            <p class="lead">${esc(d.path.title)} &nbsp; ${confChip(d.path.confidence)} <span class="sevchip ${d.path.sevLabel.toLowerCase() === "critical" || d.path.sevLabel.toLowerCase() === "high" ? "sev-high" : d.path.sevLabel.toLowerCase() === "medium" ? "sev-med" : "sev-low"}">${esc(d.path.sevLabel)}</span></p>
            <div class="comp-note" style="margin-bottom:8px">${esc(d.path.framing)}</div>
            <ol class="dossier-steps" style="padding-left:18px">
              ${d.path.steps.map((s) => `<li style="margin-bottom:6px">${esc(s.text)}<div style="font-size:10px;color:var(--sub)">&#8627; grounded in ${s.backing.map((b) => `<span class="mono">${esc(b.fid)}</span> ${esc(b.title)}`).join("; ")}</div></li>`).join("")}
            </ol>
            <div class="comp-note" style="margin-top:8px">Remediation: ${esc(d.path.remediation)}${d.path.proposed ? ` &middot; a gated validation of this path is PROPOSED only (it runs nothing without an armed, in-scope authorization through the governor).` : ""}</div>
          </div>`
        : `<p class="lead">${esc(d.headline)}</p>`;
      const fp = d.footprint.length
        ? `<table class="ltable" style="margin-top:12px"><thead><tr><th>Outside-in exposure</th><th style="width:120px">Kind</th><th style="width:110px">Confidence</th><th style="width:80px">Severity</th></tr></thead><tbody>${d.footprint.map((v) => `<tr><td class="mono">${esc(v.label)}</td><td>${esc(v.kind)}</td><td>${esc(v.confidence)}</td><td><span class="sevchip ${v.sevLabel.toLowerCase() === "critical" || v.sevLabel.toLowerCase() === "high" ? "sev-high" : v.sevLabel.toLowerCase() === "medium" ? "sev-med" : "sev-low"}">${esc(v.sevLabel)}</span></td></tr>`).join("")}</tbody></table>`
        : "";
      body = `<p class="lead">${esc(d.headline)}</p>${pathBlock}${fp}`;
    } else {
      const rows = d.rollup.map((r) => `<tr><td>${esc(r.clientName)}</td><td class="mono">${r.entryVectorCount}</td><td class="mono" style="color:${r.corroboratedCount > 0 ? "var(--amber)" : "var(--sub)"}">${r.corroboratedCount}</td><td>${esc(r.topConfidence)}</td></tr>`).join("");
      const pat = d.sharedPatterns.map((p) => `${esc(p.pattern)} (${p.clientCount} clients)`).join(" &middot; ");
      body = `<p class="lead">${esc(d.headline)}</p>
        <table class="ltable"><thead><tr><th>Client</th><th>Outside-in exposures</th><th>Corroborated</th><th>Top confidence</th></tr></thead><tbody>${rows}</tbody></table>
        ${pat ? `<div class="comp-note" style="margin-top:10px">Shared-infrastructure patterns (fleet-wide, counts only): ${pat}. Specifics are walled to each client's own view.</div>` : ""}
        <div class="comp-note" style="margin-top:6px">A portfolio threat picture: which clients are targeted and shared attacker infrastructure. No single client's domains, secrets, or finding detail crosses this boundary.</div>`;
    }
    pages.push(`<section class="page" data-report-section="adversary-dossier">
      <div class="eyebrow">External threat</div>
      <h2 class="sec">Adversary's-eye dossier</h2>
      ${body}
      <div class="comp-note" style="margin-top:12px">The attacker's view, composed from genuine outside-in findings. Every reasoned-path step is grounded in a real finding (shown above), severity is bounded by the amplification guard (an uncorroborated path reads as a lower-confidence hypothesis, never a confirmed breach), any validation is authorization-gated, and this moves no posture score.</div>
      {{FOOT}}
    </section>`);
  }

  // ---- fleet immunity (Phase 4.1; ABSTRACT CLASS PATTERNS ONLY, never a source client) ----
  {
    const f = model.fleetImmunity;
    let body: string;
    if (f.empty) {
      body = `<p class="lead">No fleet patterns are circulating yet. Honest-empty: a pattern circulates only once it is carried by at least K distinct clients (so no single client is its identifiable source); nothing is fabricated.</p>`;
    } else if (f.scope === "estate") {
      const rows = f.circulating.map((p) => `<tr><td class="mono">${esc(p.label)}</td><td>${esc(p.kind)}</td><td>${esc(p.provenance)}</td><td class="mono">${p.clientCount}</td></tr>`).join("");
      const cov = f.rollup.map((r) => `<tr><td>${esc(r.clientName)}</td><td class="mono">${r.matchedPatterns}</td></tr>`).join("");
      body = `<p class="lead">${esc(f.headline)}</p>
        <table class="ltable"><thead><tr><th>Abstract pattern class</th><th style="width:150px">Kind</th><th style="width:100px">Provenance</th><th style="width:90px">Clients</th></tr></thead><tbody>${rows}</tbody></table>
        <div class="comp-note" style="margin-top:8px">Fleet-wide immunity coverage: ${f.coverage.clientsWithProtection} of ${f.coverage.totalClients} clients match a circulating pattern.</div>
        ${cov ? `<table class="ltable" style="margin-top:8px"><thead><tr><th>Client</th><th style="width:150px">Patterns matched</th></tr></thead><tbody>${cov}</tbody></table>` : ""}
        <div class="comp-note" style="margin-top:8px">Abstract class patterns and counts only. A CVE class carries only its public CVE id + a coarse component class + severity; an attack-path class is a coarsened, shared structural shape (a typed &le;3-hop prefix), never any client's full path. No client identity, domain, secret, asset, or finding detail crosses; a sub-K pattern never circulates; no pattern's source client is named.</div>`;
    } else {
      const rows = f.protections.map((p) => `<tr><td class="mono">${esc(p.label)}</td><td>${esc(p.kind)}</td><td class="mono" style="color:${p.matched ? "var(--amber)" : "var(--green)"}">${p.matched ? "exposed - protect" : "checked - clear"}</td></tr>`).join("");
      body = `<p class="lead">${esc(f.headline)}</p>
        <table class="ltable"><thead><tr><th>Checked pattern class</th><th style="width:150px">Kind</th><th style="width:130px">Your state</th></tr></thead><tbody>${rows}</tbody></table>
        <div class="comp-note" style="margin-top:8px">Your fleet-derived protections: the abstract patterns you have been checked against and your own honest state (matched vs checked-clear). A CVE class is its public CVE id + coarse component class + severity; an attack-path class is a coarsened, shared structural shape (a &le;3-hop prefix), never a full path. You never see which other client a pattern came from, or any other client's data.</div>`;
    }
    pages.push(`<section class="page" data-report-section="fleet-immunity">
      <div class="eyebrow">Fleet</div>
      <h2 class="sec">Fleet immunity</h2>
      ${body}
      <div class="comp-note" style="margin-top:12px">Privacy-preserving cross-client herd immunity: a pattern circulates as an abstract class only, is non-reversible to its source (coarsened + k-anonymised across &ge; K clients), a client is marked checked only if a real check ran (never a fabricated protection), any active response is authorization-gated, and this moves no posture score.</div>
      {{FOOT}}
    </section>`);
  }

  // ---- detection engineering (Phase 4.3; AUTHORED, INERT detections -- deployed:false on each) ----
  {
    const d = model.detectionEngineering;
    const statusLabel = (s: string) => (s === "proven-to-catch" ? "proven-to-catch" : s === "gap-open" ? "gap-open" : "authored");
    let body: string;
    if (d.empty) {
      body = `<p class="lead">No validated pattern to author a detection from yet. Honest-empty &mdash; no fabricated coverage.</p>`;
    } else {
      const rows = d.detections.map((x) => `<tr><td class="mono">${esc(x.title)}</td><td>${esc(x.kind)}${x.mitre ? ` &middot; ${esc(x.mitre)}` : ""}</td><td class="mono">${esc(statusLabel(x.status))}</td><td class="mono">${x.deployed ? "DEPLOYED" : "not deployed"}</td></tr>`).join("");
      body = `<p class="lead">${esc(d.headline)}</p>
        <table class="ltable" data-report-detections><thead><tr><th>Authored detection</th><th style="width:180px">Kind</th><th style="width:120px">Status</th><th style="width:110px">Deployment</th></tr></thead><tbody>${rows}</tbody></table>
        <div class="comp-note" style="margin-top:8px">Coverage: ${d.coverage.provenToCatch} proven-to-catch, ${d.coverage.gapOpen} gap-open, ${d.coverage.authored} authored. ${d.scope === "estate" ? "Fleet detections are authored from the abstract class only (ownerless; no source client). " : "Authored from the abstract class patterns your exposures match; the rule names no other client. "}Every detection is a proposal &mdash; deployed to nothing.</div>`;
    }
    pages.push(`<section class="page" data-report-section="detection-engineering">
      <div class="eyebrow">Detection engineering</div>
      <h2 class="sec">Authored detections</h2>
      ${body}
      <div class="comp-note" style="margin-top:12px" data-report-detections-inert>Every validated attack pattern becomes an authored, portable detection rule. These are INERT proposals: Korrith deploys them to no SIEM/EDR and runs nothing (deployed:false on each). A rule reads authored until a real gated re-validation observes the technique detected; only then is it proven-to-catch &mdash; never a fabricated &ldquo;you&rsquo;re now protected&rdquo;. This moves no posture score.</div>
      {{FOOT}}
    </section>`);
  }

  // ---- Trust Center (Phase 5; the relying-party framing of the honest posture -- assessment, not a
  // certification/guarantee; framing copy is scanned by the anti-overpromise guard) ----
  {
    const tc = model.trustCenter;
    const body = tc.attestationPresent
      ? `<p class="lead">This posture is packaged as a self-contained, independently-verifiable bundle a relying party (an underwriter or a third-party-risk team) can check on its own cryptographic merits, with no Korrith account.</p>
         <table class="ltable" data-report-trust-center><tbody>
           <tr><td>Shareable attestation</td><td class="mono">issued${tc.publicKeyId ? `, signing key ${esc(tc.publicKeyId.slice(0, 16))}` : ""}</td></tr>
           <tr><td>Independently re-verifiable proofs</td><td class="mono">${tc.proofsValid} of ${tc.proofsVerifiable} replay valid</td></tr>
           <tr><td>Reliance language</td><td class="mono">${esc(tc.relianceVersion)}</td></tr>
         </tbody></table>`
      : `<p class="lead">No attestation has been issued for this scope yet, so there is no shareable bundle. Honest-empty rather than an unverifiable claim.</p>`;
    // X1a -- Korrith's OWN agent-safety self-attestation (OWASP Agentic Top 10), carried into the report so the
    // honest states INCLUDING the gaps (partial / not-addressed) survive verbatim -- never a wins-only version.
    const asp = model.agentSafety;
    const aspRows = asp.controls.map((c) => {
      const stateLabel = c.state === "addressed" ? "addressed &mdash; with evidence" : c.state === "partial" ? "partial" : "not addressed";
      const ev = c.evidence.map((e) => `${esc(e.artifact)}${e.symbol ? ` &middot; ${esc(e.symbol)}` : ""}${e.test ? ` &middot; test: ${esc(e.test)}` : ""}`).join("<br/>");
      const detail = `${esc(c.detail)}${c.gap ? ` <i>Gap: ${esc(c.gap)}</i>` : ""}`;
      return `<tr data-report-asi="${esc(c.id)}" data-asi-state="${esc(c.state)}"><td class="mono">${esc(c.id)}</td><td>${esc(c.title)}<div style="font-size:9px;color:var(--faint);line-height:1.5;margin-top:2px">${detail}</div></td><td class="mono">${stateLabel}</td><td class="mono" style="font-size:8.5px;color:var(--faint)">${c.state === "not-addressed" ? "&mdash;" : ev}</td></tr>`;
    }).join("");
    const agentSafetyBlock = `<div data-report-agent-safety style="margin-top:16px">
      <h3 class="sec" style="font-size:13px">Agent-safety posture &middot; OWASP Agentic Top 10</h3>
      <p class="lead">${esc(asp.note)}</p>
      <div class="mono" data-report-asi-summary style="font-size:10px;color:var(--sub);margin:4px 0 8px">${asp.summary.addressed} addressed &middot; ${asp.summary.partial} partial &middot; ${asp.summary.notAddressed} not addressed &middot; all ${asp.summary.total} shown, gaps included</div>
      <table class="ltable" data-report-agent-safety-table><thead><tr><th style="width:52px">Item</th><th>Control</th><th style="width:140px">State</th><th style="width:190px">Evidence</th></tr></thead><tbody>${aspRows}</tbody></table>
    </div>`;
    pages.push(`<section class="page" data-report-section="trust-center">
      <div class="eyebrow">Trust Center</div>
      <h2 class="sec">Verifiable, relying-party posture</h2>
      ${body}
      ${agentSafetyBlock}
      <div class="comp-note" style="margin-top:12px" data-report-trust-center-reliance>This is an assessment as of the report date. Reliance is on the proof a relying party can re-verify itself, not on Korrith&rsquo;s word: each attestation and proof carries a signature and hash chain to recompute. The posture score shown elsewhere in this report is the Layer-1 measure, surfaced as-is. The versioned reliance language (version ${esc(tc.relianceVersion)}) governs what may be relied upon.</div>
      {{FOOT}}
    </section>`);
  }

  // ---- Supply-chain assurance (Phase 5.3; each link independently verifiable + honestly fresh; the chain's
  // freshness is the weakest link. Rung labels render verbatim from the Stage-1 ladder). ----
  {
    const sca = model.supplyChainAssurance;
    const body = sca.empty
      ? `<p class="lead">No supply-chain links are recorded for this scope yet. Honest-empty rather than a fabricated all-clear across the chain.</p>`
      : `<p class="lead">Each link&rsquo;s posture is re-verified on its own cryptography (no Korrith account). The chain&rsquo;s freshness is the weakest link: <span class="mono">${esc(sca.chainState ?? "n/a")}</span>. An unattested link reads unavailable, never a reassuring clean.</p>
         <table class="ltable" data-report-supply-chain-assurance><thead><tr><th>Link state</th><th style="width:80px">Links</th></tr></thead><tbody>${sca.byState.map((b) => `<tr><td class="mono">${esc(b.rung)}</td><td class="mono">${b.count}</td></tr>`).join("")}</tbody></table>
         ${sca.links.length ? `<table class="ltable" style="margin-top:8px"><thead><tr><th>Link</th><th style="width:170px">State</th></tr></thead><tbody>${sca.links.map((l) => `<tr><td>${esc(l.label)}</td><td class="mono">${esc(l.state)}</td></tr>`).join("")}</tbody></table>` : ""}`;
    pages.push(`<section class="page" data-report-section="supply-chain-assurance">
      <div class="eyebrow">Supply-chain assurance</div>
      <h2 class="sec">Verified posture across the chain</h2>
      ${body}
      <div class="comp-note" style="margin-top:12px" data-report-supply-chain-assurance-note>Continuous verified posture across a supply chain: each link is independently verifiable on its own cryptography and honestly fresh, and the chain reads no fresher than its weakest link. An unattested link is unavailable, never counted clean. Counts only at the estate level; no single client or link detail crosses. It moves no posture score.</div>
      {{FOOT}}
    </section>`);
  }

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
        <div class="rm-top"><span class="sevchip ${s.sevClass}">${esc(s.sevLabel)}</span>${s.knownExploited ? `<span class="sevchip sev-critical" data-kev-label>known-exploited (CISA KEV)</span>` : ""}<span class="rm-fid mono">${esc(s.fid)}</span><span class="rm-title">${esc(s.title)}</span></div>
        <div class="rm-rem">${esc(s.remediation)}</div>
        ${s.knownExploited && s.kevDeadline ? `<div class="rm-rem" data-kev-deadline style="color:var(--red)">CISA KEV: ${esc(s.kevDeadline)}</div>` : ""}
        <div class="rm-ctrl">${s.controls.map((c) => `<span class="ctrl">${esc(c)}</span>`).join("")}</div>
      </li>`
        )
        .join("")}</ol>`
    : `<p class="lead">No open security findings: there is nothing to remediate. The in-scope surface graded clean on the latest scan.</p>`;
  // Argus anticipation: pre-emptive next actions projected 2 to 3 hops ahead over the real graph,
  // clearly labelled anticipated (a projection, never a confirmed finding). Omitted when none.
  const anticipatedBlock = model.anticipatedActions.length
    ? `<h3 style="margin-top:14px;font-size:13px">Anticipate the next move</h3>
       <p class="lead">Reasoned 2 to 3 steps ahead from confirmed footholds over the real exposure graph. These are anticipated projections, not confirmed findings: act on them pre-emptively to break a path before it is taken.</p>
       <ul class="roadmap" data-report-anticipated>${model.anticipatedActions.map((a) => `<li class="rm"><div class="rm-top"><span class="sevchip sev-na">anticipated</span><span class="rm-title">${esc(a.title)}</span></div><div class="rm-rem">${esc(a.detail)}</div></li>`).join("")}</ul>`
    : "";
  // News bridge "emerging threat, act now": an externally active exploit on something this scope
  // genuinely has. Leads the roadmap when present, with the source link. Omitted when there is no
  // real match (the common, honest state).
  const emergingBlock = model.emergingThreats.length
    ? `<h3 style="font-size:13px;color:var(--red)">Emerging threats, act now</h3>
       <p class="lead">The outside world is actively exploiting something this ${model.scope === "client" ? "client" : "estate"} genuinely has. Each item matched a real identifier (a CVE, a named component you run, or a confirmed exposure) in both the news and your own findings. Act pre-emptively.</p>
       <ul class="roadmap" data-report-emerging>${model.emergingThreats.map((a) => `<li class="rm"><div class="rm-top"><span class="sevchip sev-critical">act now</span><span class="rm-title">${esc(a.title)}</span></div><div class="rm-rem">${esc(a.detail)} <a href="${esc(a.sourceUrl)}">source</a></div></li>`).join("")}</ul>`
    : "";
  // Adversary-emulation ATT&CK coverage (Phase 5), DEFENSIVE only: what was emulated in staging
  // (benign proof) and the detection gap to close. Estate-only; a client carries the honest-empty
  // state. Framing is always the detection gap, never an attack method.
  const ae = model.attackEmulation;
  const attackEmulationBlock = ae.empty
    ? `<h3 style="margin-top:14px;font-size:13px">Adversary emulation (ATT&CK detection gaps)</h3><p class="lead">${model.scope === "client" ? "Adversary emulation is an operator-side assurance activity; it is not part of this client report." : "No ATT&CK technique has been emulated in staging yet. Nothing is shown rather than a fabricated coverage claim."}</p>`
    : `<h3 style="margin-top:14px;font-size:13px">Adversary emulation (ATT&CK detection gaps)</h3>
       <p class="lead">Techniques emulated in staging with a benign proof only (no destructive, persistent, exfiltrating or lateral action). For each, the detection gap a defender should close, and where it applies the active threat actor documented to use it against your sector. This is defensive assurance, never an attack method.</p>
       <table class="ltable" style="margin-top:6px" data-report-attack-emulation><thead><tr><th style="width:72px">Technique</th><th>Tactic</th><th>Active actor</th><th>Target</th><th>Detection gap to close</th></tr></thead><tbody>${ae.rows.map((r) => `<tr><td class="mono">${esc(r.techniqueId)}</td><td>${esc(r.tactic)}</td><td>${r.actors.length ? esc(r.actors.join(", ")) : "<span class=\"muted\">generic</span>"}</td><td class="mono">${esc(r.target)}</td><td>${esc(r.detectionGap)}</td></tr>`).join("")}</tbody></table>`;
  // CISA KEV (Known Exploited Vulnerabilities) overlay summary: known-exploited count, ransomware
  // association, and the nearest federal patch deadline. A priority overlay only; it moves no score
  // and no severity. Honest-empty (count 0) is the common, correct state. Shown only when at least one
  // in-scope finding genuinely matches the KEV catalog, so a clean scope is never given a false badge.
  const kevBlock = model.kev.count
    ? `<div class="comp-note" data-report-kev style="margin-top:8px;border-left:3px solid var(--red);padding-left:10px"><b>Known exploited (CISA KEV).</b> ${model.kev.count} in-scope finding${model.kev.count === 1 ? " is" : "s are"} on the CISA Known Exploited Vulnerabilities catalog${model.kev.ransomwareCount ? `, ${model.kev.ransomwareCount} with a known ransomware association` : ""}. ${model.kev.nearestDeadline ? `Nearest federal patch deadline: ${esc(model.kev.nearestDeadline)}.` : ""} These rank up below as a priority overlay; they do not change any severity or the posture score.${model.kev.catalogStale ? " The stored KEV catalog is past its refresh window (shown honestly)." : ""}</div>`
    : "";
  // Exploited-now: findings being actively exploited right now (composed KEV + EPSS + active-news +
  // telemetry), floated to the very top. Reprioritization only; it moves no score or severity. Shown only
  // when at least one in-scope finding genuinely matches an exploitation signal.
  const exploitedNowBlock = model.exploitedNow.count
    ? `<div class="comp-note" data-report-exploited-now style="margin-top:8px;border-left:3px solid var(--red);padding-left:10px"><b>Exploited now.</b> ${model.exploitedNow.count} in-scope finding${model.exploitedNow.count === 1 ? " is" : "s are"} being actively exploited right now${model.exploitedNow.leadCve ? ` (lead: ${esc(model.exploitedNow.leadCve)})` : ""}, composed from the CISA KEV, EPSS, active-exploitation news and live-exploitation telemetry signals. These float to the very top of the queue as a priority overlay; they do not change any severity or the posture score.${model.exploitedNow.epssStale ? " The EPSS feed was unavailable this run (shown honestly)." : ""}</div>`
    : "";
  // Proven-exploitability triage: the unified head ranking across code, runtime and external findings.
  // A priority overlay only; it moves no score. Only the proven count is Layer 3-validated exploitable;
  // every other tier reads "detected, not validated". Shown whenever there is at least one finding.
  const tri = model.exploitabilityTriage;
  const triageBlock = tri.total
    ? `<div class="comp-note" data-report-exploitability-triage style="margin-top:8px;border-left:3px solid var(--blue);padding-left:10px"><b>Exploitability triage.</b> ${tri.total} finding${tri.total === 1 ? "" : "s"} ranked by PROVEN exploitability: ${tri.proven} proven exploitable (Layer 3 validated), ${tri.internetReachable} internet-reachable, ${tri.activelyExploited} actively-exploited, ${tri.reachableInCode} reachable-in-code, ${tri.unreachable} present-but-unreachable (deprioritized). Only the proven tier is exploitability-confirmed; every other tier reads "detected, not validated" with its reachability basis. This is a priority overlay; it does not change any severity or the posture score, and never claims a finding is exploitable without Layer 3 proof.${tri.lead ? ` Lead: ${esc(tri.lead.title)} (${esc(tri.lead.tierLabel)}).` : ""}</div>`
    : "";
  // C2 -- exploitation-relevance ranking. The lead carries its BASIS (a rank never travels without its basis),
  // and actor-attribution is a stated HONEST REFUSAL (never a fabricated named actor).
  const rel = model.threatRelevance;
  const relevanceBlock = rel.total
    ? `<div class="comp-note" data-report-threat-relevance style="margin-top:8px;border-left:3px solid var(--blue);padding-left:10px"><b>Exploitation-relevance ranking.</b> ${rel.total} finding${rel.total === 1 ? "" : "s"} sequenced by grounded exploitation signal (KEV known-exploited, EPSS, exposure-graph reachability, Layer&nbsp;3 proof, severity), each carrying its basis.${rel.lead ? ` Lead: ${esc(rel.lead.title)}${rel.lead.basis.length ? ` (${esc(rel.lead.basis.join("; "))})` : " (no exploitation signal — ranked by severity alone)"}.` : ""} Named-actor attribution is <b>not asserted</b>: ${esc(rel.actorAttributionReason)}. A prioritization lens; it moves no posture score.</div>`
    : "";
  // Business-risk financial-exposure overlay: a BOUNDED estimate (a range, never false precision) from
  // operator-provided inputs + the real findings + a cited, dated breach-cost source. An overlay only; it
  // moves no score or severity, and the expected figure sits below the high end (anti-FUD). Honest-
  // unavailable when no input is supplied.
  const fe = model.financialExposure;
  const financialBlock = fe.available
    ? `<div class="comp-note" data-report-financial-exposure style="margin-top:8px;border-left:3px solid var(--amber);padding-left:10px"><b>Financial exposure (bounded estimate).</b> Estimated business-risk exposure for this scope is <b>${esc(fe.rangeLabel ?? "")}</b> (a range), with an expected figure of ${esc(fe.expectedLabel ?? "")} (${esc(fe.band ?? "")} band). ${esc(fe.methodology)} ${esc(fe.caveat)}</div>`
    : `<div class="comp-note" data-report-financial-exposure style="margin-top:8px;border-left:3px solid var(--line);padding-left:10px"><b>Financial exposure (bounded estimate).</b> ${esc(fe.reason)}. When supplied, the estimate is a bounded range grounded in the real findings and a cited source (${esc(fe.sourceLabel)}); it moves no posture score.</div>`;
  pages.push(`<section class="page" data-report-section="roadmap">
    <div class="eyebrow">Remediation roadmap</div>
    <h2 class="sec">Fix this first</h2>
    <p class="lead">A consolidated, severity-ranked action plan derived from the real findings. Work top to bottom; each item carries its one-line remediation and the control families it satisfies, and maps to its detailed finding by id.</p>
    ${triageBlock}
    ${relevanceBlock}
    ${exploitedNowBlock}
    ${financialBlock}
    ${kevBlock}
    ${emergingBlock}
    ${roadmapBody}
    ${anticipatedBlock}
    ${attackEmulationBlock}
    {{FOOT}}
  </section>`);

  // ---- prioritized remediation roadmap (a single page composing the two real prioritizations the
  // platform computes: proven-exploitability-first from the exploitability triage, then fewest-fixes-
  // most-paths-closed from the optimized remediation over the real exposure graph). Grounded in real
  // findings and paths only; honest-empty when there is nothing to remediate. Both report versions. ----
  {
    const tri = model.exploitabilityTriage;
    const rp = model.remediationPlan;
    const sevChip = (s: string) => (s === "critical" || s === "high" ? "sev-high" : s === "medium" ? "sev-med" : "sev-low");
    const sevWordL = (s: string) => (s === "critical" ? "Critical" : s === "high" ? "High" : s === "medium" ? "Medium" : s === "low" ? "Low" : "Info");
    const nothing = tri.total === 0 && rp.empty && model.roadmap.length === 0;
    let body: string;
    if (nothing) {
      body = `<p class="lead">There is nothing to remediate for this ${model.scope === "client" ? "client" : "estate"}: there is no open security finding, no correlated attack path, and nothing to rank by exploitability. This is an honest empty state computed from the real findings, never an invented roadmap.</p>`;
    } else {
      const triPart = tri.total
        ? `<h3 style="font-size:13px">Ordered by proven exploitability first</h3>
           <p class="lead">${tri.total} open finding${tri.total === 1 ? "" : "s"} ranked by PROVEN exploitability, so the work leads with what is confirmed exploitable rather than merely present: ${tri.proven} proven exploitable (Layer 3 validated), ${tri.internetReachable} internet-reachable, ${tri.activelyExploited} actively-exploited, ${tri.reachableInCode} reachable-in-code, ${tri.unreachable} present-but-unreachable (deprioritized). Only the proven tier is exploitability-confirmed; every other tier reads "detected, not validated" with its reachability basis. A priority overlay only: it moves no severity and no posture score, and never claims a finding is exploitable without Layer 3 proof.${tri.lead ? ` Lead: ${esc(tri.lead.title)} (${esc(tri.lead.tierLabel)}).` : ""}</p>`
        : "";
      const rpPart = rp.empty
        ? `<h3 style="margin-top:14px;font-size:13px">Fewest fixes, most paths closed</h3><p class="lead">No correlated attack path is open for this ${model.scope === "client" ? "client" : "estate"}, so there is no path-collapsing fix set to compute. Work the severity-ranked roadmap in order. This is an honest empty state from the real findings, never an invented path.</p>`
        : `<h3 style="margin-top:14px;font-size:13px">Fewest fixes, most paths closed</h3>
           <p class="lead">${esc(rp.summary)} The smallest set of fixes that collapses the most attack paths (a set-cover over the real exposure graph, break the cheapest link first), ordered by paths closed per fix. Each fix cites the finding it resolves and the paths it closes.</p>
           <table class="ltable" style="margin-top:6px"><thead><tr><th style="width:36px">#</th><th style="width:52px">ID</th><th>Fix and paths closed</th><th style="width:64px">Severity</th><th style="width:64px">Closes</th></tr></thead><tbody>
           ${rp.items.map((it, i) => `<tr><td class="mono">${i + 1}</td><td class="mono">${it.fid ? esc(it.fid) : "-"}</td><td>${esc(it.title)}<div style="font-size:10.5px;color:var(--sub);margin-top:2px">${esc(it.remediation)} Paths closed: ${esc(it.pathsClosed.join("; "))}.</div></td><td><span class="sevchip ${sevChip(it.severity)}">${esc(sevWordL(it.severity))}</span></td><td class="mono">${it.pathsClosed.length}</td></tr>`).join("")}
           </tbody></table>`;
      body = `<p class="lead">A single prioritized remediation plan grounded entirely in the real findings: it leads with proven exploitability (the exploitability triage), then with the fewest-fixes-most-paths-closed set (the optimized remediation over the real exposure graph). Work it top to bottom.</p>${triPart}${rpPart}`;
    }
    pages.push(`<section class="page" data-report-section="prioritized-remediation">
    <div class="eyebrow">Prioritized remediation</div>
    <h2 class="sec">Prioritized remediation roadmap</h2>
    ${body}
    {{FOOT}}
  </section>`);
  }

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

  // ---- validated-exposure assurance (Layer 3 Phase 6): audit-grade, read-only consolidation ----
  const asr = model.assurance;
  const clState = (s: string) => ({ proven_exploitable: "proven exploitable", remediated: "remediated", proven_closed: "proven closed", re_open: "re-open" } as Record<string, string>)[s] ?? s;
  const assuranceBody = asr.empty
    ? `<p class="lead">No exposure has been actively validated yet for this scope. The ledger is honestly empty rather than asserting unproven exploitability. ${asr.detectedUnvalidated} finding${asr.detectedUnvalidated === 1 ? " is" : "s are"} detected-but-unvalidated, kept separate and never shown as proven.</p>`
    : `<p class="lead">Every exposure here was actively CONFIRMED by an authorized, gated validation (kept separate from merely-detected). Proven-closed is asserted only where a later sweep observed it absent with stored proof. ${asr.detectedUnvalidated} other finding${asr.detectedUnvalidated === 1 ? " is" : "s are"} detected-but-unvalidated.</p>
       <table class="ltable" data-report-assurance><thead><tr><th>Validated by</th><th style="width:70px">Count</th></tr></thead><tbody>${asr.byPhase.map((p) => `<tr><td>${esc(p.label)}</td><td class="mono">${p.count}</td></tr>`).join("")}</tbody></table>
       <h3 style="margin-top:12px;font-size:13px">Closed-loop status (find, validate, remediate, re-validate, prove)</h3>
       <table class="ltable"><thead><tr><th>Status</th><th style="width:70px">Count</th></tr></thead><tbody>${asr.closedLoop.map((c) => `<tr><td>${esc(clState(c.state))}</td><td class="mono">${c.count}</td></tr>`).join("")}</tbody></table>
       <h3 style="margin-top:12px;font-size:13px">Remediation prioritized by validated risk</h3>
       <ol class="roadmap">${asr.prioritized.map((p) => `<li class="rm"><div class="rm-top"><span class="sevchip ${p.validated ? "sev-critical" : "sev-na"}">${p.validated ? "proven" : "detected"}</span><span class="rm-title">${esc(p.title)}</span></div><div class="rm-rem">${p.validated && p.phaseLabel ? `Confirmed by ${esc(p.phaseLabel)}. ` : ""}Closes ${p.pathsClosed} attack path${p.pathsClosed === 1 ? "" : "s"}.</div></li>`).join("")}</ol>
       <h3 style="margin-top:12px;font-size:13px">Compliance-grade evidence mapping</h3>
       <table class="ltable" data-report-assurance-compliance><thead><tr><th>Framework</th><th>Control</th><th>Evidence</th></tr></thead><tbody>${asr.compliance.map((c) => `<tr><td>${esc(c.framework)}</td><td>${esc(c.control)}</td><td>${c.status === "validated" ? esc(c.statement) : `<span class="muted">${esc(c.statement)}</span>`}</td></tr>`).join("")}</tbody></table>`;
  const chainLine = asr.chain.eventCount === 0
    ? `<div class="comp-note" style="margin-top:10px">Evidence record: no events recorded yet for this scope.</div>`
    : `<div class="comp-note" style="margin-top:10px" data-report-assurance-chain>Tamper-evident evidence record: ${asr.chain.eventCount} hash-chained event${asr.chain.eventCount === 1 ? "" : "s"}, chain ${asr.chain.intact ? "INTACT" : `BROKEN at event ${asr.chain.brokenAtSeq}`}, head ${esc((asr.chain.head ?? "").slice(0, 16))}. Any later alteration of a stored proof breaks the chain and is detectable.</div>`;
  // Phase 4.4 -- proof replay: re-verify past proofs from the tamper-evident chain. The verdict is DERIVED
  // from each proof's own cryptography (content-hash recompute, chain link, Ed25519 signature vs the pinned
  // key), not asserted. Honest-empty when nothing is replayable.
  const rp = model.proofReplay;
  const flagMark = (ok: boolean | null) => (ok === true ? "✓" : ok === false ? "✗" : "—");
  const replayBlock = rp.empty
    ? `<h3 style="margin-top:12px;font-size:13px">Proof replay &mdash; independent re-verification</h3><p class="comp-note" data-report-proof-replay-empty>No replayable proofs for this scope yet. Honestly empty rather than a fabricated valid.</p>`
    : `<h3 style="margin-top:12px;font-size:13px">Proof replay &mdash; independent re-verification</h3>
       <p class="comp-note" data-report-proof-replay-disclaimer>${esc(rp.disclaimer)} Signed with ${esc(rp.algorithm ?? "ed25519")}${rp.publicKeyId ? `, pinned key ${esc(rp.publicKeyId.slice(0, 16))}` : ""}.</p>
       <table class="ltable" data-report-proof-replay><thead><tr><th>Proof</th><th style="width:100px">Verdict</th><th>Integrity (crypto-derived)</th></tr></thead><tbody>${rp.sample.map((s) => `<tr data-replay-verdict="${s.verdict}"><td>${esc(s.what)}<br><span class="muted">${esc(s.who)} &middot; ${esc(s.when)}</span></td><td class="mono">${esc(s.verdictLabel)}</td><td class="mono">${flagMark(s.contentHashOk)} content hash &middot; ${flagMark(s.chainLinkOk)} chain link &middot; ${flagMark(s.chainIntact)} chain intact &middot; ${flagMark(s.signatureOk)} signature</td></tr>`).join("")}</tbody></table>`;
  // Compliance-grade validation evidence packs (Phase 6 composition): per-framework auditor-ready packs
  // (mapping-not-certification, honest-empty gaps). The report carries the compact summary; the full pack
  // is a download. Present on both profiles.
  const cp = model.compliancePacks;
  const packsBlock = `<h3 style="margin-top:12px;font-size:13px">Compliance-grade validation evidence packs</h3>
    <p class="comp-note" data-report-compliance-packs-disclaimer>${esc(cp.disclaimer)}</p>
    <table class="ltable" data-report-compliance-packs><thead><tr><th>Framework</th><th style="width:120px">Controls evidenced</th><th style="width:90px">Validated items</th></tr></thead><tbody>${cp.frameworks.map((f) => `<tr><td>${esc(f.frameworkLabel)}</td><td class="mono">${f.evidencedControls} of ${f.totalControls}${f.gapControls ? ` (${f.gapControls} gap${f.gapControls === 1 ? "" : "s"})` : ""}</td><td class="mono">${f.itemCount}</td></tr>`).join("")}</tbody></table>`;
  // X3 -- continuous audit-evidence: the four honest states (evidenced / partial / not-evidenced / out-of-scope)
  // as COUNTS (never a compliance % or grade), plus a sample of evidenced controls with their LINKED validated
  // finding, so the evidence-not-certification framing survives into the PDF. The disclaimer is a legal block
  // (excluded from the framing scan, like the reliance language); the scannable copy sits inside the
  // data-report-ae-scan markers and carries no audit-conclusion vocabulary.
  const audEv = model.auditEvidence;
  const aeBlock = `<p class="comp-note" data-report-ae-disclaimer>${esc(audEv.disclaimer)}</p>
    <h3 data-report-ae-scan="1" style="margin-top:12px;font-size:13px">Continuous audit-evidence &mdash; evidence toward controls</h3>
    <p class="comp-note">Each control is mapped to the VALIDATED findings that evidence it. Korrith provides evidence toward controls; it does not certify or conclude compliance, and it does not declare a control met. Coverage is shown as counts, never a grade. States: evidenced (a validated finding backs it) &middot; partial (some evidence, and what is missing) &middot; not-evidenced (in scope, no validated finding yet &mdash; a gap) &middot; out-of-scope (a policy/process control Korrith does not technically assess &mdash; a boundary, not a failure).</p>
    <table class="ltable" data-report-audit-evidence><thead><tr><th>Framework</th><th style="width:80px">Evidenced</th><th style="width:64px">Partial</th><th style="width:96px">Not-evidenced</th><th style="width:88px">Out-of-scope</th></tr></thead><tbody>${audEv.frameworks.map((f) => `<tr><td>${esc(f.framework)}</td><td class="mono">${f.evidenced}</td><td class="mono">${f.partial}</td><td class="mono">${f.notEvidenced}</td><td class="mono">${f.outOfScope}</td></tr>`).join("")}</tbody></table>
    ${audEv.evidencedSample.length ? `<table class="ltable" style="margin-top:6px" data-report-audit-evidence-sample><thead><tr><th>Control</th><th>Evidenced by (linked validated finding)</th></tr></thead><tbody>${audEv.evidencedSample.map((s) => `<tr><td>${esc(s.framework)} ${esc(s.controlId)}</td><td class="mono">${esc(s.phaseLabel)} &middot; finding ${esc(s.findingId.slice(0, 10))} &middot; proof ${esc(s.proofHash)}</td></tr>`).join("")}</tbody></table>` : `<p class="comp-note">No control is evidenced yet on this scope &mdash; an honest-sparse result, not a failure. It reflects what our validated findings genuinely evidence.</p>`}
    <span data-report-ae-scan-end></span>`;
  pages.push(`<section class="page" data-report-section="assurance">
    <div class="eyebrow">Validated-exposure assurance</div>
    <h2 class="sec">Proven exploitability and closure</h2>
    ${assuranceBody}
    ${chainLine}
    ${replayBlock}
    ${packsBlock}
    ${aeBlock}
    {{FOOT}}
  </section>`);

  // ---- CIRCIA / Executive-Order incident-reporting readiness lens (composes the Phase 6 validated
  // ledger). A readiness lens ONLY, never a legal determination; present on both profiles. ----
  const irr = model.incidentReporting;
  const irrBody = irr.empty
    ? `<p class="lead">No Layer 3-validated finding in scope, so there is nothing to assess for a reporting obligation. Applicability: ${esc(irr.applicabilityLabel)}. This is a readiness lens, never an assertion that a reportable incident occurred.</p>`
    : `<p class="lead">Applicability: ${esc(irr.applicabilityLabel)}. Computed from ${irr.validatedCount} Layer 3-validated finding${irr.validatedCount === 1 ? "" : "s"}${irr.ransomwareImplicated ? ", at least one with a known ransomware association" : ""}. Each item is framed conditionally: IF it became a confirmed reportable incident, the obligation and clock below would apply.</p>
       <table class="ltable" data-report-incident-reporting><thead><tr><th style="width:90px">Framework</th><th style="width:60px">Clock</th><th>Obligation (readiness, not a legal determination)</th></tr></thead><tbody>${irr.obligations.map((o) => `<tr><td>${esc(o.framework)}</td><td class="mono">${o.clockHours}h</td><td>${esc(o.obligation)}</td></tr>`).join("")}</tbody></table>`;
  pages.push(`<section class="page" data-report-section="incident-reporting">
    <div class="eyebrow">Incident-reporting readiness (CIRCIA / EO)</div>
    <h2 class="sec">Reporting-obligation readiness lens</h2>
    ${irrBody}
    <div class="comp-note" style="margin-top:10px" data-report-incident-disclaimer>${esc(irr.disclaimer)}</div>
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
      incomplete: { t: "Did not complete", cls: "sev-med" },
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

  // C3 -- NHI + secrets-sprawl posture (estate-only, like identity-access). The honest-unavailable "would assess
  // once connected" states survive verbatim: an unavailable dimension renders as "not wired yet -- <reason>",
  // NEVER as a 0 and never as assessed. An assessed dimension renders its real count (0 = assessed, none found).
  if (model.nhiPosture) {
    const rows = model.nhiPosture.dimensions
      .map((dm) =>
        dm.state === "available"
          ? `<tr><td class="ft">${esc(dm.label)}</td><td class="mono">${dm.count}${(dm.count ?? 0) > 0 ? "" : " (assessed — none found)"}</td><td>${esc(dm.text)}</td></tr>`
          : `<tr><td class="ft">${esc(dm.label)}</td><td class="mono" style="color:var(--amber)">not wired yet</td><td>${esc(dm.text)}</td></tr>`
      )
      .join("");
    pages.push(`<section class="page" data-report-section="nhi-posture">
    <div class="eyebrow">Non-human identity</div>
    <h2 class="sec">Non-human identity &amp; secrets-sprawl posture</h2>
    <p class="lead">Machine identities (service accounts, API keys, OAuth apps, tokens), composing secret-scan and the IdP/IAM signals. Each dimension is <b>assessed</b> (a real observed count), <b>not wired yet</b> (no producer connected — with exactly what it would assess once it is), or assessed-and-none-found. It never asserts a machine-identity inventory it did not observe. A separate posture lens; it does not change the posture score.</p>
    <table class="ltable" style="margin-top:10px"><thead><tr><th>Dimension</th><th style="width:120px">State</th><th>Detail</th></tr></thead><tbody>${rows}</tbody></table>
    <div class="comp-note" style="margin-top:8px">${esc(model.nhiPosture.seam)}</div>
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
    // PQC regulatory-deadline overlay + live migration clock. A reprioritization/urgency overlay only: every
    // deadline is a real published, cited date and it moves no posture score or severity.
    const qd = ci.quantumDeadlines;
    const deadlineBody = qd && qd.assessed
      ? `<p class="lead">Published regulatory deadlines per assessed asset, with the time remaining computed from the current date (${esc(qd.now)}). A reprioritization and urgency overlay only: it sharpens migration urgency and moves no posture score or severity.</p>
    <table class="ftable"><thead><tr><th>Domain</th><th>Key</th><th>Nearest deadline (cited)</th><th>Time remaining</th></tr></thead><tbody>${qd.assets.filter((a) => a.daysRemaining != null).slice(0, 12).map((a) => `<tr><td class="mono">${esc(a.domain)}</td><td class="mono">${esc(a.keyAlgorithm)}</td><td class="mono">${esc(a.nearestSource ?? "")}: ${esc(a.nearestLabel ?? "")}</td><td class="mono">${a.daysRemaining != null && a.daysRemaining >= 0 ? `${a.daysRemaining}d (${esc(a.urgency)})` : `overdue`}</td></tr>`).join("")}</tbody></table>
    <div class="comp-note" style="margin-top:8px">Cited sources: ${qd.citations.map((c) => `${esc(c.source)} (${esc(c.label)})`).join("; ")}. No deadline is invented; each is a published date.</div>`
      : `<p>No assessable classical asset yet, so no migration clock is shown (not a clean bill).</p>`;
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
    <div class="eyebrow" style="margin-top:14px">Regulatory deadlines and migration clock</div>
    ${deadlineBody}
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
      // Honest known-vulnerable framing: a stale read (vuln DB quota exhausted, last-known cached) is shown
      // AS OF its date and never as a fresh clean; an unavailable read asserts no known-vuln picture.
      const vulnPhrase = !cm.vulnDbAvailable
        ? ""
        : cm.vulnDbStatus === "stale"
          ? `, and <b>${cm.vulnCount}</b> ${cm.vulnCount === 1 ? "is" : "are"} known-vulnerable as of ${esc(cm.vulnDbAsOf ?? "an earlier scan")} (the vuln database quota was exhausted, so this is the last-known result, not a fresh clean)`
          : cm.vulnDbStatus === "unavailable"
            ? `; the vuln database could not be freshly queried, so no known-vulnerability count is asserted for this scan (no clean bill implied)`
            : `, and <b>${cm.vulnCount}</b> ${cm.vulnCount === 1 ? "is" : "are"} known-vulnerable`;
      const cvePrioNote = !cm.vulnDbAvailable
        ? "No vuln database is configured, so only the outdated status is reported, not known CVEs."
        : cm.vulnDbStatus === "unavailable"
          ? "The known-CVE picture refreshes automatically on the next daily cycle."
          : "Known CVEs are prioritized through KEV + EPSS.";
      body = `<p class="lead">A CMS was detected outside-in on <b>${cm.detectedCount}</b> in-scope domain${cm.detectedCount === 1 ? "" : "s"}. Across them, <b>${cm.outdatedCount}</b> component${cm.outdatedCount === 1 ? "" : "s"} (core, plugins, themes) ${cm.outdatedCount === 1 ? "is" : "are"} behind the upstream latest${vulnPhrase}. ${cvePrioNote} This is an OUTSIDE-IN, PARTIAL enumeration of the components that leave public traces, not a complete inventory; the full inventory arrives with the host agent.</p>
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

  // ---- exposure graph / prioritized attack paths (CTEM) ----
  // Real findings modelled as ranked attack paths, the prioritized remediation order
  // (break the cheapest link first). Empty graph honestly when no path correlates.
  {
    const eg = model.exposureGraph;
    const body = eg.empty
      ? `<p class="lead">No attack path correlates from the current findings for this ${model.scope === "client" ? "client" : "estate"}: there is no chain of two or more related findings (for example an internet-reachable exposed service plus a privileged account without MFA). This is an honest empty graph from the real findings, not a fabricated path.</p>`
      : `<p class="lead">The open findings modelled as ranked attack paths, not a flat list: each path is a real chain of related findings, ordered by combined severity. Remediate top to bottom and break the cheapest link first; closing any single link breaks the path.</p>
        ${eg.paths.map((p, i) => `<div class="finding" style="margin-top:${i ? 12 : 8}px"><div class="f-head"><div class="f-rail ${p.sevLabel === "Critical" || p.sevLabel === "High" ? "high" : p.sevLabel === "Medium" ? "med" : "low"}"></div><div><div class="f-title">${esc(p.title)}</div><div class="f-tags">${esc(p.steps.join(" -> "))}</div></div><div class="f-score"><div class="cvss">${esc(p.sevLabel)}</div><div class="cvss-l">Path severity</div></div></div><div class="f-body"><div class="f-row"><div class="f-k">Remediation</div><div class="f-v">${esc(p.remediation)}</div></div></div></div>`).join("")}`;
    pages.push(`<section class="page" data-report-section="attack-path">
    <div class="eyebrow">Exposure graph</div>
    <h2 class="sec">Prioritized attack paths</h2>
    ${body}
    {{FOOT}}
  </section>`);
  }

  // ---- Unified findings view: one place presenting the already-correlated code/runtime/external picture
  // (the exposure graph + the exploitability triage, read not recomputed) together with the pre-quantum-crypto
  // dimension. Composition, not a new engine; it moves no score. The quantum line is an assessment with the
  // PQC deadline overlay, never a validated break.
  {
    const u = model.unifiedView;
    const lc = u.layerCounts;
    const layerRow = (label: string, n: number) => `<tr><td>${esc(label)}</td><td class="mono">${n}</td></tr>`;
    const body = u.empty
      ? `<p class="lead">No correlated exposure and no documented pre-quantum-crypto exposure for this ${model.scope === "client" ? "client" : "estate"} yet: the unified view is honestly empty, never a fabricated picture.</p>`
      : `<p class="lead" data-report-unified-head>One place that unifies the already-correlated picture: code, runtime and external findings the exposure graph correlates into ${u.pathCount} attack path${u.pathCount === 1 ? "" : "s"} (${esc(u.exploitableHeadLabel)}), folded together with the pre-quantum-crypto dimension. This reads the existing correlation, it does not recompute it, and it moves no posture score.</p>
        <table class="ltable"><thead><tr><th>Layer</th><th style="width:70px">Nodes</th></tr></thead><tbody>${layerRow("Code", lc.code)}${layerRow("Runtime", lc.runtime)}${layerRow("Identity", lc.identity)}${layerRow("Data", lc.data)}${layerRow("Quantum (pre-quantum crypto)", lc.quantum)}</tbody></table>
        <p class="lead" style="margin-top:10px">Pre-quantum-crypto: ${esc(u.quantumStatus === "exposed" ? `documented classical exposure (assessment, with the published PQC migration-deadline overlay). ${u.quantumHeadline}` : "insufficient transport signal to assess yet (honest-unavailable, never a fabricated clean).")} This is an assessment, never a validated cryptographic break.</p>`;
    pages.push(`<section class="page" data-report-section="unified-exposure">
    <div class="eyebrow">Unified view</div>
    <h2 class="sec">Unified findings view</h2>
    ${body}
    {{FOOT}}
  </section>`);
  }

  // ---- Argus optimized remediation (Part B): the minimum set of fixes that collapses the
  // most attack paths, a deterministic set-cover ordered by paths-closed-per-fix. Each item
  // cites the finding it resolves and the paths it closes. Honest when there is no path.
  {
    const rp = model.remediationPlan;
    const sevChip = (s: string) => (s === "critical" || s === "high" ? "sev-high" : s === "medium" ? "sev-med" : "sev-low");
    const sevWordL = (s: string) => (s === "critical" ? "Critical" : s === "high" ? "High" : s === "medium" ? "Medium" : s === "low" ? "Low" : "Info");
    const body = rp.empty
      ? `<p class="lead">No correlated attack path is open for this ${model.scope === "client" ? "client" : "estate"}, so there is no path-collapsing remediation set to compute. Work the remediation roadmap above in severity order. This is an honest empty state from the real findings, never an invented path.</p>`
      : `<p class="lead">${esc(rp.summary)} Argus computes the smallest set of fixes that collapses the most attack paths (a set-cover over the path graph, break the cheapest link first), ordered by paths closed per fix. Each fix cites the finding it resolves and the paths it closes.</p>
        <table class="ltable" style="margin-top:6px"><thead><tr><th style="width:36px">#</th><th style="width:52px">ID</th><th>Fix and paths closed</th><th style="width:64px">Severity</th><th style="width:64px">Closes</th></tr></thead><tbody>
        ${rp.items.map((it, i) => `<tr><td class="mono">${i + 1}</td><td class="mono">${it.fid ? esc(it.fid) : "-"}</td><td>${esc(it.title)}<div style="font-size:10.5px;color:var(--sub);margin-top:2px">${esc(it.remediation)} Paths closed: ${esc(it.pathsClosed.join("; "))}.</div></td><td><span class="sevchip ${sevChip(it.severity)}">${esc(sevWordL(it.severity))}</span></td><td class="mono">${it.pathsClosed.length}</td></tr>`).join("")}
        </tbody></table>`;
    pages.push(`<section class="page" data-report-section="remediation">
    <div class="eyebrow">Argus remediation intelligence</div>
    <h2 class="sec">Optimized remediation: fewest fixes, most paths closed</h2>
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
    </div>
    <div class="cover-kicker">Cybersecurity Assessment</div>
    <h1 class="cover-title">${esc(model.coverTitle)}</h1>
    <p class="cover-sub">An Argus-driven assessment of the public-facing security posture of ${esc(model.scopeText)}, with prioritized findings, evidence, and remediation mapped to recognized control frameworks.</p>
    <div class="cover-meta">${metaCells}</div>
    <div class="cover-foot">
      <div class="tagline">Secure infrastructure. <span>Quantum future.</span></div>
      <div class="confidential">Confidential<br>For the named ${model.scope === "client" ? "client" : "operator"} only<br>© ${new Date().getFullYear()} ${esc(model.preparedBy)}</div>
    </div>
  </div>
</section>`;
}

type ManifestCover = Pick<ReportModel, "name" | "scopeText" | "assessmentDate" | "reportId" | "assessmentType" | "coverTitle" | "preparedBy" | "scope">;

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
  .cover-logo{height:104px;width:auto;display:block}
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
