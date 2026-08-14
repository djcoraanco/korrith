/*
 * PDF content-parity test. The HTML report at /cybersecurity/report is the exact
 * document the PDF export prints (same renderer, src/lib/report/html.ts), so
 * asserting the HTML carries the model is asserting the PDF carries the model.
 * This mirrors the PPTX parity test for the other renderer: for BOTH profiles it
 * reads /cybersecurity/report/facts (the model) and the rendered report HTML and
 * asserts the document reflects the model, that every external / Layer 2
 * capability section is present on both profiles, and that a client document
 * carries no estate finding data.
 *
 * Point it at the running standalone server, same env as smoke:
 *   SMOKE_BASE_URL=http://127.0.0.1:3000 SMOKE_EMAIL=... SMOKE_PASSWORD=... \
 *   SMOKE_CLIENT_ID=<clientId> node test/pdf-parity.mjs
 */
const BASE = process.env.SMOKE_BASE_URL || "http://127.0.0.1:3000";
const EMAIL = process.env.SMOKE_EMAIL || "owner@korrith.com";
const PASSWORD = process.env.SMOKE_PASSWORD || "";
const CLIENT_ID = process.env.SMOKE_CLIENT_ID || "";

const PLACEHOLDER = /\b(TODO|FIXME|TBD|lorem ipsum|lorem|placeholder|sample data|dummy data|foo bar|xxxx)\b/i;
const HOST_GATED = ["vuln-scan", "secret-scan", "sbom", "sast", "config-posture", "crowdsec", "backup-verify", "identity-access", "os-patch", "host-malware"];

function parseSetCookie(headers) {
  const raw = typeof headers.getSetCookie === "function" ? headers.getSetCookie() : [];
  const jar = {};
  for (const line of raw) {
    const [pair] = line.split(";");
    const i = pair.indexOf("=");
    if (i > 0) jar[pair.slice(0, i).trim()] = pair.slice(i + 1).trim();
  }
  return jar;
}

async function login() {
  const jar = {};
  const cookieHeader = () => Object.entries(jar).map(([k, v]) => `${k}=${v}`).join("; ");
  const merge = (h) => Object.assign(jar, parseSetCookie(h));
  let res = await fetch(`${BASE}/api/auth/csrf`, { headers: { cookie: cookieHeader() } });
  merge(res.headers);
  const { csrfToken } = await res.json();
  const body = new URLSearchParams({ csrfToken, email: EMAIL, password: PASSWORD, callbackUrl: `${BASE}/dashboard` });
  res = await fetch(`${BASE}/api/auth/callback/credentials`, {
    method: "POST",
    headers: { cookie: cookieHeader(), "content-type": "application/x-www-form-urlencoded" },
    body,
    redirect: "manual",
  });
  merge(res.headers);
  if (!Object.keys(jar).some((k) => /session-token/.test(k))) throw new Error("login failed: no session-token");
  return jar;
}

function cookieFor(jar, profileCookie) {
  const all = { ...jar };
  if (profileCookie) all.korrith_profile = profileCookie;
  return Object.entries(all).map(([k, v]) => `${k}=${v}`).join("; ");
}

const problems = [];
const check = (cond, msg) => { if (!cond) problems.push(msg); };

// Strip tags so copy assertions are not fooled by attribute values, and decode the
// handful of entities the renderer emits (the report escapes & < > and uses &amp;).
function visibleText(html) {
  return html
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&apos;/g, "'")
    .replace(/\s+/g, " ");
}

async function runProfile(jar, label, profileCookie) {
  const cookie = cookieFor(jar, profileCookie);

  const fres = await fetch(`${BASE}/cybersecurity/report/facts`, { headers: { cookie } });
  check(fres.status === 200, `[${label}] facts http ${fres.status}`);
  const facts = await fres.json();
  const { model, deck } = facts;

  // crowdsec breakdown parity: the PDF model and the PPTX deck share the same
  // CapabilityCoverage source, so the breakdown must be identical (null when the read is
  // unavailable, as in this sandbox; the community-versus-local split when live on prod).
  check(JSON.stringify(model.crowdsec) === JSON.stringify(deck.crowdsec), `[${label}] crowdsec breakdown differs between the report model (PDF) and the deck (PPTX)`);
  // A client never carries the estate's crowdsec breakdown (host-gated roadmap).
  if (facts.scope === "client") check(model.crowdsec == null, `[${label}] a client report must carry no crowdsec breakdown`);

  // KEV + EPSS enrichment parity: the PDF model and the PPTX deck carry the identical
  // summary (in this sandbox vuln-scan is clean, so attempted=false / no CVEs; the real
  // KEV/EPSS counts appear when CVEs exist on prod). A client carries no CVE enrichment.
  check(JSON.stringify(model.kev) === JSON.stringify(deck.kev), `[${label}] KEV/EPSS summary differs between the report model (PDF) and the deck (PPTX)`);
  if (facts.scope === "client") check(model.kev.attempted === false && model.kev.cveCount === 0, `[${label}] a client report must carry no KEV/EPSS enrichment`);

  // EOL context parity: the os-patch EOL extension carries the identical assessed/available
  // + counts on the PDF model and the PPTX deck (in this sandbox the endoflife.date feed is
  // not reachable, so it reads unavailable; the real EOL counts appear on prod).
  check(JSON.stringify(model.eol) === JSON.stringify(deck.eol), `[${label}] EOL context differs between the report model (PDF) and the deck (PPTX)`);

  const hres = await fetch(`${BASE}/cybersecurity/report`, { headers: { cookie } });
  check(hres.status === 200, `[${label}] report html http ${hres.status}`);
  const ct = hres.headers.get("content-type") || "";
  check(/text\/html/.test(ct), `[${label}] report content-type "${ct}"`);
  const html = await hres.text();
  const text = visibleText(html);

  // When a live crowdsec read is present (prod), the rendered PDF carries the breakdown
  // lines; in this sandbox the read is unavailable, so there is nothing to assert.
  if (model.crowdsec) check(/community blocklist/i.test(text) && /local detection/i.test(text), `[${label}] report missing the crowdsec community-versus-local breakdown when a read is present`);

  // The os-patch EOL extension always renders its heading inside the os-patch section on
  // both profiles (the readout itself degrades honestly when the feed is unavailable).
  check(/end-of-life \(EOL\) context/i.test(text), `[${label}] report missing the end-of-life (EOL) context inside the os-patch section`);

  // Client/brand attribution parity: the shared domain-to-brand resolver feeds the PDF
  // and the deck identically, and every detailed finding carries a non-empty brand or
  // the explicit estate label (never a bare fid).
  check(JSON.stringify(model.findingAttribution) === JSON.stringify(deck.findingAttribution), `[${label}] finding client attribution differs between the report model (PDF) and the deck (PPTX)`);
  for (const fa of model.findingAttribution) check(/^F-\d+:.+/.test(fa), `[${label}] a finding is missing its client/brand attribution: ${fa}`);

  // 1) score + grade present (the same model values the PDF prints).
  if (model.score != null) check(text.includes(String(model.score)), `[${label}] report missing score ${model.score}`);
  if (model.grade) check(new RegExp(`grade ${model.grade}\\b`).test(text), `[${label}] report missing grade ${model.grade}`);

  // 2) every finding id + its severity word present, and the index set matches.
  for (const e of model.index) {
    const [fid, sev] = e.split(":");
    check(text.includes(fid), `[${label}] report missing finding id ${fid}`);
    check(new RegExp(sev, "i").test(text), `[${label}] report missing severity ${sev}`);
  }
  const htmlFids = [...new Set([...text.matchAll(/\bF-\d{2,}\b/g)].map((m) => m[0]))].sort();
  const wantFids = [...new Set(model.index.map((e) => e.split(":")[0]))].sort();
  check(JSON.stringify(htmlFids) === JSON.stringify(wantFids), `[${label}] report finding-id set ${JSON.stringify(htmlFids)} != model ${JSON.stringify(wantFids)}`);

  // 3) compliance frameworks + families present.
  for (const c of model.compliance) {
    const [fw, fams] = c.split(":");
    check(text.includes(fw), `[${label}] report missing framework ${fw}`);
    for (const fam of (fams || "").split("|").filter(Boolean)) check(text.includes(fam), `[${label}] report missing control family ${fam} for ${fw}`);
  }

  // 4) Layer 2 capability coverage: the section exists and EVERY capability is
  // present on BOTH profiles, host-gated rows marked roadmap on a client.
  check(/data-report-section="capabilities"/.test(html), `[${label}] report missing the capability-coverage section`);
  const capState = Object.fromEntries(model.capabilities.map((e) => e.split(":")));
  for (const id of Object.keys(capState)) check(text.includes(id), `[${label}] report missing Layer 2 capability ${id}`);
  if (facts.scope === "client") {
    for (const id of HOST_GATED) check(capState[id] === "roadmap", `[${label}] host-gated capability ${id} must read roadmap on a client, got ${capState[id]}`);
    for (const id of ["crypto-probe", "crypto-inventory"]) check(["live", "available"].includes(capState[id]), `[${label}] outside-in capability ${id} should read live/available on a client, got ${capState[id]}`);
  }

  // 5) the SBOM, SAST, config-posture and quantum sections all render on BOTH
  // profiles (each shows its real state or the honest roadmap framing on a client).
  for (const sec of ["exec", "trend", "layer2", "quantum", "capabilities", "sbom", "sast", "config-posture", "identity-access", "crypto-inventory", "os-patch", "host-malware", "cms", "accepted-risks", "compliance"]) {
    check(html.includes(`data-report-section="${sec}"`), `[${label}] report missing the ${sec} section`);
  }
  // cms-scan (the 13th capability, outside-in) renders on BOTH profiles. In this sandbox
  // the .example domains are not WordPress, so it reads not-applicable/available/
  // unavailable; the detection path is tested with a fixture in cms-scan.test.mts.
  check(/CMS plugins and components/i.test(text), `[${label}] report missing the CMS section heading`);
  // host-malware: the generic capability description renders on both profiles; the real
  // RESULT data (infected file identifiers) only appears on the estate, never a client.
  check(/Host malware defence/i.test(text), `[${label}] report missing the host-malware section heading`);
  // The Layer 2 posture trend + remediation roadmap render on BOTH profiles, with the
  // honest insufficient-history framing when there are fewer than two snapshots.
  check(/Layer 2 capabilities over time/.test(text), `[${label}] report missing the Layer 2 posture trend heading`);
  check(/Layer 2 remediation roadmap/.test(text), `[${label}] report missing the Layer 2 remediation roadmap`);
  check(/resolves on the next clean scan/i.test(text) || /No open Layer 2 findings/i.test(text), `[${label}] report missing the Layer 2 roadmap tracking state`);

  // 6) quantum honesty boundary present, partner never named.
  check(/harvest-now-decrypt-later/i.test(text), `[${label}] report missing the quantum honesty boundary`);
  check(/remediation partner/i.test(text), `[${label}] report missing the quantum remediation-partner framing`);
  check(!/naoris/i.test(text), `[${label}] report names the remediation partner`);

  // 7) operational findings: estate carries them, a client never does.
  if (facts.scope === "client") {
    for (const t of model.operationalTitles) check(!text.includes(t), `[${label}] client report leaked operational finding: ${t}`);
    // estate finding DATA must not leak into a client document.
    check(!/\b(aws-access-key|generic-api-key)\b/i.test(text), `[${label}] client report leaked a secret-scan finding rule`);
    check(!/threats? blocked|source IP|active decision/i.test(text), `[${label}] client report leaked crowdsec intrusion data`);
    // backup-verify: the generic capability description appears as roadmap coverage;
    // only the real RESULT data (restore-test outcome, verified-and-aged backup)
    // must never leak to a client.
    check(!/restore-test|backup verified|integrity ok/i.test(text), `[${label}] client report leaked backup-verify recovery result data`);
  } else {
    for (const t of model.operationalTitles) check(text.includes(t), `[${label}] estate report missing operational finding: ${t}`);
    // Layer 2 SCA/SBOM reachability context (is the package even used), on the estate
    // SBOM section. Present, framed as usage and NOT exploitability, with the honest
    // 0-CVE framing or the reachable-leads framing, plus the real declared/imported
    // dependency counts.
    check(/Dependency reachability/i.test(text), `[${label}] estate report missing the SBOM dependency-reachability readout`);
    check(/direct dependencies are declared/i.test(text), `[${label}] estate report missing the declared/imported dependency counts`);
    check(/No reachable vulnerabilities/i.test(text) || /priority queue leads with the reachable/i.test(text), `[${label}] estate report missing the honest reachability framing`);
    check(/not an exploitability verdict|not whether the flaw is exploitable|separate Layer 3/i.test(text), `[${label}] estate report must state reachability is usage, not exploitability`);
  }

  // 8) no placeholders, no em or en dashes anywhere in the visible copy.
  const ph = text.match(PLACEHOLDER);
  check(!ph, `[${label}] report contains placeholder text: ${ph && ph[0]}`);
  check(!/[—–]/.test(text), `[${label}] report contains an em or en dash`);

  console.log(`[${label}] checked: score=${model.score} grade=${model.grade} findings=${model.index.length} capabilities=${model.capabilities.length}`);
}

async function main() {
  const jar = await login();
  await runProfile(jar, "estate", null);
  if (CLIENT_ID) await runProfile(jar, "client", CLIENT_ID);
  else problems.push("SMOKE_CLIENT_ID not set: client report parity not checked");

  if (problems.length) {
    console.error(`\nPDF PARITY FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("PDF parity OK: the report document matches the model on both profiles, every Layer 2 capability section is present (roadmap on a client), and a client document carries no estate finding data.");
}

main().catch((e) => { console.error(e); process.exit(1); });
