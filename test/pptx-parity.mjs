/*
 * PPTX content-parity test. The browser smoke cannot open a .pptx, so this asserts
 * the deck is generated from the SAME report model the PDF reads, and that its
 * content matches. For both profiles (estate and a client) it:
 *   - reads /cybersecurity/report/facts (the model facts and the deck spec derived
 *     from that model) and asserts the deck spec equals the model for score, grade,
 *     finding ids and severities, the deduped set, roadmap order and compliance
 *     families;
 *   - downloads /cybersecurity/report/pptx, unzips it, and asserts the real deck
 *     XML contains the score, grade, every finding id and severity, the roadmap
 *     ids in order, and the compliance families;
 *   - asserts the deduped set in the deck equals the model index (no extras);
 *   - asserts a CLIENT deck contains zero operational findings (no estate
 *     internals), and the estate deck contains them when present;
 *   - asserts no placeholder strings and no em or en dashes anywhere in the deck.
 *
 * Point it at a running standalone server, same env as smoke:
 *   SMOKE_BASE_URL=http://127.0.0.1:3000 SMOKE_EMAIL=... SMOKE_PASSWORD=... \
 *   SMOKE_CLIENT_ID=<clientId> node test/pptx-parity.mjs
 */
import JSZip from "jszip";

const BASE = process.env.SMOKE_BASE_URL || "http://127.0.0.1:3000";
const EMAIL = process.env.SMOKE_EMAIL || "owner@korrith.com";
const PASSWORD = process.env.SMOKE_PASSWORD || "";
const CLIENT_ID = process.env.SMOKE_CLIENT_ID || "";

const PLACEHOLDER = /\b(TODO|FIXME|TBD|lorem ipsum|lorem|placeholder|sample data|dummy data|foo bar|xxxx)\b/i;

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

function decodeXml(s) {
  return s
    .replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d)))
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)));
}

const slideNum = (n) => Number(n.match(/slide(\d+)\.xml$/)[1]);
async function deckText(buf) {
  const zip = await JSZip.loadAsync(buf);
  // Read slides in true presentation order (numeric), the way a viewer shows
  // them. A lexicographic sort would place slide10 before slide2 once the deck has
  // ten or more slides, which would scramble the order-sensitive checks below.
  const slideNames = Object.keys(zip.files)
    .filter((n) => /^ppt\/slides\/slide\d+\.xml$/.test(n))
    .sort((a, b) => slideNum(a) - slideNum(b));
  const parts = [];
  for (const name of slideNames) {
    const xml = await zip.files[name].async("string");
    for (const m of xml.matchAll(/<a:t>([\s\S]*?)<\/a:t>/g)) parts.push(decodeXml(m[1]));
  }
  return parts.join("  "); // a delimiter that cannot appear in copy
}

// Raw slide XML plus the doughnut chart parts, for the brand-alignment checks
// (font typefaces, and the exec score rendered as a real chart not faked text).
async function deckArtifacts(buf) {
  const zip = await JSZip.loadAsync(buf);
  const slideNames = Object.keys(zip.files).filter((n) => /^ppt\/slides\/slide\d+\.xml$/.test(n));
  const chartNames = Object.keys(zip.files).filter((n) => /^ppt\/charts\/chart\d+\.xml$/.test(n));
  let raw = "";
  for (const n of slideNames) raw += await zip.files[n].async("string");
  let chartXml = "";
  for (const n of chartNames) chartXml += await zip.files[n].async("string");
  return { raw, chartCount: chartNames.length, chartXml };
}

const problems = [];
const check = (cond, msg) => { if (!cond) problems.push(msg); };
const eqArr = (a, b) => Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((v, i) => v === b[i]);

async function runProfile(jar, label, profileCookie) {
  const cookie = cookieFor(jar, profileCookie);

  const fres = await fetch(`${BASE}/cybersecurity/report/facts`, { headers: { cookie } });
  check(fres.status === 200, `[${label}] facts http ${fres.status}`);
  const facts = await fres.json();
  const { model, deck } = facts;

  // 1) the deck spec is derived from the same model: every parity field agrees.
  check(deck.score === model.score, `[${label}] deck score ${deck.score} != model ${model.score}`);
  check(deck.grade === model.grade, `[${label}] deck grade ${deck.grade} != model ${model.grade}`);
  check(eqArr(deck.index, model.index), `[${label}] deck findings (id:sev) differ from model index`);
  check(eqArr(deck.roadmap, model.roadmap), `[${label}] deck roadmap order differs from model`);
  check(eqArr(deck.compliance, model.compliance), `[${label}] deck compliance families differ from model`);
  check(eqArr(deck.operationalTitles, model.operationalTitles), `[${label}] deck operational set differs from model`);
  check(eqArr(deck.capabilities, model.capabilities), `[${label}] deck capability coverage (id:state) differs from model`);

  // 2) client decks carry zero operational findings (no estate internals).
  if (facts.scope === "client") check(deck.operationalTitles.length === 0, `[${label}] client deck has operational findings: ${deck.operationalTitles.length}`);

  // 3) the real .pptx binary reflects the model.
  const pres = await fetch(`${BASE}/cybersecurity/report/pptx`, { headers: { cookie } });
  check(pres.status === 200, `[${label}] pptx http ${pres.status}`);
  const ct = pres.headers.get("content-type") || "";
  check(/presentationml\.presentation/.test(ct), `[${label}] pptx content-type "${ct}"`);
  const buf = Buffer.from(await pres.arrayBuffer());
  check(buf.slice(0, 2).toString() === "PK", `[${label}] pptx is not a zip (PK) container`);

  const text = await deckText(buf);

  // score + grade present
  if (model.score != null) check(text.includes(String(model.score)), `[${label}] deck text missing score ${model.score}`);
  if (model.grade) check(new RegExp(`grade ${model.grade}\\b`).test(text), `[${label}] deck text missing grade ${model.grade}`);

  // every finding id + its severity present
  const modelFids = model.index.map((e) => e.split(":")[0]);
  for (const e of model.index) {
    const [fid, sev] = e.split(":");
    check(text.includes(fid), `[${label}] deck missing finding id ${fid}`);
    check(new RegExp(sev, "i").test(text), `[${label}] deck missing severity ${sev}`);
  }

  // deduped set: the F-NN tokens in the deck equal the model index set exactly.
  const deckFids = [...new Set([...text.matchAll(/\bF-\d{2,}\b/g)].map((m) => m[0]))].sort();
  const wantFids = [...new Set(modelFids)].sort();
  check(eqArr(deckFids, wantFids), `[${label}] deck finding-id set ${JSON.stringify(deckFids)} != model ${JSON.stringify(wantFids)}`);

  // roadmap order: the roadmap ids appear in the deck in the model's order.
  const positions = model.roadmap.map((fid) => text.indexOf(fid));
  for (let i = 1; i < positions.length; i++) {
    check(positions[i] > positions[i - 1] && positions[i - 1] >= 0, `[${label}] roadmap order broken at ${model.roadmap[i]}`);
  }

  // compliance families present
  for (const c of model.compliance) {
    const [fw, fams] = c.split(":");
    check(text.includes(fw), `[${label}] deck missing framework ${fw}`);
    for (const fam of (fams || "").split("|").filter(Boolean)) check(text.includes(fam), `[${label}] deck missing control family ${fam} for ${fw}`);
  }

  // Layer 2 capability coverage: EVERY capability is present in the deck on BOTH
  // profiles (the parity contract), each carrying its true per-profile state. On a
  // client the host-gated capabilities read roadmap (no estate data), so a client
  // sees the same capability map as the estate with the host-gated set honestly
  // marked roadmap rather than dropped.
  const capState = Object.fromEntries(model.capabilities.map((e) => e.split(":")));
  for (const id of Object.keys(capState)) check(text.includes(id), `[${label}] deck missing Layer 2 capability ${id}`);
  const HOST_GATED = ["vuln-scan", "secret-scan", "sbom", "sast", "config-posture", "crowdsec", "backup-verify", "identity-access", "os-patch", "host-malware"];
  if (facts.scope === "client") {
    for (const id of HOST_GATED) check(capState[id] === "roadmap", `[${label}] host-gated capability ${id} must read roadmap on a client, got ${capState[id]}`);
    // Outside-in capabilities (crypto-probe and its Layer 2 deepening crypto-inventory)
    // read the client's own domains, so they are live/available on a client, never roadmap.
    for (const id of ["crypto-probe", "crypto-inventory"]) check(["live", "available"].includes(capState[id]), `[${label}] outside-in capability ${id} should read live/available on a client, got ${capState[id]}`);
  }

  // Layer 2 posture trend + remediation roadmap render in the deck on BOTH profiles,
  // matching the model's enough-state, with the honest insufficient-history framing
  // below the minimum. The parity contract: the same Layer 2 surface the PDF carries.
  check(!!deck.layer2Trend, `[${label}] deck missing the Layer 2 posture trend facts`);
  check(deck.layer2Trend.enough === model.layer2Trend.enough, `[${label}] deck Layer 2 trend enough-state differs from model`);
  check(text.includes("Layer 2 capabilities over time"), `[${label}] deck missing the Layer 2 posture trend slide`);
  check(text.includes("Layer 2 remediation roadmap"), `[${label}] deck missing the Layer 2 remediation roadmap`);

  // host-malware (the 12th capability) renders a slide on BOTH profiles (roadmap on a
  // client). Its real result data (infected identifiers) is estate-only by construction.
  check(/Host malware defence/i.test(text), `[${label}] deck missing the host-malware slide`);
  // cms-scan (the 13th capability, outside-in) renders a slide on BOTH profiles.
  check(/CMS plugins and components/i.test(text), `[${label}] deck missing the CMS slide`);

  // crowdsec breakdown parity: the deck (PPTX) and the report model (PDF) share the same
  // CapabilityCoverage source, so the breakdown must be identical (null when the read is
  // unavailable, as in this sandbox; the community-versus-local split when live on prod).
  check(JSON.stringify(model.crowdsec) === JSON.stringify(deck.crowdsec), `[${label}] crowdsec breakdown differs between the deck (PPTX) and the report model (PDF)`);
  if (facts.scope === "client") check(deck.crowdsec == null, `[${label}] a client deck must carry no crowdsec breakdown`);

  // KEV + EPSS enrichment parity: the deck (PPTX) and the report model (PDF) carry the
  // identical summary (in this sandbox vuln-scan is clean, so no CVEs to enrich).
  check(JSON.stringify(model.kev) === JSON.stringify(deck.kev), `[${label}] KEV/EPSS summary differs between the deck (PPTX) and the report model (PDF)`);
  if (facts.scope === "client") check(deck.kev.attempted === false && deck.kev.cveCount === 0, `[${label}] a client deck must carry no KEV/EPSS enrichment`);

  // EOL context parity: the deck (PPTX) and the report model (PDF) carry the identical
  // os-patch EOL summary, and the deck always renders the EOL heading on its os-patch slide
  // (the readout degrades honestly when the endoflife.date feed is unavailable).
  check(JSON.stringify(model.eol) === JSON.stringify(deck.eol), `[${label}] EOL context differs between the deck (PPTX) and the report model (PDF)`);
  check(/end-of-life \(EOL\) context/i.test(text), `[${label}] deck missing the end-of-life (EOL) context on the os-patch slide`);

  // Client/brand attribution parity: the shared resolver feeds the deck and the model
  // identically, and every detailed finding carries a brand or the explicit estate label.
  check(JSON.stringify(model.findingAttribution) === JSON.stringify(deck.findingAttribution), `[${label}] finding client attribution differs between the deck (PPTX) and the report model (PDF)`);
  for (const fa of deck.findingAttribution) check(/^F-\d+:.+/.test(fa), `[${label}] a deck finding is missing its client/brand attribution: ${fa}`);

  // When a live read is present (prod), the deck capability-coverage slide carries it.
  if (deck.crowdsec) check(/community blocklist/i.test(text) && /local detection/i.test(text), `[${label}] deck missing the crowdsec community-versus-local breakdown when a read is present`);

  // operational presence by profile
  if (facts.scope === "client") {
    for (const t of model.operationalTitles) check(!text.includes(t), `[${label}] client deck leaked operational finding: ${t}`);
  } else {
    for (const t of model.operationalTitles) check(text.includes(t), `[${label}] estate deck missing operational finding: ${t}`);
    // Layer 2 SCA/SBOM reachability context on the estate SBOM slide: present, framed
    // as usage not exploitability, with the honest 0-CVE or reachable-leads framing.
    check(/Dependency reachability/i.test(text), `[${label}] estate deck missing the SBOM dependency-reachability readout`);
    check(/direct dependencies declared/i.test(text), `[${label}] estate deck missing the declared/imported dependency counts`);
    check(/not exploitability/i.test(text), `[${label}] estate deck must state reachability is usage, not exploitability`);
    check(/No reachable vulnerabilities/i.test(text) || /priority queue leads with the reachable/i.test(text), `[${label}] estate deck missing the honest reachability framing`);
  }

  // no placeholders, no em/en dashes anywhere in the copy
  const ph = text.match(PLACEHOLDER);
  check(!ph, `[${label}] deck contains placeholder text: ${ph && ph[0]}`);
  check(!/[—–]/.test(text), `[${label}] deck contains an em or en dash`);

  // 4) brand alignment: the dark cover motif (cyan Argus kicker, the report
  // title and the brand tagline) is present, the brand fonts are referenced, and
  // the executive score is a real doughnut chart rather than faked text.
  check(text.includes("CYBERSECURITY ASSESSMENT"), `[${label}] cover Argus kicker missing`);
  check(text.includes("External Posture & Assurance Report"), `[${label}] cover report title missing`);
  check(text.includes("Secure infrastructure.") && text.includes("Quantum future."), `[${label}] cover brand tagline missing`);
  check(text.includes("TOP SECURITY FINDING"), `[${label}] exec top-finding card label missing`);
  const { raw, chartCount, chartXml } = await deckArtifacts(buf);

  // secret-scan redaction (both profiles): a deck must never carry a raw secret.
  // secret-scan findings are estate-only and masked, so a raw AWS-key-shaped token
  // or a private-key header must appear nowhere in the deck text or raw XML; and a
  // CLIENT deck must carry no secret finding at all (estate-only by construction).
  for (const blob of [text, raw]) {
    check(!/AKIA[0-9A-Z]{16}/.test(blob), `[${label}] deck contains a raw AWS-key-shaped secret`);
    check(!/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(blob), `[${label}] deck contains a raw private-key header`);
  }
  if (facts.scope === "client") {
    // The capability NAMES now legitimately appear on a client as roadmap coverage
    // (asserted above), so absence-of-name is no longer the test. What must never
    // leak is the estate's real finding DATA: secret-scan rule classes, crowdsec
    // intrusion counts, and backup-verify recovery internals stay estate-only.
    check(!/\b(aws-access-key|generic-api-key)\b/i.test(text), `[${label}] client deck leaked a secret-scan finding rule`);
    check(!/threats? blocked|source IP|active decision/i.test(text), `[${label}] client deck leaked crowdsec intrusion data`);
    // backup-verify: the generic capability description ("off-box backups restore
    // cleanly into a scratch database") legitimately appears as roadmap coverage;
    // the real RESULT data (a restore-test outcome, a verified-and-aged backup) must
    // never leak to a client.
    check(!/restore-test|backup verified|integrity ok/i.test(text), `[${label}] client deck leaked backup-verify recovery result data`);
  }
  check(/typeface="Inter"/.test(raw), `[${label}] brand font Inter is not referenced in the deck`);
  check(/typeface="JetBrains Mono"/.test(raw), `[${label}] brand mono JetBrains Mono is not referenced in the deck`);
  if (model.score != null) {
    check(chartCount >= 1, `[${label}] executive score donut chart part is missing`);
    check(/doughnutChart/.test(chartXml), `[${label}] executive score chart is not a doughnut`);
    check(chartXml.includes(String(model.score)), `[${label}] score donut chart does not carry the real score ${model.score}`);
  }

  // Quantum readiness (crypto-probe), present in BOTH profiles: model and deck
  // agree, the QR section and honesty boundary appear in the deck, the client sees
  // only its own domains, and no quantum-safe / guarantee language appears.
  check(!!model.quantum && !!deck.quantum, `[${label}] facts missing the quantum-readiness section`);
  check(model.quantum.enough === deck.quantum.enough, `[${label}] deck QR enough-state differs from model`);
  check(text.includes("Quantum readiness") || text.includes("Post-quantum"), `[${label}] deck missing the quantum-readiness section`);
  check(/remediation partner/i.test(text) && /harvest-now-decrypt-later/i.test(text), `[${label}] deck missing the quantum honesty boundary`);
  check(!/naoris/i.test(text), `[${label}] deck must not name the remediation partner`);
  check(/ML-KEM/.test(text), `[${label}] deck missing the NIST PQC migration target`);
  check(!/quantum[\s-]?safe|guarantee\b/i.test(text), `[${label}] deck contains forbidden quantum-safe / guarantee language`);
  // A client's QR readout is client-scoped by construction (the endpoint scopes by
  // profile); strict per-domain ownership is covered by the crypto-probe and
  // client-isolation node tests. Here we just confirm the section is present.
  check(Array.isArray(model.quantum.domains), `[${label}] QR domains list missing`);
  // Cert-key (and signature alg) parity: the PDF/page model and the deck must
  // render the SAME per-domain certificate key, never a real value in one surface
  // and "not assessed" in another. The page reads the same crypto-probe readout as
  // the model, so model==deck here proves all three surfaces agree.
  check(eqArr(model.quantum.certs, deck.quantum.certs), `[${label}] QR cert-key/sig differs between the report model and the deck`);
  // When a domain is assessed, its cert key must be a real value in the deck text
  // (e.g. EC P-256), the same value the PDF and page show, not "not assessed".
  for (const c of model.quantum.certs) {
    const [, cert] = c.split("|");
    if (cert && cert !== "not assessed") check(text.includes(cert), `[${label}] deck QR missing the certificate key ${cert} shown by the model/PDF`);
  }

  console.log(`[${label}] checked: score=${model.score} grade=${model.grade} findings=${model.index.length} roadmap=${model.roadmap.length} operational=${model.operationalTitles.length} qr=${model.quantum.assessed}/${model.quantum.total}`);
}

async function main() {
  const jar = await login();
  await runProfile(jar, "estate", null);
  if (CLIENT_ID) await runProfile(jar, "client", CLIENT_ID);
  else problems.push("SMOKE_CLIENT_ID not set: client deck parity not checked");

  if (problems.length) {
    console.error(`\nPPTX PARITY FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("\nPPTX parity OK: deck matches the report model on both profiles.");
}

main().catch((e) => { console.error(e); process.exit(1); });
