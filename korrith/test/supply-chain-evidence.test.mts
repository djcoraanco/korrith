/*
 * Finding-detail S4 Stage 5 -- the supply-chain reader also-writes structured evidence. supply-chain
 * attaches a SupplyChainEvidence variant to each of its three finding shapes (known-bad, drift,
 * missing-SRI) ONLY. Same invariants as Stage 1-4:
 *   - each shape's title/recommendation TEXT is byte-for-byte unchanged (the S2/S3 extractors,
 *     untouched until S7, still parse it exactly as today); and
 *   - each shape writes ONLY its own evidence variant (known-bad never carries drift's fields),
 *     a superset of what the S2 supply-chain extractor parses, with honest-empty [] for absent
 *     lists (drift with no removals carries removed: []).
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness (pure): `npx tsx test/supply-chain-evidence.test.mts`.
 */
import { buildSupplyChainFindingInputs } from "@/lib/agents/supply-chain";
import type { SupplyChainEvidence } from "@/lib/finding-evidence-schema";
import { findingRemediationSteps, findingWhyDetail } from "@/lib/finding-evidence";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const evOf = (inp: { evidence?: unknown }) => inp.evidence as unknown as SupplyChainEvidence;
const src = (inp: { title: string; recommendation: string }) => ({ sourceAgent: "supply-chain", title: inp.title, recommendation: inp.recommendation });
const HOST = "shop.example.com";

// EXACT pre-Stage-5 text per shape (byte-for-byte).
const T_BAD = "shop.example.com loads a known-bad third-party script: evil-cdn.tld";
const R_BAD = "Remove the script from evil-cdn.tld, skimmer.tld immediately and audit the page for injected skimmer code, then rotate any payment-page credentials. This origin matches a known-compromised list.";
const T_DRIFT = "shop.example.com third-party script set changed since the last sweep (2 new)";
const R_DRIFT = "Review the newly added third-party script(s): https://new.tld/a.js, https://new.tld/b.js. A change in the loaded script set on a payment-bearing page is the Magecart signal; confirm the change was intended and pin it with Subresource Integrity.";
const T_SRI = "shop.example.com has 3 third-party script(s) without Subresource Integrity";
const R_SRI = "Add a Subresource Integrity (integrity=) attribute to the third-party script(s) from cdn.other.tld, widget.vendor.tld so a tampered or swapped script is blocked by the browser. This is the cheapest Magecart mitigation.";

function main() {
  // ===== shape 1: known-bad =====
  const [bad] = buildSupplyChainFindingInputs(HOST, { status: "detected", knownBad: [{ src: "https://evil-cdn.tld/x.js", origin: "evil-cdn.tld" }, { src: "https://skimmer.tld/y.js", origin: "skimmer.tld" }] });
  assert(bad.title === T_BAD, "1: known-bad title byte-for-byte unchanged");
  assert(bad.recommendation === R_BAD, "1b: known-bad recommendation byte-for-byte unchanged");
  assert(/known-compromised list/.test(findingWhyDetail(src(bad))) && findingRemediationSteps(src(bad))!.some((s) => /Remove the known-bad script from evil-cdn.tld, skimmer.tld immediately/.test(s)), "1c: the S2 extractor still parses the known-bad finding identically from the unchanged text");
  const evBad = evOf(bad);
  assert(evBad.shape === "known-bad" && evBad.type === "supplychain", "1d: known-bad writes shape 'known-bad'");
  assert(JSON.stringify((evBad as { origins: string[] }).origins) === JSON.stringify(["evil-cdn.tld", "skimmer.tld"]), "1e: known-bad evidence carries the FULL origin list");
  assert(!("added" in evBad) && !("removed" in evBad) && !("missingSriCount" in evBad), "1f: known-bad variant carries NONE of drift's or missing-sri's fields (shape-correctness)");

  // ===== shape 2: drift =====
  const [drift] = buildSupplyChainFindingInputs(HOST, { status: "detected", drift: { added: ["https://new.tld/a.js", "https://new.tld/b.js"], removed: [] } });
  assert(drift.title === T_DRIFT, "2: drift title byte-for-byte unchanged");
  assert(drift.recommendation === R_DRIFT, "2b: drift recommendation byte-for-byte unchanged");
  // The S2 driftAdded parse truncates a dotted URL (a pre-existing extractor quirk, unrelated to Stage 5);
  // the invariant is that the byte-identical text still parses the drift SHAPE + count exactly as before.
  assert(/changed since the last sweep \(2 new\)/.test(findingWhyDetail(src(drift))) && findingRemediationSteps(src(drift))!.some((s) => /^Review the newly added third-party script\(s\):/.test(s)), "2c: the S2 extractor still parses the drift finding identically (shape + count) from the unchanged text");
  const evDrift = evOf(drift);
  assert(evDrift.shape === "drift", "2d: drift writes shape 'drift'");
  assert(JSON.stringify((evDrift as { added: string[] }).added) === JSON.stringify(["https://new.tld/a.js", "https://new.tld/b.js"]), "2e: drift evidence carries the FULL added list");
  assert(Array.isArray((evDrift as { removed: string[] }).removed) && (evDrift as { removed: string[] }).removed.length === 0, "2f: drift with no removals carries removed: [] (honest-empty, never invented)");
  assert(!("origins" in evDrift) && !("missingSriCount" in evDrift), "2g: drift variant carries NONE of known-bad's/missing-sri's fields (shape-correctness)");

  // ===== shape 3: missing-SRI =====
  const [sri] = buildSupplyChainFindingInputs(HOST, { status: "detected", missingSri: [{ src: "https://cdn.other.tld/1.js", origin: "cdn.other.tld" }, { src: "https://cdn.other.tld/2.js", origin: "cdn.other.tld" }, { src: "https://widget.vendor.tld/w.js", origin: "widget.vendor.tld" }] });
  assert(sri.title === T_SRI, "3: missing-SRI title byte-for-byte unchanged");
  assert(sri.recommendation === R_SRI, "3b: missing-SRI recommendation byte-for-byte unchanged");
  assert(findingRemediationSteps(src(sri))!.some((s) => /Add Subresource Integrity to the 3 unprotected third-party script\(s\) from cdn.other.tld, widget.vendor.tld/.test(s)), "3c: the S2 extractor still parses the missing-SRI finding identically (count + origins)");
  const evSri = evOf(sri);
  assert(evSri.shape === "missing-sri", "3d: missing-SRI writes shape 'missing-sri'");
  assert((evSri as { missingSriCount: number }).missingSriCount === 3, "3e: missing-SRI evidence carries the real count (3 scripts)");
  assert(JSON.stringify((evSri as { origins: string[] }).origins) === JSON.stringify(["cdn.other.tld", "widget.vendor.tld"]), "3f: missing-SRI evidence carries the FULL UNIQUE origin list (deduped, a superset of the first-4 the text names)");
  assert(!("added" in evSri) && !("removed" in evSri), "3g: missing-SRI variant carries NONE of drift's fields (shape-correctness)");

  // ===== 4. all three shapes coexist, each with its own variant; empty payload -> no findings =====
  const all = buildSupplyChainFindingInputs(HOST, { status: "detected", knownBad: [{ src: "s", origin: "bad.tld" }], drift: { added: ["x"], removed: [] }, missingSri: [{ src: "s", origin: "o.tld" }] });
  assert(all.length === 3 && all.map((f) => evOf(f).shape).join(",") === "known-bad,drift,missing-sri", "4: all three shapes emit, each tagged with its correct variant, in order");
  assert(buildSupplyChainFindingInputs(HOST, { status: "unavailable" }).length === 0, "4b: an empty/unavailable payload produces no findings (no coverage finding to carry evidence)");

  // ===== 5. no em/en dash in any evidence string value =====
  for (const e of [evBad, evDrift, evSri]) {
    const strings = [...("origins" in e ? e.origins : []), ...("added" in e ? e.added : []), ...("removed" in e ? e.removed : [])];
    for (const s of strings) assert(!/[—–]/.test(s), `5: no em/en dash in supply-chain evidence value ${JSON.stringify(s)}`);
  }

  console.log(`\nSUPPLY-CHAIN EVIDENCE (S4 S5) OK: ${passed} checks passed`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
