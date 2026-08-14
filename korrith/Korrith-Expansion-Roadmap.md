# Korrith Expansion Roadmap -- the Trust Instrument and beyond

**Created:** 2026-06-26
**Status:** forward plan (prompts enter the backlog as they are built)
**Spine:** Korrith already contains a proof engine, a tamper-evident assurance ledger, a forensic custody chain, compliance mapping, and a governor that makes autonomous validation safe. Composed, these stop being "a scanner that makes reports" and become a machine that issues verifiable, continuously-fresh, cryptographically-provable trust. Every phase below extends that one idea: prove more, more continuously, and make the proof verifiable by someone who does not trust Korrith yet.

---

## The strategic reframe (why this raises the ceiling, not just the feature count)

Today the deliverable is a PDF: stale the moment it prints, and a third party must take it on faith. But the pieces exist to issue a signed, live, independently-verifiable attestation of posture. Not "here is a report" but "here is a proof, anchored to a tamper-evident ledger, that this org's exposure is X and these things were validated and closed, and you can verify it yourself without trusting us."

That changes WHO buys Korrith. Not only the company assessed, but the people who today must trust that company blind: cyber-insurance underwriters pricing risk off questionnaires that lie, procurement teams drowning in vendor security questionnaires, M&A diligence, regulators. The honest-states discipline enforced from day one is exactly what makes this credible: the whole value is that the proof is real.

The quantum and dark-web work both feed this. Harvest-now-decrypt-later exposure is precisely what an underwriter pricing a long policy needs; continuous breach assurance is what a supply chain wants verified.

---

## Standing disciplines (apply to every prompt below)

No em dashes; honest states only (a clean claim that cannot be verified is the worst possible failure); profile parity (estate + client + every report surface in the same PR); white-label Argus; score-discipline (the headline posture score is Layer-1-only; nothing here moves it); grounding and ANTI-FUD (especially load-bearing for quantum and dark-web, the two most hype-poisoned areas); client-boundary; PII-minimization; the Layer 3 authorization gate; governor-routing for every active action; secret-never-read by construction where credentials are touched. Each prompt also carries INVESTIGATE-then-BUILD, a migration where needed, a test proving its review check, and a green gate before commit. SURFACING (standing, added 2026-06-29): every capability prompt must also wire its front door in the SAME PR -- the in-app page or panel and the sidebar/nav entry that lets a user SEE it, with the new nav entry resolving to a real page (no 404). This was added after Phase 1 shipped the attestation engine with no Attestations page and Phase 2's three panels had no home on the Quantum page; the capability and its report rendering are not enough, the in-app surface must ship with the engine, not trail it.

---

## Estate versus client: the parity model for this roadmap

Every prompt below must land in BOTH profiles in the same PR, but for most of these capabilities the two profiles are not the same feature rendered twice. They are a related pair, and the prompt must specify both or CC will build one and the other becomes a retrofit (the exact violation caught when Phase 2 once shipped only to the client page). The shapes:

- **Client profile** = one organization. The holder, the subject, and the audience are that client. Outside-in and inside-out signal about a single estate-of-one.
- **Estate profile** = the MSSP across the whole book. The holder is you. The interesting object is almost always a PORTFOLIO roll-up plus a cross-client capability that has no client-side equivalent, and the load-bearing discipline is that the roll-up NEVER leaks one client's data to another (patterns and counts and indicators cross; client data does not).

How the split runs through each phase, to be written into each prompt:

- **Phase 1 Trust Instrument.** Client: an attestation about that one org, held by the client. Estate: a PORTFOLIO attestation ("this MSSP manages N clients at this posture distribution") that proves the book without naming or leaking any single client, plus per-client attestations the MSSP issues on a client's behalf. The verifier serves both.
- **Phase 2 Quantum Net.** Client: that org's crypto map, HNDL exposure, and CBOM. Estate: a fleet-wide migration-progress board (how much of the whole book is post-quantum-safe over time) and cross-client crypto-debt ranking, no client crypto detail leaking across.
- **Phase 3 Adversary View.** Client: that org's outside-in attacker view, impersonation lifecycle, and breach-exposure lifecycle. Estate: a portfolio threat picture (which clients are targeted, shared infrastructure patterns like the Arida/Granier template, a fleet-wide impersonation and breach feed) with each client's specifics walled to its own client view.
- **Phase 4 multipliers.** Fleet immunity is INHERENTLY an estate capability whose output is a client-side benefit: the cross-client reasoning lives on the estate, the resulting "you are also exposed to this" lands in the affected client's view as patterns only. The autonomous red team runs per authorized scope (client or owned-estate) but the estate view shows the portfolio campaign status. The detection loop and proof replay are per-scope and render in both. Client-boundary is the load-bearing review check on all of Phase 4.
- **Phase 5 channel.** Client: a procurement or TPRM team verifying ONE vendor's posture. Estate: an MSSP selling its whole managed book to an underwriter, an attestation over the portfolio. The Trust Center serves the holder, which is the client in the first case and the MSSP in the second.

**Standing parity review check (added to every prompt):** the capability lands in both the client profile and the estate profile in the same PR; the estate view is a portfolio roll-up plus any cross-client capability, not a copy of the client view; and no client's data crosses into another client's view or into the estate roll-up except as patterns, counts, or indicators (proven).

---

## PHASE 0 -- Ground the base (the hard prerequisite; in flight)

Nothing new ships until this lands. Everything below trusts the governor and the custody chain, and the live report still carries the proof-honesty bug until the stack deploys.

- **0.1 Deploy the stack.** Ship branch tip `b9a1886` (the 4-capability batch + the proof-honesty fix + the 5 expansion-mode Layer 3 capabilities; migrations 0036-0041). Pull a fresh PDF, confirm the unified view reads 0 proven, watch the six migrations apply. OPERATOR action, not a prompt.
- **0.2 Autonomic safety governor.** BUILT `1196263` (migration 0042), pending deploy; review check MET. Enhanced the existing chokepoint in place; the 5 shipped capabilities inherit it with no re-pointing. Can-only-restrict proven (no cap or mutator can grant or arm an authorization); kill-switch halts every engagement at once; no-bypass proven (all 5 denied without authorization); added per-engagement caps + anomaly-halt + audit.
- **0.3 Forensic chain-of-custody.** BUILT `bd8e119` (migration 0043 ForensicCustodyEvent), pending deploy; review check MET. One per-scope tamper-evident chain (chainHash = sha256(prior + contentHash)) unifying the validated-evidence ledger events AND the phishing custody events (not parallel); what/who/when/how/prior-hash, traces to real ledger events, exportable, breaks visibly at the altered item, honest-empty, custody-record-not-attestation.

**Exit criterion:** stack deployed, report clean, governor and custody live. Then Phase 1.

---

## PHASE 1 -- The Trust Instrument (the spine; highest ceiling-raise)

Turn output into a signed, ledger-anchored, independently-verifiable attestation. Depends on the custody chain (0.3).

- **1.1 Verifiable posture attestation.** BUILT `c483913` (migration 0044), pending deploy; review check MET (assessment-not-guarantee held, estate portfolio leaks no single client proven, Ed25519 + honest PQ-pending). A signed attestation object that states only real validated state (what posture, what was validated, what closed), each claim carrying its proof hash and anchored to the custody chain; exportable; signed with a POST-QUANTUM-safe signature so the proof is unforgeable in the quantum era. Disciplines: honest (attests only validated state, honest-empty, an assessment NOT a certification or guarantee); custody-anchored; score-discipline. Review check: the attestation reflects only ledger-backed validated state, every claim traces to a real proof, it is signed PQ-safe, and it never asserts a guarantee.
- **1.2 Independent verifier.** BUILT `e6cfdc0` (migration 0045), pending deploy; review check MET (offline verify: recompute body + content hash + Ed25519 with pinnable key, no Korrith trust; reveals only holder-shared; estate verifies leaking no client). A way for a third party with no Korrith account to verify an attestation against the ledger and confirm it is genuine, current, and untampered, revealing only what the holder chooses to share. Disciplines: privacy-preserving (holder controls disclosure); proves-the-proof (verification needs no trust in Korrith). Review check: a third party verifies a real attestation as genuine and a tampered one as invalid, without a Korrith account and without seeing more than the holder shared.
- **1.3 Attestation lifecycle and freshness.** BUILT `1bb93fe` (migration 0046), pending deploy; review check MET (offline-signed expiry, freshness from continuous validation's reValidatedAt, revocation reported by the verifier, estate derives as counts). Attestations carry a freshness backed by continuous validation, refresh on cadence, expire honestly, and revoke if posture materially changes. Disciplines: honest staleness (a stale attestation reads stale, never silently assumed current); composes continuous-validation. Review check: an attestation carries an honest freshness, expires rather than going silently stale, and revokes on a material posture change.
- **1.4 Verifiable proof-of-non-exposure (NET-NEW; the most novel surface).** BUILT `892f978` (migration 0047), pending deploy; review check MET in the STRONGEST form (tested-absent attaches ONLY to a finding closed by a real verifying re-scan; the 3 states never collapse, untested = honest-unavailable; BONUS: a regression reopens the finding so the negative SELF-EXPIRES and cannot outlive the truth; estate counts-only). Almost all of security proves a positive ("we found this"). This attests a verifiable NEGATIVE: "this specific exposure was tested and is provably absent, here is the evidence," scoped, signed, ledger-anchored, and verifiable by a third party without trusting Korrith. It is the honest-states discipline turned into a primitive, and the thing an underwriter or auditor values most, because a credible "it is not there" beats another "it might be there." Composes the same custody chain (0.3) and verifier (1.2). Disciplines: a non-exposure claim attaches ONLY to a real executed test with real evidence (never a fabricated absence, never an untested "clean"); honest-scoped (the negative is bounded to exactly what was tested, never a blanket all-clear); custody-anchored; honest-unavailable where a test did not run. BOTH PROFILES: client = a tested-absent claim for one org; estate = a portfolio non-exposure distribution leaking no single client. Review check: a non-exposure attestation attaches only to a real executed test with evidence, is bounded to exactly what was tested (never a blanket clean), is third-party-verifiable, and reads honest-unavailable where untested.

**Sidebar:** new **Attestations** page (the holder's view: issue, refresh, share, revoke; the verification link; positive AND non-exposure attestations).

---

## PHASE 2 -- Quantum Net (the verified post-quantum assurance mesh)

Not a shield. A verified, continuously-tracked map of which assets, channels, and data flows are quantum-safe versus vulnerable, with the ledger proving migration progress over time. ANTI-FUD is load-bearing: be the one honest, provable player while the field sells magic. Depends on the live crypto inventory, the crown-jewel field (built), and the exposure graph.

- **2.1 Harvest-now-decrypt-later exposure, forward-dated.** BUILT `98c9e9e` (migration 0048 Site.dataSensitivityYears), pending deploy; review check MET (the forward date renders as the cited 2030-2035 WINDOW with stated assumptions, never a false-precise year; honest-empty for short-lived/unstated/unassessed; assessment-not-break; estate counts-only). The real quantum threat that exists today: adversaries capture quantum-vulnerable traffic now to decrypt later, so the exposure is any channel using quantum-vulnerable crypto that carries data still sensitive in 10+ years. Compose crypto inventory x crown-jewel x graph-reachable. STRENGTHENED (the inventive part): output a forward-dated TIME-TO-EXPOSURE, "this flow is exposed by roughly year X," by composing how long the data stays sensitive with a projected algorithm-break timeline and the real channel reachability, not a vague "you have quantum risk." Disciplines: ASSESSMENT (measures a real exposure, never sells protection); ANTI-FUD (honest-empty absent real long-lived sensitive data; the projected date carries its assumptions and uncertainty, never false precision); no score move. Review check: HNDL exposure is the real intersection of quantum-vulnerable channel and long-lived sensitive data reachable through it, the forward date is grounded with stated assumptions, honest-empty otherwise, never inflated.
- **2.2 CBOM and crypto-agility posture.** BUILT `915bdae` (no migration, derived/exported), pending deploy; review check MET (exportable CycloneDX 1.6 crypto-asset BOM mapped to PQC migration status; the corrected at-rest honesty carries through, unreadable primitive = honest-unavailable not fabricated; agility grounded in distinct primitives/issuers, honest-unavailable with no inventory; estate crypto-debt by counts). Formalize the crypto inventory as a Cryptographic Bill of Materials (every algorithm, key, cert, protocol across the estate), continuously tracked and mapped to NIST PQC migration status, plus a measure of how fast the org could actually swap algorithms. Disciplines: honest-unavailable where uninventoried (never a fabricated all-clear); the crypto analogue of the SBOM discipline. Review check: the CBOM enumerates real crypto assets mapped to PQC migration status, reads honest-unavailable where not yet inventoried, and the agility measure is grounded.
- **2.3 PQ migration assurance loop (and Naoris routing).** BUILT `82970fb` (migration 0049 PqcMigrationItem), pending deploy; review check MET (closes a migration item ONLY on a real per-asset re-proof that the domain reads a PQC-safe primitive AND the vulnerable algorithm is gone, never on the handoff/partner claim; un-re-proven stays routed; partner SOW/E&O-not-warranty and DE-NAMED everywhere except its one constant per guard 6; estate board counts-only). OPERATE-GATE: routing real client crypto to Naoris needs the partnership terms in place (built != live). Prove the vulnerable crypto, route the vulnerable subset to Naoris for remediation, then re-prove it is actually fixed, with the ledger showing migration progress over time. Disciplines: the assurance loop applied to crypto (proven-closed only on a real re-proof); the Naoris partnership framing (Korrith assesses and re-proves, Naoris remediates, recurring relationship, client ownership retained). Review check: the loop proves vulnerable crypto, hands off only the vulnerable subset, closes a migrated item only on a genuine re-proof, and shows honest progress over time.

**Sidebar:** deepen the existing quantum surface into its own **Quantum Net** page (the crypto map, HNDL exposure, CBOM, migration progress).

---

## PHASE 3 -- Adversary View (the dark-web expansion; correlation and proof, not crawling)

The moat is not crawling illicit markets (real legal and acceptable-use risk, and not where you win). It is consuming reputable external and breach feeds and doing what no feed does: correlating to the client's real assets, proving whether the threat is live, and closing the loop. Consume feeds; never become the crawler. Depends on lookalike detection (live), breach-data validation (live), the governor (0.2), and evidence packs (live).

- **3.1 Impersonation kill chain.** Track lookalike domains over time and prove the state change: registered, then weaponized, now serving a live phishing kit. Auto-generate the takedown and abuse-report dossier (composes evidence packs) when one goes live. Disciplines: the honest distinction between a parked typo-domain and a weaponized one is the product; grounding (a state change is asserted only on real signal). Review check: a lookalike's lifecycle is tracked with honest state, a weaponized one is distinguished from a parked one on real signal, and the takedown dossier composes only real evidence.
- **3.2 Credential-exposure lifecycle (continuous breach assurance).** Continuously monitor for new appearances of client secrets in breach and paste corpora (fingerprint-only), propose the gated validation, prove if still live, drive rotation, then re-prove the rotation closed it. Disciplines: PII-minimization and secret-never-persisted load-bearing; the breach assurance loop (closed only on a real re-proof). Review check: client secret exposure is monitored fingerprint-only, validation is gated, a closure is proven only by a real re-check, and no plaintext credential is ever stored.
- **3.3 Adversary's-eye dossier.** Compose all outside-in signal (exposed services, leaked secrets, lookalikes, breach hits) into the view a real external attacker has, and let Argus reason the most likely path in from real signal, validated where authorized. Disciplines: grounded (the path is reasoned from genuine exposure, never a fabricated scare); validation gated through the governor. Review check: the dossier composes only real outside-in signal, the reasoned path is grounded in genuine exposure, and any validation is gated.

**Sidebar:** new **Adversary View** page (consolidates impersonation lifecycle, breach-exposure lifecycle, and the dossier into one outside-in surface).

---

## PHASE 4 -- Compounding multipliers (leverage what is now built)

Each composes the governor (0.2), the validators, continuous validation, purple team, and the custody chain.

- **4.1 Fleet immunity (privacy-preserving herd immunity).** When an exposure or an actively-exploited technique is validated on one client, Argus checks the same pattern across the fleet as patterns and indicators, never client data, so one client's incident vaccinates the whole fleet. Disciplines: client-boundary and PII load-bearing (patterns and IOCs cross, client data NEVER does); the MSSP advantage. Review check: a validated pattern on one client surfaces the same pattern fleet-wide using only patterns and indicators, with no client data crossing a boundary (proven).
- **4.2 Safe autonomous red team.** Argus directs continuous autonomous validation, reasoning the next hop from what it just proved, entirely inside the governor's cage and the authorization. Disciplines: this is sellable ONLY because of the governor and custody (safety is the feature); hard-depends on 0.2; every hop gated, propose-and-prove, no offensive primitive added. Review check: Argus chains validation hops only from what it has actually proven, every hop passes the governor, nothing runs unauthorized, and the chain is fully custody-recorded.
- **4.3 Detection-engineering loop.** Purple team proves a defensive gap; Argus proposes the actual detection rule to fill it; re-validate that the gap now closes. Disciplines: the assurance loop applied to detection coverage (closed only on a real re-validation); honest (a proposed rule is a proposal until proven to catch). Review check: a proven detection gap yields a concrete proposed rule, and the gap is marked closed only after a real re-validation shows the technique is now caught.
- **4.4 Proof replay.** Because every proof is custody-chained with what, who, when, and how, replay exactly what was proven and when, with evidence, for a post-mortem, an insurance claim, a regulator, or litigation. Disciplines: falls out of the custody chain; honest (replays only what was really recorded). Review check: a past proof replays from the custody chain with its full evidence and context, and an absent or tampered record is honestly surfaced as such.
- **4.5 Proportionate-evidence escalation invariant (NET-NEW; generalize the point fix).** A standing, system-wide mechanism that mechanically prevents Argus's reasoning from raising a finding's severity without validated corroborating evidence. This exists today only as a narrow point fix (the SAST amplification-guard that stopped a lone lint finding from becoming a portfolio-ending RCE narrative); generalize it into a single invariant across ALL Argus reasoning so a severity claim is structurally bounded by its evidence, the anti-overclaim discipline made into a mechanism rather than a per-rule patch. Disciplines: severity is a function of validated evidence (an uncorroborated finding cannot escalate past a capped tier); honest (proven reserved for Layer 3, corroboration required for high severity); applies to every reasoning surface, not one rule. Review check: no Argus reasoning path can escalate a finding's severity without validated corroboration, proven across reasoning surfaces, while a genuinely corroborated finding still escalates.

**Sidebar:** new **Fleet** page (estate-level cross-client immunity, MSSP view); the autonomous red team deepens the existing Layer 3 surface; the detection loop deepens purple team; proof replay lives in the assurance/custody surface.

---

## PHASE 5 -- Channel plays (the go-to-market surfaces; the reason the ceiling rises)

These turn the trust instrument into the buyer-facing surfaces that change who buys Korrith. Depends on Phase 1.

- **5.1 Underwriter view.** An attestation-backed posture a cyber-insurance underwriter can verify and price off, killing the questionnaire. Disciplines: honest (an assessment an underwriter relies on, NOT a guarantee; the reliance is on the verifiable proof, not on Korrith's word); counsel-reviewed reliance language. Review check: an underwriter verifies a real, current, ledger-backed posture, the language is assessment-not-guarantee, and nothing is asserted that the proof does not support.
- **5.2 Vendor and third-party-risk portal.** A verifiable posture a procurement or TPRM team verifies against the ledger, killing the security questionnaire. Disciplines: holder-controlled disclosure (privacy-preserving); proves-the-proof. Review check: a third party verifies a vendor's real posture against the ledger without trusting Korrith, seeing only what the vendor shared.
- **5.3 Supply-chain assurance (optional extension).** Continuous verified posture across a supply chain, each link's attestation verifiable. Disciplines: composes 5.1/5.2 fleet-wide; honest staleness across links. Review check: each supply-chain link's posture is independently verifiable and honestly fresh.

**Sidebar:** new **Trust Center** surface (the external-facing, holder-controlled verification home; partly product, partly the public verifier from 1.2).

---

## New sidebar information architecture

Existing surfaces stay. New top-level pages, in build order:
1. **Attestations** (Phase 1) -- issue, refresh, share, revoke; the holder's trust-instrument home.
2. **Quantum Net** (Phase 2) -- the crypto map, HNDL exposure, CBOM, migration progress (deepens the current quantum surface).
3. **Adversary View** (Phase 3) -- impersonation lifecycle, breach-exposure lifecycle, the adversary's-eye dossier (one outside-in surface).
4. **Fleet** (Phase 4) -- cross-client immunity, the MSSP estate view.
5. **Trust Center** (Phase 5) -- the external-facing verifier and the channel surfaces.

Deepened in place (no new page): the Layer 3 surface (autonomous red team), purple team (detection loop), the assurance/custody surface (proof replay).

---

## Sequencing and critical path

Critical path: **Phase 0 -> Phase 1 -> Phase 5** (the trust instrument is the spine; the channel plays depend on it).

Parallelizable off the spine once Phase 0 lands:
- Phase 2 (Quantum Net) depends on the live crypto inventory, not on Phase 1, except that 2.x attestation signing reuses 1.1's PQ signature. HNDL and CBOM can start as soon as Phase 0 is deployed.
- Phase 3 (Adversary View) depends only on Phase 0 plus the live lookalike and breach capabilities. Fully parallel.
- Phase 4 (multipliers) depends on the Phase 0 governor. The autonomous red team (4.2) should wait for a solid governor; fleet immunity, detection loop, and proof replay can start once Phase 0 lands.

Recommended order by value and dependency: **0, then 1, then run 2 and 3 in parallel by appetite, then 4, then 5.** Phase 5 is the ceiling-raise but it is worthless without Phase 1 underneath it, so do not let it jump the queue.

---

## Operate-gates (the non-build prerequisites; built is not live)

- **The authorization and legal foundation** remains the operate-gate for every Layer 3 and autonomous capability (own companies first, signed scope per company, staging not prod). Phases 3.x, 4.1, 4.2 inherit this.
- **Counsel review of the attestation and reliance language** is the operate-gate for Phases 1 and 5. An attestation a third party relies on is a different liability surface; the honest-states discipline (assessment not guarantee, verifiable so reliance is on the proof) is what keeps it safe, and counsel should confirm the language before any underwriter or procurement team relies on it.
- **Naoris partnership terms** are the operate-gate for 2.3 (approach with qualified deal flow, retain assessment and re-proof and client ownership).
- **Feed acceptable-use and sourcing** is the operate-gate for Phase 3 (reputable feeds only, no crawling of illicit markets; confirm each feed's terms permit this use).

---

## Patent-surface note (engineer's read, NOT legal advice)

A patent attorney running a prior-art search is the only thing that settles novelty; this is an engineer's read of where a specific, non-obvious technical MECHANISM (not a product idea) plausibly lives, so the roadmap and the patent surface line up. Strongest candidates, most of which this roadmap already builds:

- **Privacy-preserving cross-tenant immunity (4.1)** -- herd immunity across tenants with a provable no-data-crossing boundary. Likely the single most novel surface.
- **Verifiable proof-of-non-exposure (1.4, NET-NEW)** -- a signed, ledger-anchored, third-party-verifiable NEGATIVE. Almost nobody proves a verifiable negative; arguably the most novel item here.
- **Continuous-validation-bound auto-revoking attestation (1.1 + 1.3)** -- a credential whose validity is cryptographically tied to re-validation recency and that auto-revokes on a posture regression.
- **Capability-bounded autonomous offense (0.2 + 4.2)** -- a restrict-only governor plus an agent whose action space is provably bounded to benign-proven primitives. Timely, but the autonomous-pentest space is crowded; search hardest here.
- **Forward-dated HNDL time-to-exposure (2.1)** -- a grounded "exposed by year X" from data-sensitivity lifetime x algorithm-break projection x reachability.
- **Proportionate-evidence escalation invariant (4.5, NET-NEW)** -- a mechanism that structurally bars AI severity-inflation without validated corroboration.
- **Structural data minimization (already built)** -- discard-by-construction (the phishing recorder has no credential sink); strong as a supporting claim inside a larger filing.

TIMING TRAP: a public launch, sale, or demo starts a one-year US filing clock and forfeits most foreign rights immediately. If any of these is real, a provisional filed BEFORE going public (a couple thousand dollars) plants a priority date and buys 12 months to decide. First attorney hour: a prior-art search on cross-tenant immunity (4.1) and proof-of-non-exposure (1.4), the two most likely to be both novel and genuinely yours. An invention disclosure can be drafted for any of these on request.

---

## Prompt count summary

| Phase | Title | New prompts | Already delivered |
|------|-------|------------|-------------------|
| 0 | Ground the base | 0 | 2 (governor, custody) + 1 operator deploy |
| 1 | Trust Instrument | 4 | -- |
| 2 | Quantum Net | 3 | -- |
| 3 | Adversary View | 3 | -- |
| 4 | Compounding multipliers | 5 | -- |
| 5 | Channel plays | 3 | -- |
| | **Total** | **18 new** | **2 delivered** |

Six phases, eighteen new prompts, five new sidebar pages. Each prompt expands to a paste-ready CC prompt on demand, in the same discipline-header / hard-rules / investigate-then-build / tests / single-review-check shape as every prompt to date.

---

## Pricing note (restructure after Phase 1, do not raise numbers yet)

The roadmap grows the value enough that the current sheet undersells, but the right move is to RESTRUCTURE, not bump prices, and to do it AFTER the spine is live, because pricing capabilities that are not shipped is how you promise what is not built. Three shifts drive it:

1. **From assessment to assurance (recurring).** Continuous validation and the autonomous red team turn Korrith from a point-in-time assessment into an ongoing assurance relationship. That is a recurring-revenue story the current per-assessment framing does not capture, and it argues for a new continuous or assurance tier above Enterprise.
2. **A new buyer (the channel).** The trust instrument means an underwriter or a procurement team verifying an attestation is paying for something the assessed company is not. The current four personas have no line for the relying third party. Attestation issuance and verification may be priced as their own unit, possibly consumption-based, since each verified attestation has standalone value to whoever relies on it.
3. **Genuine enterprise capability.** The governor plus the autonomous red team is capability most competitors cannot sell at all, which supports a real enterprise or sovereign tier rather than a discount-anchored top.

**Sequence:** fold the parity treatment in now (done above), deploy and build through Phase 0 and Phase 1, then reprice against what is actually live, anchored on the trust instrument as the defining feature of a new top tier, with the assurance relationship as the recurring base and attestation verification as a channel-priced unit. The MSSP estate split also argues for a portfolio or per-seat estate price distinct from per-client, which the parity model above now makes concrete.

This is a note, not a new sheet. The repriced tiers get written when Phase 1 is real.
