import { BookOpen, Layers, Workflow, Cpu, ShieldCheck, Compass, Rss, Scale, Terminal, Boxes } from "lucide-react";

import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { capabilityCoverageForScope, coverageStateLabel, type CoverageState } from "@/lib/agents/coverage";
import { Panel } from "@/components/instrument/instrument";
import { NavLink } from "@/components/loader/nav-link";

/*
 * Instructions / knowledge page, two scoped versions, CATALOG-DRIVEN so it never drifts
 * from what the system actually does. The capability explanations are read from the same
 * live capability catalog the coverage panel uses (capabilityCoverageForScope), so each
 * capability's "what it does", its source, and its live/roadmap/not-applicable state stay
 * accurate as capabilities ship. No hand-maintained parallel list. The estate version is
 * operator-facing depth; the client version is plain-language and only ever its own scope,
 * never estate internals or operator depth. Roadmap items are clearly labelled not-yet.
 */
export const dynamic = "force-dynamic";

const STATE_TONE: Record<CoverageState, string> = { live: "var(--k-green)", available: "var(--k-blue)", unavailable: "var(--k-amber)", roadmap: "var(--k-faint)", "not-applicable": "var(--k-faint)", incomplete: "var(--k-amber)" };

function CapabilityList({ caps, plain }: { caps: Awaited<ReturnType<typeof capabilityCoverageForScope>>; plain: boolean }) {
  return (
    <div data-instructions-capabilities>
      {caps.map((c, i) => (
        <div key={c.id} data-capability-id={c.id} className="px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none", display: "flex", flexWrap: "wrap", gap: 10, alignItems: "baseline" }}>
          <span style={{ fontSize: 13, color: "var(--k-text)", flex: "1 1 160px" }}>{c.name}</span>
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", flex: "2 1 320px" }}>{c.watches}</span>
          {!plain && c.via ? <span className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", flex: "1 1 160px" }}>via {c.via}</span> : null}
          <span className="font-mono" style={{ fontSize: 10, color: STATE_TONE[c.state], width: 86, textAlign: "right" }} data-capability-state={c.state}>
            {c.state === "roadmap" ? "roadmap (not yet)" : coverageStateLabel(c.state)}
          </span>
        </div>
      ))}
    </div>
  );
}

const P = ({ children }: { children: React.ReactNode }) => (
  <div className="px-5 py-4" style={{ fontSize: 12.5, color: "var(--k-sub)", lineHeight: 1.75 }}>{children}</div>
);

// One visually separated block per architecture layer, with a short sub-heading lead-in.
const ArchBlock = ({ head, first, children }: { head: string; first?: boolean; children: React.ReactNode }) => (
  <div className="px-5 py-3" style={{ fontSize: 12.5, color: "var(--k-sub)", lineHeight: 1.7, borderTop: first ? "none" : "1px solid var(--k-line)" }}>
    <div className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", textTransform: "uppercase", letterSpacing: ".06em", marginBottom: 4 }}>{head}</div>
    <div>{children}</div>
  </div>
);

export default async function InstructionsPage() {
  const t = await requireTenant();
  const scope = await getActiveScope(t);
  const caps = await capabilityCoverageForScope(t.orgId, scope);

  if (scope.kind === "client") {
    // Client version: plain-language, only this client's scope. No estate internals, no
    // operator depth. Catalog-driven capability list with honest live/roadmap states.
    return (
      <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-instructions-page data-scope="client">
        <Panel icon={BookOpen} title={`How Korrith works for ${scope.clientName}`}>
          <P>
            Korrith continuously assesses the security of your web properties from the outside in, the way an attacker sees them, and turns what it finds into a clear, prioritized list of fixes. Everything here is about your own domains and findings only.
          </P>
        </Panel>
        <Panel icon={Workflow} title="What a sweep does">
          <P>
            A sweep is one full assessment run. It records what it sees as findings, each with a severity and a concrete fix. Sweeps run on a schedule and can be run on demand; every finding is re-checked each sweep and clears itself once the fix is in place.
          </P>
        </Panel>
        <Panel icon={Boxes} title="Your assets and crown jewels">
          <P>
            You can register any asset in one place, not just websites: an app, a system, a host, a database, a cloud account, and more. Mark the ones that hold your most sensitive, long-lived data as crown jewels and give each a data-sensitivity lifetime. That marking is your own decision, recorded as your assertion rather than a test result, and it is what drives your harvest-now / decrypt-later (quantum) exposure timeline on Quantum Net. A website asset is still assessed only once its domain proves ownership, and marking an asset never moves your posture score.
          </P>
        </Panel>
        <Panel icon={Layers} title="What we check, layer by layer">
          <ArchBlock head="Layer 1 · your public surface" first>
            Layer 1 is the outside-in check of each of your verified domains, done the way the public internet and an attacker see them, with nothing installed on your side. From the day a domain proves ownership, we grade its web security headers, its TLS certificate and encryption (the protocol and cipher, the certificate itself, and how soon it expires), its email anti-spoofing (SPF, DKIM, DMARC and MTA-STS), its DNS hygiene (DNSSEC and CAA), any internet-exposed services and open ports, the content system it runs and whether its components are out of date, the third-party scripts your pages load, and a set of safe passive checks. Each graded check feeds your security posture score for that domain. This is an assessment of your public surface, not a certification, and it never tries to break in.
          </ArchBlock>
          <ArchBlock head="Layer 2 · the deeper posture">
            Layer 2 is the deeper look at the software and the server behind your site, the things that can only be checked from inside the box rather than from the outside. It covers what your site is built from and any known vulnerabilities in those components, how up to date and well patched it is, whether it is configured securely, who has privileged access and whether multi-factor sign-in is in place, whether critical system files or malware defences have changed, whether backups can actually be restored, and how its encryption is set up (including its readiness for future quantum attacks). These checks need a small Korrith agent installed on your server. It is read-only: it only reads and reports your server&apos;s status, never changes anything, opens no inbound connection, and only sends data out to Korrith. It reports your privileged accounts as counts and roles only, never a name or email, and never any file contents. Until the agent is connected and sending fresh signed reports these checks read &quot;roadmap&quot; (not yet); once it is connected each one turns live on its real reading, and if the agent ever goes quiet it reads &quot;unavailable&quot; rather than a false all-clear.
          </ArchBlock>
          <ArchBlock head="Layer 3 · careful active validation">
            Layer 3 is careful active validation: instead of only observing, it confirms whether a weakness can really be exploited, for example by safely checking a leaked or weak credential on an exposed service. It is built, but it is never automatic and never destructive: it runs only with your explicit, recorded authorization and only on your own assets, on a staging copy first, and Korrith proves these tests on its own systems before using them anywhere. It only ever produces a harmless proof; it never encrypts, deletes, changes or removes any data. Until a finding has actually been validated this way it is reported to you as present and prioritized to fix, never as confirmed exploitable.
          </ArchBlock>
        </Panel>
        <Panel icon={ShieldCheck} title="What we assess (and what is coming)">
          <div className="px-5 py-2 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)" }}>live = running for your domains now · roadmap = not yet, coming with the host agent · not applicable = nothing to assess here</div>
          <CapabilityList caps={caps} plain />
        </Panel>
        <Panel icon={Compass} title="Reading your findings, verifying a domain">
          <P>
            Each finding has a severity (critical, high, medium, low) and opens to a detail page with the evidence, why it matters, and the remediation. Your report (PDF) is the same information in a shareable document. A domain must prove ownership before Korrith scans it: add the DNS TXT record we show on the domain verification page and run the check; only a confirmed check verifies a domain, and an unverified domain is never scanned. Live means a check is running for you now; roadmap means it is not yet available (not broken, just not yet); not applicable means there is nothing of that kind to assess.
          </P>
        </Panel>
      </div>
    );
  }

  // Estate version: operator-facing architecture + capability depth + roadmap.
  const roadmap = caps.filter((c) => c.state === "roadmap");
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-instructions-page data-scope="estate">
      <Panel icon={BookOpen} title="Korrith operator guide">
        <P>This is the operator-facing guide to the platform: the architecture, every capability and what it reads, how a sweep runs, how the score and compliance mapping are computed, and the honest-states philosophy. The capability list below is read live from the capability catalog, so it never drifts from what the system actually does.</P>
      </Panel>
      <Panel icon={Layers} title="Architecture">
        <ArchBlock head="The asset model · the record everything attaches to" first>
          Underneath the three layers is one general record. Every asset the estate or a client puts under watch is an AssetRecord of a declared type: a website, web app, system, host, database, data store, cloud account, network device, API, or other. A website is simply the website-typed asset, joined to the Site that carries its scan surface, so the outside-in Layer 1 checks are unchanged. An asset with no network address carries an honest-null identifier rather than a fabricated one, and ownership is either verified (a website whose domain passed the ownership gate) or operator-asserted, shown as exactly that. The operator marks the assets that hold the most sensitive, long-lived data as crown jewels and gives each a data-sensitivity lifetime; that marking is operator-asserted, never an assessment, and the AssetRecord is the single source of truth for it, so a stale value left on the old Site is ignored. Crown-jewel and data-sensitivity are what the harvest-now / decrypt-later timeline reads to forward-date quantum exposure, and a non-website asset composes into the exposure graph only along a relationship the operator declares, which is candidate-until-verified exactly like a domain, never an assumed or default-reachable edge. Registering or marking an asset writes only the record and moves no posture score (the score stays Layer-1-only), and the boundary holds as everywhere else: a client sees its own assets in full while the estate sees a counts-only portfolio roll-up that never exposes one client&apos;s assets to another.
        </ArchBlock>
        <ArchBlock head="Layer 1 · external surface">
          Layer 1 is the outside-in external surface, assessed the way the public internet and an attacker see it. It is fully passive and needs no install or agent, so it runs on any verified client domain from day one (a domain is scanned only after it proves ownership). Each verified domain is graded across the web response headers (the OWASP secure-header set), transport security (the negotiated TLS version and cipher, the certificate chain, key and signature algorithm, and the days to certificate expiry), email authentication (SPF, DKIM, DMARC and MTA-STS), DNS integrity (DNSSEC and CAA, plus takeover-prone records), the internet-exposed services and open ports on common ports, the CMS fingerprint and any outdated or known-vulnerable components, the third-party script supply chain the pages load, and a set of passive web templates. Beyond the graded checks, Layer 1 also runs the external-surface intelligence that needs no install: the CISA KEV known-exploited overlay with the federal patch-deadline clock, the edge-device and VPN-appliance fingerprint with a known-exploited-firmware flag (correlated to CISA KEV), attack-surface discovery of the scope&apos;s wider external footprint from certificate-transparency and DNS (a discovered asset is a candidate, never scanned or scored until ownership is verified), deprecated and insecure protocol detection, outside-in API-security discovery, brand-impersonation and typosquat detection (an external-threat dimension that surfaces and alerts but moves no posture score), and the exploited-now reprioritization. Every graded check feeds the deterministic posture score for that domain (a 0-100 weighted average of the real grades), and the per-domain scores aggregate to the scope score; the overlays (KEV, exploited-now) and the external-threat dimensions reprioritize only and never move the score. It is an external posture assessment, not a penetration test and not a certification: it observes and grades the live surface, it never exploits it.
        </ArchBlock>
        <ArchBlock head="Layer 2 · deeper posture">
          Layer 2 is the host-internal, inside-the-box depth: the posture that can only be read from inside the running host, not from its public surface. It covers the software bill of materials with VEX, software-composition analysis and the CVEs it finds enriched with CISA KEV and EPSS exploitation signals, secret-scanning of the source and config, static application security testing (SAST), configuration posture graded against the CIS Benchmarks, CrowdSec runtime intrusion signal, backup-verify recovery assurance, identity and access posture (including the file-integrity source that baselines critical system files by hash and flags drift), a consolidated cryptographic inventory with its quantum exposure, OS package patch posture with end-of-life context, host malware defence, and the AI bill of materials. The central distinction is where the data comes from: the estate reads its own box directly, so every Layer 2 capability is live on the estate today. A client is host-gated: until a read-only Korrith agent is installed on the client host and is posting fresh, signed evidence, each of these capabilities reads the honest roadmap state, and the moment the agent connects each capability it is authorized for flips live on real signed evidence (the honest-states flip), unavailable if the agent later goes silent, never a fabricated clean.
        </ArchBlock>
        <ArchBlock head="Layer 3 · active validation">
          Layer 3 is the active validation tier, and it is built and LIVE today, not roadmap. Where Layers 1 and 2 observe and assess, Layer 3 validates whether an exposure is genuinely exploitable rather than merely present. It is a cage, not the animal: the gated validation engine (the credential validator and the attack-path validator), identity-first attack validation, the safe ransomware-scenario simulation (benign-proof-only: it emulates the kill chain up to but never including any destructive, encryption or exfiltration action), AI-augmented adversary emulation, breach-data validation, and exploit-validation of outdated or known-vulnerable components. Every one is PROPOSE-only: Argus proposes a plan and a human authorizes it through the active-testing Rules-of-Engagement surface; nothing runs as part of a normal sweep. It is authorization-gated and fails closed (denied without an active, armed authorization), staging-first (the emulation tier is refused on production even with a production authorization), lockout-aware, fingerprint-only (a secret is never stored), kill-switch-armed, and benign-proof-only (no destructive, persistent, exfiltrating or lateral action). No offensive primitive lives in the product: the execution primitive is an injected provider with a benign no-op default, and there is no real mode in the repo. The discipline is plain: counsel sign-off and owned-staging-first before any client, validated on the operator&apos;s own assets before any client engagement. Until a finding is Layer-3-validated it is reported as present and prioritized, never as confirmed-exploitable; proven exploitable is a label Layer 3 earns, and everything else reads detected, not validated.
        </ArchBlock>
        <ArchBlock head="Argus · reasoning grid and proven-exploitability triage">
          The reasoning grid correlates the real signals into ranked insights and the exposure-graph attack paths. Code-security findings (SAST and SCA) are correlated into the same exposure graph wherever a real reachability link exists, and the whole estate is triaged by proven exploitability across the code, runtime and external silos: only a Layer-3-validated finding reads proven exploitable, and every other tier reads detected, not validated with its reachability basis (internet-reachable, actively-exploited, reachable-in-code, or present-but-unreachable). The exploited-now overlay floats findings being actively exploited right now (composed from CISA KEV, EPSS, active-exploitation security news and live-exploitation telemetry); it is reprioritization only and moves no posture score and no severity.
        </ArchBlock>
        <ArchBlock head="Host agent">
          The server agent ships today: a small read-only, outbound-only binary. No client host enrolls without a current, two-party-signed scope authorization: a per-client, per-host authorization (the SOW reference, the authorized hosts, the authorized capability scope, and a validity window) is the enforced gate, not policy, and it becomes binding only when both parties have signed. All authorization is done online through Korrith; there is no paper path, and the app's authorization record is the single source of truth. The operator drafts it on the Host Agents page and issues a secure, single-use, expiring client signing link (no client login, so Korrith stays operator-facing with no client-account surface); the client opens the link, sees a read-only summary of exactly what they are authorizing (their hosts, the scope in plain language, the validity window, the read-only, outbound-only, PII-safe nature of the agent), acknowledges a versioned authorization-and-protection consent in a modal (the sign action stays disabled until it is acknowledged), and e-signs by name and title; the consent acknowledgment, its version and content hash, the signature and request metadata are recorded. The estate then reviews and countersigns, or rejects with a reason. On countersign the platform generates the executed agreement as a stored, downloadable PDF, with Schedule A populated from the authorization record (never hand-entered), both signatures with names, titles and timestamps, and the consent version and hash. Only an active authorization (client-signed AND estate-countersigned, currently valid) opens enrollment: a client-host enrollment token is refused while the authorization is awaiting the client's signature, awaiting the estate's countersignature, rejected, expired or revoked, the token issue states which, and a token can never request a capability beyond the authorized scope. Every transition (drafted, link issued, consent acknowledged, client-signed, countersigned, executed-agreement generated, rejected, expired, revoked) is audited with the signatory, the consent version and hash, and a timestamp. The legal consent text and the executed-agreement body are single versioned templates for counsel to finalize, marked placeholder pending legal review. A client only ever sees their own authorization via their link, never the estate or another client, and no PII beyond the signatory name and title is held. Revoking an authorization revokes any agent under it (its capabilities flip back to roadmap), and an agent whose authorization has lapsed reads unavailable, never clean. The estate (the operator's own infrastructure) is the owned-asset path, explicitly auto-authorized, never an implicit bypass. The operator then issues a one-time enrollment token (bound to a host, a client, and the capabilities it may report, within the authorized scope); the agent generates its own Ed25519 keypair, registers its public key with the control plane, and receives a per-agent scoped credential, stored 0600. On a schedule it reads, signs each evidence payload with its key, and ships it; the control plane verifies the signature and ingests it. It is scope-bound (it only reads and ships the capabilities the token authorized) and enforces strict PII discipline (privileged accounts at role and count level, end-users in aggregate only, never a name, email, or file content). The signed evidence is first-class: each capability's evidence becomes scored findings in the client's unified set using the same finding model, severity and control mapping the estate's own Layer 2 readers use, so an agent's reports move the security finding tallies, hit compliance, populate the exposure graph, ground Argus reasoning (every derived insight traces to a real agent finding), and land in the reports. The honest-states flip follows: a host-internal capability reads live only on fresh signed evidence inside the freshness window, unavailable (never clean) if the agent goes silent past it, and roadmap if no agent is enrolled; a silent agent's findings stay open as the last signed truth and are never marked clean. A capability is never double-counted: the host-internal readers are the sole source for a client, and the authoritative inside-WordPress cms-inventory supersedes the outside-in cms-scan for the same site (freshest signed evidence authoritative), while the estate keeps its own direct Layer 2 reads. It opens no inbound port and runs least-privilege. The reader slice the agent ships now: the universal readers os-patch, config-posture and identity-access (including the file-integrity source, which replaces the old "FIM source not wired" with a real baseline-and-drift reading) run on any host; the present-only readers host-malware (ClamAV) and crowdsec ship their signal where the tool is installed and read honest-unavailable otherwise. CrowdSec community and CAPI blocklist counts are operational signal only and never raise a risk. Two form factors share this one protocol: the server agent (the host-shell binary, installed with a dedicated unprivileged user and a systemd timer) and the WordPress plugin (app-level, for clients with no shell access, installed from the WP admin with no terminal). The plugin enrols on the same gated protocol, generates its own Ed25519 keypair via libsodium, and ships its app-level readers from inside WordPress: the authoritative component inventory (cms-inventory, distinct from the outside-in cms-scan fingerprint), user posture at role and count level (identity-access), file-integrity of core and plugin files against the WordPress.org published baselines (file-integrity, a tamper or injection indicator), and security configuration posture (config-posture: file editing disabled, debug off, keys and salts set, admin over SSL, mapped to controls). Each reader is scope-bound, honest-unavailable when it cannot read, and PII-safe (role names, counts, paths, slugs and versions only, never a username, email, file content or salt value), and each becomes scored findings in the client's unified set on the same signed-evidence path. The load-bearing guarantee is that the plugin's PHP canonicalizer is byte-identical to the server's stableStringify and the Go agent's canonicalizer, pinned by the same golden vectors, so the signing contract holds across Node, Go and PHP and cannot drift.
        </ArchBlock>
      </Panel>
      <Panel icon={ShieldCheck} title="Every capability, its source and honest state">
        <div className="px-5 py-2 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)" }}>read live from the capability catalog (the same source the coverage panel uses)</div>
        <CapabilityList caps={caps} plain={false} />
      </Panel>
      <Panel icon={Workflow} title="How a sweep runs, score and compliance">
        <P>
          A sweep reconciles prior findings, scans each verified domain (Layer 1), runs the estate Layer 2 agents, runs Argus reasoning, then records the posture and Layer 2 snapshots. The security posture score is a deterministic 0-100 (higher is better) weighted average of the graded Layer 1 checks per unique domain; it is never moved by hygiene dimensions (patch posture, platform health) or by capability coverage. The compliance alignment (SOC 2, ISO 27001, NIST CSF, CIS, OWASP, and the readiness lenses PCI DSS and CRA) is computed from the real findings, never a certification or conformity declaration.
        </P>
      </Panel>
      <Panel icon={Scale} title="CIRCIA and EO reporting readiness">
        <P>A readiness lens computed from the real Layer-3-validated findings: which would implicate a CIRCIA covered-entity report (the 72-hour clock) or a ransom-payment report (the 24-hour clock, which fires on the CISA KEV or the broader VulnCheck ransomware attribution), or a federal Executive-Order obligation, and the clock on each. It is a readiness lens ONLY, NOT a legal determination, NOT legal advice, and never an assertion that a reportable incident occurred. It is honest-unknown until the per-client covered-entity flag is set, not-applicable where no obligation is implicated, and it moves no posture score. Route reporting decisions to counsel.</P>
      </Panel>
      <Panel icon={Rss} title="Data feeds and how to enable them">
        <div className="px-5 py-2 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)" }}>each feed is config-gated and honest-unavailable by default; never shown as live until it is actually wired</div>
        <P>
          Optional intelligence feeds sit behind injectable interfaces and default to honest-unavailable, so the capability reads outdated-only or honest-unavailable rather than a fabricated result until the feed is wired at the deploy boundary. EPSS (free, no key): the FIRST.org imminent-exploitation probability that floats findings via exploited-now; enable with EPSS_ENDPOINT. VulnCheck Community KEV (free token): a broader exploited-in-the-wild signal than CISA KEV that also strengthens the ransomware-readiness anchoring and the CIRCIA 24-hour ransom clock; enable with VULNCHECK_API_TOKEN. RDAP (free, no key): registry registration-date and registrar enrichment for brand-impersonation; enable with RDAP_ENABLED=1. WPScan (free token): attaches real CVEs to the outdated CMS components cms-scan already detects; enable with WPSCAN_API_TOKEN, and without it cms-scan stays outdated-only.
        </P>
        <P>
          Breach-intel stays DISABLED by default and going live is a deliberate operator-and-counsel decision, not a code change: it reads honest-unavailable (never a fabricated no-exposure clean) until, after counsel review, the operator signs the vendor terms, adds the vendor to the subprocessor list, discloses it in the client DPA, and only then wires BREACH_INTEL_API_KEY. The correct disabled state is an ABSENT variable, never a placeholder value. The exact variables and the one-line live-check for each feed are in DEPLOY-FEEDS.md.
        </P>
      </Panel>
      <Panel icon={Cpu} title="Honest states philosophy">
        <P>Nothing is ever a fabricated clean. Honest-unavailable (a scan that could not run) and honest-empty (a scan that ran and genuinely found nothing) are both PASSES, never a fabricated clean bill; covered means a scan actually ran (found or clean). A capability reads found, clean, unavailable, not-applicable, live or roadmap from a real read; an unreadable layer reads unavailable (never a clean bill), an unenrolled host reads roadmap, a feed outage reads unavailable with the real reason. Live means a real read happened; roadmap means not yet, clearly labelled.</P>
      </Panel>
      <Panel icon={Terminal} title="Team setup">
        <P>From a fresh checkout, the local environment and the full assurance gate come up in two commands with no manual steps: run <span className="font-mono" style={{ color: "var(--k-text)" }}>npm run dev:setup</span> then <span className="font-mono" style={{ color: "var(--k-text)" }}>npm run gate</span>. dev:setup is local-sandbox only and fails closed against any non-local database; the gate runs the exact production build, the full test suite, and the smoke and report-parity checks.</P>
      </Panel>
      <Panel icon={Compass} title="On the roadmap" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{roadmap.length} not-yet</span>}>
        <div className="px-5 py-2 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)" }}>capabilities that need the installable client-host agent for this scope; not yet live here, never implied live</div>
        {roadmap.length === 0 ? (
          <P>Every catalog capability is live or assessable today.</P>
        ) : (
          roadmap.map((c, i) => (
            <div key={c.id} className="px-5 py-2 font-mono" style={{ fontSize: 11, color: "var(--k-sub)", borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>{c.name}: {c.watches}</div>
          ))
        )}
        <div className="px-5 py-3">
          <NavLink href="/version-log" className="font-mono" style={{ fontSize: 11, color: "var(--k-blue)" }}>see the version log for what has shipped</NavLink>
        </div>
      </Panel>
    </div>
  );
}
