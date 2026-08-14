import { notFound } from "next/navigation";
import Link from "next/link";
import { ArrowLeft, ShieldAlert, ShieldOff, Cpu, FileSearch, AlertTriangle, Wrench, BadgeCheck, Gauge, Server as ServerIcon, ClipboardList, History as HistoryIcon, Microscope } from "lucide-react";

import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import { insightsForClient } from "@/lib/insights";
import { remediationVerificationForScope } from "@/lib/agents/remediation-verification";
import { RemediationStateChip } from "@/components/cyber/remediation-verification-panel";
import { corroborationForScope, assessmentFor } from "@/lib/argus/corroboration";
import { effectiveSeverityRead } from "@/lib/argus/evidence-invariant";
import { SeverityProvenanceLine } from "@/components/cyber/severity-provenance";
import { agentLabel, severityColor, severityKind, RISK_ACCEPTANCE_MAPPING } from "@/lib/insights";
import { AcceptRiskButton } from "@/components/cyber/accept-risk-button";
import { REMEDIATION } from "@/lib/cyber";
import { relativeTime } from "@/lib/utils";
import { loadFindingDetail, findingWhy, CONTROL_MAP, CVSS, findingMethodology, severityReason, verificationState, cvssSeverityMismatch } from "@/lib/cyber-detail";
import { findingRemediationSteps, pathCitationsForFinding, structuredEvidenceRows, EPISTEMIC_LABEL, SECTION_EPISTEMIC, type Epistemic } from "@/lib/finding-evidence";
import { attributionFor } from "@/lib/attribution";
import type { ExposedServiceAssessment } from "@/lib/agents/exposed-service";
import { computePostureScore, gradedChecksFromPayload, scoreBand, POSTURE_SCORE_LABEL } from "@/lib/posture-score";
import { Panel, toneColor } from "@/components/instrument/instrument";
import { ApproveFixButton } from "@/components/cyber/approve-fix-button";
import { AssignHostButton } from "@/components/cyber/assign-host-button";
import { ValidateFindingButton } from "@/components/cyber/validate-finding-button";
import { NavLink } from "@/components/loader/nav-link";
import { Crosshair } from "lucide-react";

/*
 * Deep finding detail: the audit skeleton for one finding, from real scan data
 * only. It leads with THIS finding's own deep evidence, then broader scan context,
 * with a clear severity (and CVSS-style vector where it applies), the affected
 * asset, how the check was performed, the control mapping, the remediation and the
 * finding's history. Honest states where a field was not captured. Reached from
 * the client priority queue and the estate roll-up (same view, both profiles).
 */
function obj(v: unknown): Record<string, unknown> | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}
function str(v: unknown, d = "n/a"): string {
  return v == null || v === "" ? d : String(v);
}

const Section = ({ icon: Icon, title, children }: { icon: typeof Cpu; title: string; children: React.ReactNode }) => (
  <Panel icon={Icon} title={title}>
    <div className="px-5 py-4 font-mono" style={{ fontSize: 12, color: "var(--k-sub)", lineHeight: 1.7 }}>
      {children}
    </div>
  </Panel>
);

// A small epistemic tag so a reader can always tell a measured/advisory FACT from grounded
// but interpretive Argus REASONING. Fact reads cyan; reasoning reads amber.
const EpistemicNote = ({ kind }: { kind: Epistemic }) => {
  const c = kind === "fact" ? "var(--k-cyan)" : "var(--k-amber)";
  return (
    <div style={{ marginBottom: 6 }}>
      <span style={{ fontSize: 9.5, textTransform: "uppercase", letterSpacing: 0.5, padding: "1px 6px", borderRadius: 4, color: c, border: `1px solid ${c}`, opacity: 0.85 }}>{EPISTEMIC_LABEL[kind]}</span>
    </div>
  );
};

const Row = ({ k, v }: { k: string; v: React.ReactNode }) => (
  <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
    <span style={{ color: "var(--k-faint)", minWidth: 96 }}>{k}</span>
    <span style={{ color: "var(--k-text)", wordBreak: "break-word", flex: 1 }}>{v}</span>
  </div>
);

export default async function FindingDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const tenant = await requireTenant();
  const detail = await loadFindingDetail(tenant.orgId, id);
  if (!detail) notFound();

  // Client-login S2 -- SCOPE-BIND THE [id]. loadFindingDetail reads by (orgId, id), so this scope-pinned
  // page has an UNSCOPED param: a CLIENT principal could otherwise open a SIBLING or estate finding by URL
  // (a cross-client leak S1's getActiveScope pinning did not cover). Keyed on the PRINCIPAL (tenant.clientId),
  // NOT the cookie scope: a client may only open a finding in its OWN scope (the canonical insightsForClient
  // boundary that client-isolation.test.mts locks), else notFound. An OPERATOR (clientId null) is unaffected
  // and may open any finding, exactly as before.
  if (tenant.clientId) {
    const siteIds = (await prisma.site.findMany({ where: { orgId: tenant.orgId, clientId: tenant.clientId }, select: { id: true } })).map((s) => s.id);
    const owned = await insightsForClient(tenant.orgId, tenant.clientId, siteIds);
    if (!owned.some((f) => f.id === id)) notFound();
  }

  const { insight, initiative, site, evidence, assetIp, history, crowdsec, type } = detail;
  // A finding with no external asset (an estate/platform finding such as crowdsec, SAST
  // or SCA) is host-internal: it reads one honest line, never three bare n/a fields.
  const hostInternal = insight.entityType !== "site";
  // The one shared resolver: the owning client/brand (resolved from the domain) or
  // the explicit "Estate (your own infrastructure)" label for an estate/platform finding.
  const attr = attributionFor(insight.entityType, site?.clientName);
  const sev = toneColor(severityColor(insight.severity));
  const vs = verificationState(insight, initiative);

  // Remediation verification (Stage 2 surface): this finding's honest four-state verdict, read-only over the
  // Stage-1 reader for the active scope. Present only when the finding is remediation-relevant (closed or
  // retested). Read-only; moves no score.
  const rvScope = await getActiveScope(tenant);
  const rvEntry = (await remediationVerificationForScope(tenant.orgId, rvScope)).entries.find((e) => e.findingId === id) ?? null;

  // Severity provenance (Stage 2 surface): the effective severity + WHY, read-only over the Stage-1
  // corroboration loader. The raw stored severity stays shown; this line explains a cap, an unknown-preserve,
  // or the earning of a validated/corroborated critical.
  const corr = await corroborationForScope(tenant.orgId, rvScope);
  const effSev = effectiveSeverityRead(insight, assessmentFor(corr, insight.id));
  // S3: the exposure-graph attack paths THIS finding is a link in (matched by real member id).
  // Empty when the finding is on no path (no citation shown, honestly).
  const pathCitations = pathCitationsForFinding(corr.graph, insight.id);
  const isHost = type === "host" && insight.entityType === "site";
  const host = site?.host ?? null;
  const cvss = CVSS[type];

  const email = evidence?.email ? obj(evidence.email) : null;
  const emailEv = email ? obj(email.evidence) : null;
  const dns = evidence?.dns ? obj(evidence.dns) : null;
  const dnsEv = dns ? obj(dns.evidence) : null;
  const attack = evidence?.attack ? obj(evidence.attack) : null;
  const attackEv = attack ? obj(attack.evidence) : null;
  const headers = evidence?.headers ?? null;
  const tls = evidence?.tls ?? null;

  // The deep evidence block for this finding's own type.
  const own = (() => {
    if (type === "headers") {
      if (!headers) return <span style={{ color: "var(--k-faint)" }}>headers not captured</span>;
      const observed = obj(headers.observed) ?? {};
      const keys = Object.keys(observed);
      return (
        <>
          <Row k="grade" v={`${str(headers.grade)} (${str(headers.score)}/${str(headers.total)})`} />
          <Row k="present" v={(headers.present as string[] | undefined)?.join(", ") || "none"} />
          <Row k="missing" v={(headers.missing as string[] | undefined)?.join(", ") || "none"} />
          <div style={{ marginTop: 6, color: "var(--k-faint)" }}>observed response headers</div>
          {keys.length ? keys.map((k) => <Row key={k} k={k} v={str(observed[k])} />) : <span style={{ color: "var(--k-faint)" }}>none recorded</span>}
        </>
      );
    }
    if (type === "tls" || type === "cert") {
      if (!tls) return <span style={{ color: "var(--k-faint)" }}>tls not captured</span>;
      return (
        <>
          <Row k="grade" v={str(tls.grade)} />
          <Row k="protocol" v={str(tls.protocol)} />
          <Row k="chain" v={tls.authorized ? "trusted" : "not trusted"} />
        </>
      );
    }
    if (type === "dmarc") {
      if (!emailEv) return <span style={{ color: "var(--k-faint)" }}>email records not captured</span>;
      if (!emailEv.resolved) return <span style={{ color: "var(--k-faint)" }}>domain did not resolve for email checks</span>;
      const spf = obj(emailEv.spf);
      const dmarc = obj(emailEv.dmarc);
      const dkim = obj(emailEv.dkim);
      const found = (dkim?.found as { selector: string }[] | undefined) ?? [];
      return (
        <>
          <Row k="SPF" v={spf?.present ? str(spf.record) : "none"} />
          <Row k="DMARC" v={dmarc?.present ? str(dmarc.record) : "none"} />
          <Row k="DKIM" v={found.length ? found.map((d) => `${d.selector} found`).join(", ") : `selector unknown (tried ${(dkim?.selectorsTried as string[] | undefined)?.join(", ") || "common"})`} />
        </>
      );
    }
    if (type === "dnssec") {
      if (!dnsEv) return <span style={{ color: "var(--k-faint)" }}>DNS records not captured</span>;
      if (!dnsEv.resolved) return <span style={{ color: "var(--k-faint)" }}>domain did not resolve for DNS checks</span>;
      const ds = obj(dnsEv.dnssec);
      const caa = obj(dnsEv.caa);
      const cn = obj(dnsEv.cname);
      return (
        <>
          <Row k="DNSSEC" v={ds?.signed ? `signed${ds.ds ? " (DS present)" : ""}` : "not signed"} />
          <Row k="CAA" v={caa?.present ? (caa.records as string[]).join(" | ") : "none"} />
          <Row k="CNAME" v={cn?.target ? `${str(cn.target)}${cn.service ? ` (${cn.service})` : ""}${cn.dangling ? " · DANGLING" : ""}` : "none"} />
        </>
      );
    }
    if (type === "host") {
      return (
        <>
          <Row k="assigned host" v={isHost ? "none (assign to estate host or install the host agent)" : "linked"} />
          <Row k="resolved ip" v={str(assetIp)} />
        </>
      );
    }
    // crowdsec (intrusion): the observed origin split and scenario counts (community
    // intel versus on-host detections), distinct from the remediation below.
    if (type === "intrusion" && crowdsec) {
      return (
        <>
          <Row k="active decisions" v={`${crowdsec.total} total`} />
          <Row k="origin" v={`${crowdsec.community} community blocklist pre-block${crowdsec.community === 1 ? "" : "s"} (intel), ${crowdsec.localDetections} local detection${crowdsec.localDetections === 1 ? "" : "s"}`} />
          {crowdsec.topScenarios.length ? <Row k="top scenarios" v={crowdsec.topScenarios.map((s) => `${s.scenario} (${s.count})`).join(", ")} /> : null}
          <div style={{ marginTop: 4, color: "var(--k-faint)", fontSize: 10.5 }}>Community blocklist pre-blocks are operational intel and carry no severity; only on-host (local) detections carry real severity.</div>
        </>
      );
    }
    // attack-surface / other
    if (attackEv) {
      const r = (obj(attackEv.ports)?.results as { service: string; port: number; status: string }[] | undefined) ?? [];
      const open = r.filter((x) => x.status === "open");
      const sub = obj(attackEv.subdomains);
      // The deepened exposed-service assessment: service, version, EOL, CVEs (with their
      // KEV/EPSS priority) and the authorization-gated credential posture, not just the port.
      const assessed = (attackEv.assessed as ExposedServiceAssessment[] | undefined) ?? [];
      return (
        <>
          <Row k="open ports" v={open.length ? open.map((x) => `${x.service}:${x.port}`).join(", ") : "none open"} />
          <Row k="subdomains" v={sub?.checked ? `${(sub.names as string[]).length} via ${str(sub.source)}` : str(sub?.reason, "not checked")} />
          {assessed.map((a) => (
            <div key={a.port} style={{ marginTop: 4 }}>
              <Row k={`service :${a.port}`} v={`${a.versionDisclosed ? `${a.product ?? a.service} ${a.version}` : `${a.product ?? a.service} (version not disclosed)`}${a.eol.kind === "eol" ? ` · END OF LIFE${a.eol.eolDate ? ` ${a.eol.eolDate}` : ""}` : a.eol.kind === "outdated" ? ` · outdated (latest ${a.eol.latestCycle ?? "?"})` : ""}`} />
              {a.cveState === "found" ? <Row k="cves" v={a.cves.map((c) => `${c.id} [${c.badge}]`).join(", ")} /> : a.cveState === "unavailable" ? <Row k="cves" v={`match unavailable (${a.cveReason ?? "no CVE database"})`} /> : a.cveState === "clean" ? <Row k="cves" v="no known CVE matched the version" /> : null}
              <Row k="credentials" v={a.credentialPosture === "not-assessed-authorization-required" ? "not assessed (authorization required)" : "authorized for testing (Layer 3, not run this phase)"} />
            </div>
          ))}
        </>
      );
    }
    // Finding-detail polish (#1): a structured-evidence finding (the S4 typed payload: vuln, patch,
    // cms, nuclei, supplychain, exposed) renders a compact readable view of its real facts, instead
    // of wrongly claiming "no structured evidence block". A text-path / null-evidence finding
    // (ransomware, crowdsec) yields null here and STILL shows the unchanged line below.
    const structuredRows = structuredEvidenceRows(insight.evidence);
    if (structuredRows) return <>{structuredRows.map((r) => <Row key={r.k} k={r.k} v={r.v} />)}</>;
    // No structured evidence block applies to this finding type; the observed detail
    // lives in the source scan. The remediation (the action) is shown in its own
    // section below, so this never echoes the remediation paragraph.
    return <span style={{ color: "var(--k-faint)" }}>No structured evidence block for this finding type; see the source scan ({insight.sourceAgent}) and the remediation below.</span>;
  })();

  // Broader scan context: the other measured blocks, compactly.
  const context: React.ReactNode[] = [];
  if (type !== "headers" && headers) context.push(<Row key="h" k="headers" v={`grade ${str(headers.grade)} (${str(headers.score)}/${str(headers.total)})`} />);
  if (type !== "tls" && type !== "cert" && tls) context.push(<Row key="t" k="tls" v={`grade ${str(tls.grade)} · ${str(tls.protocol)}`} />);
  if (type !== "dmarc" && email && email.grade && email.grade !== "?") context.push(<Row key="e" k="email" v={`grade ${str(email.grade)} · ${str(email.summary)}`} />);
  if (type !== "dnssec" && dns && dns.grade && dns.grade !== "?") context.push(<Row key="d" k="dns" v={`grade ${str(dns.grade)} · ${str(dns.summary)}`} />);
  if (type !== "other" && attack && attack.grade) context.push(<Row key="a" k="attack" v={`${str(attack.grade)} · ${str(attack.summary)}`} />);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <NavLink href="/cybersecurity" className="font-mono" style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11, color: "var(--k-blue)" }}>
        <ArrowLeft size={13} /> back to cybersecurity
      </NavLink>

      <Panel icon={ShieldAlert} title="Finding">
        <div className="px-5 py-4" style={{ display: "flex", flexWrap: "wrap", alignItems: "flex-start", gap: 14 }}>
          <span style={{ width: 3, alignSelf: "stretch", background: sev }} />
          <div style={{ flex: "2 1 320px", minWidth: 0 }}>
            {/* The prominent owning client/brand (or the explicit estate label), so
                the reader always knows whose asset this finding belongs to. */}
            <div
              className="font-mono"
              style={{
                display: "inline-block",
                fontSize: 10,
                padding: "2px 8px",
                borderRadius: 3,
                marginBottom: 7,
                border: "1px solid var(--k-line)",
                color: attr.kind === "estate" ? "var(--k-faint)" : "var(--k-blue)",
                background: attr.kind === "estate" ? "transparent" : "color-mix(in srgb, var(--k-blue) 9%, transparent)",
              }}
            >
              {attr.label}
            </div>
            <div style={{ fontSize: 17, color: "var(--k-text)", lineHeight: 1.35 }}>{insight.title}</div>
            <div className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)", marginTop: 5 }}>
              {agentLabel(insight.sourceAgent)} · {severityKind(insight.severity)} · {type}
              {host ? <> · {host}</> : null}
            </div>
            <div className="font-mono" style={{ marginTop: 8, fontSize: 11, display: "inline-flex", alignItems: "center", gap: 6, color: toneColor(vs.tone) }}>
              <BadgeCheck size={13} /> {vs.label}
            </div>
            {insight.validationStatus === "confirmed_live" ? (
              <div data-validation-marker className="font-mono" style={{ marginTop: 4, fontSize: 11, display: "inline-flex", alignItems: "center", gap: 6, color: "var(--k-amber)" }}>
                <Crosshair size={13} /> confirmed live (actively validated)
              </div>
            ) : null}
            <div className="font-mono" style={{ marginTop: 4, fontSize: 10, color: "var(--k-faint)" }}>
              {type === "host"
                ? "exploitation and attack-path validation arrive with Layer 3"
                : "re-validated on the next sweep: resolves automatically when a re-scan shows the check passing"}
            </div>
          </div>
          <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-end", gap: 8 }}>
            {insight.status === "accepted" ? (
              <div className="font-mono" style={{ fontSize: 11, textAlign: "right", maxWidth: 340 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 5, justifyContent: "flex-end", color: "var(--k-amber)" }}><ShieldOff size={13} /> accepted risk</div>
                <div style={{ fontSize: 10.5, color: "var(--k-sub)", marginTop: 4, lineHeight: 1.5 }}>{insight.acceptanceRationale}</div>
                <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3 }}>
                  accepted{insight.acceptedAt ? ` ${relativeTime(insight.acceptedAt)}` : ""}{insight.acceptedBy ? ` by ${insight.acceptedBy}` : ""}. documented risk acceptance, not remediation.
                </div>
              </div>
            ) : (
              <>
                {isHost && site ? <AssignHostButton siteId={site.id} /> : <ApproveFixButton insightId={insight.id} />}
                {/* The Accept-risk control (rationale required) is offered for EVERY open
                    or acknowledged finding, on both profiles and including host findings,
                    so the operator can always document a risk acceptance instead of
                    remediating. It is hidden only once the finding is already accepted. */}
                {insight.status === "open" || insight.status === "acknowledged" ? <AcceptRiskButton insightId={insight.id} /> : null}
              </>
            )}
          </div>
        </div>
      </Panel>

      {insight.status === "accepted" ? (
        <Section icon={ShieldOff} title="Risk acceptance">
          <div style={{ color: "var(--k-text)" }}>{insight.acceptanceRationale}</div>
          <div style={{ marginTop: 8, color: "var(--k-faint)", fontSize: 10.5, lineHeight: 1.6 }}>{RISK_ACCEPTANCE_MAPPING}</div>
        </Section>
      ) : null}

      <Section icon={Gauge} title="Severity">
        <Row k="severity" v={<span style={{ color: sev, textTransform: "uppercase" }}>{insight.severity}</span>} />
        <div style={{ marginTop: 4 }}>{severityReason(insight.severity)}</div>
        <div style={{ marginTop: 8 }}>
          <EpistemicNote kind={SECTION_EPISTEMIC.severityProvenance} />
          <SeverityProvenanceLine raw={insight.severity} eff={effSev} full hasAdvisory={type === "vuln"} />
        </div>

        {cvss ? (
          <div style={{ marginTop: 8 }}>
            <Row k="cvss-style" v={<span style={{ color: "var(--k-text)" }}>{cvss.vector}</span>} />
            <Row k="band" v={cvss.band} />
            <div style={{ marginTop: 2, color: "var(--k-faint)", fontSize: 10.5 }}>vector is a curated assessment for this class of finding, not a scanned CVE score.</div>
            {cvssSeverityMismatch(cvss.band, insight.severity) ? (
              <div style={{ marginTop: 2, color: "var(--k-faint)", fontSize: 10.5 }}>
                severity is the business priority for this finding; the CVSS-style line is the technical impact class for this finding type, and they can differ.
              </div>
            ) : null}
          </div>
        ) : (
          <div style={{ marginTop: 6, color: "var(--k-faint)", fontSize: 10.5 }}>no CVSS framing applies to this finding type.</div>
        )}
      </Section>

      <Section icon={ServerIcon} title="Affected asset">
        <Row k="client" v={<span style={{ color: attr.kind === "estate" ? "var(--k-faint)" : "var(--k-blue)" }}>{attr.label}</span>} />
        {hostInternal ? (
          // A host-internal (estate/platform) finding has no external domain, endpoint or
          // IP: one honest line, never three bare n/a fields and no dangling posture row.
          <div style={{ marginTop: 4, color: "var(--k-sub)" }}>
            Host-internal finding on the estate&apos;s own infrastructure ({insight.entityType}); no external domain, endpoint or IP applies.
          </div>
        ) : (
          <>
            <Row k="domain / host" v={str(host)} />
            <Row k="endpoint" v={host ? `https://${host}/` : "n/a"} />
            <Row k="ip (observed)" v={str(assetIp)} />
            <Row k="scope" v={site ? `site ${site.name}${site.clientName ? ` · client ${site.clientName}` : ""}` : insight.entityType} />
            {(() => {
              // The site's deterministic Security posture score, for context (higher is
              // better). Computed from the same graded Layer 1 checks shown above.
              const sp = computePostureScore(
                gradedChecksFromPayload(evidence ? { headers: evidence.headers, tls: evidence.tls, email: evidence.email, dns: evidence.dns, attack: evidence.attack } : null, host ?? undefined)
              );
              return (
                <Row
                  k={POSTURE_SCORE_LABEL.toLowerCase()}
                  v={sp.score == null ? "not scored yet" : <span style={{ color: toneColor(scoreBand(sp.score)) }}>{sp.score} / 100 · higher is better</span>}
                />
              );
            })()}
          </>
        )}
      </Section>

      <Section icon={FileSearch} title="Evidence (raw, from the real scan)">
        <div className="font-mono" style={{ color: "var(--k-cyan)", fontSize: 10, marginBottom: 4, letterSpacing: "0.08em" }}>this finding</div>
        <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>{own}</div>
        {context.length ? (
          <>
            <div className="font-mono" style={{ color: "var(--k-faint)", fontSize: 10, marginTop: 12, marginBottom: 4, letterSpacing: "0.08em" }}>broader scan context</div>
            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>{context}</div>
          </>
        ) : null}
        {evidence?.scannedAt ? <div style={{ marginTop: 8, color: "var(--k-faint)", fontSize: 10.5 }}>scanned {relativeTime(evidence.scannedAt)}</div> : null}
      </Section>

      <Section icon={Microscope} title="Methodology">
        <EpistemicNote kind={SECTION_EPISTEMIC.methodology} />
        <div style={{ color: "var(--k-text)" }}>{findingMethodology(insight, host)}</div>
      </Section>

      <Section icon={AlertTriangle} title="Why it matters">
        <div style={{ color: "var(--k-text)" }}>{findingWhy(insight)}</div>
      </Section>

      <Section icon={Wrench} title="Remediation">
        <EpistemicNote kind={SECTION_EPISTEMIC.remediationSteps} />
        {(() => {
          const steps = findingRemediationSteps(insight);
          return (
            <>
              {steps ? (
                <ol style={{ margin: 0, paddingLeft: 18, display: "flex", flexDirection: "column", gap: 4, color: "var(--k-text)" }}>
                  {steps.map((s, i) => (
                    <li key={i}>{s}</li>
                  ))}
                </ol>
              ) : null}
              <div style={{ color: "var(--k-sub)", marginTop: steps ? 8 : 0 }}>{insight.recommendation ?? REMEDIATION[type]}</div>
            </>
          );
        })()}
      </Section>

      <Section icon={ClipboardList} title="Control mapping">
        <EpistemicNote kind={SECTION_EPISTEMIC.controlMapping} />
        <ul style={{ listStyle: "none", padding: 0, display: "flex", flexDirection: "column", gap: 3 }}>
          {CONTROL_MAP[type].map((c) => (
            <li key={c.fw + c.ctrl}>
              <span style={{ color: "var(--k-cyan)", minWidth: 90, display: "inline-block" }}>{c.fw}</span> <span style={{ color: "var(--k-sub)" }}>{c.ctrl}</span>
            </li>
          ))}
        </ul>
      </Section>

      {pathCitations.length > 0 ? (
        <Section icon={ShieldAlert} title="Part of a larger attack path">
          <EpistemicNote kind={SECTION_EPISTEMIC.attackPath} />
          <div style={{ color: "var(--k-faint)", fontSize: 10.5, marginBottom: 8 }}>
            This finding is a link in {pathCitations.length === 1 ? "an" : `${pathCitations.length}`} attack path{pathCitations.length === 1 ? "" : "s"}. Treat the chained findings as one coordinated fix; the remediation below is the exposure graph&apos;s own, cited verbatim.
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            {pathCitations.map((p) => (
              <div key={p.pathId} style={{ borderLeft: "2px solid var(--k-amber)", paddingLeft: 12 }}>
                <div style={{ color: "var(--k-text)" }}>{p.title}</div>
                <div style={{ marginTop: 4, color: "var(--k-faint)", fontSize: 10.5, textTransform: "uppercase", letterSpacing: 0.4 }}>path severity {p.severity}</div>
                {p.otherMembers.length > 0 ? (
                  <div style={{ marginTop: 6 }}>
                    <div style={{ color: "var(--k-faint)", fontSize: 10.5 }}>other findings on this path:</div>
                    <ul style={{ margin: "3px 0 0", paddingLeft: 16, color: "var(--k-sub)" }}>
                      {p.otherMembers.map((m) => (
                        <li key={m.findingId}>
                          <Link href={`/cybersecurity/finding/${m.findingId}`} style={{ color: "var(--k-text)", textDecoration: "none" }}>{m.label}</Link>
                          {m.severity ? <span style={{ color: "var(--k-faint)" }}> ({m.severity})</span> : null}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                <div style={{ marginTop: 8, color: "var(--k-text)" }}>{p.remediation}</div>
              </div>
            ))}
          </div>
        </Section>
      ) : null}

      <Section icon={HistoryIcon} title="Finding history">
        <Row k="first seen" v={`${relativeTime(history.firstSeen)} (${history.firstSeen.toISOString().slice(0, 10)})`} />
        <Row k="asset scans" v={history.scans > 0 ? `${history.scans} on record` : "first scan"} />
        <Row k="prior occurrences" v={history.priorResolved > 0 ? `${history.priorResolved} earlier instance(s), now resolved` : "none, first occurrence"} />
      </Section>

      {rvEntry ? (
        <Section icon={BadgeCheck} title="Remediation verification">
          <RemediationStateChip verification={rvEntry.verification} />
        </Section>
      ) : null}

      <Section icon={Crosshair} title="Active validation (Layer 3)">
        {(() => {
          const ev = obj(insight.validationEvidence);
          const isCredential = str(ev?.probeType, "") === "credential-validation";
          const isPath = str(ev?.probeType, "") === "attack-path-validation";
          if (insight.validationStatus === "confirmed_live") {
            if (isPath) {
              // A confirmed multi-step attack path: the ordered hops (each linking to its underlying
              // confirmed finding), the end target and how far it got. No secret appears here.
              const pathHops = Array.isArray(ev?.hops) ? (ev!.hops as Record<string, unknown>[]) : [];
              return (
                <div data-validation-status="confirmed_live" data-attack-path-confirmed style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  <div style={{ color: "var(--k-red)" }}>
                    Confirmed traversable: every hop of this attack path was individually gated and validated end to end. It reaches {str(ev?.endTarget)} via {str(ev?.reachedHops)} validated hops.
                  </div>
                  <div style={{ marginTop: 4, color: "var(--k-faint)" }}>ordered hops (each traces to its own confirmed finding)</div>
                  {pathHops.map((h, n) => (
                    <Row
                      key={n}
                      k={`hop ${Number(h.index ?? n) + 1}`}
                      v={
                        <>
                          <NavLink href={`/cybersecurity/finding/${str(h.findingId)}`} style={{ color: "var(--k-blue)" }}>{str(h.target)}</NavLink>
                          {` · ${str(h.hopType)} (${str(h.testType)}) · ${str(h.outcome)}`}
                        </>
                      }
                    />
                  ))}
                  {insight.validatedAt ? <Row k="confirmed" v={`${relativeTime(insight.validatedAt)} (${insight.validatedAt.toISOString().slice(0, 10)})`} /> : null}
                  <div style={{ marginTop: 4, color: "var(--k-faint)", fontSize: 10.5 }}>
                    This phase added no new offense: it composed the gated reachability and credential/access validators into a chain, each hop individually gated and never crossing the authorization boundary. Break any one hop to collapse the whole path. No secret is stored or shown here.
                  </div>
                </div>
              );
            }
            if (isCredential) {
              // A credential/access confirmation. SECRET DISCIPLINE: only the credential KIND, a
              // masked account hint and a fingerprint are ever shown here, never the secret.
              const accessKind = str(ev?.kind, "") === "broken-access-control";
              return (
                <div data-validation-status="confirmed_live" data-credential-confirmed style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  <div style={{ color: "var(--k-red)" }}>
                    {accessKind
                      ? "Confirmed: a documented access control was bypassed. A gated, non-destructive request reached a protected resource without authorization (no data was changed)."
                      : "Confirmed: a weak, default or reused credential is ACCEPTED on this target. This is a directly exploitable access path."}
                  </div>
                  {!accessKind ? <Row k="credential" v={`${str(ev?.kind)} · account ${str(ev?.account)} · ${str(ev?.credentialFingerprint)}`} /> : null}
                  {accessKind ? <Row k="resource" v={`${str(ev?.path)} reachable ${str(ev?.privilege)}`} /> : null}
                  <Row k="method" v={str(ev?.method)} />
                  <Row k="observation" v={str(ev?.observation)} />
                  {insight.validatedAt ? <Row k="confirmed" v={`${relativeTime(insight.validatedAt)} (${insight.validatedAt.toISOString().slice(0, 10)})`} /> : null}
                  <div style={{ marginTop: 4, color: "var(--k-faint)", fontSize: 10.5 }}>
                    The secret itself is NEVER stored or shown here; only its fingerprint is retained. Rotate this credential immediately. The attempt was gated, lockout-aware and non-destructive; no account was locked and no data was changed.
                  </div>
                </div>
              );
            }
            return (
              <div data-validation-status="confirmed_live" style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                <div style={{ color: "var(--k-amber)" }}>Confirmed live: a gated, non-destructive probe confirmed this exposure is genuinely live and reachable.</div>
                <Row k="method" v={str(ev?.method)} />
                <Row k="observation" v={str(ev?.observation)} />
                {insight.validatedAt ? <Row k="validated" v={`${relativeTime(insight.validatedAt)} (${insight.validatedAt.toISOString().slice(0, 10)})`} /> : null}
                <div style={{ marginTop: 4, color: "var(--k-faint)", fontSize: 10.5 }}>Confirming liveness raises confidence; it never invents severity. No exploitation, disruption, or credential attempts were made.</div>
              </div>
            );
          }
          return (
            <div data-validation-status="detected" style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              <div style={{ color: "var(--k-sub)" }}>Detected, not actively validated. {insight.validationAttemptedAt ? "A gated probe was attempted but could not confirm liveness; the finding stays detected (never falsely confirmed)." : "No validation probe has run."}</div>
              <div style={{ color: "var(--k-faint)", fontSize: 10.5 }}>Safe validation is gated and off by default: it runs only when an active-testing authorization covering this target is armed (owned and staging first). It is non-destructive (reachability only), never exploitation or credentials.</div>
              <div style={{ marginTop: 6 }}><ValidateFindingButton insightId={insight.id} /></div>
            </div>
          );
        })()}
      </Section>

      <Section icon={Cpu} title="Provenance">
        <EpistemicNote kind={SECTION_EPISTEMIC.provenance} />
        <Row k="source" v={`${agentLabel(insight.sourceAgent)} (engine: ${insight.sourceAgent})`} />
        <Row k="raised" v={`${relativeTime(insight.createdAt)} (${insight.createdAt.toISOString()})`} />
        <div style={{ marginTop: 6, color: "var(--k-faint)", fontSize: 10.5 }}>
          host-agent and pentest-engine sources will appear here as they are connected.
        </div>
      </Section>
    </div>
  );
}
