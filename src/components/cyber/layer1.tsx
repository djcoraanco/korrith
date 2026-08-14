"use client";

import * as React from "react";
import { Globe, Lock, Mail, Network, Radar, Atom, ChevronDown } from "lucide-react";

import { NavLink } from "@/components/loader/nav-link";

/*
 * Layer 1 external-surface cards with per-check drill-down. Each card shows a real
 * grade per site and expands to its raw evidence: the headers present/missing, the
 * TLS facts, the SPF/DMARC/DKIM records, and the DNS records. Every value is real
 * or an explicit honest state ("not checked yet", "not resolvable", "selector
 * unknown"); nothing is fabricated. Tokens only; both themes; sentence case.
 */

type SpfAll = "fail" | "softfail" | "neutral" | "pass" | null;
type DmarcPolicy = "none" | "quarantine" | "reject" | null;

export type EmailEvidence = {
  resolved: boolean;
  spf: { present: boolean; record: string | null; all: SpfAll };
  dmarc: { present: boolean; record: string | null; policy: DmarcPolicy };
  dkim: { found: { selector: string; record: string }[]; selectorsTried: string[] };
};
export type DnsEvidence = {
  resolved: boolean;
  dnssec: { signed: boolean; ds: boolean; ad: boolean };
  caa: { present: boolean; records: string[] };
  cname: { target: string | null; service: string | null; dangling: boolean };
};
export type AttackEvidence = {
  subdomains: { checked: boolean; source: string; names: string[]; reason: string | null };
  ports: { checked: boolean; results: { port: number; service: string; risk: "info" | "watch" | "high"; status: "open" | "closed" | "unreachable" }[] };
};

export type SiteLayer1 = {
  siteId: string;
  host: string;
  hasDomain: boolean;
  reachable: boolean | null; // null = not scanned yet
  web: { grade: string; present: string[]; missing: string[]; score: number; total: number } | null;
  transport: { grade: string; protocol: string | null; authorized: boolean; certDays: number | null; certExpiry: string | null; issuer: string | null } | null;
  email: { grade: string; state: string; summary: string; evidence: EmailEvidence | null } | null;
  dns: { grade: string; state: string; summary: string; evidence: DnsEvidence | null } | null;
  attack: { grade: string; state: string; summary: string; evidence: AttackEvidence | null } | null;
};

function gradeColor(g: string | null | undefined): string {
  if (g === "A" || g === "B") return "var(--k-green)";
  if (g === "C") return "var(--k-amber)";
  if (g === "D" || g === "F") return "var(--k-red)";
  return "var(--k-faint)";
}

const cardStyle: React.CSSProperties = {
  borderRight: "1px solid var(--k-line)",
  borderBottom: "1px solid var(--k-line)",
};
const mono = { fontSize: 11, color: "var(--k-sub)", marginTop: 3 } as React.CSSProperties;
const faint = { fontSize: 11, color: "var(--k-faint)" } as React.CSSProperties;

function GradePill({ g }: { g: string }) {
  return (
    <span className="font-mono" style={{ fontSize: 10, color: gradeColor(g), border: `1px solid var(--k-line)`, padding: "0 5px" }}>
      {g}
    </span>
  );
}

function Evidence({ children }: { children: React.ReactNode }) {
  return (
    <div className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", marginTop: 6, paddingTop: 6, borderTop: "1px dashed var(--k-line)", lineHeight: 1.7, wordBreak: "break-word" }}>
      {children}
    </div>
  );
}

// A card that lists sites and expands to per-site evidence. `hasData` controls
// whether the card is interactive; otherwise it shows an honest placeholder.
function Card({
  icon: Icon,
  label,
  kind,
  sites,
  row,
  evidence,
  active,
  findingMap,
}: {
  icon: typeof Globe;
  label: string;
  kind: string;
  sites: SiteLayer1[];
  row: (s: SiteLayer1) => React.ReactNode;
  evidence: (s: SiteLayer1) => React.ReactNode;
  active: boolean;
  findingMap: Record<string, string>;
}) {
  const [open, setOpen] = React.useState(false);
  const canExpand = active && sites.length > 0;
  return (
    <div className="px-4 py-4" style={cardStyle}>
      <button
        type="button"
        onClick={() => canExpand && setOpen((o) => !o)}
        className="flex items-center gap-2"
        style={{ marginBottom: 8, background: "transparent", border: "none", padding: 0, width: "100%", cursor: canExpand ? "pointer" : "default", color: "inherit" }}
      >
        <Icon size={14} color={active ? "var(--k-blue)" : "var(--k-faint)"} />
        <span style={{ fontSize: 13, color: "var(--k-text)", flex: 1, textAlign: "left" }}>{label}</span>
        {canExpand ? (
          <ChevronDown size={13} color="var(--k-faint)" style={{ transform: open ? "rotate(180deg)" : "none", transition: "transform 120ms" }} />
        ) : null}
      </button>
      {sites.length === 0 ? (
        <div className="font-mono" style={faint}>no sites added yet</div>
      ) : !active ? (
        <div className="font-mono" style={faint}>not assessed yet · on the roadmap</div>
      ) : (
        sites.map((s) => {
          const fid = findingMap[`${s.siteId}:${kind}`];
          return (
            <div key={s.siteId}>
              {fid ? (
                <NavLink href={`/cybersecurity/finding/${fid}`} className="font-mono" style={{ ...mono, display: "block" }}>
                  {row(s)} <span style={{ color: "var(--k-blue)" }}>→</span>
                </NavLink>
              ) : (
                <div className="font-mono" style={mono}>{row(s)}</div>
              )}
              {open ? <Evidence>{evidence(s)}</Evidence> : null}
            </div>
          );
        })
      )}
    </div>
  );
}

export function Layer1Cards({ sites, findingMap = {}, quantumHref = "/quantum" }: { sites: SiteLayer1[]; findingMap?: Record<string, string>; quantumHref?: string }) {
  const name = (s: SiteLayer1) => s.host;

  return (
    <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))" }}>
      <Card
        icon={Globe}
        label="Web posture"
        kind="web"
        findingMap={findingMap}
        sites={sites}
        active
        row={(s) => (
          <span>
            {name(s)}: {!s.hasDomain ? "no domain" : s.reachable === false ? "unreachable" : s.web ? <>headers <GradePill g={s.web.grade} /> ({s.web.score}/{s.web.total})</> : "not checked yet"}
          </span>
        )}
        evidence={(s) =>
          s.web ? (
            <>
              present: {s.web.present.length ? s.web.present.join(", ") : "none"}
              <br />
              missing: {s.web.missing.length ? s.web.missing.join(", ") : "none"}
            </>
          ) : (
            "no scan yet"
          )
        }
      />

      <Card
        icon={Lock}
        label="Transport (TLS)"
        kind="transport"
        findingMap={findingMap}
        sites={sites}
        active
        row={(s) => (
          <span>
            {name(s)}: {!s.hasDomain ? "no domain" : s.reachable === false ? "unreachable" : s.transport ? (s.transport.authorized ? <>tls <GradePill g={s.transport.grade} /> · {s.transport.protocol ?? "?"}{s.transport.certDays != null ? ` · cert ${s.transport.certDays}d` : ""}</> : "chain not trusted") : "not checked yet"}
          </span>
        )}
        evidence={(s) =>
          s.transport ? (
            <>
              protocol: {s.transport.protocol ?? "unknown"}
              <br />
              chain trusted: {s.transport.authorized ? "yes" : "no"}
              {s.transport.certExpiry ? (
                <>
                  <br />
                  cert expiry: {s.transport.certExpiry}
                  {s.transport.certDays != null ? ` (${s.transport.certDays} days)` : ""}
                </>
              ) : null}
              {s.transport.issuer ? (
                <>
                  <br />
                  issuer: {s.transport.issuer}
                </>
              ) : null}
            </>
          ) : (
            "no scan yet"
          )
        }
      />

      <Card
        icon={Mail}
        label="Email (SPF/DKIM/DMARC)"
        kind="email"
        findingMap={findingMap}
        sites={sites}
        active
        row={(s) => (
          <span>
            {name(s)}: {s.email ? (s.email.grade === "?" ? s.email.state : <><GradePill g={s.email.grade} /> {s.email.summary}</>) : "not checked yet"}
          </span>
        )}
        evidence={(s) => {
          const e = s.email?.evidence;
          if (!e) return "no scan yet";
          if (!e.resolved) return "domain did not resolve for email checks";
          return (
            <>
              SPF: {e.spf.present ? e.spf.record : "none"}
              <br />
              DMARC: {e.dmarc.present ? `${e.dmarc.record}` : "none"}
              <br />
              DKIM: {e.dkim.found.length ? e.dkim.found.map((d) => `${d.selector} found`).join(", ") : `selector unknown (tried ${e.dkim.selectorsTried.join(", ")})`}
            </>
          );
        }}
      />

      <Card
        icon={Network}
        label="DNS (DNSSEC/CAA)"
        kind="dns"
        findingMap={findingMap}
        sites={sites}
        active
        row={(s) => (
          <span>
            {name(s)}: {s.dns ? (s.dns.grade === "?" ? s.dns.state : <><GradePill g={s.dns.grade} /> {s.dns.summary}</>) : "not checked yet"}
          </span>
        )}
        evidence={(s) => {
          const e = s.dns?.evidence;
          if (!e) return "no scan yet";
          if (!e.resolved) return "domain did not resolve for DNS checks";
          return (
            <>
              DNSSEC: {e.dnssec.signed ? `signed${e.dnssec.ds ? " (DS present)" : ""}` : "not signed"}
              <br />
              CAA: {e.caa.present ? e.caa.records.join(" | ") : "none"}
              <br />
              CNAME: {e.cname.target ? `${e.cname.target}${e.cname.service ? ` (${e.cname.service})` : ""}${e.cname.dangling ? " · DANGLING" : ""}` : "none"}
            </>
          );
        }}
      />

      <Card
        icon={Radar}
        label="Attack surface"
        kind="attack"
        findingMap={findingMap}
        sites={sites}
        active
        row={(s) => (
          <span>
            {name(s)}: {s.attack ? (s.attack.grade === "?" ? s.attack.state : <><GradePill g={s.attack.grade} /> {s.attack.summary}</>) : "not checked yet"}
          </span>
        )}
        evidence={(s) => {
          const e = s.attack?.evidence;
          if (!e) return "no scan yet";
          const open = e.ports.results.filter((r) => r.status === "open");
          return (
            <>
              ports: {!e.ports.checked ? "not checked" : open.length ? open.map((r) => `${r.service}:${r.port}`).join(", ") : "none of 80/443/22/21/3306/5432 open"}
              <br />
              subdomains ({e.subdomains.source}): {!e.subdomains.checked ? (e.subdomains.reason ?? "not checked") : e.subdomains.names.length ? `${e.subdomains.names.length} found: ${e.subdomains.names.slice(0, 12).join(", ")}${e.subdomains.names.length > 12 ? ", ..." : ""}` : "none found"}
            </>
          );
        }}
      />

      <NavLink href={quantumHref} className="px-4 py-4" style={{ borderBottom: "1px solid var(--k-line)" }}>
        <div className="flex items-center gap-2" style={{ marginBottom: 8 }}>
          <Atom size={14} color="var(--k-cyan)" />
          <span style={{ fontSize: 13, color: "var(--k-text)" }}>Quantum readiness</span>
        </div>
        <div className="font-mono" style={{ fontSize: 11, color: "var(--k-cyan)" }}>open quantum readiness</div>
      </NavLink>
    </div>
  );
}
