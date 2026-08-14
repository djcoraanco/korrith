import { Syringe, ShieldCheck, Users, Radar } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { fleetImmunityForScope, FLEET_K_ANONYMITY, PATH_HOP_CAP, type FleetImmunityView } from "@/lib/agents/fleet-immunity";
import { Panel } from "@/components/instrument/instrument";

/*
 * Fleet immunity (Phase 4.1) -- privacy-preserving cross-client herd immunity, surfaced. ABSTRACT CLASS
 * PATTERNS ONLY: a circulating pattern is a coarse class (an impersonation technique, a breach source type)
 * carried by >= K distinct clients, so no single client is its identifiable source. The UI NEVER names or
 * hints at the source client of a pattern (the k-threshold makes it non-reversible in data; the surface must
 * not undo that). Estate = the circulating-pattern picture + per-client protected counts + fleet coverage;
 * client = "your fleet-derived protections" -- the abstract patterns this client has been checked against and
 * its honest inoculation state (matched vs checked-clear), never another client's data. Moves no posture score.
 */
export const dynamic = "force-dynamic";

// An honest per-pattern inoculation badge. MATCHED (you also carry this class -- protect) is distinct from
// CHECKED · CLEAR (a real check ran and you do not currently match -- an honest negative, never "immune").
function InoculationBadge({ matched }: { matched: boolean }) {
  const spec = matched
    ? { text: "EXPOSED · protect", color: "var(--k-amber)", border: "1px solid var(--k-amber)" }
    : { text: "CHECKED · clear", color: "var(--k-green)", border: "1px solid var(--k-line)" };
  return <span className="font-mono" title={matched ? "your own exposure matches this circulating class" : "checked against this pattern; you do not currently match it (not 'immune', an honest negative)"} style={{ fontSize: 9.5, color: spec.color, border: spec.border, padding: "1px 6px", borderRadius: 3, whiteSpace: "nowrap" }}>{spec.text}</span>;
}

const intro = (
  <div className="px-5 py-4" style={{ fontSize: 12.5, color: "var(--k-sub)", lineHeight: 1.7 }}>
    Fleet immunity turns one client&apos;s incident into protection for the whole book. When a pattern is confirmed across the fleet, only the
    <span style={{ color: "var(--k-text)" }}> abstract class</span> circulates &mdash; an impersonation technique, a breach source type, a
    <span style={{ color: "var(--k-text)" }}> CVE class</span> (its public CVE id + a coarse component class + severity band, no version or host), or a
    <span style={{ color: "var(--k-text)" }}> coarsened attack-path shape</span> (a typed &le;{PATH_HOP_CAP}-hop structural prefix, never a client&apos;s full path) &mdash;
    <span style={{ color: "var(--k-text)" }}> never</span> a client&apos;s identity, domain, secret, asset, or finding detail, and only once
    <span style={{ color: "var(--k-text)" }}> &ge; {FLEET_K_ANONYMITY} distinct clients</span> carry it, so no single client is its source. Each other client is then
    <span style={{ color: "var(--k-text)" }}> checked</span> against the pattern, grounded in its own data. This moves no posture score.
  </div>
);

function EstateView({ v }: { v: FleetImmunityView }) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-fleet data-scope="estate">
      <Panel icon={Syringe} title="Fleet immunity — circulating patterns" right={<span className="font-mono" style={{ fontSize: 11, color: v.circulating.length ? "var(--k-amber)" : "var(--k-faint)" }}>{v.circulating.length} circulating · {v.rollup.length} protected</span>}>
        {intro}
        <div className="px-5 py-2 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>
          Abstract class patterns only. Each is carried by &ge; {FLEET_K_ANONYMITY} distinct clients (k-anonymised); a sub-K pattern never circulates. A CVE class carries only its public CVE id + a coarse component class + severity; an attack-path class is a coarsened, shared structural shape (a typed &le;{PATH_HOP_CAP}-hop prefix), never any client&apos;s full path. No client&apos;s identity, domain, asset, or specifics appear here.
        </div>
      </Panel>

      <Panel title="Circulating pattern classes">
        {v.circulating.length === 0 ? (
          <div className="px-5 py-8 font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>No fleet patterns are circulating yet. Honest-empty: a pattern circulates only once &ge; K clients carry it.</div>
        ) : (
          v.circulating.map((p, i) => (
            <div key={p.key ?? i} data-fleet-kind={p.kind} style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none", padding: "12px 20px" }} className="flex flex-wrap items-center gap-3">
              <Radar size={13} color="var(--k-amber)" />
              <span className="font-mono" style={{ fontSize: 12, color: "var(--k-text)", flex: "1 1 260px", minWidth: 0 }}>{p.label}</span>
              <span className="font-mono" style={{ fontSize: 10, color: "var(--k-sub)", border: "1px solid var(--k-line)", padding: "1px 6px", borderRadius: 3 }}>{p.kind}</span>
              <span className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)" }}>{p.provenance}</span>
              <span className="font-mono" style={{ fontSize: 11, color: "var(--k-amber)" }} title={`carried by ${p.clientCount} distinct clients (>= ${FLEET_K_ANONYMITY}, k-anonymised)`}>{p.clientCount} clients</span>
            </div>
          ))
        )}
      </Panel>

      <Panel icon={ShieldCheck} title="Fleet-wide immunity coverage" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{v.rollup.length} of {v.totalClients} clients</span>}>
        {v.rollup.length === 0 ? (
          <div className="px-5 py-8 font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>No client currently matches a circulating fleet pattern.</div>
        ) : (
          v.rollup.map((c, i) => (
            <div key={c.clientId ?? i} className="flex flex-wrap items-center gap-3 px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
              <Users size={13} color="var(--k-faint)" />
              <span style={{ fontSize: 14, flex: "1 1 200px", minWidth: 0, color: "var(--k-text)" }}>{c.clientName}</span>
              <span className="font-mono" style={{ fontSize: 11, color: "var(--k-amber)", width: 150, textAlign: "right" }}>{c.matchedPatterns} pattern{c.matchedPatterns === 1 ? "" : "s"} matched</span>
            </div>
          ))
        )}
      </Panel>
    </div>
  );
}

function ClientView({ v }: { v: FleetImmunityView }) {
  const matched = v.protections.filter((p) => p.matched).length;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-fleet data-scope="client">
      <Panel icon={Syringe} title="Your fleet-derived protections" right={<span className="font-mono" style={{ fontSize: 11, color: matched ? "var(--k-amber)" : "var(--k-faint)" }}>{v.protections.length} checked · {matched} matched</span>}>
        {intro}
        <div className="px-5 py-2 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>
          The abstract patterns circulating in the book that you have been checked against. You see the class and your own state only &mdash; never which other client a pattern came from, and no other client&apos;s data.
        </div>
      </Panel>

      <Panel title="Checked patterns">
        {v.protections.length === 0 ? (
          <div className="px-5 py-8 font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>No fleet patterns are circulating in the book yet &mdash; nothing to inoculate against. Honest-empty, no fabricated protection.</div>
        ) : (
          v.protections.map((p, i) => (
            <div key={p.pattern.key + i} data-fleet-kind={p.pattern.kind} style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none", padding: "12px 20px" }}>
              <div className="flex flex-wrap items-center gap-3">
                <span className="font-mono" style={{ fontSize: 12, color: "var(--k-text)", flex: "1 1 240px", minWidth: 0 }}>{p.pattern.label}</span>
                <span className="font-mono" style={{ fontSize: 10, color: "var(--k-sub)", border: "1px solid var(--k-line)", padding: "1px 6px", borderRadius: 3 }}>{p.pattern.kind}</span>
                <InoculationBadge matched={p.matched} />
                {p.matched ? <span className="font-mono" style={{ fontSize: 9.5, color: "var(--k-faint)" }}>{p.matchCount} of your own</span> : null}
              </div>
              {p.matched ? (
                <div className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", marginTop: 6 }}>
                  Protection: {p.pattern.protection}
                  {p.proposedValidation ? " · a gated validation of your matching exposure is PROPOSED only (it runs nothing without an armed, in-scope authorization through the governor)." : ""}
                </div>
              ) : null}
            </div>
          ))
        )}
      </Panel>
    </div>
  );
}

export default async function FleetPage() {
  const t = await requireOperator();
  const scope = await getActiveScope(t);
  const v = await fleetImmunityForScope(t.orgId, scope);
  return scope.kind === "estate" ? <EstateView v={v} /> : <ClientView v={v} />;
}
