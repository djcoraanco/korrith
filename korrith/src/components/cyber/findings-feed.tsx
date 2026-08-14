"use client";

import { useMemo, useState } from "react";
import { ArrowRight } from "lucide-react";

import { NavLink } from "@/components/loader/nav-link";
import type { ClientFindingGroup } from "@/lib/cyber";

/*
 * The estate activity findings feed (client component): every row leads with a
 * clear client/brand label (resolved server-side from the domain via the shared
 * attribution resolver), and an estate-scoped finding reads as the explicit
 * "Estate (your own infrastructure)" label, so the two are never ambiguous.
 *
 * The operator can filter to one client at a time and/or group the list by client.
 * The default view (all clients, ungrouped) is unchanged; grouping and filtering
 * are opt-in toggles. No finding content or severity is changed here; this is
 * attribution and arrangement only.
 */

export type FeedRow = {
  id: string;
  title: string;
  group: "security" | "operational";
  // The severity dot colour, resolved server-side (kept pure: this component does
  // not import any server-only severity helpers).
  dotColor: string;
  // The trailing meta line (agent / operational + severity word), resolved server-side.
  meta: string;
  // The compact severity-provenance line (why the effective severity reads as it does), resolved server-side
  // via the escalation invariant. Present only where it tells the reader something (a cap, an unknown-
  // preserve, or an earned validated/corroborated finding); omitted otherwise.
  provenance?: string;
  // The shared attribution: the prominent client/brand or estate label.
  attribution: { label: string; kind: "client" | "estate" };
};

const mono = "font-mono";

function Chip({ row }: { row: FeedRow }) {
  // The prominent leading client/brand label. Estate-scoped findings read in the
  // muted estate tone; client findings carry the brand in the accent tone.
  const isEstate = row.attribution.kind === "estate";
  return (
    <span
      className={mono}
      style={{
        fontSize: 10,
        padding: "2px 7px",
        borderRadius: 3,
        border: "1px solid var(--k-line)",
        color: isEstate ? "var(--k-faint)" : "var(--k-blue)",
        background: isEstate ? "transparent" : "color-mix(in srgb, var(--k-blue) 9%, transparent)",
        whiteSpace: "nowrap",
        flex: "0 0 auto",
      }}
      title={row.attribution.label}
    >
      {row.attribution.label}
    </span>
  );
}

function RowLink({ row, border }: { row: FeedRow; border: boolean }) {
  return (
    <NavLink
      href={`/cybersecurity/finding/${row.id}`}
      className="flex flex-wrap items-center gap-3 px-5 py-3"
      style={{ borderTop: border ? "1px solid var(--k-line)" : "none" }}
    >
      <span style={{ width: 7, height: 7, borderRadius: 9, background: row.dotColor, flex: "0 0 auto" }} />
      <Chip row={row} />
      <span style={{ flex: "2 1 220px", minWidth: 0 }}>
        <span style={{ fontSize: 13, color: row.group === "operational" ? "var(--k-sub)" : "var(--k-text)", display: "block" }}>{row.title}</span>
        {row.provenance ? <span className={mono} style={{ fontSize: 10, color: "var(--k-faint)", display: "block", marginTop: 2, lineHeight: 1.4 }}>{row.provenance}</span> : null}
      </span>
      <span className={mono} style={{ fontSize: 10, color: "var(--k-faint)" }}>{row.meta}</span>
      <ArrowRight size={13} color="var(--k-blue)" />
    </NavLink>
  );
}

// The grouped-by-client view. It renders the server-computed per-client groups, which enumerate EVERY
// active client (plus the estate roll-up), so a tracked client whose only findings are action-level or
// external-threat STILL appears, with an honest-empty line rather than being silently omitted.
function ClientGroups({ groups }: { groups: ClientFindingGroup<FeedRow>[] }) {
  return (
    <>
      {groups.map((g) => (
        <div key={g.label}>
          <div className={`${mono} flex items-center justify-between px-5 py-2`} style={{ fontSize: 10, color: "var(--k-sub)", background: "var(--k-bg-soft, transparent)", borderTop: "1px solid var(--k-line)" }}>
            <span style={{ color: g.kind === "estate" ? "var(--k-faint)" : "var(--k-blue)" }}>{g.label}</span>
            <span style={{ color: "var(--k-faint)" }}>{g.rows.length}</span>
          </div>
          {g.rows.length === 0 ? (
            <div className={`${mono} px-5 py-3`} style={{ fontSize: 11, color: "var(--k-faint)" }}>
              No open findings on this client&apos;s own surface.
            </div>
          ) : (
            g.rows.map((r, i) => <RowLink key={r.id} row={r} border={i > 0} />)
          )}
        </div>
      ))}
    </>
  );
}

export function EstateFindingsFeed({ security, operational, clientGroups }: { security: FeedRow[]; operational: FeedRow[]; clientGroups: ClientFindingGroup<FeedRow>[] }) {
  const [grouped, setGrouped] = useState(false);
  const [client, setClient] = useState<string>("all");

  // The client filter options: EVERY active client (from the per-client groups), so the dropdown lists
  // the same client set as "Clients at risk" and the grouped view, never only clients-with-findings.
  const clientOptions = useMemo(() => clientGroups.map((g) => g.label), [clientGroups]);

  const filter = (rows: FeedRow[]) => (client === "all" ? rows : rows.filter((r) => r.attribution.label === client));
  const sec = filter(security);
  const ops = filter(operational);
  // The grouped view enumerates all active clients; a client filter narrows it to that one group.
  const groups = client === "all" ? clientGroups : clientGroups.filter((g) => g.label === client);

  return (
    <>
      {/* Group / filter controls. Default (all clients, ungrouped) is unchanged. */}
      <div className={`${mono} flex flex-wrap items-center gap-3 px-5 py-2`} style={{ fontSize: 10, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)" }}>
        <label style={{ display: "inline-flex", alignItems: "center", gap: 5, cursor: "pointer" }}>
          <input type="checkbox" checked={grouped} onChange={(e) => setGrouped(e.target.checked)} style={{ accentColor: "var(--k-blue)" }} />
          group by client
        </label>
        <span style={{ color: "var(--k-line)" }}>|</span>
        <label style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
          filter
          <select
            value={client}
            onChange={(e) => setClient(e.target.value)}
            className={mono}
            style={{ fontSize: 10, background: "transparent", color: "var(--k-sub)", border: "1px solid var(--k-line)", padding: "2px 5px" }}
          >
            <option value="all">all clients</option>
            {clientOptions.map((label) => <option key={label} value={label}>{label}</option>)}
          </select>
        </label>
      </div>

      {grouped ? (
        // Grouped by client: every active client appears (honest-empty when it has no own-surface finding).
        <ClientGroups groups={groups} />
      ) : (
        <>
          <div className="px-5 py-2 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)" }}>security findings</div>
          {sec.length === 0 ? (
            <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>{client === "all" ? "No open security findings across the estate." : `No open security findings for ${client}.`}</div>
          ) : (
            sec.map((r, i) => <RowLink key={r.id} row={r} border={i > 0} />)
          )}

          {ops.length > 0 ? (
            <>
              <div className="px-5 py-2 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", borderBottom: "1px solid var(--k-line)" }}>operational and platform</div>
              {ops.map((r, i) => <RowLink key={r.id} row={r} border={i > 0} />)}
            </>
          ) : null}
        </>
      )}
    </>
  );
}
