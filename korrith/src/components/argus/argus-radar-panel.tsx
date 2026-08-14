import { Eye, type LucideIcon } from "lucide-react";

import { Panel, toneColor } from "@/components/instrument/instrument";
import { ArgusWatchfloor } from "@/components/argus/watchfloor";
import { NavLink } from "@/components/loader/nav-link";
import type { ArgusStreamItem } from "@/lib/argus-stream";

/*
 * The Argus panel, shared by the estate dashboard and every client dashboard so
 * the two layouts are identical and cannot drift: the radar on the left with the
 * findings/insights list beside it on the right. The caller passes scope-correct
 * data (the estate passes the estate's targets and all-client insight stream; a
 * client passes only that client's own sites and findings), and a scope-correct
 * action (run sweep / re-sweep this client). Nothing here is scope-aware itself,
 * so a client panel can never accidentally show estate or another client's data.
 *
 * Each insight row links through to its individual detail (the same scoped
 * finding/insight detail route the Cybersecurity page links to); the href is
 * computed by the caller from already scope-correct insights, so the link can
 * never cross the client boundary.
 */

export type { ArgusStreamItem };

export function ArgusRadarPanel({
  title = "Argus",
  icon = Eye,
  right,
  targets,
  scanOrder,
  agents,
  insights,
  stream,
  emptyText,
  seedKey,
}: {
  title?: string;
  icon?: LucideIcon;
  right?: React.ReactNode;
  targets: { bearing: number; r: number; c: "red" | "amber" | "blue" | "green"; label: string; flag?: boolean }[];
  scanOrder: number[];
  agents: number;
  insights: number;
  stream: ArgusStreamItem[];
  emptyText: string;
  // The per-profile identity (the estate, or a client id) that seeds the radar's unique motion.
  seedKey?: string;
}) {
  return (
    <Panel icon={icon} title={title} style={{ background: "var(--k-panel-hi)" }} right={right}>
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "stretch" }}>
        <div
          className="flex items-start justify-center p-4"
          style={{ flex: "1 1 360px", minWidth: 300, maxWidth: 460, borderRight: "1px solid var(--k-line)" }}
          data-argus-radar=""
        >
          <ArgusWatchfloor targets={targets} scanOrder={scanOrder} agents={agents} insights={insights} seedKey={seedKey} />
        </div>
        {/*
         * Findings column stretches to the full panel height (the left column's
         * radar plus neural-activity strip) instead of stopping short, so there is
         * no blank gap beside the neural strip. The inner list flexes to fill and
         * scrolls internally on overflow (minHeight:0 lets it shrink rather than
         * push the row taller than the radar). When the columns wrap on a narrow
         * viewport the list falls back to its natural height. Layout only: the
         * findings shown and their order are unchanged.
         */}
        <div
          style={{ flex: "1 1 280px", minWidth: 260, minHeight: 0, display: "flex", flexDirection: "column" }}
          data-argus-stream=""
        >
          <div className="p-2" style={{ flex: "1 1 0", minHeight: 0, overflowY: "auto" }}>
            {stream.length === 0 ? (
              <div className="px-3 py-8 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
                {emptyText}
              </div>
            ) : (
              stream.map((s, i) => {
                const rowStyle = { borderTop: i > 0 ? "1px solid var(--k-line)" : "none" } as const;
                const inner = (
                  <>
                    <span style={{ width: 2, alignSelf: "stretch", background: toneColor(s.c) }} />
                    <div className="min-w-0 flex-1">
                      <div style={{ fontSize: 14, lineHeight: 1.4, color: "var(--k-text)" }}>{s.title}</div>
                      <div className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)", marginTop: 3 }}>{s.meta}</div>
                    </div>
                    <div className="flex flex-col items-end" style={{ gap: 4 }}>
                      <span className="font-mono" style={{ fontSize: 10, color: toneColor(s.c) }}>{s.kind}</span>
                      <span className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)" }}>{s.time}</span>
                    </div>
                  </>
                );
                // Each insight row is a link to its individual detail (the same scoped detail route
                // the Cybersecurity page links to). The look is unchanged; only the row becomes a link.
                return s.href ? (
                  <NavLink key={i} href={s.href} data-argus-insight-link className="flex items-start gap-3 px-3 py-3" style={{ ...rowStyle, textDecoration: "none", color: "inherit" }}>
                    {inner}
                  </NavLink>
                ) : (
                  <div key={i} className="flex items-start gap-3 px-3 py-3" style={rowStyle}>
                    {inner}
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>
    </Panel>
  );
}
