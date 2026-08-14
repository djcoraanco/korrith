import { NavLink } from "@/components/loader/nav-link";
import type { ControlAlignment } from "@/lib/compliance";

/*
 * Compliance alignment, computed from real findings. Each framework is a native
 * <details> chip (no client JS, prints cleanly) that drills down to the specific
 * control families affected and the findings driving them. Status is honest:
 * Mapped (directly tested), Partial (some controls touched), Not in scope. This
 * is control alignment, never a certification or audit opinion. Shared by both
 * profiles.
 */

const STATUS_COLOR: Record<string, string> = {
  Mapped: "var(--k-green)",
  Partial: "var(--k-amber)",
  "Not in scope": "var(--k-faint)",
};

export function ComplianceGrid({ items }: { items: ControlAlignment[] }) {
  return (
    <div className="px-4 py-3" style={{ borderTop: "1px solid var(--k-line)" }}>
      <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginBottom: 8 }}>
        compliance alignment · computed from findings · not a certification
      </div>
      <div className="flex flex-wrap gap-2">
        {items.map((c) => (
          <details key={c.framework} className="font-mono" style={{ fontSize: 10, border: "1px solid var(--k-line)", padding: "3px 8px", minWidth: 0 }}>
            <summary style={{ cursor: "pointer", color: "var(--k-sub)", listStyle: "none" }}>
              {c.framework} · <span style={{ color: STATUS_COLOR[c.status] ?? "var(--k-faint)" }}>{c.status.toLowerCase()}</span>
            </summary>
            <div style={{ marginTop: 8, lineHeight: 1.6, minWidth: 220, maxWidth: 360 }}>
              <div style={{ color: "var(--k-faint)" }}>{c.coverage}</div>
              {c.failingControls.length > 0 ? (
                <div style={{ marginTop: 6 }}>
                  <div style={{ color: "var(--k-red)" }}>failing controls</div>
                  {c.failingControls.map((fc) => (
                    <div key={fc.ctrl} style={{ marginTop: 3 }}>
                      <span style={{ color: "var(--k-text)" }}>{fc.ctrl}</span>
                      <div style={{ marginLeft: 8 }}>
                        {fc.findings.map((f) => (
                          <NavLink key={f.id} href={`/cybersecurity/finding/${f.id}`} style={{ display: "block", color: "var(--k-blue)" }}>
                            ↳ {f.title}
                          </NavLink>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              ) : null}
              {c.passingControls.length > 0 ? (
                <div style={{ marginTop: 6 }}>
                  <span style={{ color: "var(--k-green)" }}>passing</span>{" "}
                  <span style={{ color: "var(--k-sub)" }}>{c.passingControls.join(", ")}</span>
                </div>
              ) : null}
            </div>
          </details>
        ))}
      </div>
    </div>
  );
}
