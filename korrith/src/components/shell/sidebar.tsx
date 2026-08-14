"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { ArrowUpCircle } from "lucide-react";

import { groupedNavForScope, type ModuleDefinition } from "@/lib/modules/registry";
import type { BrandMark } from "@/lib/profile";
import { useNavLoading } from "@/components/loader/nav-loading";

// Left module navigation, instrument styled. Reads the central registry so a new
// module adds a nav entry with no extra wiring. Every color resolves to a token.
// An estate-only operational module (for example Automation) is hidden in a client profile.
// The scope comes from the ACTIVE PROFILE (estate vs client), never the brand mark: brand.kind is
// "client" only when the client uploaded a logo, so a logo-less client must not be read as estate.
export function Sidebar({
  role,
  brand,
  scopeKind,
  upgrade,
}: {
  role: string;
  brand: BrandMark;
  scopeKind: "estate" | "client";
  // The plan-aware Upgrade affordance. Present ONLY for a subscribing client (never the owner/estate); the
  // layer above decides visibility, so a null here means "do not show". planLabel is the current plan name.
  upgrade?: { planLabel: string | null } | null;
}) {
  const pathname = usePathname();
  const nav = useNavLoading();
  const groups = groupedNavForScope(role, scopeKind);
  const onUpgrade = pathname === "/upgrade";

  // The onboarding journey is a focused, full-screen walkthrough: keep the Korrith top-bar/branding but
  // remove the left nav so the client is not pulled sideways mid-journey. The top-level dashboard layout is
  // otherwise untouched; the sidebar simply self-hides on /journey (and the shell's main goes full-width).
  if (pathname === "/journey" || pathname.startsWith("/journey/")) return null;

  // One nav item, identical styling to the prior flat list: a stub renders as visibly disabled and
  // non-clickable, a built module as a real Next.js link with active-state highlighting from the path.
  const renderItem = (m: ModuleDefinition) => {
    const Icon = m.icon;
    const active = pathname === m.route || pathname.startsWith(`${m.route}/`);
    const isStub = m.status === "stub";

    if (isStub) {
      return (
        <div
          aria-disabled="true"
          title="Coming soon"
          className="flex w-full items-center gap-3 px-5 py-2 text-left"
          style={{ borderLeft: "2px solid transparent", cursor: "not-allowed", opacity: 0.55 }}
        >
          <Icon size={16} color="var(--k-faint)" />
          <span style={{ fontSize: 13, color: "var(--k-sub)", flex: 1 }}>{m.label}</span>
          <span className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)" }}>
            soon
          </span>
        </div>
      );
    }

    return (
      <Link
        href={m.route}
        aria-current={active ? "page" : undefined}
        // Instant feedback: show the branded loader the moment a different
        // page is clicked. Same-page clicks do not navigate, so skip them.
        onClick={() => {
          if (!active) nav?.show();
        }}
        className="flex w-full items-center gap-3 px-5 py-2 text-left"
        style={{
          borderLeft: `2px solid ${active ? "var(--k-blue)" : "transparent"}`,
          background: active ? "var(--k-panel-hi)" : "transparent",
        }}
      >
        <Icon size={16} color={active ? "var(--k-blue)" : "var(--k-faint)"} />
        <span style={{ fontSize: 13, color: active ? "var(--k-text)" : "var(--k-sub)", flex: 1 }}>
          {m.label}
        </span>
        <span style={{ width: 5, height: 5, borderRadius: 9, background: "var(--k-green)" }} />
      </Link>
    );
  };

  return (
    <aside
      className="hidden md:flex w-56 shrink-0 flex-col"
      // position + z-index keep the nav above any absolutely positioned page
      // content (for example the full-bleed Argus web), so it is always clickable.
      style={{
        borderRight: "1px solid var(--k-line)",
        background: "var(--k-panel)",
        position: "relative",
        zIndex: 30,
      }}
    >
      <div
        className="flex items-center gap-3 px-5"
        style={{ height: 56, borderBottom: "1px solid var(--k-line)" }}
      >
        {/* Brand mark for the active profile. A client with an uploaded logo
            shows it in both themes; otherwise the Korrith icon, colored on light
            and white on dark. Exactly one variant renders per theme: the display
            is controlled by the dark variant classes, with no inline display
            that could override them and cause both to show. */}
        <span className="flex items-center justify-center" style={{ width: 30, height: 30 }}>
          {brand.kind === "client" && brand.logo ? (
            // eslint-disable-next-line @next/next/no-img-element
            <img
              src={brand.logo}
              alt={brand.label}
              style={{ maxWidth: 30, maxHeight: 30, objectFit: "contain" }}
            />
          ) : (
            <>
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img
                src="/brand/icon-color.png"
                alt="Korrith"
                width={30}
                height={30}
                className="block dark:hidden"
                style={{ objectFit: "contain" }}
              />
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img
                src="/brand/icon-white.png"
                alt=""
                aria-hidden="true"
                width={30}
                height={30}
                className="hidden dark:block"
                style={{ objectFit: "contain" }}
              />
            </>
          )}
        </span>
        <div style={{ minWidth: 0 }}>
          <div
            className="truncate"
            style={{ fontSize: 14, letterSpacing: "0.04em", color: "var(--k-text)" }}
          >
            {brand.label}
          </div>
          <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)" }}>
            operations
          </div>
        </div>
      </div>

      {/* Grouped navigation: the flat module list organized into labelled sections (the same on the
          estate and a client profile). Each section is a labelled list under a small, muted, uppercase
          header; the Overview group (Dashboard) renders with no visible header but keeps an accessible
          label. Every item and its route is preserved exactly. */}
      <nav
        className="flex-1 py-2"
        aria-label="Primary"
        // Scroll the nav list independently when it overflows the viewport. The aside is a bounded 100vh
        // column (the layout row is h-screen), the header (top) and the version footer (bottom) are fixed;
        // this flex-1 nav sits between them. min-height:0 lets the flex child shrink BELOW its content height
        // (the classic fix: without it a flex item's implicit min-height:auto forces it to content height and
        // pushes the footer + lower groups off-screen); overflow-y:auto then scrolls the groups within the
        // available space, so the System group is reachable at a short viewport. Thin, theme-token scrollbar
        // (light + dark); no horizontal scroll. No nav content, order, grouping, routes or highlighting change.
        style={{ minHeight: 0, overflowY: "auto", overflowX: "hidden", scrollbarWidth: "thin", scrollbarColor: "var(--k-line-hi) transparent" }}
      >
        {groups.map((g) => {
          const headerId = `nav-group-${g.id}`;
          return (
            <div key={g.id} style={{ marginTop: g.label ? 12 : 0 }}>
              {g.label ? (
                <div
                  id={headerId}
                  className="font-mono px-5"
                  style={{
                    fontSize: 9.5,
                    color: "var(--k-faint)",
                    textTransform: "uppercase",
                    letterSpacing: ".08em",
                    paddingTop: 6,
                    paddingBottom: 4,
                  }}
                >
                  {g.label}
                </div>
              ) : null}
              <ul
                style={{ listStyle: "none", margin: 0, padding: 0 }}
                {...(g.label ? { "aria-labelledby": headerId } : { "aria-label": "Overview" })}
              >
                {g.items.map((m) => (
                  <li key={m.id}>{renderItem(m)}</li>
                ))}
              </ul>
            </div>
          );
        })}
      </nav>

      {/* Upgrade affordance: calm, persistent, plan-aware. Client-only (the layer above passes it only for a
          subscribing client, never the owner/estate). A door to the honest plan comparison, not a push. */}
      {upgrade ? (
        <Link
          href="/upgrade"
          aria-current={onUpgrade ? "page" : undefined}
          onClick={() => {
            if (!onUpgrade) nav?.show();
          }}
          className="flex items-center gap-3 px-5 py-3"
          style={{
            borderTop: "1px solid var(--k-line)",
            borderLeft: `2px solid ${onUpgrade ? "var(--k-blue)" : "transparent"}`,
            background: onUpgrade ? "var(--k-panel-hi)" : "transparent",
          }}
        >
          <ArrowUpCircle size={16} color={onUpgrade ? "var(--k-blue)" : "var(--k-faint)"} />
          <span style={{ fontSize: 13, color: onUpgrade ? "var(--k-text)" : "var(--k-sub)", flex: 1 }}>Upgrade</span>
          {upgrade.planLabel ? (
            <span className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)" }}>{upgrade.planLabel}</span>
          ) : null}
        </Link>
      ) : null}

      <div
        className="flex items-center justify-between px-5 py-3 font-mono"
        style={{ borderTop: "1px solid var(--k-line)", fontSize: 11 }}
      >
        <span style={{ color: "var(--k-faint)" }}>v1.0.0</span>
        <span style={{ color: "var(--k-green)" }}>● online</span>
      </div>
    </aside>
  );
}
