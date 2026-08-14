"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { modulesForRole } from "@/lib/modules/registry";
import type { BrandMark } from "@/lib/profile";
import { useNavLoading } from "@/components/loader/nav-loading";

// Left module navigation, instrument styled. Reads the central registry so a new
// module adds a nav entry with no extra wiring. Every color resolves to a token.
export function Sidebar({ role, brand }: { role: string; brand: BrandMark }) {
  const pathname = usePathname();
  const nav = useNavLoading();
  const items = modulesForRole(role);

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

      <nav className="flex-1 py-2">
        {items.map((m) => {
          const Icon = m.icon;
          const active =
            pathname === m.route || pathname.startsWith(`${m.route}/`);
          const isStub = m.status === "stub";

          // Stub modules are not built yet, so they render as visibly disabled
          // and non-clickable rather than as dead links. Built modules are real
          // Next.js links with active-state highlighting from the current path.
          if (isStub) {
            return (
              <div
                key={m.id}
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
              key={m.id}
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
              <span
                style={{ fontSize: 13, color: active ? "var(--k-text)" : "var(--k-sub)", flex: 1 }}
              >
                {m.label}
              </span>
              <span style={{ width: 5, height: 5, borderRadius: 9, background: "var(--k-green)" }} />
            </Link>
          );
        })}
      </nav>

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
