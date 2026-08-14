import { requireTenant } from "@/lib/tenant";
import { getMetaStrip } from "@/lib/platform";
import { resolveProfile, scopeKindForActiveId } from "@/lib/profile";
import { currentUpgradeAffordance } from "@/lib/entitlement-context";
import { ensureSchedulerStarted } from "@/lib/scheduler";
import { Sidebar } from "@/components/shell/sidebar";
import { TopBar } from "@/components/shell/topbar";
import { NavLoadingProvider } from "@/components/loader/nav-loading";

// Authenticated, org scoped shell. The app-wide ambient glow (globals.css) sits
// behind every page; this shell stays transparent over it, with hairline borders
// and sharp corners. Every page renders inside it.
export default async function DashboardLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  const tenant = await requireTenant();

  // Lazy-start the in-process scheduler from a request path too (gated by
  // KORRITH_SCHEDULER, idempotent, heartbeat-guarded against a duplicate timer).
  // This makes it reliable in the standalone runtime even if the instrumentation
  // hook does not run there. Fire and forget: never block the render.
  void ensureSchedulerStarted();

  // Show the actually-deployed commit. Coolify sets SOURCE_COMMIT in the
  // container at runtime to the deployed git sha; prefer it over the BUILD_SHA
  // baked into the image (which can go stale). Fall back to BUILD_SHA, then dev.
  const rawBuild = process.env.SOURCE_COMMIT || process.env.BUILD_SHA || "dev";
  const build = rawBuild === "dev" ? "dev" : rawBuild.slice(0, 7);
  // Region and uptime come from the Hostinger VPS API (cached), falling back to
  // a labeled value when the token is missing or the call fails.
  const meta = await getMetaStrip();

  // White-label v1: the active profile (estate or a client) drives the brand
  // mark and the top-bar selector. Real clients, real uploaded logos only.
  const { brand, activeId, profiles } = await resolveProfile(tenant);

  // The plan-aware Upgrade affordance for the sidebar: shown ONLY for a subscribing client, never the
  // owner/estate (enforced in the one bridge). null hides it.
  const upgradeAff = await currentUpgradeAffordance();
  const upgrade = upgradeAff.show ? { planLabel: upgradeAff.planLabel } : null;

  // The active profile drives the loader's default mark and label for sidebar
  // navigation; the activeId lets the loader end when a profile switch commits.
  const currentTarget = {
    name: brand.label,
    markKind: brand.kind,
    logo: brand.logo,
    showListening: activeId === "estate",
  };

  return (
    <NavLoadingProvider current={currentTarget} activeId={activeId}>
      {/* A definite viewport height (h-screen) with the shell not scrolling, so
          <main> scrolls internally. This is what gives pages a real, bounded
          content height: a tall page (or a tall side rail) scrolls within main
          instead of growing the whole row, which is what let the Argus hero drift
          below the fold on tall content. */}
      <div className="flex h-screen w-full overflow-hidden" style={{ color: "var(--k-text)" }}>
        <Sidebar role={tenant.role} brand={brand} scopeKind={scopeKindForActiveId(activeId)} upgrade={upgrade} />
        <div className="flex min-w-0 min-h-0 flex-1 flex-col">
          <TopBar
            profiles={profiles}
            activeProfileId={activeId}
            user={{ name: tenant.name, email: tenant.email, role: tenant.role }}
            build={build}
            meta={meta}
          />
          <main
            className="flex-1 overflow-y-auto px-6 py-5"
            // A consistent horizontal gutter so no page content touches the right
            // edge, and scrollbar-gutter so the scrollbar reserves its own space
            // instead of eating into that gutter. Symmetric left/right.
            style={{ display: "flex", flexDirection: "column", gap: 18, scrollbarGutter: "stable" }}
          >
            {children}
          </main>
        </div>
      </div>
    </NavLoadingProvider>
  );
}
