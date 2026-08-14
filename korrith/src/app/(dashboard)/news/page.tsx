import { Newspaper, ExternalLink, AlertTriangle } from "lucide-react";

import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { newsForRegion, NEWS_REGIONS, NEWS_CATEGORIES, NEWS_CATEGORY_LABEL, DEFAULT_REGION, isNewsRegion, type NewsRegion, type NewsCategory } from "@/lib/agents/news";
import { Panel } from "@/components/instrument/instrument";
import { NavLink } from "@/components/loader/nav-link";
import { relativeTime } from "@/lib/utils";
import { RefreshNewsButton } from "@/components/news/refresh-news-button";

/*
 * Argus news: the top trends in the hacking and quantum-security world, curated by Argus via
 * scheduled web searches. US-focused by default with a regional dropdown and category filter chips.
 * On BOTH profiles. White-label: the header reads as curated by Argus and the authoring model is
 * never named. Honest stale and empty states; an operator can refresh now (client view is read-only).
 */
export const dynamic = "force-dynamic";

const CAT_TONE: Record<NewsCategory, string> = {
  "active-exploitation": "var(--k-red)",
  ransomware: "var(--k-amber)",
  breach: "var(--k-amber)",
  "quantum-pqc": "var(--k-cyan)",
  regulation: "var(--k-blue)",
};

export default async function NewsPage({ searchParams }: { searchParams: Promise<{ region?: string; category?: string }> }) {
  const t = await requireTenant();
  const scope = await getActiveScope(t);
  const sp = await searchParams;
  const region: NewsRegion = sp.region && isNewsRegion(sp.region) ? sp.region : DEFAULT_REGION;
  const activeCat = sp.category && (NEWS_CATEGORIES as readonly string[]).includes(sp.category) ? (sp.category as NewsCategory) : null;
  const isOperator = scope.kind === "estate" && (t.role === "owner" || t.role === "admin");

  const feed = await newsForRegion(region);
  const shown = activeCat ? feed.items.filter((i) => i.category === activeCat) : feed.items;

  const catHref = (c: NewsCategory | null) => `/news?region=${region}${c ? `&category=${c}` : ""}`;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-news-page data-region={region}>
      <Panel
        icon={Newspaper}
        title="Security and quantum news, curated by Argus"
        right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{feed.items.length} captured</span>}
      >
        <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          Argus runs scheduled web searches across active exploitation and notable CVEs, ransomware and threat actors, major breaches, quantum and post-quantum developments, and security regulation. Each item is a short Argus paraphrase with a link to the source, never reproduced article text. Region-scoped, US by default.
        </div>

        {/* Region selector (GET form, no client JS needed) and the operator refresh control. */}
        <div className="px-4 py-3" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 12, borderBottom: "1px solid var(--k-line)" }}>
          <form method="GET" action="/news" data-news-region-form className="font-mono" style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
            <label style={{ fontSize: 11, color: "var(--k-faint)" }}>region</label>
            <select name="region" defaultValue={region} data-news-region-select style={{ background: "var(--k-hair)", border: "1px solid var(--k-line)", color: "var(--k-text)", padding: "4px 6px", fontSize: 11 }}>
              {NEWS_REGIONS.map((r) => (
                <option key={r} value={r}>{r}</option>
              ))}
            </select>
            {activeCat ? <input type="hidden" name="category" value={activeCat} /> : null}
            <button type="submit" className="font-mono" style={{ background: "transparent", border: "1px solid var(--k-line)", color: "var(--k-sub)", padding: "4px 10px", fontSize: 11, cursor: "pointer" }}>show</button>
          </form>
          {isOperator ? <RefreshNewsButton region={region} /> : null}
        </div>

        {/* Operator-only: the precise outcome of the most recent fetch, so a 0-item result is legible
            (errored / searched-but-empty / parse-miss / ok) and never a silent empty. */}
        {isOperator && feed.lastReason ? (
          <div className="px-4 py-2 font-mono" data-news-last-run style={{ fontSize: 10, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
            last fetch: {feed.lastStatus ?? "none"} · {feed.lastReason}
            {feed.lastProviderId ? ` · provider: ${feed.lastProviderId}` : ""}
            {feed.lastRanAt ? ` · ${relativeTime(feed.lastRanAt)}` : ""}
          </div>
        ) : null}

        {/* Category filter chips. */}
        <div className="px-4 py-3 font-mono" style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
          <NavLink href={catHref(null)} data-news-chip="all" style={{ fontSize: 10.5, padding: "3px 9px", borderRadius: 3, border: "1px solid var(--k-line)", color: activeCat == null ? "var(--k-text)" : "var(--k-faint)", background: activeCat == null ? "color-mix(in srgb, var(--k-cyan) 12%, transparent)" : "transparent" }}>all</NavLink>
          {NEWS_CATEGORIES.map((c) => (
            <NavLink key={c} href={catHref(c)} data-news-chip={c} style={{ fontSize: 10.5, padding: "3px 9px", borderRadius: 3, border: "1px solid var(--k-line)", color: activeCat === c ? "var(--k-text)" : "var(--k-faint)", background: activeCat === c ? "color-mix(in srgb, var(--k-cyan) 12%, transparent)" : "transparent" }}>{NEWS_CATEGORY_LABEL[c]}</NavLink>
          ))}
        </div>
      </Panel>

      {/* Honest stale banner: the last-good items are shown, dated. */}
      {feed.stale ? (
        <Panel>
          <div className="px-4 py-3 font-mono" data-news-stale style={{ fontSize: 11, color: "var(--k-amber)", display: "flex", alignItems: "center", gap: 8, lineHeight: 1.6 }}>
            <AlertTriangle size={14} />
            {feed.lastFetchedAt
              ? `This feed is stale: the last successful capture was ${relativeTime(feed.lastFetchedAt)}. The items below are the last known good set, not invented.`
              : feed.configured
                ? "This feed has not been captured yet. Nothing is shown rather than a fabricated story; the scheduled fetch will populate it."
                : "News fetching is not configured on this deployment, so nothing has been captured. No story is ever invented."}
          </div>
        </Panel>
      ) : null}

      <Panel>
        {shown.length === 0 ? (
          <div className="px-4 py-6 font-mono" data-news-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>
            {feed.empty
              ? `No ${region} news captured yet${activeCat ? ` in ${NEWS_CATEGORY_LABEL[activeCat]}` : ""}. This is the honest empty state, never a fabricated story.`
              : `No ${region} items in ${activeCat ? NEWS_CATEGORY_LABEL[activeCat] : "this filter"}.`}
          </div>
        ) : (
          shown.map((item) => (
            <div key={item.id} data-news-item data-category={item.category} className="font-mono" style={{ padding: "13px 18px", borderTop: "1px solid var(--k-line)" }}>
              <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8, marginBottom: 5 }}>
                <span style={{ fontSize: 10, color: CAT_TONE[item.category], border: `1px solid ${CAT_TONE[item.category]}`, borderRadius: 3, padding: "1px 6px" }}>{item.categoryLabel}</span>
                <span style={{ fontSize: 10, color: "var(--k-faint)" }}>{item.region}</span>
                <span style={{ fontSize: 10, color: "var(--k-faint)" }}>{relativeTime(item.publishedAt)} ({item.publishedAt.toISOString().slice(0, 10)})</span>
              </div>
              <div style={{ fontSize: 13.5, color: "var(--k-text)", lineHeight: 1.4 }}>{item.title}</div>
              <div style={{ fontSize: 11.5, color: "var(--k-sub)", marginTop: 5, lineHeight: 1.6 }}>{item.summary}</div>
              {item.relevanceNote ? <div style={{ fontSize: 10.5, color: "var(--k-faint)", marginTop: 4 }}>Why it matters: {item.relevanceNote}</div> : null}
              <a href={item.sourceUrl} target="_blank" rel="noopener noreferrer" data-news-source style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 10.5, color: "var(--k-blue)", marginTop: 6 }}>
                {item.sourceName} <ExternalLink size={11} />
              </a>
            </div>
          ))
        )}
      </Panel>
    </div>
  );
}
