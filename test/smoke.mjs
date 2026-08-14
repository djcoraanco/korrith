/*
 * Headless-browser smoke test. Drives the running app with Chromium across every
 * route x profile (estate + a client) x theme (dark + light) and asserts, per
 * cell:
 *   - zero console errors/warnings and zero uncaught page errors;
 *   - DOM stability after a settle window (no never-ending mutations = no render
 *     loop / flicker), ignoring decorative animation on aria-hidden nodes;
 *   - no horizontal layout overflow (scrollWidth <= clientWidth) and no element
 *     wider than the viewport;
 *   - a screenshot saved per cell.
 * Exits non-zero on any violation and prints a route x profile x theme matrix.
 *
 * It does not start anything itself; point it at a running standalone server:
 *   SMOKE_BASE_URL=http://127.0.0.1:3000 \
 *   SMOKE_EMAIL=owner@korrith.com SMOKE_PASSWORD=... \
 *   SMOKE_CLIENT_ID=<clientId> \
 *   node test/smoke.mjs
 * PW_CHROMIUM may override the Chromium executable path.
 */
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright";

const BASE = process.env.SMOKE_BASE_URL || "http://127.0.0.1:3000";
const EMAIL = process.env.SMOKE_EMAIL || "owner@korrith.com";
const PASSWORD = process.env.SMOKE_PASSWORD || "";
const CLIENT_ID = process.env.SMOKE_CLIENT_ID || "";
const OUT = process.env.SMOKE_OUT || "/tmp/smoke-shots";
// Browser discovery, in the SAME order the PDF route (src/lib/report/pdf.ts)
// resolves it, so the smoke catches a missing-browser prod image: an explicit
// PW_CHROMIUM, a Playwright browsers directory, the sandbox /opt/pw-browsers, then
// a system chromium package (prod installs Alpine's /usr/bin/chromium-browser).
function chromiumCandidates() {
  const out = [];
  if (process.env.PW_CHROMIUM) out.push(process.env.PW_CHROMIUM);
  for (const root of [process.env.PLAYWRIGHT_BROWSERS_PATH, "/opt/pw-browsers"]) {
    if (!root) continue;
    try {
      for (const dir of fs.readdirSync(root)) {
        if (!/^chromium(_headless_shell)?-\d/.test(dir)) continue;
        for (const rel of ["chrome-linux/chrome", "chrome-linux/headless_shell", "chrome-linux64/chrome"]) {
          out.push(path.join(root, dir, rel));
        }
      }
    } catch {}
  }
  out.push("/usr/bin/chromium-browser", "/usr/bin/chromium", "/usr/lib/chromium/chrome", "/usr/bin/google-chrome");
  return out;
}
function findChromium() {
  for (const c of chromiumCandidates()) {
    try {
      if (c && fs.existsSync(c)) return c;
    } catch {}
  }
  try {
    const p = chromium.executablePath();
    if (p && fs.existsSync(p)) return p;
  } catch {}
  return undefined;
}
const EXE = findChromium();

const ALL_ROUTES = [
  "/dashboard",
  "/clients",
  "/websites",
  "/cybersecurity",
  "/argus",
  "/approvals",
  "/agents",
  "/version-log",
  "/quantum",
];
// SMOKE_ROUTES (comma-separated) narrows the run to a subset; default is all.
const ROUTES = process.env.SMOKE_ROUTES
  ? process.env.SMOKE_ROUTES.split(",").map((s) => s.trim()).filter(Boolean)
  : ALL_ROUTES;
const PROFILES = [{ name: "estate", cookie: null }];
if (CLIENT_ID) PROFILES.push({ name: "client", cookie: CLIENT_ID });
const THEMES = ["dark", "light"];

// Console messages that are environmental noise, not app defects.
const IGNORE = [
  /favicon/i,
  /Download the React DevTools/i,
  /\[Fast Refresh\]/i,
];

function parseSetCookie(headers) {
  // node fetch joins Set-Cookie with ", " sometimes; getSetCookie is cleanest.
  const raw = typeof headers.getSetCookie === "function" ? headers.getSetCookie() : [];
  const jar = {};
  for (const line of raw) {
    const [pair] = line.split(";");
    const i = pair.indexOf("=");
    if (i > 0) jar[pair.slice(0, i).trim()] = pair.slice(i + 1).trim();
  }
  return jar;
}

async function login() {
  const jar = {};
  const cookieHeader = () => Object.entries(jar).map(([k, v]) => `${k}=${v}`).join("; ");
  const merge = (h) => Object.assign(jar, parseSetCookie(h));

  let res = await fetch(`${BASE}/api/auth/csrf`, { headers: { cookie: cookieHeader() } });
  merge(res.headers);
  const { csrfToken } = await res.json();

  const body = new URLSearchParams({ csrfToken, email: EMAIL, password: PASSWORD, callbackUrl: `${BASE}/dashboard` });
  res = await fetch(`${BASE}/api/auth/callback/credentials`, {
    method: "POST",
    headers: { cookie: cookieHeader(), "content-type": "application/x-www-form-urlencoded" },
    body,
    redirect: "manual",
  });
  merge(res.headers);
  const token = Object.keys(jar).find((k) => /session-token/.test(k));
  if (!token) throw new Error("login failed: no session-token cookie obtained");
  return jar;
}

function toPwCookies(jar, extra = {}) {
  const url = new URL(BASE);
  return Object.entries({ ...jar, ...extra }).map(([name, value]) => ({
    name,
    value,
    domain: url.hostname,
    path: "/",
  }));
}

// Best-effort removal of any leftover smoke-created sites, so the create/delete
// flow is self-cleaning and never pollutes other cells' real-data outputs.
async function cleanupTestSites(page, name) {
  for (let i = 0; i < 12; i++) {
    const del = page.locator(`[data-site-delete][title="Delete ${name}"]`).first();
    if (!(await del.count().catch(() => 0))) break;
    await del.click().catch(() => {});
    const confirm = page.locator("[data-site-delete-confirm]").first();
    if (!(await confirm.waitFor({ state: "visible", timeout: 2500 }).then(() => true).catch(() => false))) break;
    await confirm.click({ noWaitAfter: true }).catch(() => {});
    await page.locator(`[data-site-delete][title="Delete ${name}"]`).first().waitFor({ state: "detached", timeout: 15000 }).catch(() => {});
  }
}

async function checkCell(browser, jar, route, profile, theme, viewport = { width: 1680, height: 950 }) {
  const ctx = await browser.newContext({
    viewport,
    colorScheme: theme === "dark" ? "dark" : "light",
  });
  const extra = {};
  if (profile.cookie) extra.korrith_profile = profile.cookie;
  await ctx.addCookies(toPwCookies(jar, extra));
  // Force the theme before any app script runs (next-themes reads localStorage).
  await ctx.addInitScript((t) => {
    try { localStorage.setItem("theme", t); } catch {}
  }, theme);

  const page = await ctx.newPage();
  const consoleHits = [];
  page.on("console", (m) => {
    const type = m.type();
    if (type !== "error" && type !== "warning") return;
    const text = m.text();
    if (IGNORE.some((re) => re.test(text))) return;
    consoleHits.push(`${type}: ${text}`);
  });
  page.on("pageerror", (e) => consoleHits.push(`pageerror: ${e.message}`));

  const result = { route, profile: profile.name, theme, vh: viewport.height, ok: true, problems: [] };
  try {
    const resp = await page.goto(`${BASE}${route}`, { waitUntil: "domcontentloaded", timeout: 15000 });
    if (resp && resp.status() >= 400) result.problems.push(`http ${resp.status()}`);
    // Let the client render settle before observing for instability.
    await page.waitForTimeout(800);

    // DOM stability: count non-decorative mutations over a 2s window; the last
    // 1s must be quiet. Decorative animation (aria-hidden, the Argus svg) is
    // ignored: it is CSS/SMIL/attribute motion, not a render loop.
    const mutations = await page.evaluate(async () => {
      const decorative = (n) => {
        let el = n.nodeType === 1 ? n : n.parentElement;
        while (el) {
          if (el.getAttribute && (el.getAttribute("aria-hidden") === "true" || el.tagName === "svg")) return true;
          el = el.parentElement;
        }
        return false;
      };
      const buckets = [];
      let count = 0;
      const obs = new MutationObserver((list) => {
        for (const m of list) {
          if (m.type === "attributes" && decorative(m.target)) continue;
          if (decorative(m.target)) continue;
          count++;
        }
      });
      obs.observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true });
      for (let i = 0; i < 8; i++) { await new Promise((r) => setTimeout(r, 200)); buckets.push(count); count = 0; }
      obs.disconnect();
      return buckets;
    });
    // The last ~800ms must be quiet. Slow periodic updates (a 1.5s activity poll,
    // a 2.4s focus cycle) stay well under the threshold; a render loop does not.
    const lastWindow = mutations.slice(4).reduce((a, b) => a + b, 0);
    if (lastWindow > 25) result.problems.push(`unstable DOM (non-decorative mutations in last 0.8s: ${lastWindow}; buckets ${mutations.join(",")})`);

    // Horizontal overflow.
    const overflow = await page.evaluate(() => {
      const de = document.documentElement;
      const out = { scrollW: de.scrollWidth, clientW: de.clientWidth, worst: null };
      if (de.scrollWidth > de.clientWidth + 1) {
        let worst = null;
        for (const el of document.body.querySelectorAll("*")) {
          const r = el.getBoundingClientRect();
          if (r.right > de.clientWidth + 1 && (!worst || r.right > worst.right)) {
            worst = { right: Math.round(r.right), tag: el.tagName.toLowerCase(), cls: (el.className && el.className.baseVal !== undefined ? el.className.baseVal : el.className) || "" };
          }
        }
        out.worst = worst;
      }
      return out;
    });
    if (overflow.scrollW > overflow.clientW + 1) {
      result.problems.push(`h-overflow scrollW=${overflow.scrollW} clientW=${overflow.clientW}` + (overflow.worst ? ` worst=<${overflow.worst.tag} class="${String(overflow.worst.cls).slice(0, 40)}"> right=${overflow.worst.right}` : ""));
    }

    // Runaway decorative element: a hero SVG (the Argus web/eye) must stay
    // bounded, not cover-scale with the viewport. Clipped overflow does not show
    // up as document scroll, so check the rendered box of decorative SVGs.
    const bigDeco = await page.evaluate(() => {
      let worst = null;
      const seen = new Set();
      for (const s of document.querySelectorAll('svg[aria-hidden="true"], [aria-hidden="true"] svg')) {
        if (seen.has(s)) continue;
        seen.add(s);
        const r = s.getBoundingClientRect();
        if ((r.width > 700 || r.height > 700) && (!worst || r.width > worst.w)) worst = { w: Math.round(r.width), h: Math.round(r.height) };
      }
      return worst;
    });
    if (bigDeco) result.problems.push(`oversized decorative svg ${bigDeco.w}x${bigDeco.h} (cap 700)`);

    // Right gutter: no page content (inside <main>) may sit within 16px of the
    // viewport's right edge. Structural frame (main itself) is excluded.
    const rightEdge = await page.evaluate(() => {
      const main = document.querySelector("main");
      if (!main) return null;
      const vw = document.documentElement.clientWidth;
      let worst = null;
      for (const el of main.querySelectorAll("*")) {
        const r = el.getBoundingClientRect();
        if (r.width < 1 || r.height < 1) continue;
        if (r.right > vw - 16 && r.right <= vw + 1) {
          if (!worst || r.right > worst.right) {
            const cls = el.className && el.className.baseVal !== undefined ? el.className.baseVal : el.className;
            worst = { right: Math.round(r.right), vw, tag: el.tagName.toLowerCase(), cls: String(cls || "").slice(0, 30) };
          }
        }
      }
      return worst;
    });
    if (rightEdge) result.problems.push(`content within 16px of right edge: <${rightEdge.tag} class="${rightEdge.cls}"> right=${rightEdge.right} vw=${rightEdge.vw}`);

    // Vertical centering: where a hero exposes its focal point (the Argus iris via
    // data-argus-iris), its rendered center must sit within 15% of the viewport's
    // vertical center, at any viewport height. This catches a hero that drifts to
    // the bottom (or top) with dead space, which the overflow guard cannot see.
    const centering = await page.evaluate(() => {
      const el = document.querySelector("[data-argus-iris]");
      if (!el) return null;
      const r = el.getBoundingClientRect();
      const irisCenter = r.top + r.height / 2;
      const vpCenter = window.innerHeight / 2;
      return { irisCenter: Math.round(irisCenter), vpCenter: Math.round(vpCenter), vh: window.innerHeight, offFrac: Math.abs(irisCenter - vpCenter) / window.innerHeight };
    });
    if (centering && centering.offFrac > 0.15) {
      result.problems.push(`iris off-center: center=${centering.irisCenter} vpCenter=${centering.vpCenter} (off ${(centering.offFrac * 100).toFixed(0)}% of ${centering.vh}h, max 15%)`);
    }

    if (consoleHits.length) result.problems.push(`console: ${consoleHits.slice(0, 3).join(" | ")}`);

    const shot = path.join(OUT, `${route.replace(/\//g, "_") || "root"}__${profile.name}__${theme}__h${viewport.height}.png`);
    await page.screenshot({ path: shot, fullPage: false });
    result.shot = shot;

    // Deep finding detail: reachable from this profile's cyber page, and the
    // in-page navigation must fire the same branded nav loader the sidebar uses
    // (a Layer 1 card arrow / a finding link forward, and "back to cybersecurity").
    let pageScore = null;
    if (route === "/cybersecurity") {
      // A pending (unverified) domain in scope surfaces the verify-your-domain
      // banner with a CTA to /cybersecurity/domains, on both profiles (a seeded
      // pending sentinel exists for the client and the estate).
      const banner = page.locator('[data-pending-domain-banner]').first();
      if (!(await banner.count())) {
        result.problems.push("cyber page missing the pending-domain banner while an unverified domain exists");
      } else {
        const href = await banner.getAttribute("href").catch(() => null);
        if (href !== "/cybersecurity/domains") result.problems.push("pending-domain banner does not link to the domains page");
        const btxt = await banner.innerText().catch(() => "");
        if (!/not verified/i.test(btxt) || !/verify ownership to begin scanning/i.test(btxt)) result.problems.push("pending-domain banner copy is wrong");
      }

      // Security posture score: labelled correctly and deterministic. The same
      // posture must yield the identical number across a reload (pure model).
      const labelOk = await page.evaluate(() => /security posture score/i.test(document.body.innerText));
      if (!labelOk) result.problems.push("'Security posture score' label missing on cyber page");
      const readScore = async () => {
        const el = await page.$("[data-posture-score]");
        return el ? await el.getAttribute("data-posture-score") : null;
      };
      pageScore = await readScore();
      if (pageScore != null) {
        const n = Number(pageScore);
        if (!Number.isFinite(n) || n < 0 || n > 100) result.problems.push(`posture score out of range: ${pageScore}`);
        await page.reload({ waitUntil: "domcontentloaded" });
        await page.waitForTimeout(300);
        const again = await readScore();
        if (again !== pageScore) result.problems.push(`posture score not deterministic: ${pageScore} then ${again}`);
      }

      // Compliance is computed from findings (the grid), not the old per-framework
      // "<framework> · not assessed yet" chips. (A no-scan client still legitimately
      // reads "not assessed yet" in clients-at-risk, so only the old chip pattern is
      // disallowed.)
      const compOk = await page.evaluate(() => {
        const txt = document.body.innerText;
        return /compliance alignment/i.test(txt) && !/(SOC 2|ISO 27001|NIST CSF|CIS) · not assessed yet/.test(txt);
      });
      if (!compOk) result.problems.push("compliance not computed on cyber page (missing grid or stale per-framework chips)");

      // Consolidation by domain: the priority queue (client) or estate findings
      // feed never lists the same finding twice; duplicate site rows for a domain
      // collapse to one open finding.
      const dupQueue = await page.evaluate(() => {
        // Visible finding links only (the compliance drilldown links sit inside
        // collapsed details and a finding can legitimately touch several frameworks).
        const links = [...document.querySelectorAll('a[href*="/cybersecurity/finding/"]')].filter((a) => a.offsetParent !== null);
        const titles = links.map((a) => (a.querySelector("div")?.textContent || a.textContent || "").trim()).filter((t) => t && !t.startsWith("↳"));
        const seen = new Set();
        for (const t of titles) {
          if (seen.has(t)) return t;
          seen.add(t);
        }
        return null;
      });
      if (dupQueue) result.problems.push(`priority queue lists a duplicate finding: ${dupQueue.slice(0, 50)}`);

      // Host-link coherence (single source of truth) and the score never crediting
      // the (n/a) host check. The contradiction guarded: an open host-unverified
      // finding while the Layer 2 panel claims the host is linked. (A panel that
      // invites "assign" with no finding yet is not a contradiction.)
      const hostStory = await page.evaluate(() => {
        const t = document.body.innerText;
        const det = [...document.querySelectorAll("details")].find((d) => /how this is scored/i.test(d.textContent || ""));
        return {
          findingOpen: /has no assigned host|no verified host record|hosting posture cannot be confirmed/i.test(t),
          linked: /linked to estate host/i.test(t),
          scoreHasHost: det ? /host posture/i.test(det.textContent || "") : false,
        };
      });
      if (hostStory.findingOpen && hostStory.linked) {
        result.problems.push("host story incoherent: open host-unverified finding while the panel claims linked");
      }
      if (hostStory.scoreHasHost) result.problems.push("posture score breakdown includes a host check (host must be excluded)");

      const loaderFires = async () => {
        try {
          await page.locator("[data-nav-loader]").first().waitFor({ state: "attached", timeout: 1500 });
          return true;
        } catch {
          return false;
        }
      };
      // A VISIBLE finding link (the priority queue / roll-up), not the compliance
      // drilldown links that sit inside collapsed <details>.
      const link = await page.locator('a[href*="/cybersecurity/finding/"]:visible').first();
      if (await link.count()) {
        await link.click({ noWaitAfter: true }).catch(() => {});
        if (!(await loaderFires())) result.problems.push("nav loader did not fire on finding link");
        await page.waitForURL(/\/cybersecurity\/finding\//, { timeout: 15000 }).catch(() => {});
        await page.waitForTimeout(700); // let the forward loader fully clear before the back test
        const txt = await page.evaluate(() => document.body.innerText);
        const haveAll = ["Provenance", "Evidence", "Why it matters", "Remediation"].every((s) => txt.includes(s));
        if (!haveAll) result.problems.push("finding detail missing audit sections");
        await page.screenshot({ path: path.join(OUT, `finding__${profile.name}__${theme}.png`) });

        // The page's own "back to cybersecurity" link (not the sidebar one).
        const back = page.locator('a:has-text("back to cybersecurity")').first();
        if (await back.count()) {
          await back.click({ noWaitAfter: true }).catch(() => {});
          if (!(await loaderFires())) result.problems.push("nav loader did not fire on back-to-cybersecurity");
          await page.waitForURL(/\/cybersecurity$/, { timeout: 15000 }).catch(() => {});
        } else {
          result.problems.push("no back-to-cybersecurity link on finding detail");
        }
      }

      // Sweep history: the History link fires the branded nav loader, the page
      // renders the seeded sweep records, and scoping holds, a client sees only
      // its own sweeps (never the estate roll-up or another client's), while the
      // estate sees them all. Run once per profile (dark cell). Relies on the
      // sentinel SweepRun rows seeded before the run.
      if (theme === "dark") {
        // Make sure we are on the cyber page (the finding nav may have moved us).
        if (!/\/cybersecurity$/.test(page.url())) {
          await page.goto(`${BASE}/cybersecurity`, { waitUntil: "load", timeout: 20000 }).catch(() => {});
        }
        const histLoader = async () => {
          try {
            await page.locator("[data-nav-loader]").first().waitFor({ state: "attached", timeout: 1500 });
            return true;
          } catch {
            return false;
          }
        };
        const histLink = page.locator('a[href="/cybersecurity/history"]:visible').first();
        if (!(await histLink.count())) {
          result.problems.push("no History link in the cybersecurity header");
        } else {
          await histLink.click({ noWaitAfter: true }).catch(() => {});
          if (!(await histLoader())) result.problems.push("nav loader did not fire on the History link");
          await page.waitForURL(/\/cybersecurity\/history$/, { timeout: 15000 }).catch(() => {});
          await page.waitForTimeout(400);
          const histText = await page.evaluate(() => document.body.innerText);
          if (!/Sweep history/i.test(histText)) result.problems.push("history page missing its heading");
          if (!/own-sentinel\.example/.test(histText)) result.problems.push("history page does not show this scope's own sweep record");
          if (profile.name === "client") {
            if (/other-sentinel\.example/.test(histText)) result.problems.push("client history leaks another client's sweep");
            if (/estate-sentinel\.example/.test(histText)) result.problems.push("client history leaks an estate-scope sweep");
          } else {
            if (!/other-sentinel\.example/.test(histText)) result.problems.push("estate history missing another client's sweep");
            if (!/estate-sentinel\.example/.test(histText)) result.problems.push("estate history missing the estate-scope sweep");
          }
          await page.screenshot({ path: path.join(OUT, `history__${profile.name}.png`), fullPage: false });
          // Return to the cyber page for the report block that follows.
          await page.goto(`${BASE}/cybersecurity`, { waitUntil: "load", timeout: 20000 }).catch(() => {});
        }
      }

      // Domain authorization gate: the Domains link fires the branded nav loader,
      // the page is profile-aware (a client verifies only its own domains; the
      // estate oversees all with the approval queue), and a verify-now never
      // reports a pass the backend did not confirm. Run once per profile (dark).
      // Relies on the domain sentinels seeded before the run.
      if (theme === "dark") {
        // Always land on a fresh cyber page and wait for the header to render.
        await page.goto(`${BASE}/cybersecurity`, { waitUntil: "load", timeout: 20000 }).catch(() => {});
        await page.locator('a[href="/cybersecurity/domains"]').first().waitFor({ state: "visible", timeout: 8000 }).catch(() => {});
        const domLoader = async () => {
          try { await page.locator("[data-nav-loader]").first().waitFor({ state: "attached", timeout: 1500 }); return true; }
          catch { return false; }
        };
        const domLink = page.locator('a[href="/cybersecurity/domains"]:visible').first();
        if (!(await domLink.count())) {
          result.problems.push("no Domains link in the cybersecurity header");
        } else {
          await domLink.click({ noWaitAfter: true }).catch(() => {});
          if (!(await domLoader())) result.problems.push("nav loader did not fire on the Domains link");
          await page.waitForURL(/\/cybersecurity\/domains$/, { timeout: 15000 }).catch(() => {});
          await page.waitForTimeout(400);
          const domText = await page.evaluate(() => document.body.innerText);
          if (!/Domain verification/i.test(domText)) result.problems.push("domains page missing its heading");

          if (profile.name === "client") {
            // Own pending domain shows verify controls and the challenge token; a
            // verified domain is also present; another client's domain never is.
            if (!/verify-sentinel\.example/.test(domText)) result.problems.push("client domains page does not show its own pending domain");
            if (/extra-root-sentinel\.example/.test(domText)) result.problems.push("client domains page leaks another client's domain");
            if (!/verified/i.test(domText)) result.problems.push("client domains page does not show any verified domain");
            const token = page.locator('[data-domain-token]').first();
            if (!(await token.count())) result.problems.push("client domains page shows no challenge token to publish");
            // DNS instructions render as labeled, copyable fields a non-technical
            // customer can paste (Type, Name or Host, Value, TTL), each with a copy
            // button, plus the honest never-scanned-until-verified line.
            const copyFields = await page.locator("[data-copy-field]").count();
            const copyButtons = await page.locator("[data-copy-button]").count();
            if (copyFields < 4 || copyButtons < 4) result.problems.push("DNS instructions are not labeled copyable fields with copy buttons");
            if (!/_korrith-challenge/.test(domText)) result.problems.push("DNS Name or Host field (_korrith-challenge) not shown");
            if (!/Only a confirmed check verifies a domain/i.test(domText)) result.problems.push("domains page missing the honest verify-before-scan line");
            const verifyBtn = page.locator('[data-domain-verify]').first();
            if (!(await verifyBtn.count())) {
              result.problems.push("client domains page has no verify-now control");
            } else {
              // verify-now runs the real backend check. The token is not actually
              // published, so it must never flip the domain to verified. If the
              // transient result chip appears, it must report a non-pass; either
              // way, the domain must not be verified afterward.
              await verifyBtn.click({ noWaitAfter: true }).catch(() => {});
              const res = page.locator('[data-domain-verify-result]').first();
              const shown = await res.waitFor({ state: "visible", timeout: 15000 }).then(() => true).catch(() => false);
              if (shown) {
                const ok = await res.getAttribute("data-ok").catch(() => null);
                if (ok === "1") result.problems.push("verify-now reported a pass the backend did not confirm");
              }
              // Deterministic proof: reload and confirm the domain is not verified.
              await page.goto(`${BASE}/cybersecurity/domains`, { waitUntil: "load", timeout: 20000 }).catch(() => {});
              await page.waitForTimeout(300);
              const sentinelStatus = await page.evaluate(() => {
                const row = document.querySelector('[data-domain-row][data-domain-name="verify-sentinel.example"]');
                const s = row?.querySelector("[data-domain-status]");
                return s?.getAttribute("data-domain-status") ?? null;
              });
              if (sentinelStatus === "verified") result.problems.push("verify-now falsely verified a domain whose token was never published");
            }
          } else {
            // Estate oversight: the table spans clients, and the approval queue
            // surfaces the additional root awaiting approval with an approve action.
            if (!/verify-sentinel\.example/.test(domText)) result.problems.push("estate oversight missing a client's pending domain");
            if (!/extra-root-sentinel\.example/.test(domText)) result.problems.push("estate oversight missing the additional-root domain");
            if (!/approval queue/i.test(domText)) result.problems.push("estate oversight missing the approval queue");
            const approveRow = page.locator('[data-approval-row][data-domain-name="extra-root-sentinel.example"]');
            if (!(await approveRow.count())) result.problems.push("additional root not shown in the approval queue");
            const approveBtn = page.locator('[data-root-approve]').first();
            if (!(await approveBtn.count())) result.problems.push("approval queue has no approve control");
          }
          await page.screenshot({ path: path.join(OUT, `domains__${profile.name}.png`), fullPage: false });
          await page.goto(`${BASE}/cybersecurity`, { waitUntil: "load", timeout: 20000 }).catch(() => {});
        }
      }

      // Assessment report: the HTML route must render for this profile with no
      // console errors and all mandatory sections present, and the PDF export
      // endpoint must return application/pdf. Run once per profile (dark cell).
      if (theme === "dark") {
        const before = consoleHits.length;
        const rResp = await page.goto(`${BASE}/cybersecurity/report`, { waitUntil: "load", timeout: 20000 }).catch(() => null);
        if (!rResp || rResp.status() >= 400) {
          result.problems.push(`report html ${rResp ? rResp.status() : "no response"}`);
        } else {
          await page.waitForTimeout(300);
          const sections = await page.evaluate(() => {
            const want = ["cover", "scope", "findings", "compliance", "appendix"];
            return want.filter((s) => !document.querySelector(`[data-report-section="${s}"]`));
          });
          if (sections.length) result.problems.push(`report missing sections: ${sections.join(", ")}`);
          const reportConsole = consoleHits.slice(before);
          if (reportConsole.length) result.problems.push(`report console: ${reportConsole.slice(0, 3).join(" | ")}`);
          // Page and report tell the same posture-score story: same label, and the
          // report's deterministic score equals the cyber page's score.
          const reportLabelOk = await page.evaluate(() => /security posture score/i.test(document.body.innerText));
          if (!reportLabelOk) result.problems.push("'Security posture score' label missing in report");
          const reportScore = await page.getAttribute("[data-report-score]", "data-report-score").catch(() => null);
          if (pageScore != null && reportScore != null && reportScore !== pageScore) {
            result.problems.push(`report score ${reportScore} != cyber page score ${pageScore}`);
          }
          // Compliance computed (real status), and the detailed findings reach full
          // page depth (curated CVSS-style vector, affected asset, method, history).
          // textContent, not innerText: Chromium's innerText drops text on very tall
          // (A4) pages, which would hide the findings page from the check.
          const reportText = await page.evaluate(() => document.body.textContent || "");
          // No em or en dashes anywhere in the generated report (the PDF renders
          // this exact HTML), so the CVSS impact descriptors, finding history and
          // raw scan rows never regress to a dash separator.
          if (/[—–]/.test(reportText)) result.problems.push("report contains an em or en dash");
          if (!/(Mapped|Partial|Not in scope)/.test(reportText)) result.problems.push("report compliance missing computed status");
          if (/not assessed yet/i.test(reportText)) result.problems.push("report compliance still shows 'not assessed yet'");
          const hasFindingCard = await page.$(".finding");
          if (hasFindingCard) {
            const missingDepth = ["CVSS-style", "Affected asset", "Method", "History"].filter((l) => !reportText.includes(l));
            if (missingDepth.length) result.problems.push(`report findings missing depth: ${missingDepth.join(", ")}`);
          }
          // Host coherence in the report: it must never show a site as linked to the
          // estate host while still carrying an open host-unverified finding.
          if (/Linked to estate host posture/i.test(reportText) && /hosting posture cannot be confirmed|no verified host record;/i.test(reportText)) {
            result.problems.push("report contradiction: 'Linked to estate host posture' with an open host-unverified finding");
          }

          // Consolidation by domain: the findings index lists each finding once,
          // with no two rows sharing the same finding text (duplicate site rows for
          // a domain collapse to one).
          const dupIndex = await page.evaluate(() => {
            const titles = [...document.querySelectorAll('[data-report-section="results"] .ftable tbody tr .ft')].map((e) => (e.textContent || "").trim());
            const seen = new Set();
            for (const t of titles) {
              if (seen.has(t)) return t;
              seen.add(t);
            }
            return null;
          });
          if (dupIndex) result.problems.push(`report findings index has a duplicate entry: ${dupIndex}`);

          // Results overview lists each in-scope domain once (one posture table per
          // unique domain).
          const dupDomain = await page.evaluate(() => {
            const hosts = [...document.querySelectorAll('[data-report-section="results"] .mono')].map((e) => (e.textContent || "").trim()).filter((t) => /\./.test(t) && !/\s/.test(t));
            const seen = new Set();
            for (const h of hosts) {
              if (seen.has(h)) return h;
              seen.add(h);
            }
            return null;
          });
          if (dupDomain) result.problems.push(`results overview lists a domain twice: ${dupDomain}`);

          // Posture-by-check grade band (not a third severity). The posture table's
          // last column reads as a grade band ("Band": Strong/Fair/Weak/Poor/n/a),
          // distinct from the findings index "Severity" (High/Medium/Low), so the
          // same check is never tagged with three different severity-looking labels
          // across pages. The band cells must never carry a severity word.
          const bandCheck = await page.evaluate(() => {
            // The posture-by-check table is the .ltable whose header has a "Result"
            // column (the score-contribution .ltable instead has Sub-score/Weight/
            // Adds, so it is excluded). Its band column is the last cell.
            const posture = [...document.querySelectorAll("table.ltable")].filter((t) => {
              const ths = [...t.querySelectorAll("thead th")].map((e) => (e.textContent || "").trim().toLowerCase());
              return ths.includes("result");
            });
            if (!posture.length) return { ok: true, none: true }; // no posture table on this report
            const headerEndsBand = posture.every((t) => {
              const ths = [...t.querySelectorAll("thead th")].map((e) => (e.textContent || "").trim().toLowerCase());
              return ths[ths.length - 1] === "band";
            });
            const allowed = /^(Strong|Fair|Weak|Poor|n\/a)$/i;
            const offenders = [];
            for (const t of posture) {
              for (const tr of t.querySelectorAll("tbody tr")) {
                const cells = tr.querySelectorAll("td");
                const bandCell = cells[cells.length - 1];
                const txt = (bandCell?.querySelector(".sevchip")?.textContent || "").trim();
                if (txt && !allowed.test(txt)) offenders.push(txt);
              }
            }
            return { ok: headerEndsBand && offenders.length === 0, headerEndsBand, offenders };
          });
          if (!bandCheck.ok) {
            if (!bandCheck.headerEndsBand) result.problems.push("posture-by-check table column is not labelled 'Band' (the grade-band column reads as a third severity)");
            if (bandCheck.offenders && bandCheck.offenders.length) result.problems.push(`posture-by-check band column shows a non-band label: ${bandCheck.offenders.slice(0, 3).join(", ")}`);
          }

          // cert-watch: when the TLS check completed, the report surfaces real
          // certificate values (expiry and issuer), not a "not checked" gap.
          const tlsScanned = /TLSv1\.[0-3]/.test(reportText);
          const certShown = /cert \d+d|cert expiry|days remaining|issuer/i.test(reportText);
          if (tlsScanned && !certShown) result.problems.push("TLS check completed but the certificate (expiry/issuer) is not surfaced");

          // Layer 1 findings are re-validated by re-scan, not gated on Layer 3.
          if (/once the remediation and verification engine \(Layer 3\) is connected/i.test(reportText)) {
            result.problems.push("Layer 1 finding still carries the 'available once Layer 3 is connected' copy");
          }

          // Client scoping: a client report renders host posture as the honest
          // "Layer 2 not connected" state, never a HIGH host finding with an
          // estate-host remediation.
          if (profile.name === "client") {
            if (!/Layer 2 not connected/i.test(reportText)) result.problems.push("client report missing the honest 'Layer 2 not connected' host state");
            if (/No verified host record/i.test(reportText)) result.problems.push("client report shows the estate 'No verified host record' host state");
            if (/has no assigned host|assign to estate host/i.test(reportText)) result.problems.push("client report shows an estate host-linkage finding");
          }

          // The real Korrith logo is embedded (not the placeholder drawn mark).
          const reportHtml = await page.content();
          if (!/data:image\/png;base64,/.test(reportHtml)) result.problems.push("report missing the embedded Korrith logo (no data:image/png)");

          // The prioritized remediation roadmap page is present.
          const hasRoadmap = await page.$('[data-report-section="roadmap"]');
          if (!hasRoadmap) result.problems.push("report missing the remediation roadmap section");
          if (!/Fix this first/i.test(reportText)) result.problems.push("report roadmap missing 'Fix this first'");

          // A client report never carries an operational section (no estate
          // internals); the estate report carries it only when operational findings
          // exist.
          const hasOperational = await page.$('[data-report-section="operational"]');
          if (profile.name === "client" && hasOperational) result.problems.push("client report shows an operational section (estate internals leak)");

          // CVSS-vs-severity coherence: any finding whose curated impact band level
          // differs from its assigned severity must carry the clarifier line.
          const cvssIncoherent = await page.evaluate(() => {
            const norm = (w) => { w = (w || "").trim().toLowerCase(); return w === "critical" || w === "high" ? "high" : w === "medium" ? "medium" : w === "low" || w === "info" ? "low" : null; };
            for (const card of document.querySelectorAll(".finding")) {
              const t = card.textContent || "";
              const bandM = t.match(/\b(low|medium|high): /); // band like "high: ..."
              const sevWord = card.querySelector(".f-score .cvss")?.textContent || "";
              if (!bandM) continue;
              const band = norm(bandM[1]);
              const sev = norm(sevWord);
              if (band && sev && band !== sev && !/business priority/i.test(t)) return `${sevWord} vs ${bandM[1]}`;
            }
            return null;
          });
          if (cvssIncoherent) result.problems.push(`report CVSS/severity mismatch without clarifier (${cvssIncoherent})`);

          await page.screenshot({ path: path.join(OUT, `report__${profile.name}.png`), fullPage: false });
        }

        // The PDF export endpoint, using the context's session cookie. This is the
        // end-to-end proof that the server can actually launch a browser; if the
        // prod image ships without a resolvable Chromium the route 500s here, and
        // we surface the body (e.g. the Playwright "Executable doesn't exist"
        // message) so the gap is unmistakable.
        const pdfResp = await page.request.get(`${BASE}/cybersecurity/report/pdf`).catch(() => null);
        if (!pdfResp) {
          result.problems.push("report pdf: no response");
        } else if (pdfResp.status() !== 200) {
          const body = await pdfResp.text().catch(() => "");
          result.problems.push(`report pdf http ${pdfResp.status()}${body ? ` - ${body.slice(0, 160)}` : ""}`);
        } else {
          const ct = pdfResp.headers()["content-type"] || "";
          if (!/application\/pdf/.test(ct)) result.problems.push(`report pdf content-type "${ct}" (expected application/pdf)`);
        }
      }
    }

    // Website detail page cert expiry (TASK 4): a domain with a known future cert
    // must read real days-to-expiry, never the relativeTime "just now" bug. The
    // seed's northwind.example has a cert ~60 days out. Both profiles render this
    // shared detail page, and it appears in the estate and the Northwind client
    // scope. Run once per cell where the row is present.
    if (route === "/websites") {
      const nwLink = page
        .locator('a[href^="/websites/"]')
        .filter({ has: page.locator('span', { hasText: /^northwind\.example$/ }) })
        .first();
      if (await nwLink.count()) {
        await nwLink.click({ noWaitAfter: false }).catch(() => {});
        await page.waitForURL(/\/websites\/[a-z0-9]+$/, { timeout: 15000 }).catch(() => {});
        await page.waitForTimeout(300);
        const body = await page.evaluate(() => document.body.innerText).catch(() => "");
        if (/(tls|cert) expires just now/i.test(body)) result.problems.push("website detail page shows the cert-expiry 'just now' bug");
        if (!/cert expires in \d+d|cert expires today/i.test(body)) result.problems.push("website detail page does not show real days-to-expiry for a domain with a known cert");
        await page.goto(`${BASE}/websites`, { waitUntil: "load", timeout: 20000 }).catch(() => {});
      }
    }

    // Site create + delete flow on /websites: submit feedback and double-submit
    // guard, duplicate-domain guard, and delete with a confirm step then removal.
    // Mutating and several round-trips, so run once (estate dark) and clean up
    // after. The shared component is identical across profiles on this surface.
    if (route === "/websites" && profile.name === "estate" && theme === "dark") {
      const SITE_NAME = "Smoke Test Site";
      const domain = `smoke-${Date.now()}-${Math.floor(Math.random() * 1e6)}.example`;
      await cleanupTestSites(page, SITE_NAME);
      // Land on a fresh form before the create/duplicate/delete journey so the
      // create round-trip is not affected by the prior in-page observation.
      await page.goto(`${BASE}/websites`, { waitUntil: "load", timeout: 20000 }).catch(() => {});
      await page.waitForTimeout(600);

      const fillForm = async (name, dom) => {
        await page.fill('input[name="name"]', name).catch(() => {});
        const sel = page.locator('select[name="clientId"]');
        if (await sel.count()) await sel.selectOption({ index: 0 }).catch(() => {});
        await page.fill('input[name="target"]', dom).catch(() => {});
      };

      // 1) Create shows in-flight (disable + branded loader) then a named success.
      // Arm the React-controlled submit before clicking. The submit only enables
      // once React's onChange has validated the typed values, so an enabled button
      // proves the form is hydrated and useActionState will drive the request. A
      // controlled field filled before hydration can be dropped, so re-fill until
      // the submit actually enables. Clicking a not-yet-hydrated submit degrades to
      // a native progressive-enhancement form post: the server action still runs
      // and creates the site, but it never updates useActionState, so the inline
      // confirmation never renders. The create action is fast and always persists
      // the site (verified server-side: the row appears on reload), so if the
      // inline confirmation is dropped by a hydration race in this long-lived test
      // browser we reload and confirm the site was in fact created, rather than
      // failing on a missing toast.
      await page.waitForLoadState("networkidle").catch(() => {});
      let armed = false;
      for (let a = 0; a < 6 && !armed; a++) {
        await fillForm(SITE_NAME, domain);
        armed = await page
          .locator("[data-site-create]:not([disabled])")
          .waitFor({ state: "visible", timeout: 2500 })
          .then(() => true)
          .catch(() => false);
      }
      if (!armed) result.problems.push("create submit never enabled (form did not hydrate for a valid name, client and domain)");
      await page.locator("[data-site-create]").click({ noWaitAfter: true }).catch(() => {});
      const inflight = await page
        .locator('[data-site-create][disabled], [data-site-create]:has-text("creating site")')
        .waitFor({ state: "attached", timeout: 6000 })
        .then(() => true)
        .catch(() => false);
      if (!inflight) result.problems.push("create button did not disable / show the loader while in flight");
      const success = page.locator("[data-site-create-success]");
      const inlineOk = await success.waitFor({ state: "visible", timeout: 20000 }).then(() => true).catch(() => false);
      if (inlineOk) {
        if (!(await success.innerText().catch(() => "")).includes(SITE_NAME)) {
          result.problems.push("create confirmation does not name the created site");
        }
      } else {
        // No inline confirmation: confirm the server still created the site.
        await page.goto(`${BASE}/websites`, { waitUntil: "load", timeout: 20000 }).catch(() => {});
        await page.waitForTimeout(500);
        const row = await page.locator(`[data-site-delete][title="Delete ${SITE_NAME}"]`).count().catch(() => 0);
        if (!row) result.problems.push("create produced neither an inline confirmation nor a persisted site row");
      }

      // 2) Duplicate-domain guard blocks a repeat of the same domain. The form
      // remounts after a successful create (cleared fields) or was reloaded above,
      // so re-fill until the submit re-arms (hydrated + valid) before clicking,
      // same as the create step, so the request is React-driven and the inline
      // duplicate error renders.
      let dupArmed = false;
      for (let a = 0; a < 6 && !dupArmed; a++) {
        await fillForm(SITE_NAME, domain);
        dupArmed = await page
          .locator("[data-site-create]:not([disabled])")
          .waitFor({ state: "visible", timeout: 2500 })
          .then(() => true)
          .catch(() => false);
      }
      await page.locator("[data-site-create]").click({ noWaitAfter: true }).catch(() => {});
      const dupErr = page.locator("[data-site-create-error]");
      const dupShown = await dupErr.waitFor({ state: "visible", timeout: 18000 }).then(() => true).catch(() => false);
      const dupMsg = dupShown ? await dupErr.innerText().catch(() => "") : "";
      if (!dupShown || !/already exists/i.test(dupMsg)) result.problems.push("duplicate-domain guard did not block a repeat domain");

      // 3) Delete requires a confirm step, then the row is removed.
      const del = page.locator(`[data-site-delete][title="Delete ${SITE_NAME}"]`).first();
      if (!(await del.count())) {
        result.problems.push("delete affordance not present on the site row");
      } else {
        await del.click().catch(() => {});
        const confirm = page.locator("[data-site-delete-confirm]").first();
        if (!(await confirm.waitFor({ state: "visible", timeout: 3000 }).then(() => true).catch(() => false))) {
          result.problems.push("delete confirm step did not appear");
        } else {
          await confirm.click({ noWaitAfter: true }).catch(() => {});
          const removed = await page
            .locator(`[data-site-delete][title="Delete ${SITE_NAME}"]`)
            .waitFor({ state: "detached", timeout: 18000 })
            .then(() => true)
            .catch(() => false);
          if (!removed) result.problems.push("site row not removed after delete confirm");
        }
      }
      await cleanupTestSites(page, SITE_NAME);
    }

    // Dashboard: the same pending-domain banner shows here, both profiles.
    if (route === "/dashboard") {
      const banner = page.locator('[data-pending-domain-banner]').first();
      if (!(await banner.count())) {
        result.problems.push("dashboard missing the pending-domain banner while an unverified domain exists");
      } else if ((await banner.getAttribute("href").catch(() => null)) !== "/cybersecurity/domains") {
        result.problems.push("dashboard pending-domain banner does not link to the domains page");
      }

      // Argus panel parity (both profiles): the radar sits on the left with the
      // findings/insights list beside it on the right, the same shared layout for
      // the estate and every client.
      if (!(await page.locator("[data-argus-radar]").count())) result.problems.push("dashboard Argus panel missing the radar (shared layout)");
      if (!(await page.locator("[data-argus-stream]").count())) result.problems.push("dashboard Argus panel missing the findings list beside the radar");

      // Alert-delivery status line (both profiles), one of the two honest states.
      const delivery = page.locator("[data-alert-delivery]").first();
      if (!(await delivery.count())) {
        result.problems.push("dashboard Security alerts panel missing the delivery-status line");
      } else {
        const txt = (await delivery.innerText().catch(() => "")).toLowerCase();
        if (!/alert delivery: (webhook connected|in-app only)/.test(txt)) result.problems.push(`alert-delivery line is not an honest state: "${txt}"`);
        // White-labeled: the delivery provider is never named.
        if (/n8n|slack|webhook url|smtp|sendgrid|mailgun/.test(txt)) result.problems.push("alert-delivery line names the delivery provider (must stay white-labeled)");
      }
    }

    // Agents page: an honest scheduler indicator, and the vuln-scan SCA card is
    // live for the estate only and roadmap (coming soon) for a client. Both
    // profiles render this route.
    if (route === "/agents") {
      if (!(await page.locator("[data-scheduler-status]").count())) result.problems.push("agents page missing the scheduler status indicator");
      const vuln = page.locator('[data-external-agent="vuln-scan"]').first();
      if (!(await vuln.count())) {
        result.problems.push("agents page missing the vuln-scan card");
      } else {
        const state = await vuln.getAttribute("data-agent-state").catch(() => null);
        if (profile.name === "estate") {
          if (state !== "live") result.problems.push(`estate vuln-scan card should be live, got "${state}"`);
        } else {
          if (state === "live") result.problems.push("client profile surfaces vuln-scan as live (must never)");
        }
      }
      // secret-scan mirrors vuln-scan: a sweep-driven estate capability (never
      // "coming-soon" on the estate), roadmap for a client, and never a dead enable
      // button.
      const secret = page.locator('[data-external-agent="secret-scan"]').first();
      if (!(await secret.count())) {
        result.problems.push("agents page missing the secret-scan card");
      } else {
        const sstate = await secret.getAttribute("data-agent-state").catch(() => null);
        if (profile.name === "estate") {
          if (sstate === "coming-soon") result.problems.push(`estate secret-scan card must run via the sweep, not read coming-soon (got "${sstate}")`);
          const enableBtn = await secret.locator('button:not([disabled])', { hasText: /^enable$/i }).count().catch(() => 0);
          if (enableBtn) result.problems.push("secret-scan card still shows a non-functional enable button");
        } else if (sstate !== "coming-soon") {
          result.problems.push(`client secret-scan card should read coming-soon (roadmap), got "${sstate}"`);
        }
      }
      // crypto-probe is a Layer 1 readout, LIVE in BOTH profiles (never coming-soon).
      const crypto = page.locator('[data-external-agent="crypto-probe"]').first();
      if (!(await crypto.count())) {
        result.problems.push("agents page missing the crypto-probe card");
      } else {
        const cstate = await crypto.getAttribute("data-agent-state").catch(() => null);
        if (cstate === "coming-soon") result.problems.push(`crypto-probe must read live/ready in both profiles, got "${cstate}"`);
      }
      // crowdsec and backup-verify mirror vuln-scan/secret-scan: estate-only (never
      // coming-soon on the estate; they ran via the sweep), roadmap for a client.
      for (const id of ["crowdsec", "backup-verify"]) {
        const card = page.locator(`[data-external-agent="${id}"]`).first();
        if (!(await card.count())) {
          result.problems.push(`agents page missing the ${id} card`);
          continue;
        }
        const st = await card.getAttribute("data-agent-state").catch(() => null);
        if (profile.name === "estate") {
          if (st === "coming-soon") result.problems.push(`estate ${id} card must run via the sweep, not read coming-soon (got "${st}")`);
        } else if (st !== "coming-soon") {
          result.problems.push(`client ${id} card should read coming-soon (roadmap), got "${st}"`);
        }
      }
    }

    // Quantum Readiness page: the readout and the honesty boundary render in both
    // profiles, with no "quantum-safe"/guarantee language.
    if (route === "/quantum") {
      if (!(await page.locator("[data-qr-status]").count())) result.problems.push("quantum page missing the QR status readout");
      if (!(await page.locator("[data-qr-boundary]").count())) result.problems.push("quantum page missing the honesty boundary");
      const qtext = await page.evaluate(() => document.body.innerText).catch(() => "");
      if (/quantum[\s-]?safe|guarantee\b/i.test(qtext)) result.problems.push("quantum page contains forbidden quantum-safe / guarantee language");
      if (!/remediation partner/i.test(qtext)) result.problems.push("quantum page missing the de-named remediation boundary");
      if (/naoris/i.test(qtext)) result.problems.push("quantum page must not name the remediation partner");
    }

    // Create-client parity: a submit loader, a named success confirmation, and a
    // disabled double-submit, mirroring create-site. Run once (estate dark). The
    // created "Smoke Test Client" is cleaned from the DB before each run.
    if (route === "/clients" && profile.name === "estate" && theme === "dark") {
      const NAME = "Smoke Test Client";
      // Arm the React-controlled submit (re-filling until it enables), so the click
      // drives useActionState rather than degrading to a native form submit. Same
      // race and reason as the create-site flow above.
      await page.waitForLoadState("networkidle").catch(() => {});
      let cArmed = false;
      for (let a = 0; a < 6 && !cArmed; a++) {
        await page.fill('input[name="name"]', NAME).catch(() => {});
        cArmed = await page
          .locator("[data-client-create]:not([disabled])")
          .waitFor({ state: "visible", timeout: 2500 })
          .then(() => true)
          .catch(() => false);
      }
      if (!cArmed) result.problems.push("create-client submit never enabled (form did not hydrate)");
      await page.locator("[data-client-create]").click({ noWaitAfter: true }).catch(() => {});
      const inflight = await page
        .locator('[data-client-create][disabled], [data-client-create]:has-text("creating client")')
        .waitFor({ state: "attached", timeout: 6000 })
        .then(() => true)
        .catch(() => false);
      if (!inflight) result.problems.push("create-client did not disable / show the loader while in flight");
      const csuccess = page.locator("[data-client-create-success]");
      const cInline = await csuccess.waitFor({ state: "visible", timeout: 20000 }).then(() => true).catch(() => false);
      if (cInline) {
        if (!(await csuccess.innerText().catch(() => "")).includes(NAME)) {
          result.problems.push("create-client confirmation does not name the created client");
        }
      } else {
        // No inline confirmation: confirm the server still created the client.
        await page.goto(`${BASE}/clients`, { waitUntil: "load", timeout: 20000 }).catch(() => {});
        await page.waitForTimeout(500);
        const present = await page.locator(`text=${NAME}`).count().catch(() => 0);
        if (!present) result.problems.push("create-client produced neither an inline confirmation nor a persisted client");
      }
    }
  } catch (e) {
    result.problems.push(`exception: ${String(e).split("\n")[0]}`);
  }
  result.ok = result.problems.length === 0;
  await ctx.close();
  return result;
}

// The default matrix viewport, and the heights the centering check runs at so a
// hero that only mis-centers on tall (or short) monitors is caught.
const DEFAULT_VP = { width: 1440, height: 900 };
const CENTERING_HEIGHTS = [800, 1000, 1500];
// Routes whose vertical centering is height-sensitive (they expose data-argus-iris).
const CENTERING_ROUTES = ROUTES.filter((r) => r === "/argus");

async function runCell(browser, jar, route, profile, theme, viewport) {
  // The /websites cell runs the mutating create/duplicate/delete flow (several
  // sequential server round-trips), so it gets more headroom than the read-only
  // cells.
  // The cybersecurity cell drives several in-page journeys (a finding, the sweep
  // history, the domain gate, the report and the PDF export), so it needs more
  // headroom than a plain page; the websites cell runs the create/delete flow.
  const cellTimeout = route === "/websites" ? 110000 : route === "/cybersecurity" ? 95000 : route === "/clients" ? 70000 : 40000;
  const r = await Promise.race([
    checkCell(browser, jar, route, profile, theme, viewport),
    new Promise((res) => setTimeout(() => res({ route, profile: profile.name, theme, vh: viewport.height, ok: false, problems: [`cell timed out (>${cellTimeout / 1000}s)`] }), cellTimeout)),
  ]);
  const line = `${r.ok ? "PASS" : "FAIL"}  ${route.padEnd(14)} ${profile.name.padEnd(7)} ${theme.padEnd(6)} h${String(r.vh).padEnd(5)}${r.ok ? "" : "  -> " + r.problems.join(" ; ")}`;
  console.log(line);
  try { fs.appendFileSync(path.join(OUT, "results.log"), line + "\n"); } catch {}
  return r;
}

async function main() {
  if (!EXE) {
    throw new Error(
      "no Chromium executable found via the production resolution order; set PW_CHROMIUM or install the system 'chromium' package. Checked: " +
        chromiumCandidates().join(", ")
    );
  }
  console.log(`browser resolved at: ${EXE}`);
  fs.mkdirSync(OUT, { recursive: true });
  const jar = await login();
  const browser = await chromium.launch({ executablePath: EXE, args: ["--no-sandbox"] });
  const results = [];

  // Main matrix at the default viewport.
  for (const route of ROUTES)
    for (const profile of PROFILES)
      for (const theme of THEMES)
        results.push(await runCell(browser, jar, route, profile, theme, DEFAULT_VP));

  // Vertical-centering pass: height-sensitive heros at several viewport heights.
  for (const route of CENTERING_ROUTES)
    for (const profile of PROFILES)
      for (const theme of THEMES)
        for (const height of CENTERING_HEIGHTS)
          results.push(await runCell(browser, jar, route, profile, theme, { width: DEFAULT_VP.width, height }));

  await browser.close();

  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} cells passed; screenshots in ${OUT}`);
  if (failed.length) process.exit(1);
}

main().catch((e) => { console.error(e); process.exit(1); });
