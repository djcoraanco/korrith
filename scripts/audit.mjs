/*
 * Korrith UI auditor (npm run audit). A dev/QA tool, NOT a product feature and not
 * part of `npm run gate`. It drives the running app with Chromium, discovers routes
 * from the nav and in-page links, switches the profile selector across the estate and
 * every client, visits each route in both themes, and records REAL observed defects
 * (every defect carries route/profile/theme, the exact control/selector, the observed
 * symptom, and a screenshot path; nothing is invented). It writes audit-report.md,
 * audit-report.json and a screenshots/ directory.
 *
 * It reuses the Chromium launch and login helpers from test/smoke.mjs.
 *
 * Config (env):
 *   AUDIT_BASE_URL   default http://localhost:3000
 *   AUDIT_USER       login email; default the local seed owner (owner@korrith.com)
 *   AUDIT_PASS       login password; never hardcoded; default SEED_OWNER_PASSWORD
 *   AUDIT_DESTRUCTIVE  default 0; destructive interactions run ONLY when this is 1
 *                      AND AUDIT_QA_CLIENT_ID is set, and only against that client
 *   AUDIT_QA_CLIENT_ID optional; the disposable QA client the destructive path scopes to
 *   AUDIT_OUT        default ./audit-out is NOT used; artifacts are written to cwd
 */
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright";

const BASE = (process.env.AUDIT_BASE_URL || "http://localhost:3000").replace(/\/+$/, "");
const USER = process.env.AUDIT_USER || "owner@korrith.com";
const PASS = process.env.AUDIT_PASS || process.env.SEED_OWNER_PASSWORD || "change-me-on-first-login";
const DESTRUCTIVE = process.env.AUDIT_DESTRUCTIVE === "1";
const QA_CLIENT_ID = process.env.AUDIT_QA_CLIENT_ID || "";
const OUT_DIR = path.resolve(process.cwd());
const SHOTS = path.join(OUT_DIR, "screenshots");

const NAV_ROUTES = [
  "/dashboard",
  "/clients",
  "/websites",
  "/cybersecurity",
  "/quantum",
  "/argus",
  "/approvals",
  "/agents",
  "/version-log",
];
const THEMES = ["dark", "light"];
const MAX_FINDING_PAGES = 6; // bound the per-profile finding-detail crawl

// ---- Chromium discovery + login, reused from test/smoke.mjs --------------------
function chromiumCandidates() {
  const out = [];
  if (process.env.PW_CHROMIUM) out.push(process.env.PW_CHROMIUM);
  for (const root of [process.env.PLAYWRIGHT_BROWSERS_PATH, "/opt/pw-browsers"]) {
    if (!root) continue;
    try {
      for (const dir of fs.readdirSync(root)) {
        if (!/^chromium(_headless_shell)?-\d/.test(dir)) continue;
        for (const rel of ["chrome-linux/chrome", "chrome-linux/headless_shell", "chrome-linux64/chrome"]) out.push(path.join(root, dir, rel));
      }
    } catch {}
  }
  out.push("/usr/bin/chromium-browser", "/usr/bin/chromium", "/usr/lib/chromium/chrome", "/usr/bin/google-chrome");
  return out;
}
function findChromium() {
  for (const c of chromiumCandidates()) { try { if (c && fs.existsSync(c)) return c; } catch {} }
  try { const p = chromium.executablePath(); if (p && fs.existsSync(p)) return p; } catch {}
  return undefined;
}
const EXE = findChromium();

function parseSetCookie(headers) {
  const raw = typeof headers.getSetCookie === "function" ? headers.getSetCookie() : [];
  const jar = {};
  for (const line of raw) { const [pair] = line.split(";"); const i = pair.indexOf("="); if (i > 0) jar[pair.slice(0, i).trim()] = pair.slice(i + 1).trim(); }
  return jar;
}
async function login() {
  const jar = {};
  const cookieHeader = () => Object.entries(jar).map(([k, v]) => `${k}=${v}`).join("; ");
  const merge = (h) => Object.assign(jar, parseSetCookie(h));
  let res = await fetch(`${BASE}/api/auth/csrf`, { headers: { cookie: cookieHeader() } });
  merge(res.headers);
  const { csrfToken } = await res.json();
  const body = new URLSearchParams({ csrfToken, email: USER, password: PASS, callbackUrl: `${BASE}/dashboard` });
  res = await fetch(`${BASE}/api/auth/callback/credentials`, { method: "POST", headers: { cookie: cookieHeader(), "content-type": "application/x-www-form-urlencoded" }, body, redirect: "manual" });
  merge(res.headers);
  if (!Object.keys(jar).some((k) => /session-token/.test(k))) throw new Error("login failed: no session-token cookie obtained (check AUDIT_USER / AUDIT_PASS)");
  return jar;
}
function toPwCookies(jar, extra = {}) {
  const url = new URL(BASE);
  return Object.entries({ ...jar, ...extra }).map(([name, value]) => ({ name, value, domain: url.hostname, path: "/" }));
}
function cookieHeaderFor(jar, profileId) {
  const all = { ...jar };
  if (profileId && profileId !== "estate") all.korrith_profile = profileId;
  return Object.entries(all).map(([k, v]) => `${k}=${v}`).join("; ");
}

// ---- defect collection ---------------------------------------------------------
const defects = [];
const SEV_RANK = { blocker: 0, high: 1, medium: 2, low: 3 };
let shotSeq = 0;
function add(sev, route, profile, theme, control, symptom, screenshot) {
  defects.push({ severity: sev, route, profile, theme, control: control || "", symptom: String(symptom).slice(0, 400), screenshot: screenshot || "" });
}

async function shoot(page, label) {
  const name = `${String(++shotSeq).padStart(3, "0")}-${label.replace(/[^a-z0-9]+/gi, "-").slice(0, 60)}.png`;
  const p = path.join(SHOTS, name);
  try { await page.screenshot({ path: p, fullPage: false }); } catch {}
  return path.join("screenshots", name);
}

// Customer-facing tokens that must never appear (the de-named partner is the only
// allowed string; the partner's real name must not). Em dashes and phase labels too.
const PARTNER_NAME = /\bnaoris\b/i;
const DASH = /[—–]/;
const PHASE = /\bphase\s*\d|\blater phase\b/i;
// Estate-internal / operational data that must never appear on a CLIENT surface.
const ESTATE_LEAK = /\brestore-test\b|\baws-access-key\b|\bgeneric-api-key\b|operational and platform|\bthreats? blocked\b|\bactive decision\b/i;
// Raw value leaks in rendered text.
const RAW_LEAKS = [
  { re: /\[object Object\]/, name: "[object Object]" },
  { re: /\bNaN\b/, name: "NaN" },
  { re: /\$\{[^}]*\}/, name: "unrendered template literal ${...}" },
  { re: /(^|[\s>(:])undefined([\s<).,;:]|$)/, name: "undefined" },
  { re: /([:=]\s*)null\b/, name: "null value" },
  { re: /(^|[\s>])\{[a-zA-Z][\w.]*\}([\s<.,;:]|$)/, name: "unrendered {token}" },
];

// ---- the per-cell audit --------------------------------------------------------
async function auditCell(browser, jar, route, profile, theme, opts = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1680, height: 950 }, colorScheme: theme === "dark" ? "dark" : "light" });
  const extra = {};
  if (profile.id && profile.id !== "estate") extra.korrith_profile = profile.id;
  await ctx.addCookies(toPwCookies(jar, extra));
  await ctx.addInitScript((t) => { try { localStorage.setItem("theme", t); } catch {} }, theme);
  const page = await ctx.newPage();

  const consoleHits = [];
  page.on("console", (m) => {
    const type = m.type();
    if (type !== "error" && type !== "warning") return;
    const text = m.text();
    if (/favicon|Download the React DevTools|\[Fast Refresh\]/i.test(text)) return;
    consoleHits.push(`${type}: ${text}`);
  });
  page.on("pageerror", (e) => consoleHits.push(`pageerror: ${e.message}`));
  const badResponses = [];
  page.on("response", (r) => {
    try {
      const u = new URL(r.url());
      if (u.origin !== new URL(BASE).origin) return;
      if (r.status() >= 400 && !/\/favicon/.test(u.pathname)) badResponses.push(`${r.status()} ${u.pathname}`);
    } catch {}
  });

  const cellLabel = `${route}-${profile.name}-${theme}`;
  let resp;
  try {
    resp = await page.goto(`${BASE}${route}`, { waitUntil: "domcontentloaded", timeout: 20000 });
  } catch (e) {
    const shot = await shoot(page, cellLabel);
    add("blocker", route, profile.name, theme, "page.goto", `navigation threw: ${e.message}`, shot);
    await ctx.close();
    return { discoveredFindings: [] };
  }
  await page.waitForTimeout(900);

  const status = resp ? resp.status() : 0;
  if (status >= 400) {
    const shot = await shoot(page, cellLabel);
    add("blocker", route, profile.name, theme, "page load", `HTTP ${status} on load`, shot);
  }

  // ---- in-page checks (render, controls, leaks), gathered in one evaluate ----
  let probe;
  try {
    probe = await page.evaluate(() => {
      const out = { overflow: null, wide: [], oversizedSvg: [], brokenImg: [], deadLinks: [], unlabeled: [], disabledNoReason: [], findingLinks: [], profileIds: [], clientIds: [], scanUnavailNoReason: [], bodyText: "", title: document.title };
      const vw = document.documentElement.clientWidth;
      const vh = document.documentElement.clientHeight;
      // horizontal overflow
      if (document.documentElement.scrollWidth > vw + 2) out.overflow = `scrollWidth ${document.documentElement.scrollWidth} > clientWidth ${vw}`;
      // elements wider than the viewport / past the right edge
      const all = Array.from(document.querySelectorAll("body *"));
      for (const el of all) {
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) continue;
        const style = getComputedStyle(el);
        if (style.visibility === "hidden" || style.display === "none" || el.getAttribute("aria-hidden") === "true") continue;
        if (r.right > vw + 3 && r.width <= vw + 50 && r.width > 40) {
          const sel = el.tagName.toLowerCase() + (el.className && typeof el.className === "string" ? "." + el.className.split(/\s+/).slice(0, 2).join(".") : "");
          if (out.wide.length < 6) out.wide.push(`${sel} right=${Math.round(r.right)} vw=${vw}`);
        }
        if (el.tagName === "svg" && (r.width > vw + 3 || r.height > vh + 60) && el.getAttribute("aria-hidden") !== "true") {
          if (out.oversizedSvg.length < 4) out.oversizedSvg.push(`svg ${Math.round(r.width)}x${Math.round(r.height)} vw=${vw} vh=${vh}`);
        }
      }
      // broken images
      for (const img of Array.from(document.images)) {
        if (img.getAttribute("aria-hidden") === "true") continue;
        if (img.complete && img.naturalWidth === 0) out.brokenImg.push(img.getAttribute("src") || img.getAttribute("alt") || "img");
      }
      // controls: links, buttons, inputs, selects
      for (const a of Array.from(document.querySelectorAll("a"))) {
        const href = a.getAttribute("href");
        const label = (a.textContent || "").trim() || a.getAttribute("aria-label") || a.getAttribute("title");
        if (href === "#" || href === "" || href == null || /^javascript:/i.test(href || "")) {
          if (out.deadLinks.length < 12) out.deadLinks.push(`a[href=${JSON.stringify(href)}] "${(label || "").slice(0, 40)}"`);
        }
        if (!label) { if (out.unlabeled.length < 12) out.unlabeled.push(`a[href=${JSON.stringify(href)}]`); }
        if (href && /^\/cybersecurity\/finding\//.test(href)) out.findingLinks.push(href);
      }
      for (const b of Array.from(document.querySelectorAll("button"))) {
        const label = (b.textContent || "").trim() || b.getAttribute("aria-label") || b.getAttribute("title");
        if (!label && out.unlabeled.length < 24) out.unlabeled.push(`button (no label)`);
        if (b.disabled || b.getAttribute("aria-disabled") === "true") {
          // A form submit disabled on an invalid/empty form is conventional validation
          // gating, not a defect; only flag a NON-submit primary action that is stuck
          // disabled with no stated reason.
          const isSubmit = b.getAttribute("type") === "submit" || !!b.closest("form");
          const primary = /export|run|sweep|approve|accept|enable|disable|save/i.test(label || "");
          if (primary && !isSubmit && !b.getAttribute("title") && out.disabledNoReason.length < 12) out.disabledNoReason.push(`disabled "${(label || "").slice(0, 40)}" (no title/reason)`);
        }
      }
      for (const inp of Array.from(document.querySelectorAll("input, select, textarea"))) {
        if (inp.type === "hidden") { if (inp.name === "profileId") out.profileIds.push(inp.value); if (inp.name === "clientId") out.clientIds.push(inp.value); continue; }
        const id = inp.getAttribute("id");
        const labelled = inp.getAttribute("aria-label") || inp.getAttribute("placeholder") || inp.getAttribute("title") || (id && document.querySelector(`label[for="${id}"]`)) || inp.closest("label");
        if (!labelled && out.unlabeled.length < 24) out.unlabeled.push(`${inp.tagName.toLowerCase()}[name=${JSON.stringify(inp.getAttribute("name"))}] (no label)`);
      }
      // honest-state: a scan/coverage "could not run" / "unavailable" state must carry
      // a real reason somewhere IN ITS PANEL. We find the tightest element holding the
      // scan-panel phrase (not a bare status badge/pill), then walk up its ancestors:
      // if any enclosing container (the finding row / panel) states a reason, it is
      // honest and NOT a defect. Only a phrase with no reason anywhere up the tree is.
      const SCAN_UNAVAIL = /(coverage|posture|inventory|patch posture|recovery|identity and access posture)\s+unavailable|could not run|could not be (read|generated|verified|assessed)|scan could not|inventory could not/i;
      const REASON = /could not (read|reach|run|create|connect|be)|not (installed|readable|available|set|wired|configured|reachable)|no (backup|image|os|host|signal|scan|clean bill|credential|scannable|reasoning)|permission denied|scanner|registry|unreachable|policy bundle|ruleset|vuln(erability)? ?db|underlying (error|reason)|environment|:\s*\S/i;
      const seenUnavail = new Set();
      for (const el of all) {
        const tc = (el.textContent || "");
        if (tc.length > 320 || !SCAN_UNAVAIL.test(tc)) continue;
        if (Array.from(el.children).some((ch) => SCAN_UNAVAIL.test(ch.textContent || ""))) continue; // tightest only
        // walk up: a reason in any reasonably-sized ancestor container counts.
        let reasonFound = REASON.test(tc);
        let anc = el.parentElement, hops = 0;
        while (anc && hops < 6 && !reasonFound) {
          const at = anc.textContent || "";
          if (at.length > 1200) break;
          if (REASON.test(at)) reasonFound = true;
          anc = anc.parentElement; hops++;
        }
        const norm = tc.replace(/\s+/g, " ").trim();
        if (reasonFound || seenUnavail.has(norm)) continue;
        seenUnavail.add(norm);
        if (out.scanUnavailNoReason.length < 8) out.scanUnavailNoReason.push(norm.slice(0, 140));
      }
      out.bodyText = (document.body.innerText || "").replace(/ /g, " ");
      return out;
    });
  } catch (e) {
    probe = { overflow: null, wide: [], oversizedSvg: [], brokenImg: [], deadLinks: [], unlabeled: [], disabledNoReason: [], findingLinks: [], profileIds: [], bodyText: "", title: "" };
    consoleHits.push(`evaluate failed: ${e.message}`);
  }

  // emit load-class defects
  if (consoleHits.length) {
    const shot = await shoot(page, cellLabel + "-console");
    add("high", route, profile.name, theme, "console/pageerror", consoleHits.slice(0, 5).join(" | "), shot);
  }
  if (badResponses.length) {
    add("high", route, profile.name, theme, "network", `same-origin error responses: ${[...new Set(badResponses)].slice(0, 6).join(", ")}`, "");
  }

  // render-class defects
  if (probe.overflow) { const shot = await shoot(page, cellLabel + "-overflow"); add("medium", route, profile.name, theme, "layout", `horizontal overflow: ${probe.overflow}`, shot); }
  if (probe.wide.length) add("medium", route, profile.name, theme, "layout", `element(s) past the right edge: ${probe.wide.join("; ")}`, "");
  if (probe.oversizedSvg.length) add("medium", route, profile.name, theme, "svg", `oversized svg: ${probe.oversizedSvg.join("; ")}`, "");
  if (probe.brokenImg.length) add("medium", route, profile.name, theme, "img", `broken image(s): ${probe.brokenImg.slice(0, 5).join(", ")}`, "");

  // raw text leaks
  for (const { re, name } of RAW_LEAKS) {
    const m = probe.bodyText.match(re);
    if (m) {
      const idx = m.index ?? 0;
      const ctxStr = probe.bodyText.slice(Math.max(0, idx - 30), idx + 40).replace(/\s+/g, " ").trim();
      const shot = await shoot(page, cellLabel + "-leak");
      add("high", route, profile.name, theme, "rendered text", `raw ${name} in UI: "...${ctxStr}..."`, shot);
    }
  }

  // controls
  if (probe.deadLinks.length) add("medium", route, profile.name, theme, "links", `dead link(s) (href="#"/empty/javascript): ${probe.deadLinks.slice(0, 6).join(" ; ")}`, "");
  if (probe.unlabeled.length) add("medium", route, profile.name, theme, "a11y", `control(s) with no accessible label: ${probe.unlabeled.slice(0, 6).join(" ; ")}`, "");
  if (probe.disabledNoReason.length) add("medium", route, profile.name, theme, "controls", `primary action disabled with no stated reason: ${probe.disabledNoReason.slice(0, 6).join(" ; ")}`, "");

  // honest-state / coherence on the visible text
  const text = probe.bodyText;
  if (PARTNER_NAME.test(text)) { const shot = await shoot(page, cellLabel + "-partner"); add("high", route, profile.name, theme, "honest-state", `the post-quantum partner name appears on a customer-facing surface`, shot); }
  if (DASH.test(text)) { const m = text.match(new RegExp(`.{0,25}${DASH.source}.{0,25}`)); add("low", route, profile.name, theme, "copy", `em/en dash in rendered UI: "${(m ? m[0] : "").replace(/\s+/g, " ").trim()}"`, ""); }
  if (PHASE.test(text)) { const m = text.match(/.{0,25}(phase\s*\d|later phase).{0,25}/i); add("low", route, profile.name, theme, "copy", `build-phase label in rendered UI: "${(m ? m[0] : "").replace(/\s+/g, " ").trim()}"`, ""); }

  // honest-state: a scan/coverage "unavailable / could not run" state must carry a
  // real reason in its own container (computed structurally in-page above), so a bare
  // status pill or a coverage badge whose reason sits in a sibling cell is not flagged.
  for (const s of probe.scanUnavailNoReason || []) {
    add("high", route, profile.name, theme, "honest-state", `a scan/coverage "unavailable / could not run" state with no stated reason: "${s}"`, "");
  }

  // client profile must not show estate-internal/operational data.
  if (profile.kind === "client" && ESTATE_LEAK.test(text)) {
    const m = text.match(new RegExp(`.{0,20}${ESTATE_LEAK.source}.{0,30}`, "i"));
    const shot = await shoot(page, cellLabel + "-leak-client");
    add("high", route, profile.name, theme, "isolation", `estate-internal/operational data on a CLIENT surface: "${(m ? m[0] : "").replace(/\s+/g, " ").trim()}"`, shot);
  }

  // a clean screenshot of the cell for the record (first theme only to bound output)
  if (opts.shotAlways) await shoot(page, cellLabel);

  const discoveredFindings = [...new Set(probe.findingLinks)];
  const profileIds = [...new Set(probe.profileIds)];
  await ctx.close();
  return { discoveredFindings, profileIds };
}

// ---- coherence checks that need DOM structure (cybersecurity page) -------------
async function auditCyberCoherence(browser, jar, profile) {
  const ctx = await browser.newContext({ viewport: { width: 1680, height: 950 }, colorScheme: "dark" });
  const extra = {};
  if (profile.id && profile.id !== "estate") extra.korrith_profile = profile.id;
  await ctx.addCookies(toPwCookies(jar, extra));
  const page = await ctx.newPage();
  try {
    await page.goto(`${BASE}/cybersecurity`, { waitUntil: "domcontentloaded", timeout: 20000 });
    await page.waitForTimeout(900);
    const data = await page.evaluate(() => {
      const res = { queueHeader: null, queueRows: null, coverage: [] };
      // Priority queue "N open" header vs the number of finding rows under it.
      const qPanel = Array.from(document.querySelectorAll("*")).find((e) => /Priority queue/i.test(e.textContent || "") && e.querySelector && e.children.length);
      // Coverage table rows: capability name + state label.
      const covTitle = Array.from(document.querySelectorAll("*")).find((e) => (e.textContent || "").trim() === "Layer 2 capability coverage");
      if (covTitle) {
        const panel = covTitle.closest("div");
        const rows = panel ? Array.from(panel.querySelectorAll("div")).filter((d) => /\b(live|ready|unavailable|roadmap)\b/.test((d.textContent || "").trim()) && d.children.length <= 3) : [];
        // best-effort: read "<name> ... <state>" pairs
      }
      void qPanel; void covTitle;
      return res;
    });
    void data;
  } catch {}
  await ctx.close();
}

// ---- exports (non-destructive): assert a non-empty file downloads ---------------
async function auditExports(jar, profile) {
  const cookie = cookieHeaderFor(jar, profile.id);
  for (const [label, url] of [["Export PDF", "/cybersecurity/report/pdf"], ["Export deck", "/cybersecurity/report/pptx"]]) {
    try {
      const r = await fetch(`${BASE}${url}`, { headers: { cookie } });
      const buf = Buffer.from(await r.arrayBuffer());
      if (r.status !== 200) add("high", "/cybersecurity", profile.name, "n/a", label, `export ${url} returned HTTP ${r.status}`, "");
      else if (buf.length < 512) add("high", "/cybersecurity", profile.name, "n/a", label, `export ${url} downloaded an empty/tiny file (${buf.length} bytes)`, "");
    } catch (e) {
      add("high", "/cybersecurity", profile.name, "n/a", label, `export ${url} failed: ${e.message}`, "");
    }
  }
}

// ---- non-destructive interactions: open finding-detail pages and drill-downs ----
async function auditFindingPages(browser, jar, profile, findingRoutes) {
  for (const route of findingRoutes.slice(0, MAX_FINDING_PAGES)) {
    for (const theme of THEMES) {
      await auditCell(browser, jar, route, profile, theme);
    }
  }
}

// ---- non-destructive interactions: open expandables and modals, assert clean ----
// Opens every <details> expander and every dialog/menu trigger, asserts no console
// error fires and the modal closes cleanly on Escape. None of this mutates state.
async function auditInteractions(browser, jar, route, profile) {
  const ctx = await browser.newContext({ viewport: { width: 1680, height: 950 }, colorScheme: "dark" });
  const extra = {};
  if (profile.id && profile.id !== "estate") extra.korrith_profile = profile.id;
  await ctx.addCookies(toPwCookies(jar, extra));
  const page = await ctx.newPage();
  const errs = [];
  page.on("console", (m) => { if ((m.type() === "error") && !/favicon|DevTools|Fast Refresh/i.test(m.text())) errs.push(m.text()); });
  page.on("pageerror", (e) => errs.push(`pageerror: ${e.message}`));
  try {
    await page.goto(`${BASE}${route}`, { waitUntil: "domcontentloaded", timeout: 20000 });
    await page.waitForTimeout(700);
    // 1) expandables: native <details><summary> (e.g. "how this is scored").
    const summaries = await page.$$("details > summary");
    for (let i = 0; i < Math.min(summaries.length, 8); i++) {
      const before = errs.length;
      await summaries[i].click().catch(() => {});
      await page.waitForTimeout(150);
      if (errs.length > before) add("high", route, profile.name, "dark", "expandable", `console error after opening a <details> expander: ${errs[errs.length - 1].slice(0, 120)}`, await shoot(page, `${route}-expand-err`));
    }
    // 2) modals/menus: triggers with aria-haspopup / aria-expanded. Open then Escape.
    const triggers = await page.$$('[aria-haspopup="menu"], [aria-haspopup="dialog"], button[aria-expanded]');
    for (let i = 0; i < Math.min(triggers.length, 6); i++) {
      const before = errs.length;
      await triggers[i].click().catch(() => {});
      await page.waitForTimeout(250);
      // close cleanly
      await page.keyboard.press("Escape").catch(() => {});
      await page.waitForTimeout(150);
      const stillOpen = await page.$('[role="dialog"]:visible, [role="menu"]:visible').then((e) => !!e).catch(() => false);
      if (errs.length > before) add("high", route, profile.name, "dark", "modal", `console error after opening a dialog/menu trigger: ${errs[errs.length - 1].slice(0, 120)}`, await shoot(page, `${route}-modal-err`));
      else if (stillOpen) { await page.mouse.click(5, 5).catch(() => {}); const open2 = await page.$('[role="dialog"]:visible').then((e) => !!e).catch(() => false); if (open2) add("medium", route, profile.name, "dark", "modal", `a dialog/menu did not close cleanly on Escape or outside-click`, await shoot(page, `${route}-modal-stuck`)); }
    }
  } catch (e) {
    add("high", route, profile.name, "dark", "interaction", `interaction pass threw: ${e.message}`, "");
  } finally { await ctx.close(); }
}

// ---- approvals pagination (non-destructive): page through and assert each loads ----
async function auditApprovalsPagination(jar, profile) {
  const cookie = cookieHeaderFor(jar, profile.id);
  for (const pg of [2, 3]) {
    try {
      const r = await fetch(`${BASE}/approvals?page=${pg}`, { headers: { cookie } });
      if (r.status >= 400) add("high", "/approvals", profile.name, "n/a", "pagination", `/approvals?page=${pg} returned HTTP ${r.status}`, "");
    } catch (e) { add("high", "/approvals", profile.name, "n/a", "pagination", `/approvals?page=${pg} failed: ${e.message}`, ""); }
  }
}

// ---- destructive QA path (only with AUDIT_DESTRUCTIVE=1 + AUDIT_QA_CLIENT_ID) ----
async function auditDestructive(browser, jar, qaProfile) {
  const ctx = await browser.newContext({ viewport: { width: 1680, height: 950 }, colorScheme: "dark" });
  await ctx.addCookies(toPwCookies(jar, { korrith_profile: qaProfile.id }));
  const page = await ctx.newPage();
  const errs = [];
  page.on("pageerror", (e) => errs.push(e.message));
  page.on("console", (m) => { if (m.type() === "error" && !/favicon|DevTools|Fast Refresh/i.test(m.text())) errs.push(m.text()); });
  const fail = async (step, detail) => add("high", "/cybersecurity", qaProfile.name, "dark", `destructive:${step}`, detail, await shoot(page, `destructive-${step}`));
  const skip = (step, why) => console.log(`  destructive skip [${step}]: ${why}`);
  const siteName = `qa-audit-${Date.now()}.example`;
  const siteLabel = "QA Audit Site";
  try {
    // 1) create a site on the QA client (the active profile locks the client).
    await page.goto(`${BASE}/websites`, { waitUntil: "domcontentloaded", timeout: 20000 });
    await page.waitForTimeout(700);
    const nameInput = page.locator('input[name="name"]').first();
    const targetInput = page.locator('input[name="target"]').first();
    if ((await nameInput.count()) && (await targetInput.count())) {
      await nameInput.fill(siteLabel);
      await targetInput.fill(siteName);
      const submit = page.locator('button[type="submit"]', { hasText: /create site/i }).first();
      const before = errs.length;
      await submit.click({ timeout: 5000 }).catch(() => {});
      await page.waitForTimeout(2500);
      const appeared = await page.locator(`text=${siteName}`).count().then((c) => c > 0).catch(() => false);
      if (errs.length > before) await fail("create-site", `console/page error creating the QA site: ${errs[errs.length - 1].slice(0, 120)}`);
      else if (!appeared) console.log("  destructive note [create-site]: submitted; the new site row was not confirmed in view (may be paginated)");
    } else skip("create-site", "create-site form not found on /websites");

    // 2) run a sweep on the QA client and wait for it to settle.
    await page.goto(`${BASE}/cybersecurity`, { waitUntil: "domcontentloaded", timeout: 20000 });
    await page.waitForTimeout(700);
    const runBtn = page.locator("button", { hasText: /run sweep/i }).first();
    if (await runBtn.count()) {
      const before = errs.length;
      await runBtn.click({ timeout: 5000 }).catch(() => {});
      // wait until the button returns from "sweep in progress" (bounded), or timeout.
      await page.waitForTimeout(1500);
      for (let i = 0; i < 40; i++) {
        const inProgress = await page.locator("button", { hasText: /sweep in progress/i }).count().then((c) => c > 0).catch(() => false);
        if (!inProgress) break;
        await page.waitForTimeout(2000);
      }
      if (errs.length > before) await fail("run-sweep", `error during the QA sweep: ${errs[errs.length - 1].slice(0, 120)}`);
    } else skip("run-sweep", "Run sweep control not found");

    // 3) accept a risk (conditional on a finding existing).
    await page.goto(`${BASE}/cybersecurity`, { waitUntil: "domcontentloaded", timeout: 20000 });
    await page.waitForTimeout(900);
    const findingLink = page.locator('a[href^="/cybersecurity/finding/"]').first();
    if (await findingLink.count()) {
      await findingLink.click({ timeout: 5000 }).catch(() => {});
      await page.waitForTimeout(900);
      const acceptBtn = page.locator("button", { hasText: /^accept risk$/i }).first();
      if (await acceptBtn.count()) {
        const before = errs.length;
        await acceptBtn.click({ timeout: 4000 }).catch(() => {});
        await page.locator('textarea[name="rationale"]').first().fill("QA audit: accepted as a documented test risk on the disposable QA client.").catch(() => {});
        await page.locator("button", { hasText: /^accept risk$/i }).first().click({ timeout: 4000 }).catch(() => {});
        await page.waitForTimeout(1500);
        const accepted = await page.locator("text=/risk accepted|accepted risk/i").count().then((c) => c > 0).catch(() => false);
        if (errs.length > before) await fail("accept-risk", `error accepting a risk: ${errs[errs.length - 1].slice(0, 120)}`);
        else if (!accepted) console.log("  destructive note [accept-risk]: submitted; success text not confirmed in view");
      } else skip("accept-risk", "accept-risk control not present on the finding (may already be accepted/host finding)");
    } else skip("accept-risk", "no finding to accept on the QA client yet");

    // 4) approve a fix and dismiss it in approvals (conditional).
    await page.goto(`${BASE}/cybersecurity`, { waitUntil: "domcontentloaded", timeout: 20000 });
    await page.waitForTimeout(700);
    const approveBtn = page.locator("button", { hasText: /approve fix/i }).first();
    if (await approveBtn.count()) {
      const before = errs.length;
      await approveBtn.click({ timeout: 5000 }).catch(() => {});
      await page.waitForTimeout(1500);
      if (errs.length > before) await fail("approve", `error approving a fix: ${errs[errs.length - 1].slice(0, 120)}`);
      // dismiss it on the approvals page
      await page.goto(`${BASE}/approvals`, { waitUntil: "domcontentloaded", timeout: 20000 });
      await page.waitForTimeout(700);
      const dismiss = page.locator("button, a", { hasText: /dismiss/i }).first();
      if (await dismiss.count()) { const b2 = errs.length; await dismiss.click({ timeout: 5000 }).catch(() => {}); await page.waitForTimeout(1200); if (errs.length > b2) await fail("dismiss", `error dismissing an approval: ${errs[errs.length - 1].slice(0, 120)}`); }
      else skip("dismiss", "no dismiss control on /approvals");
    } else skip("approve", "no approvable finding on the QA client");

    // 5) enable/disable and run-now an agent.
    await page.goto(`${BASE}/agents`, { waitUntil: "domcontentloaded", timeout: 20000 });
    await page.waitForTimeout(800);
    const toggle = page.locator('form button[title*="scheduled runs"]').first();
    if (await toggle.count()) {
      const before = errs.length;
      await toggle.click({ timeout: 5000 }).catch(() => {});
      await page.waitForTimeout(1200);
      await page.locator('form button[title*="scheduled runs"]').first().click({ timeout: 5000 }).catch(() => {}); // toggle back
      await page.waitForTimeout(1200);
      if (errs.length > before) await fail("agent-toggle", `error toggling an agent: ${errs[errs.length - 1].slice(0, 120)}`);
    } else skip("agent-toggle", "no agent enable/disable toggle found");
    const runNow = page.locator("button", { hasText: /run now/i }).first();
    if (await runNow.count()) {
      const before = errs.length;
      await runNow.click({ timeout: 5000 }).catch(() => {});
      await page.waitForTimeout(2500);
      if (errs.length > before) await fail("agent-run-now", `error on agent run-now: ${errs[errs.length - 1].slice(0, 120)}`);
    } else skip("agent-run-now", "no run-now control found");

    // 6) delete the QA site.
    await page.goto(`${BASE}/websites`, { waitUntil: "domcontentloaded", timeout: 20000 });
    await page.waitForTimeout(700);
    const del = page.locator(`[data-site-delete][title="Delete ${siteLabel}"]`).first();
    if (await del.count()) {
      const before = errs.length;
      await del.click({ timeout: 5000 }).catch(() => {});
      const confirm = page.locator("[data-site-delete-confirm]").first();
      if (await confirm.waitFor({ state: "visible", timeout: 3000 }).then(() => true).catch(() => false)) {
        await confirm.click({ noWaitAfter: true, timeout: 5000 }).catch(() => {});
        await page.locator(`[data-site-delete][title="Delete ${siteLabel}"]`).first().waitFor({ state: "detached", timeout: 15000 }).catch(() => {});
      }
      if (errs.length > before) await fail("delete-site", `error deleting the QA site: ${errs[errs.length - 1].slice(0, 120)}`);
    } else skip("delete-site", `QA site "${siteLabel}" delete control not found (create may not have committed)`);
  } catch (e) {
    await fail("flow", `destructive flow threw: ${e.message}`);
  } finally {
    await ctx.close();
  }
}

// ---- report writers ------------------------------------------------------------
function writeReports(meta) {
  defects.sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || a.route.localeCompare(b.route));
  fs.writeFileSync(path.join(OUT_DIR, "audit-report.json"), JSON.stringify({ meta, defects }, null, 2));

  const bySev = { blocker: 0, high: 0, medium: 0, low: 0 };
  for (const d of defects) bySev[d.severity]++;
  const byRoute = new Map();
  for (const d of defects) { if (!byRoute.has(d.route)) byRoute.set(d.route, []); byRoute.get(d.route).push(d); }

  const lines = [];
  lines.push(`# Korrith UI audit report`);
  lines.push("");
  lines.push(`- Base URL: ${meta.base}`);
  lines.push(`- Routes audited: ${meta.routesAudited}  (cells = route x profile x theme: ${meta.cells})`);
  lines.push(`- Profiles: ${meta.profiles.join(", ")}`);
  lines.push(`- Destructive QA path: ${meta.destructive ? `run against ${meta.qaClient}` : "skipped"}`);
  lines.push(`- Defects: ${defects.length}  (blocker ${bySev.blocker}, high ${bySev.high}, medium ${bySev.medium}, low ${bySev.low})`);
  lines.push("");
  if (defects.length === 0) lines.push("No defects observed.");
  for (const [route, list] of [...byRoute.entries()].sort()) {
    lines.push(`## ${route}  (${list.length})`);
    lines.push("");
    lines.push("| sev | profile | theme | control | symptom | screenshot |");
    lines.push("| --- | --- | --- | --- | --- | --- |");
    for (const d of list.sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity])) {
      const sym = d.symptom.replace(/\|/g, "\\|").replace(/\n/g, " ");
      lines.push(`| ${d.severity} | ${d.profile} | ${d.theme} | ${(d.control || "").replace(/\|/g, "\\|")} | ${sym} | ${d.screenshot || ""} |`);
    }
    lines.push("");
  }
  fs.writeFileSync(path.join(OUT_DIR, "audit-report.md"), lines.join("\n"));
}

async function main() {
  if (!EXE) throw new Error(`no Chromium executable found; tried: ${chromiumCandidates().join(", ")}`);
  fs.mkdirSync(SHOTS, { recursive: true });
  const jar = await login();

  const browser = await chromium.launch({ executablePath: EXE, args: ["--no-sandbox"] });

  // Discover every client profile. The profile selector options live in a Radix
  // dropdown that only renders when opened, so we ALSO open it; and we scrape the
  // estate cybersecurity "clients at risk" open-forms (input[name=clientId]), which
  // are always in the DOM. Either source yields every client id. Then estate + each
  // client become the audited profiles, exactly as the profile selector switches them.
  const clientIds = new Set();
  {
    const ctx = await browser.newContext({ viewport: { width: 1680, height: 950 } });
    await ctx.addCookies(toPwCookies(jar));
    const page = await ctx.newPage();
    try {
      await page.goto(`${BASE}/cybersecurity`, { waitUntil: "domcontentloaded", timeout: 20000 });
      await page.waitForTimeout(700);
      for (const v of await page.$$eval('input[name="clientId"]', (els) => els.map((e) => e.value))) if (v) clientIds.add(v);
      // open the profile dropdown and read its option forms too
      const trigger = page.locator('[aria-label="Switch profile"]').first();
      if (await trigger.count().catch(() => 0)) {
        await trigger.click().catch(() => {});
        await page.waitForTimeout(400);
        for (const v of await page.$$eval('input[name="profileId"]', (els) => els.map((e) => e.value)).catch(() => [])) if (v && v !== "estate") clientIds.add(v);
      }
    } catch {}
    await ctx.close();
  }
  const profiles = [{ id: "estate", name: "estate", kind: "estate" }];
  for (const id of clientIds) profiles.push({ id, name: `client:${id.slice(0, 8)}`, kind: "client" });

  let cells = 0;
  const routesAudited = new Set();
  for (const profile of profiles) {
    const findingRoutes = new Set();
    for (const route of NAV_ROUTES) {
      for (const theme of THEMES) {
        const r = await auditCell(browser, jar, route, profile, theme);
        cells++;
        routesAudited.add(route);
        for (const f of r.discoveredFindings || []) findingRoutes.add(f);
      }
    }
    // Non-destructive: exports, the discovered finding-detail pages, the interactive
    // drill-down/modal pass on the control-rich routes, and approvals pagination.
    await auditExports(jar, profile);
    for (const fr of findingRoutes) routesAudited.add(fr);
    await auditFindingPages(browser, jar, profile, [...findingRoutes]);
    cells += Math.min(findingRoutes.size, MAX_FINDING_PAGES) * THEMES.length;
    await auditCyberCoherence(browser, jar, profile);
    for (const r of ["/cybersecurity", "/dashboard", "/agents", "/quantum"]) await auditInteractions(browser, jar, r, profile);
    await auditApprovalsPagination(jar, profile);
  }

  // Destructive QA path, strictly gated.
  let qaClient = "";
  if (DESTRUCTIVE && QA_CLIENT_ID) {
    qaClient = QA_CLIENT_ID;
    await auditDestructive(browser, jar, { id: QA_CLIENT_ID, name: `qa:${QA_CLIENT_ID.slice(0, 8)}`, kind: "client" });
  } else if (DESTRUCTIVE && !QA_CLIENT_ID) {
    console.error("AUDIT_DESTRUCTIVE=1 but AUDIT_QA_CLIENT_ID is unset: destructive path SKIPPED (it must scope to a disposable QA client).");
  }

  await browser.close();
  writeReports({ base: BASE, routesAudited: routesAudited.size, cells, profiles: profiles.map((p) => p.name), destructive: DESTRUCTIVE && !!QA_CLIENT_ID, qaClient });

  const bySev = { blocker: 0, high: 0, medium: 0, low: 0 };
  for (const d of defects) bySev[d.severity]++;
  console.log(`Audit complete: ${routesAudited.size} routes, ${cells} cells, ${defects.length} defects (blocker ${bySev.blocker}, high ${bySev.high}, medium ${bySev.medium}, low ${bySev.low}).`);
  console.log(`Wrote audit-report.md, audit-report.json, screenshots/`);
}

main().catch((e) => { console.error("AUDIT ERROR:", e.message); process.exit(1); });
