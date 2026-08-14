/*
 * Hard-rules source guards (runs under tsx; pure, no DB, no network).
 *
 * Repo-wide static guards that enforce the customer-facing honesty rules so a
 * future edit cannot quietly regress them. Each section scans the real source
 * tree and fails the build if a forbidden pattern reappears:
 *
 *   4. no em or en dash anywhere in source or templates (a deliberate
 *      dash-sanitizer character class is the only allowed exception).
 *   5. no Claude / Anthropic brand leak in any customer-facing surface
 *      (components, app routes, report renderers). The reasoning SDK call sites
 *      live in src/lib/argus*, which are server-only and out of this scope.
 *   6. the post-quantum remediation partner is never named anywhere in src.
 *   7. no unqualified overclaim (guarantee / warranty / ensures / certified /
 *      fully protected / compliant) in rendered report and panel copy, except
 *      honest negations ("not a warranty", "not a certification", "makes no
 *      claim of ...").
 *   8. no user-facing build-phase label ("phase N" or "later phase") in
 *      components, app routes or report copy.
 *
 * This file references the dash and partner strings only via \u escapes / split
 * literals so it never trips its own guards.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join, extname } from "node:path";

const ROOT = process.cwd();
const EM = "—";
const EN = "–";
// The partner name, assembled from fragments so it never appears literally here.
const PARTNER = ["na", "or", "is"].join("");

const problems: string[] = [];
const fail = (msg: string) => problems.push(msg);

function walk(dir: string, exts: string[], out: string[] = []): string[] {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      if (e.name === "node_modules" || e.name === ".next" || e.name === ".git") continue;
      walk(p, exts, out);
    } else if (exts.includes(extname(e.name))) {
      out.push(p);
    }
  }
  return out;
}

type Line = { n: number; text: string };
function lines(file: string): Line[] {
  return readFileSync(file, "utf8").split("\n").map((text, i) => ({ n: i + 1, text }));
}

const rel = (f: string) => (f.startsWith(ROOT) ? f.slice(ROOT.length + 1) : f);
const isComment = (t: string) => {
  const s = t.trim();
  return s.startsWith("//") || s.startsWith("*") || s.startsWith("/*");
};

// ---- 4. em / en dash across source and templates ----
{
  const files = [
    ...walk(join(ROOT, "src"), [".ts", ".tsx", ".js", ".mjs", ".mts", ".css"]),
    ...walk(join(ROOT, "scripts"), [".ts", ".tsx", ".js", ".mjs", ".mts", ".sh", ".yml", ".yaml"]),
  ];
  let hits = 0;
  for (const f of files) {
    for (const { n, text } of lines(f)) {
      // Allow a deliberate dash-sanitizer character class, e.g. /[—–]/.
      if (text.includes("[" + EM + EN + "]") || text.includes("[" + EN + EM + "]")) continue;
      if (text.includes(EM) || text.includes(EN)) {
        fail(`em/en dash in ${rel(f)}:${n}`);
        hits++;
      }
    }
  }
  if (hits === 0) console.log(`guard 4 OK: no em/en dash in ${files.length} source/template files.`);
}

// ---- 5. Claude / Anthropic brand leak in customer-facing surfaces ----
{
  const files = [
    ...walk(join(ROOT, "src", "components"), [".ts", ".tsx"]),
    ...walk(join(ROOT, "src", "app"), [".ts", ".tsx"]),
    ...walk(join(ROOT, "src", "lib", "report"), [".ts", ".tsx"]),
  ];
  const brand = /\b(claude|anthropic)\b/i;
  let hits = 0;
  for (const f of files) {
    for (const { n, text } of lines(f)) {
      if (brand.test(text)) {
        fail(`brand leak (claude/anthropic) in customer-facing ${rel(f)}:${n}`);
        hits++;
      }
    }
  }
  if (hits === 0) console.log(`guard 5 OK: no Claude/Anthropic brand in ${files.length} customer-facing files.`);
}

// ---- 6. remediation partner named anywhere in src ----
{
  const files = walk(join(ROOT, "src"), [".ts", ".tsx", ".js", ".mjs", ".mts", ".css"]);
  const partner = new RegExp(`\\b${PARTNER}\\b`, "i");
  let hits = 0;
  for (const f of files) {
    for (const { n, text } of lines(f)) {
      if (partner.test(text)) {
        fail(`remediation partner named in ${rel(f)}:${n}`);
        hits++;
      }
    }
  }
  if (hits === 0) console.log(`guard 6 OK: the remediation partner is named nowhere in ${files.length} src files.`);
}

// ---- 7. unqualified overclaim in rendered report and panel copy ----
{
  const files = [
    ...walk(join(ROOT, "src", "lib", "report"), [".ts"]),
    ...walk(join(ROOT, "src", "components", "cyber"), [".tsx"]),
    join(ROOT, "src", "lib", "crypto-probe.ts"),
    join(ROOT, "src", "lib", "cyber.ts"),
  ];
  // "certificate" (a TLS term) and "compliance" (the domain noun) are deliberately
  // NOT overclaims; only the assertive forms below are.
  const overclaim = [
    /\bguarantees?\b/i,
    /\bwarrant(?:y|ies)\b/i,
    /\bensures?\b/i,
    /\bcertif(?:ied|ication|ications|y)\b/i,
    /\bfully protected\b/i,
    /\bcompliant\b/i,
  ];
  const negation = [
    /not a warranty/i,
    /never a warranty/i,
    /not a certification/i,
    /never a certification/i,
    /constitutes? a certification/i,
    /makes no claim/i,
  ];
  let hits = 0;
  for (const f of files) {
    for (const { n, text } of lines(f)) {
      if (isComment(text)) continue;
      const matched = overclaim.find((re) => re.test(text));
      if (!matched) continue;
      if (negation.some((re) => re.test(text))) continue;
      fail(`overclaim "${(text.match(matched) ?? [""])[0]}" without honest negation in ${rel(f)}:${n}`);
      hits++;
    }
  }
  if (hits === 0) console.log(`guard 7 OK: no unqualified overclaim in ${files.length} report/panel copy files.`);
}

// ---- 8. user-facing build-phase label ----
{
  const files = [
    ...walk(join(ROOT, "src", "components"), [".ts", ".tsx"]),
    ...walk(join(ROOT, "src", "app"), [".ts", ".tsx"]),
    ...walk(join(ROOT, "src", "lib", "report"), [".ts", ".tsx"]),
  ];
  const phase = [/phase\s*\d/i, /\blater phase\b/i];
  let hits = 0;
  for (const f of files) {
    for (const { n, text } of lines(f)) {
      if (isComment(text)) continue;
      if (phase.some((re) => re.test(text))) {
        fail(`user-facing build-phase label in ${rel(f)}:${n} -> ${text.trim().slice(0, 80)}`);
        hits++;
      }
    }
  }
  if (hits === 0) console.log(`guard 8 OK: no user-facing build-phase label in ${files.length} customer-facing files.`);
}

if (problems.length) {
  console.error(`HARD-RULES GUARD FAILED (${problems.length}):`);
  for (const p of problems) console.error("  - " + p);
  process.exit(1);
}
console.log("Hard-rules guard OK: dashes, brand, partner, overclaims and phase labels are all clean.");
