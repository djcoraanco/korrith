import type { ReachabilityLabel } from "@/lib/agents/reachability";

/*
 * Function-level reachability lens (static noise-reduction). The platform already tags an SCA dependency
 * finding with PACKAGE-level reachability (is the package even imported). This lens DEEPENS that toward the
 * function level: when an advisory names the vulnerable symbol(s), it checks whether the app actually imports
 * that symbol, to DOWN-WEIGHT a finding whose vulnerable function is not reachable from the app's own code.
 *
 * HONEST LIMITS ARE LOAD-BEARING: a "not-reachable-in-analysis" tag means exactly that - not reachable in the
 * CURRENT STATIC analysis - and NEVER "not vulnerable" or "safe". Dynamic dispatch, reflection, runtime
 * (require/import()) loading, namespace/default imports and re-exports are not captured, so an unconfirmed
 * case stays "unknown", never a silent downgrade. A down-weighted finding is RE-RANKED, still SHOWN, never
 * deleted or hidden.
 *
 * SCORE-DISCIPLINE: this is a prioritization overlay (like exploited-now). It re-ranks; it removes no finding
 * from the score or the list.
 */

export type ReachabilityTag = "reachable" | "not-reachable-in-analysis" | "unknown";

// What the app imports for one package: the named symbols, and whether it also takes a default / namespace /
// side-effect / dynamic import (any of which means ANY symbol could be used, so a specific function cannot be
// ruled out: function-level unknown).
export type PackageImport = { symbols: Set<string>; broad: boolean };
export type SymbolImportIndex = Map<string, PackageImport>;

// The bare package name from an import specifier ("lodash/fp" -> "lodash", "@scope/x/y" -> "@scope/x").
function packageOf(spec: string): string | null {
  if (!spec || spec.startsWith(".") || spec.startsWith("/")) return null;
  if (spec.startsWith("@")) { const p = spec.split("/"); return p.length >= 2 ? `${p[0]}/${p[1]}` : null; }
  return spec.split("/")[0] || null;
}

// Parse the named symbols from an import clause body ("{ a, b as c, type D }" -> a, b). Pure.
function parseNamed(clause: string): string[] {
  const inner = clause.replace(/^\s*\{/, "").replace(/\}\s*$/, "");
  return inner
    .split(",")
    .map((s) => s.trim().replace(/^type\s+/, "").split(/\s+as\s+/)[0].trim())
    .filter((s) => /^[A-Za-z_$][\w$]*$/.test(s));
}

const IMPORT_LINE_RE = /import\s+([^;]*?)\s+from\s*["'`]([^"'`]+)["'`]|import\s*["'`]([^"'`]+)["'`]|(?:const|let|var)\s+(\{[^}]*\}|[\w$]+)\s*=\s*require\(\s*["'`]([^"'`]+)["'`]\s*\)|import\(\s*["'`]([^"'`]+)["'`]\s*\)/g;

// Extract, per package, the named symbols the source imports and whether it also imports the package broadly
// (default / namespace / side-effect / dynamic). Heuristic and honest: a broad import means any symbol could
// be reached, so the lens reports unknown for a specific vulnerable function, never not-reachable.
export function extractImportedSymbols(source: string, index: SymbolImportIndex = new Map()): SymbolImportIndex {
  const add = (pkg: string | null, symbols: string[], broad: boolean) => {
    if (!pkg) return;
    const cur = index.get(pkg) ?? { symbols: new Set<string>(), broad: false };
    for (const s of symbols) cur.symbols.add(s);
    cur.broad = cur.broad || broad;
    index.set(pkg, cur);
  };
  let m: RegExpExecArray | null;
  IMPORT_LINE_RE.lastIndex = 0;
  while ((m = IMPORT_LINE_RE.exec(source)) != null) {
    if (m[1] != null && m[2] != null) {
      // import <clause> from "pkg"
      const clause = m[1].trim();
      const pkg = packageOf(m[2]);
      const named = /\{[^}]*\}/.exec(clause);
      const broad = /(^|,)\s*[\w$]+\s*(,|$)/.test(clause.replace(/\{[^}]*\}/, "")) || /\*\s+as\s+/.test(clause); // default or namespace alongside
      add(pkg, named ? parseNamed(named[0]) : [], broad);
    } else if (m[3] != null) {
      add(packageOf(m[3]), [], true); // side-effect import: the module runs
    } else if (m[4] != null && m[5] != null) {
      const pkg = packageOf(m[5]);
      if (m[4].startsWith("{")) add(pkg, parseNamed(m[4]), false);
      else add(pkg, [], true); // const x = require(...): any export reachable
    } else if (m[6] != null) {
      add(packageOf(m[6]), [], true); // dynamic import()
    }
  }
  return index;
}

export type ReachabilityFinding = {
  id: string;
  package: string;
  // The vulnerable symbol(s) the advisory names, when known. Usually empty: most advisories do not name them.
  vulnerableSymbols?: string[];
  // The existing PACKAGE-level reachability label, when the caller already computed it.
  packageReachability?: ReachabilityLabel;
};

export type ReachabilityVerdict = {
  tag: ReachabilityTag;
  basis: string; // the specific, honest basis for the tag
  limit: string; // the static-analysis limit (never a claim of safety)
};

const STATIC_LIMIT = "static analysis only: dynamic dispatch, reflection, runtime require/import loading, namespace/default imports and re-exports are not captured. This is NOT a claim that the dependency is not vulnerable or safe.";

// Tag one finding's function-level reachability from the app's symbol-import index. Honest throughout: a
// package that is not imported at all is not-reachable-in-analysis; a vulnerable symbol that IS imported is
// reachable; a broad import (any symbol reachable) with a named vulnerable symbol is unknown; named imports
// that exclude every vulnerable symbol are not-reachable-in-analysis (with the static limit); no data is
// unknown. Pure.
export function tagReachability(finding: ReachabilityFinding, index: SymbolImportIndex): ReachabilityVerdict {
  const imp = index.get(finding.package);
  const pkgImported = imp != null;
  const symbols = finding.vulnerableSymbols?.filter(Boolean) ?? [];

  // Package-level: not imported anywhere -> the strongest honest down-weight.
  if (!pkgImported) {
    if (finding.packageReachability === "reachability unknown") {
      return { tag: "unknown", basis: "no import data for this package (non-analyzable ecosystem)", limit: STATIC_LIMIT };
    }
    return { tag: "not-reachable-in-analysis", basis: "the package is present but not imported anywhere in the app's analyzed source", limit: STATIC_LIMIT };
  }
  // Package imported. Without a vulnerable-symbol hint we can only assert package-level reachability.
  if (symbols.length === 0) {
    return { tag: "reachable", basis: "the package is imported by the app's source (function-level symbol unknown: no vulnerable symbol named by the advisory)", limit: STATIC_LIMIT };
  }
  // A broad import (default / namespace / side-effect / dynamic) could reach any symbol: unknown, not safe.
  if (imp!.broad) {
    return { tag: "unknown", basis: "the package is imported broadly (default / namespace / dynamic), so the vulnerable symbol cannot be confirmed or ruled out", limit: STATIC_LIMIT };
  }
  // Named imports only: reachable if a vulnerable symbol is among them, else not-reachable-in-analysis.
  const hit = symbols.find((s) => imp!.symbols.has(s));
  if (hit) {
    return { tag: "reachable", basis: `the vulnerable symbol "${hit}" is imported by the app's source`, limit: STATIC_LIMIT };
  }
  return { tag: "not-reachable-in-analysis", basis: `the package is imported but only via symbols (${[...imp!.symbols].slice(0, 6).join(", ")}) that do not include the vulnerable symbol(s) (${symbols.join(", ")})`, limit: STATIC_LIMIT };
}

// The re-rank multiplier for a reachability tag: reachable keeps full weight, unknown is mildly
// de-prioritized, not-reachable-in-analysis is down-weighted (but never zero - the finding is still shown).
export function reachabilityRerankWeight(tag: ReachabilityTag): number {
  switch (tag) {
    case "reachable": return 1;
    case "unknown": return 0.8;
    case "not-reachable-in-analysis": return 0.4;
  }
}

// A short, honest label for a tag, for the UI / report.
export function reachabilityTagLabel(tag: ReachabilityTag): string {
  switch (tag) {
    case "reachable": return "reachable";
    case "not-reachable-in-analysis": return "not reachable in analysis (deprioritized, still shown)";
    case "unknown": return "reachability unknown";
  }
}
