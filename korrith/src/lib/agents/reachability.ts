import fs from "node:fs";
import path from "node:path";

/*
 * Dependency reachability context for the Layer 2 SCA and SBOM surfaces. This answers
 * the honest question "is this dependency even used", NOT whether a vulnerability in it
 * is exploitable. Exploitability is a Layer 3 reachability analysis (call-path proof)
 * and is deliberately NOT claimed here.
 *
 * Two real, cheap signals from the app itself:
 *   - the dependency TREE: a package listed in package.json (dependencies or
 *     devDependencies) is DIRECT; anything else pulled in beneath them is TRANSITIVE;
 *   - a static IMPORT scan of the source: a package named in an import/require/dynamic
 *     import of our own source is actually imported by us.
 *
 * From those two signals each dependency gets exactly one honest label:
 *   - "direct, imported"        a direct dependency we actually import
 *   - "transitive"              not a direct dependency (pulled in beneath one)
 *   - "present but not imported" a direct dependency with no import found in our source
 *   - "reachability unknown"    the signals could not be read, or the ecosystem is not
 *                               the JavaScript/npm tree this scan covers (e.g. an OS or
 *                               Go/Python package), so no claim is made
 *
 * Nothing is fabricated: when package.json or the source tree cannot be read the index
 * is unavailable and every label is "reachability unknown".
 */

export type ReachabilityLabel =
  | "direct, imported"
  | "transitive"
  | "present but not imported"
  | "reachability unknown";

// Normalise an import specifier to its package name, or null for a relative path, an
// internal alias, or a Node builtin (none of which are an external dependency).
//   "react"                 -> "react"
//   "react-dom/client"      -> "react-dom"
//   "@radix-ui/react-tabs"  -> "@radix-ui/react-tabs"
//   "@scope/pkg/sub/path"   -> "@scope/pkg"
//   "./x" "../x" "@/lib/x"  -> null   (relative / app alias)
//   "node:fs" "fs"          -> null   (builtin)
const NODE_BUILTINS = new Set([
  "assert", "buffer", "child_process", "cluster", "crypto", "dgram", "dns", "events",
  "fs", "http", "http2", "https", "net", "os", "path", "perf_hooks", "process",
  "querystring", "readline", "stream", "string_decoder", "tls", "tty", "url", "util",
  "v8", "vm", "worker_threads", "zlib", "timers", "console",
]);
export function packageOfImport(spec: string): string | null {
  if (!spec) return null;
  if (spec.startsWith(".") || spec.startsWith("/")) return null; // relative
  if (spec.startsWith("@/") || spec.startsWith("~")) return null; // app alias
  if (spec.startsWith("node:")) return null; // explicit builtin
  if (spec.startsWith("@")) {
    const parts = spec.split("/");
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : spec;
  }
  const name = spec.split("/")[0];
  if (NODE_BUILTINS.has(name)) return null;
  return name || null;
}

// Extract the external package names imported by a source file. Covers the static and
// dynamic forms: `import ... from "x"`, `import "x"`, `export ... from "x"`,
// `require("x")` and `import("x")`. Pure and exported for the test.
const IMPORT_RE = /(?:import|export)[^"'`]*?from\s*["'`]([^"'`]+)["'`]|import\s*["'`]([^"'`]+)["'`]|(?:require|import)\s*\(\s*["'`]([^"'`]+)["'`]\s*\)/g;
export function extractImports(source: string): string[] {
  const out = new Set<string>();
  let m: RegExpExecArray | null;
  IMPORT_RE.lastIndex = 0;
  while ((m = IMPORT_RE.exec(source)) != null) {
    const spec = m[1] ?? m[2] ?? m[3];
    const pkg = packageOfImport(spec);
    if (pkg) out.add(pkg);
  }
  return [...out];
}

const SOURCE_EXT = new Set([".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]);
const SKIP_DIRS = new Set(["node_modules", ".next", ".git", ".semgrep", "dist", "coverage", "build", ".turbo"]);

// Walk the app source tree (bounded) and collect every imported package name. Skips
// the build, dependency and VCS trees so a single large tree never stalls the scan.
function scanImports(cwd: string, maxFiles = 4000): Set<string> {
  const imported = new Set<string>();
  let count = 0;
  const walk = (dir: string) => {
    if (count >= maxFiles) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (count >= maxFiles) return;
      if (e.name.startsWith(".") && e.name !== ".") {
        if (SKIP_DIRS.has(e.name)) continue;
      }
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        walk(path.join(dir, e.name));
        continue;
      }
      if (!SOURCE_EXT.has(path.extname(e.name))) continue;
      count++;
      try {
        const src = fs.readFileSync(path.join(dir, e.name), "utf8");
        for (const pkg of extractImports(src)) imported.add(pkg);
      } catch {
        // an unreadable file is skipped, never fails the scan
      }
    }
  };
  walk(cwd);
  return imported;
}

// Read the direct dependency names from package.json (dependencies + devDependencies).
function readDirect(cwd: string): Set<string> | null {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(cwd, "package.json"), "utf8")) as Record<string, unknown>;
    const names = new Set<string>();
    for (const key of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
      const d = pkg[key];
      if (d && typeof d === "object") for (const n of Object.keys(d as Record<string, unknown>)) names.add(n);
    }
    return names;
  } catch {
    return null;
  }
}

export type ReachabilitySplit = {
  directImported: number;
  transitive: number;
  presentNotImported: number;
  unknown: number;
};

export type ReachabilityIndex = {
  available: boolean; // could the dependency tree and import scan be read
  directCount: number; // direct dependencies declared in package.json
  importedCount: number; // distinct external packages imported by our source
  // Classify one package. isNpm marks whether the package belongs to the JavaScript/npm
  // tree this scan covers; a non-npm ecosystem (OS, Go, Python) is "reachability unknown".
  classify(name: string, isNpm?: boolean): ReachabilityLabel;
  // Aggregate a set of npm package names into the honest split.
  split(names: { name: string; isNpm: boolean }[]): ReachabilitySplit;
};

// Build the reachability index from the app at cwd. opts.direct / opts.imported let the
// test inject the two signals without a filesystem.
export function buildReachabilityIndex(
  cwd: string,
  opts: { direct?: Set<string> | null; imported?: Set<string> } = {}
): ReachabilityIndex {
  const direct = opts.direct !== undefined ? opts.direct : readDirect(cwd);
  const available = direct != null;
  const imported = opts.imported ?? (available ? scanImports(cwd) : new Set<string>());
  const directSet = direct ?? new Set<string>();

  const classify = (name: string, isNpm = true): ReachabilityLabel => {
    if (!available || !isNpm) return "reachability unknown";
    const d = directSet.has(name);
    const i = imported.has(name);
    if (d && i) return "direct, imported";
    if (d && !i) return "present but not imported";
    return "transitive";
  };

  const split = (names: { name: string; isNpm: boolean }[]): ReachabilitySplit => {
    const out: ReachabilitySplit = { directImported: 0, transitive: 0, presentNotImported: 0, unknown: 0 };
    for (const n of names) {
      const label = classify(n.name, n.isNpm);
      if (label === "direct, imported") out.directImported++;
      else if (label === "transitive") out.transitive++;
      else if (label === "present but not imported") out.presentNotImported++;
      else out.unknown++;
    }
    return out;
  };

  return { available, directCount: directSet.size, importedCount: imported.size, classify, split };
}

// The priority rank for ordering vulnerability findings by reachability (lower is
// higher priority): a directly-imported direct dependency leads, then declared-but-not-
// imported, then transitive, then unknown. This is reachability ("is it used"), NOT an
// exploitability verdict.
export function reachabilityRank(label: ReachabilityLabel): number {
  switch (label) {
    case "direct, imported": return 0;
    case "present but not imported": return 1;
    case "transitive": return 2;
    default: return 3; // reachability unknown
  }
}
