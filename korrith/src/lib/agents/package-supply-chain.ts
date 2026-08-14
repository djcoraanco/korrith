import type { SbomComponent } from "@/lib/agents/sbom";

/*
 * package-supply-chain: the package-supply-chain INTEGRITY depth of the SBOM capability. It deepens the
 * existing dependency inventory (sbom.ts) with three lenses over the estate's OWN inventoried dependencies.
 * It is distinct from the web supply-chain capability (third-party page scripts); this is about the
 * estate's own package tree.
 *
 *   1. Known-malicious packages: check the inventoried dependencies against a known-malicious-package
 *      advisory source (OSV malicious-package / GitHub Advisory malware) behind an INJECTABLE provider.
 *      Honest-unavailable until wired (never a fabricated clean). A real match is a high-severity finding
 *      and a compromise node in the exposure graph (treated like host-malware: a real, defensible positive).
 *
 *   2. Typosquatted packages: algorithmically flag a dependency whose name is a typosquat of a popular
 *      package. FREE and in-repo (no network), the SAME grounding discipline as the domain typosquat
 *      detection: a finding is raised ONLY for a REAL suspicious name, with a confidence model so a
 *      legitimately-similar name (a known-good lookalike such as preact next to react) is NOT over-flagged.
 *      Advisory-tier: it surfaces, but it does not move the score and is not an exposure-graph node.
 *
 *   3. SLSA provenance: read build-provenance attestations on dependencies where available and flag missing
 *      or weak provenance, behind an INJECTABLE reader. Honest-unavailable where provenance cannot be read.
 *      Advisory-tier.
 *
 * HONEST STATES (load-bearing): only a real malicious match, a real high-confidence typosquat signal, or a
 * real missing/weak provenance reads as a finding. Honest-empty when the inventory is checked and clean.
 * Honest-unavailable for the advisory feed and the provenance reader until wired, surfaced as state, never a
 * fabricated clean (we never assert "no malicious packages" or "provenance verified" off an unwired source).
 */

// ---- (1) Known-malicious package advisory provider (injectable) -------------------------------------

// A confirmed malicious package match against an advisory source. metadata only: the package coordinates and
// the advisory id/source, never arbitrary advisory payload.
export type MaliciousPackageHit = {
  name: string;
  version: string;
  ecosystem: string;
  advisoryId: string;
  source: "osv" | "github-advisory";
  reason: string; // a short, sanitized advisory summary phrase (malicious-code / typosquat / protestware)
};

// The injectable provider over the inventoried components. configured is false in the honest-unavailable
// default (no feed wired); a configured provider returns the real matches (an empty array is an honest-empty
// CLEAN only because configured is true). THROWS-to-empty is handled by the caller as honest-unavailable.
export type KnownMaliciousProvider = {
  id: string;
  configured: boolean;
  check: (components: { name: string; version: string; ecosystem: string }[]) => Promise<MaliciousPackageHit[]>;
};

export const unavailableMaliciousPackageProvider: KnownMaliciousProvider = {
  id: "none",
  configured: false,
  check: async () => [],
};

// Sanitize an advisory summary to a short, safe reason phrase. We never copy an arbitrary advisory body into
// a finding; we keep a bounded, single-line phrase.
function sanitizeReason(s: string): string {
  return s.replace(/\s+/g, " ").trim().slice(0, 140);
}

// The live OSV malicious-package adapter (free, public). OSV carries a MAL- advisory class for malicious
// packages; a batch query returns the advisories per package. Best-effort: a network outage returns [] and
// the caller treats the run as honest-unavailable (it never fabricates a clean). The estate's own component
// coordinates are the only thing sent.
export function makeOsvMaliciousProvider(endpoint = "https://api.osv.dev/v1/querybatch", timeoutMs = 12_000): KnownMaliciousProvider {
  const ECO: Record<string, string> = { npm: "npm", pypi: "PyPI", gem: "RubyGems", maven: "Maven", cargo: "crates.io", go: "Go", golang: "Go", composer: "Packagist", nuget: "NuGet" };
  return {
    id: "osv",
    configured: true,
    check: async (components) => {
      const queries = components
        .map((c) => ({ c, eco: ECO[c.ecosystem.toLowerCase()] }))
        .filter((q) => q.eco);
      if (queries.length === 0) return [];
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ queries: queries.map((q) => ({ package: { name: q.c.name, ecosystem: q.eco } })) }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) throw new Error(`OSV returned HTTP ${res.status}`);
      const data = (await res.json()) as { results?: { vulns?: { id?: string; summary?: string }[] }[] };
      const out: MaliciousPackageHit[] = [];
      const results = Array.isArray(data.results) ? data.results : [];
      for (let i = 0; i < results.length && i < queries.length; i++) {
        const vulns = Array.isArray(results[i]?.vulns) ? results[i]!.vulns! : [];
        // OSV marks malicious packages with the MAL- id prefix; that is the only class we surface here (a
        // regular CVE belongs to vuln-scan, not to the malicious-package lens).
        const mal = vulns.find((v) => typeof v.id === "string" && /^MAL-/.test(v.id));
        if (mal) {
          out.push({
            name: queries[i].c.name,
            version: queries[i].c.version,
            ecosystem: queries[i].c.ecosystem,
            advisoryId: String(mal.id),
            source: "osv",
            reason: sanitizeReason(typeof mal.summary === "string" && mal.summary ? mal.summary : "malicious package advisory"),
          });
        }
      }
      return out;
    },
  };
}

export function isMaliciousPackageConfigured(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.OSV_MALICIOUS_ENABLED === "1" || (typeof env.OSV_MALICIOUS_ENDPOINT === "string" && env.OSV_MALICIOUS_ENDPOINT.trim().length > 0);
}

// The env-wired provider. Honest-unavailable (the no-op) until OSV_MALICIOUS_ENABLED=1 (or a custom endpoint)
// is set at the deploy boundary, exactly like rdap / breach-intel.
export function maliciousPackageProviderFromEnv(env: NodeJS.ProcessEnv = process.env): KnownMaliciousProvider {
  if (!isMaliciousPackageConfigured(env)) return unavailableMaliciousPackageProvider;
  const endpoint = env.OSV_MALICIOUS_ENDPOINT?.trim() || undefined;
  return makeOsvMaliciousProvider(endpoint);
}

// ---- (2) Typosquat detection (free, in-repo, the domain-typosquat grounding discipline) -------------

// A curated set of high-profile, high-download packages a typosquat would impersonate. Bounded and static
// (not fabricated data: these are real, widely-known package names). Keyed by ecosystem so a cross-ecosystem
// name collision is never a false signal.
const POPULAR_PACKAGES: Record<string, string[]> = {
  npm: [
    "react", "react-dom", "lodash", "express", "axios", "chalk", "commander", "debug", "request", "moment",
    "webpack", "babel", "eslint", "typescript", "jquery", "vue", "angular", "next", "redux", "dotenv",
    "mongoose", "socket.io", "bluebird", "underscore", "yargs", "async", "colors", "cross-env", "rimraf",
    "uuid", "node-fetch", "prettier", "jest", "mocha", "nodemon", "passport", "bcrypt", "jsonwebtoken", "cors",
  ],
  pypi: [
    "requests", "urllib3", "numpy", "pandas", "flask", "django", "setuptools", "pytest", "pillow", "scipy",
    "boto3", "tensorflow", "beautifulsoup4", "matplotlib", "pyyaml", "cryptography", "click", "jinja2",
  ],
  gem: ["rails", "rake", "bundler", "rspec", "nokogiri", "devise", "sidekiq", "puma"],
};

// A small allowlist of LEGITIMATE packages that sit near a popular name but are real, well-known projects.
// This is the grounding guard that prevents over-flagging a legitimately-similar name (the same role the
// real-signal requirement plays for the domain typosquat detection): a package that is ITSELF a real,
// legitimately-published package is never flagged as a typosquat of another, even when the name is a
// one-edit near-miss. Keyed by ecosystem. (rect and core are real published npm packages, a one-edit
// near-miss of react / cors respectively, so they belong here, not in the typosquat findings.)
const LEGIT_SIMILAR: Record<string, Set<string>> = {
  npm: new Set(["preact", "next", "nuxt", "vuex", "vite", "remix", "redux-thunk", "react-dom", "react-redux", "lodash.merge", "lodash.get", "node-fetch", "cross-fetch", "rect", "core"]),
  pypi: new Set(["requests-oauthlib", "flask-cors", "django-cors-headers"]),
  gem: new Set(["rails-html-sanitizer"]),
};

export type TyposquatHit = {
  name: string;
  version: string;
  ecosystem: string;
  nearest: string; // the popular package it resembles
  distance: number;
  confidence: "high" | "low"; // high = a 1-edit near-miss (CONFIRMED-tier); low = 2-edit (detected-not-confirmed)
};

// Optimal string alignment (Damerau-Levenshtein with adjacent transpositions counted as a single edit). A
// transposition is the most common typosquat (lodahs for lodash), so counting it as one edit keeps the
// confidence model honest. Pure.
export function osaDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  const d: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) d[i][0] = i;
  for (let j = 0; j <= n; j++) d[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
      }
    }
  }
  return d[m][n];
}

// Normalize an inventoried package name to its bare comparison form: lowercase and strip an npm scope
// ("@scope/name" -> "name") so the comparison is against the unscoped popular name.
function bareName(name: string): string {
  const lower = name.trim().toLowerCase();
  const slash = lower.lastIndexOf("/");
  return slash >= 0 ? lower.slice(slash + 1) : lower;
}

// Flag dependencies whose name is a typosquat of a popular package, with a confidence model. GROUNDING: a
// name that IS a popular package, or that is a known legitimate lookalike (LEGIT_SIMILAR), is NEVER flagged;
// only a real near-miss of a popular name that is not itself known-good is a signal. high confidence is a
// single edit (substitution / insertion / omission / transposition), low confidence is two edits (kept
// detected-not-confirmed). Pure and deterministic.
export function detectTyposquats(
  components: { name: string; version: string; ecosystem: string }[],
  popular: Record<string, string[]> = POPULAR_PACKAGES,
  legit: Record<string, Set<string>> = LEGIT_SIMILAR
): TyposquatHit[] {
  const out: TyposquatHit[] = [];
  for (const c of components) {
    const eco = c.ecosystem.toLowerCase();
    const list = popular[eco];
    if (!list) continue; // an ecosystem with no popular set is not assessed (honest, never a guess)
    const name = bareName(c.name);
    if (name.length < 4) continue; // too short to ground a typosquat claim
    const knownGood = list.includes(name) || legit[eco]?.has(name);
    if (knownGood) continue; // the real popular package, or a known legitimate lookalike: never flagged
    let best: { nearest: string; distance: number } | null = null;
    for (const p of list) {
      if (p.length < 4) continue;
      if (Math.abs(p.length - name.length) > 1) continue; // a real typosquat is a near-length near-miss
      const dist = osaDistance(name, p);
      if (dist === 0) { best = null; break; } // identical to a popular name: it IS the package, not a squat
      if (dist <= 2 && (!best || dist < best.distance)) best = { nearest: p, distance: dist };
    }
    if (!best) continue;
    out.push({ name: c.name, version: c.version, ecosystem: c.ecosystem, nearest: best.nearest, distance: best.distance, confidence: best.distance === 1 ? "high" : "low" });
  }
  return out;
}

// ---- (3) SLSA build-provenance reader (injectable) --------------------------------------------------

export type ProvenanceVerdict = "verified" | "weak" | "missing";
export type ProvenanceComponentResult = { name: string; version: string; verdict: ProvenanceVerdict };

// The injectable provenance reader. configured is false in the honest-unavailable default; a configured
// reader returns a verdict per checked component. An unconfigured reader asserts nothing (no fabricated
// "verified" clean).
export type ProvenanceReader = {
  id: string;
  configured: boolean;
  read: (components: { name: string; version: string; ecosystem: string }[]) => Promise<ProvenanceComponentResult[]>;
};

export const unavailableProvenanceReader: ProvenanceReader = {
  id: "none",
  configured: false,
  read: async () => [],
};

export function isProvenanceConfigured(env: NodeJS.ProcessEnv = process.env): boolean {
  return typeof env.KORRITH_SLSA_PROVENANCE_DIR === "string" && env.KORRITH_SLSA_PROVENANCE_DIR.trim().length > 0;
}

// The env-wired provenance reader. Honest-unavailable until KORRITH_SLSA_PROVENANCE_DIR (a read-only mount of
// the attestation set) is configured at the deploy boundary. The live attestation parser is the deploy-time
// integration; until it is wired the reader is the honest-unavailable no-op.
export function provenanceReaderFromEnv(env: NodeJS.ProcessEnv = process.env): ProvenanceReader {
  if (!isProvenanceConfigured(env)) return unavailableProvenanceReader;
  // The directory is configured but the live attestation parser is a deploy-time binding; until that adapter
  // is bound the reader stays honest-unavailable rather than fabricating a verified clean.
  return unavailableProvenanceReader;
}

// ---- composition ------------------------------------------------------------------------------------

export type PackageSupplyChainAssessment = {
  malicious: MaliciousPackageHit[];
  maliciousAvailable: boolean; // the advisory feed ran (configured); false is honest-unavailable, never clean
  typosquats: TyposquatHit[];
  provenance: { available: boolean; missing: number; weak: number; verified: number };
};

export type PackageSupplyChainDeps = {
  maliciousProvider?: KnownMaliciousProvider;
  provenanceReader?: ProvenanceReader;
  popular?: Record<string, string[]>;
};

// Assess the package supply-chain integrity over the inventoried components. The malicious feed and the
// provenance reader are honest-unavailable until wired (their *Available flags carry that state); the
// typosquat lens is always available (free and algorithmic). Never throws: a provider/reader outage degrades
// to honest-unavailable for that lens, never a fabricated clean.
export async function assessPackageSupplyChain(
  components: SbomComponent[],
  deps: PackageSupplyChainDeps = {}
): Promise<PackageSupplyChainAssessment> {
  const maliciousProvider = deps.maliciousProvider ?? maliciousPackageProviderFromEnv();
  const provenanceReader = deps.provenanceReader ?? provenanceReaderFromEnv();
  // Only language dependencies carry a meaningful malicious-package / typosquat / provenance signal; OS
  // packages come from the distro and are out of scope for this lens.
  const libs = components.filter((c) => c.kind === "library").map((c) => ({ name: c.name, version: c.version, ecosystem: c.purlType }));

  let malicious: MaliciousPackageHit[] = [];
  let maliciousAvailable = maliciousProvider.configured;
  if (maliciousProvider.configured && libs.length > 0) {
    try {
      malicious = await maliciousProvider.check(libs);
    } catch {
      // A feed outage is honest-unavailable for this run, never a fabricated clean.
      malicious = [];
      maliciousAvailable = false;
    }
  }

  const typosquats = detectTyposquats(libs, deps.popular ?? POPULAR_PACKAGES);

  let provAvailable = provenanceReader.configured;
  let missing = 0;
  let weak = 0;
  let verified = 0;
  if (provenanceReader.configured && libs.length > 0) {
    try {
      const verdicts = await provenanceReader.read(libs);
      for (const v of verdicts) {
        if (v.verdict === "missing") missing++;
        else if (v.verdict === "weak") weak++;
        else if (v.verdict === "verified") verified++;
      }
    } catch {
      provAvailable = false;
    }
  }

  return { malicious, maliciousAvailable, typosquats, provenance: { available: provAvailable, missing, weak, verified } };
}
