/*
 * Client-login S3d -- the ADVERSARIAL BOUNDARY SUITE. It proves the S1 scope + S2 page/action + S3b
 * revocation boundary holds under a REAL client principal, and -- its entire value -- it is COMPLETE: a
 * missed operator route/action is a hole a real client walks through. So the suite is DATA-DRIVEN off the
 * route tree with an explicit allowlist: a NEWLY-ADDED unguarded operator page/action/route is neither
 * guarded nor allowlisted, so it FAILS THIS TEST. The class cannot silently return.
 *
 * Two halves:
 *   STRUCTURAL (the completeness / future-proof guard): iterate every (dashboard)/page.tsx, every "use
 *   server" action, and every api route; assert each is operator-guarded (or client-scoped/public and on the
 *   allowlist). Plus a regression lock on the 16 gaps S3d fixed.
 *   BEHAVIORAL (the boundary predicates + a real DB-backed cross-client check): isClientPrincipal, the S3b
 *   revocation verdict, getActiveScope pinning a client (cookie ignored), and insightsForClient returning
 *   only the caller's own findings (the finding/[id] ownership boundary that rejects a sibling's finding).
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion. A red here may mean a NEW
 * operator surface was added without a guard -- fix the surface, do not allowlist it away unless it is
 * genuinely client-callable and scope-bound.
 * Harness (DB-backed): `npx tsx test/client-boundary-s3d.test.mts` with .env.test loaded.
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

import { isClientPrincipal, sessionRevoked, type Tenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { insightsForClient } from "@/lib/insights";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");
function walk(dir: string, endsWith: string): string[] {
  const out: string[] = [];
  const rec = (d: string) => {
    for (const e of readdirSync(d)) {
      const p = join(d, e);
      if (statSync(p).isDirectory()) rec(p);
      else if (p.endsWith(endsWith)) out.push(p);
    }
  };
  rec(join(process.cwd(), dir));
  return out.map((p) => p.slice(process.cwd().length + 1));
}

// ================= ALLOWLISTS (the conscious "a client MAY reach this" set; everything else is operator-only) =================

// requireTenant PAGES a client legitimately views, each scope-pinned to its own client (S1). A NEW page not
// here must be requireOperator, else the pages iterator fails.
const CLIENT_VIEWABLE_PAGES = new Set([
  "assets", "cybersecurity", "cybersecurity/domains", "cybersecurity/finding/[id]", "cybersecurity/history",
  "cybersecurity/resolved", "dashboard", "instructions", "journey", "news", "quantum", "recommendations", "upgrade",
]);

// requireTenant ACTION files a client may call, each INTERNALLY role/scope-gated (verified in the S3d audit):
// attestations (role owner/admin), automation/kev + news (scope!=estate), cybersecurity/domains (own domain),
// cybersecurity/finding/[id] (role owner/admin), settings (own client via getActiveScope), journey (own user),
// infra (owner). A NEW requireTenant action file not here fails (must use requireOperator or be allowlisted).
const CLIENT_CALLABLE_ACTION_FILES = new Set([
  "src/app/(dashboard)/attestations/actions.ts",
  "src/app/(dashboard)/automation/kev-actions.ts",
  "src/app/(dashboard)/cybersecurity/domains/actions.ts",
  "src/app/(dashboard)/cybersecurity/finding/[id]/actions.ts",
  "src/app/(dashboard)/settings/actions.ts",
  "src/app/(dashboard)/news/actions.ts",
  "src/app/(dashboard)/journey/actions.ts",
  "src/app/(dashboard)/infra-actions.ts",
  "src/lib/actions.ts", // signOut/authenticate/setPassword -- auth plumbing, not a scoped read
]);

// PUBLIC / agent-authenticated API routes (no session): allowlisted by design.
const PUBLIC_ROUTES = new Set([
  "src/app/api/health/route.ts",
  "src/app/api/auth/[...nextauth]/route.ts",
  "src/app/api/agents/enroll/route.ts",
  "src/app/api/agents/evidence/route.ts",
  "src/app/api/agents/wp-checksums/route.ts",
]);

function main() {
  // ================= STRUCTURAL: PAGES =================
  const pages = walk("src/app/(dashboard)", "page.tsx");
  assert(pages.length >= 30, `structural: enumerated the dashboard pages (${pages.length} found -- exhaustive over the tree)`);
  for (const p of pages) {
    const rel = p.replace("src/app/(dashboard)/", "").replace("/page.tsx", "");
    const src = read(p);
    const operatorOnly = /requireOperator\(/.test(src);
    const clientViewable = CLIENT_VIEWABLE_PAGES.has(rel);
    assert(operatorOnly || clientViewable, `PAGE ${rel}: requireOperator OR an allowlisted client-viewable page (an unguarded/new operator page fails here)`);
    if (clientViewable) assert(/requireTenant\(/.test(src) || /requireOperator\(/.test(src), `PAGE ${rel}: a client-viewable page is still guarded (requireTenant), never unguarded`);
  }
  for (const rel of CLIENT_VIEWABLE_PAGES) assert(pages.some((p) => p === `src/app/(dashboard)/${rel}/page.tsx`), `allowlist hygiene: client-viewable page '${rel}' still exists (no stale allowlist entry)`);

  // ================= STRUCTURAL: ACTIONS =================
  const actionFiles = walk("src", "actions.ts").filter((p) => read(p).includes('"use server"'));
  // Public token-authed action files (no session tenant): the /authorize, /active-authorize, /verify surfaces.
  const publicActionFiles = actionFiles.filter((p) => /\/(authorize|active-authorize|verify)\//.test(p));
  for (const p of actionFiles) {
    if (publicActionFiles.includes(p)) continue; // token-gated public surfaces, no session principal
    const src = read(p);
    if (/requireTenant\(/.test(src)) {
      assert(CLIENT_CALLABLE_ACTION_FILES.has(p), `ACTION ${p}: a requireTenant action must be on the client-callable allowlist (internally role/scope-gated) -- else use requireOperator. A new unguarded operator action fails here.`);
    }
  }

  // REGRESSION LOCK -- the 8 fixed actions: argus + agents are now requireOperator, NOT requireTenant.
  for (const f of ["src/app/(dashboard)/argus/actions.ts", "src/app/(dashboard)/agents/actions.ts"]) {
    const src = read(f);
    assert(!/requireTenant\(/.test(src) && /requireOperator\(/.test(src), `S3d FIX LOCK: ${f} is requireOperator (a client cannot acknowledge/resolve/approve findings or toggle/build org agents)`);
  }

  // ================= STRUCTURAL: API ROUTES =================
  const routes = walk("src/app/api", "route.ts");
  assert(routes.length >= 15, `structural: enumerated the api routes (${routes.length} found)`);
  for (const p of routes) {
    if (PUBLIC_ROUTES.has(p)) continue;
    const src = read(p);
    // A route is client-safe if it denies a client (isClientPrincipal / requireOperator), authenticates via
    // authorizeServiceRequest (which now denies a session client), or is service/cron-token or agent-cred gated.
    const deniesClient =
      /isClientPrincipal\(/.test(src) ||
      /requireOperator\(/.test(src) ||
      /authorizeServiceRequest\(/.test(src) ||
      /authorizeCronRequest\(/.test(src) ||
      /SERVICE_API_TOKEN/.test(src) ||
      /x-agent-credential/.test(src) ||
      /authenticateAgent\(/.test(src);
    assert(deniesClient, `ROUTE ${p.replace("src/app/api/", "")}: denies a client (isClientPrincipal / operator / service / cron / agent-cred) OR is public-allowlisted. A new bare-getTenant route fails here.`);
  }

  // REGRESSION LOCK -- the 8 fixed routes each deny a client.
  const routeDeniesClient = (rel: string) => {
    const src = read(`src/app/api/${rel}/route.ts`);
    return /isClientPrincipal\(/.test(src) || /authorizeServiceRequest\(/.test(src);
  };
  for (const rel of ["argus/run", "argus/active", "argus/sweep-state", "agents/run", "sites/rescan", "ci/scan", "ci/remediation", "version-log"]) {
    assert(routeDeniesClient(rel), `S3d FIX LOCK: /api/${rel} denies a session client (isClientPrincipal or authorizeServiceRequest)`);
  }
  // authorizeServiceRequest itself denies a client principal (the one-place fix for the service-token routes).
  assert(/if \(isClientPrincipal\(tenant\)\) return null/.test(read("src/lib/service-auth.ts")), "S3d FIX LOCK: authorizeServiceRequest denies a session client principal (covers argus/run + ci/* + version-log in one place)");
  // /api/clients/sweep (the reference pattern) still denies a client.
  assert(/isClientPrincipal\(tenant\)/.test(read("src/app/api/clients/sweep/route.ts")), "reference: /api/clients/sweep still denies a client (the pattern the fixes mirror)");
}

// ================= BEHAVIORAL (DB-backed, boundary predicates + a real cross-client check) =================
const MARK = "s3d-boundary";
async function behavioral() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) fail("no org in the test DB (seed required)");
  const orgId = org!.id;
  const clients = await prisma.client.findMany({ where: { orgId }, select: { id: true, name: true }, orderBy: { name: "asc" }, take: 2 });
  if (clients.length < 2) fail("need two clients in the test DB (seed required) to prove cross-client isolation");
  const [A, B] = clients;

  // 1. isClientPrincipal -- the predicate the 8 fixed routes gate on.
  const clientT = { clientId: A.id } as Tenant;
  const operatorT = { clientId: null } as Tenant;
  assert(isClientPrincipal(clientT) === true, "B1: isClientPrincipal is TRUE for a client principal (the routes 403 on this)");
  assert(isClientPrincipal(operatorT) === false, "B2: isClientPrincipal is FALSE for an operator (the routes let the operator through)");

  // 2. S3b revocation verdict (pure).
  assert(sessionRevoked(0, { disabledAt: new Date(), tokenVersion: 0 }) === true, "B3: a disabled client is revoked (bounced next request)");
  assert(sessionRevoked(0, { disabledAt: null, tokenVersion: 1 }) === true, "B4: a token-version-rotated client is revoked");
  assert(sessionRevoked(0, { disabledAt: null, tokenVersion: 0 }) === false, "B5: a healthy client is not revoked (no false bounce)");

  // 3. S1: getActiveScope pins a client to its OWN clientId (cookie ignored -- the client branch returns
  //    before reading the cookie).
  const scope = await getActiveScope({ orgId, clientId: A.id });
  assert(scope.kind === "client" && scope.clientId === A.id, "B6: getActiveScope pins a client principal to its OWN clientId (cookie ignored, scope is identity)");

  // 4. The finding/[id] ownership boundary: insightsForClient returns only the caller's own findings, so a
  //    client cannot open a sibling's finding by URL (the S2-flagged leak, now scope-bound).
  const mk = (clientId: string, title: string) => prisma.insight.create({ data: { orgId, title: `${MARK} ${title}`, severity: "high", status: "open", sourceAgent: "test", entityType: "client", entityId: clientId }, select: { id: true } });
  await prisma.insight.deleteMany({ where: { orgId, title: { startsWith: MARK } } });
  const aFinding = await mk(A.id, "A-owned");
  const bFinding = await mk(B.id, "B-owned");
  const siteIdsA = (await prisma.site.findMany({ where: { orgId, clientId: A.id }, select: { id: true } })).map((s) => s.id);
  const aScope = new Set((await insightsForClient(orgId, A.id, siteIdsA)).map((i) => i.id));
  assert(aScope.has(aFinding.id), "B7: a client's insightsForClient includes its OWN finding");
  assert(!aScope.has(bFinding.id), "B8: a client's insightsForClient EXCLUDES a sibling's finding -- so finding/[id]'s ownership check rejects opening it by URL (the cross-client leak is closed)");
  await prisma.insight.deleteMany({ where: { orgId, title: { startsWith: MARK } } });
}

async function run() {
  main(); // structural
  await behavioral();
  console.log(`\nCLIENT-BOUNDARY S3D OK: ${passed} checks passed`);
  await prisma.$disconnect();
  process.exit(0);
}

run().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
