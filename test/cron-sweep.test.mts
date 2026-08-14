/*
 * TASK 1 test (runs under tsx; no live network required, the scan path fails fast
 * on the reserved .example domains and the assertions read the recorded runs).
 *
 * The scheduled-sweep entrypoint must: sweep every active client; scan only
 * verified domains (honour the domain gate, never the pending ones); record each
 * run in sweep history as triggeredBy "schedule"; isolate a per-client failure so
 * one client never aborts the batch; and the cron route must reject any call
 * without the shared secret. Cleans up the throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import { runScheduledSweeps } from "@/lib/sweep-schedule";
import { runClientSweep } from "@/lib/argus";
import { authorizeCronRequest } from "@/lib/cron-auth";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };
const mockReq = (headers: Record<string, string>) => ({
  headers: { get: (n: string) => headers[n.toLowerCase()] ?? null },
});

async function main() {
  const org = await prisma.org.create({ data: { name: `Cron Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;

  // Client A: one verified domain and one pending domain. The verified one uses a
  // non-token method so the re-verify step leaves it verified without a live DNS
  // check, keeping the test deterministic.
  const a = await prisma.client.create({ data: { orgId, name: "Alpha Co", status: "active" } });
  const aVerified = await prisma.site.create({ data: { orgId, clientId: a.id, name: "Alpha Verified", url: "https://verified-a.example", status: "active" } });
  await prisma.domain.create({ data: { orgId, siteId: aVerified.id, name: "verified-a.example", verificationStatus: "verified", verificationMethod: "subdomain-auto", verifiedAt: new Date(), verificationEvidence: { method: "subdomain-auto", note: "test fixture" } } });
  const aPending = await prisma.site.create({ data: { orgId, clientId: a.id, name: "Alpha Pending", url: "https://pending-a.example", status: "active" } });
  await prisma.domain.create({ data: { orgId, siteId: aPending.id, name: "pending-a.example", verificationStatus: "pending" } });

  // Client B: a single pending (unverified) domain. Nothing should be scanned.
  const b = await prisma.client.create({ data: { orgId, name: "Bravo Co", status: "active" } });
  const bSite = await prisma.site.create({ data: { orgId, clientId: b.id, name: "Bravo Pending", url: "https://pending-b.example", status: "active" } });
  await prisma.domain.create({ data: { orgId, siteId: bSite.id, name: "pending-b.example", verificationStatus: "pending" } });

  // An inactive client must be skipped entirely.
  await prisma.client.create({ data: { orgId, name: "Dormant Co", status: "archived" } });

  // 1) Run the scheduled pipeline over the active clients (no estate sweep here so
  //    the assertions read only the client snapshots).
  const res = await runScheduledSweeps(orgId, { includeEstate: false });
  check(res.clientsConsidered === 2, `expected 2 active clients considered (archived skipped), got ${res.clientsConsidered}`);
  check(res.swept.length === 2, `expected 2 clients swept, got ${res.swept.length}`);

  const runs = await prisma.sweepRun.findMany({ where: { orgId, scope: "client" }, orderBy: { createdAt: "asc" } });
  check(runs.length === 2, `expected 2 client sweep runs recorded, got ${runs.length}`);
  check(runs.every((r) => r.triggeredByType === "schedule"), "a scheduled sweep was not recorded with triggeredByType=schedule");
  check(runs.every((r) => r.triggeredByLabel === "Scheduled sweep"), "a scheduled sweep was not labelled 'Scheduled sweep'");

  const aRun = runs.find((r) => r.clientId === a.id);
  const bRun = runs.find((r) => r.clientId === b.id);
  check(!!aRun && aRun.domains.includes("verified-a.example"), "client A scheduled run did not scope its verified domain");
  check(!!aRun && !aRun.domains.includes("pending-a.example"), "client A scheduled run wrongly scoped a pending (unverified) domain");
  check(!!bRun && bRun.domains.length === 0, "client B (only a pending domain) should have no in-scope domains");

  // 2) Failure isolation: a forced per-client failure must not abort the batch.
  const failing: typeof runClientSweep = async (oid, cid, actor) => {
    if (cid === b.id) throw new Error("forced failure for B");
    return runClientSweep(oid, cid, actor);
  };
  const res2 = await runScheduledSweeps(orgId, { includeEstate: false, sweepClient: failing });
  check(res2.swept.some((s) => s.clientId === a.id), "client A was not swept when client B failed (the batch aborted)");
  check(res2.failed.some((f) => f.clientId === b.id), "client B's failure was not isolated and reported");

  // 3) Cron secret: closed by default, rejects a wrong secret, accepts the right one.
  const prior = process.env.KORRITH_CRON_SECRET;
  delete process.env.KORRITH_CRON_SECRET;
  check(authorizeCronRequest(mockReq({})) === false, "cron route accepted a call with no secret configured (must fail closed)");
  process.env.KORRITH_CRON_SECRET = "topsecret-123";
  check(authorizeCronRequest(mockReq({})) === false, "cron route accepted a call presenting no secret");
  check(authorizeCronRequest(mockReq({ authorization: "Bearer wrong" })) === false, "cron route accepted a wrong bearer secret");
  check(authorizeCronRequest(mockReq({ authorization: "Bearer topsecret-123" })) === true, "cron route rejected the correct bearer secret");
  check(authorizeCronRequest(mockReq({ "x-korrith-cron-secret": "topsecret-123" })) === true, "cron route rejected the correct header secret");
  if (prior === undefined) delete process.env.KORRITH_CRON_SECRET; else process.env.KORRITH_CRON_SECRET = prior;

  // cleanup: SweepRun is org-scoped by scalar (no cascade), so clear it explicitly.
  await prisma.sweepRun.deleteMany({ where: { orgId } });
  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`CRON SWEEP FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Cron sweep OK: the scheduled entrypoint sweeps every active client over verified domains only, records runs as triggeredBy=schedule, isolates a per-client failure, and the route rejects calls without the shared secret.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
