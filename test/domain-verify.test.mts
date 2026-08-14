/*
 * Domain authorization gate test (runs under tsx, no browser, no live egress).
 * The transport (DNS-over-HTTPS and the file fetch) is injected with real-shaped
 * responses; the token comparison is the real logic. Negative cases are the point:
 *   - an unverified domain is not scannable, and the posture agent refuses it;
 *   - a domain with no published record stays unverified after a check;
 *   - a domain with a wrong or mismatched token stays unverified;
 *   - a matching TXT record flips it to verified with the evidence stored;
 *   - the well-known file fallback verifies;
 *   - an additional root needs operator approval before it can verify;
 *   - a missing token on re-check drops a verified domain out of verified and
 *     stops it being scanned.
 * Uses throwaway records and cleans them up.
 */
import { PrismaClient } from "@prisma/client";

import {
  ensureDomainToken,
  runDomainVerification,
  reVerifyDomain,
  classifyNewDomain,
  approveAdditionalRoot,
  isDomainScannable,
  type VerifyDeps,
} from "@/lib/domain-verify";
import { scanSitePosture } from "@/lib/agents/site-posture";

const prisma = new PrismaClient();
const orgId = "seed-operator-org";
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };
const stamp = Date.now();

// Injected transport. records: the TXT strings the resolver "returns"; body: the
// file body; status: the file HTTP status.
function deps(records: string[], body = "", status = 200): VerifyDeps {
  return {
    resolveTxt: async (name) => ({ resolver: "stub-doh", query: name, records }),
    fetchFile: async (url) => ({ resolver: "stub-get", url, status, body }),
    now: () => new Date("2026-06-16T00:00:00.000Z"),
  };
}

async function mkDomain(clientId: string, name: string, extra: Record<string, unknown> = {}) {
  const site = await prisma.site.create({ data: { orgId, clientId, name, url: `https://${name}`, status: "active" } });
  const domain = await prisma.domain.create({ data: { orgId, siteId: site.id, name, verificationStatus: "pending", ...extra } });
  return { site, domain };
}

async function statusOf(id: string) {
  return (await prisma.domain.findUnique({ where: { id } }))!;
}

async function main() {
  const client = await prisma.client.create({ data: { orgId, name: `DV ${stamp}`, status: "active" } });
  const siteIds: string[] = [];
  const track = (sId: string) => siteIds.push(sId);

  // 1) An unverified domain is not scannable, and the posture agent refuses it.
  const d1 = await mkDomain(client.id, `pending-${stamp}.example`);
  track(d1.site.id);
  check(!isDomainScannable(d1.domain), "a pending domain reported scannable");
  const scan = await scanSitePosture(orgId, d1.site.id);
  check(scan.skipped === true && scan.events === 0, `posture agent did not refuse an unverified domain (skipped=${scan.skipped}, events=${scan.events})`);

  // 2) A check with no published record leaves the domain unverified.
  const token1 = await ensureDomainToken(orgId, d1.domain.id);
  const noRec = await runDomainVerification(orgId, d1.domain.id, "dns-txt", {}, deps([]));
  check(!noRec.ok, "verification passed with no published TXT record");
  check((await statusOf(d1.domain.id)).verificationStatus !== "verified", "domain became verified with no record");
  check(!isDomainScannable(await statusOf(d1.domain.id)), "domain scannable after a failed check with no record");

  // 3) A wrong/mismatched token leaves the domain unverified.
  const wrong = await runDomainVerification(orgId, d1.domain.id, "dns-txt", {}, deps(["korrith-verify=deadbeef-not-the-token"]));
  check(!wrong.ok, "verification passed with a mismatched token");
  check((await statusOf(d1.domain.id)).verificationStatus !== "verified", "domain became verified with a wrong token");

  // 4) A matching TXT record verifies, with the evidence captured.
  const okDns = await runDomainVerification(orgId, d1.domain.id, "dns-txt", {}, deps([token1]));
  const afterDns = await statusOf(d1.domain.id);
  check(okDns.ok && afterDns.verificationStatus === "verified", `matching TXT did not verify (ok=${okDns.ok}, status=${afterDns.verificationStatus})`);
  check(isDomainScannable(afterDns), "a verified domain is not scannable");
  const ev = afterDns.verificationEvidence as Record<string, unknown> | null;
  check(!!ev && ev.method === "dns-txt" && Array.isArray(ev.rawValues) && typeof ev.timestamp === "string" && ev.resolver === "stub-doh", "verified domain is not backed by a captured evidence record");
  check(afterDns.verifiedAt != null, "verified domain has no verifiedAt");

  // 5) The well-known file fallback verifies a different domain.
  const d2 = await mkDomain(client.id, `file-${stamp}.example`);
  track(d2.site.id);
  const token2 = await ensureDomainToken(orgId, d2.domain.id);
  const okFile = await runDomainVerification(orgId, d2.domain.id, "file", {}, deps([], `some preamble\n${token2}\n`, 200));
  check(okFile.ok && (await statusOf(d2.domain.id)).verificationStatus === "verified", "the file fallback did not verify a matching body");
  // a 404 body must not verify
  const d2b = await mkDomain(client.id, `file404-${stamp}.example`);
  track(d2b.site.id);
  const tk = await ensureDomainToken(orgId, d2b.domain.id);
  const f404 = await runDomainVerification(orgId, d2b.domain.id, "file", {}, deps([], tk, 404));
  check(!f404.ok && (await statusOf(d2b.domain.id)).verificationStatus !== "verified", "a 404 file wrongly verified");

  // 6) An additional root needs operator approval before it can verify. Use a
  // fresh client so the first root genuinely self-serves; a second distinct root
  // is queued for approval.
  const client2 = await prisma.client.create({ data: { orgId, name: `DV2 ${stamp}`, status: "active" } });
  const cls1 = await classifyNewDomain(orgId, client2.id, `root-a-${stamp}.example`);
  check(cls1.verificationKind === "root-self-serve", `first root not self-serve (${cls1.verificationKind})`);
  const rootA = await mkDomain(client2.id, `root-a-${stamp}.example`, { verificationKind: "root-self-serve", verificationToken: "korrith-verify=a", isRoot: true });
  track(rootA.site.id);
  await runDomainVerification(orgId, rootA.domain.id, "dns-txt", {}, deps(["korrith-verify=a"]));
  const cls2 = await classifyNewDomain(orgId, client2.id, `root-b-${stamp}.example`);
  check(cls2.verificationKind === "additional-root" && cls2.rootApproval === "pending-approval", `second distinct root not queued for approval (${cls2.verificationKind}/${cls2.rootApproval})`);
  const rootB = await mkDomain(client2.id, `root-b-${stamp}.example`, { verificationKind: "additional-root", rootApproval: "pending-approval", isRoot: true });
  track(rootB.site.id);
  const tokenB = await ensureDomainToken(orgId, rootB.domain.id);
  const beforeApprove = await runDomainVerification(orgId, rootB.domain.id, "dns-txt", {}, deps([tokenB]));
  check(!beforeApprove.ok && (await statusOf(rootB.domain.id)).verificationStatus !== "verified", "an additional root verified before approval");
  await approveAdditionalRoot(orgId, rootB.domain.id);
  const afterApprove = await runDomainVerification(orgId, rootB.domain.id, "dns-txt", {}, deps([tokenB]));
  check(afterApprove.ok && (await statusOf(rootB.domain.id)).verificationStatus === "verified", "an approved additional root with a matching token did not verify");

  // 7) A missing token on re-check drops a verified domain out of verified.
  const recheck = await reVerifyDomain(orgId, d1.domain.id, deps([])); // token gone
  const afterRecheck = await statusOf(d1.domain.id);
  check(!recheck.stillVerified && afterRecheck.verificationStatus === "recheck_failed", `re-check did not drop a missing-token domain (still=${recheck.stillVerified}, status=${afterRecheck.verificationStatus})`);
  check(!isDomainScannable(afterRecheck), "a re-check-failed domain is still scannable");

  // Cleanup.
  for (const sId of siteIds) {
    await prisma.domain.deleteMany({ where: { siteId: sId } });
    await prisma.event.deleteMany({ where: { entityType: "site", entityId: sId } });
    await prisma.insight.deleteMany({ where: { entityType: "site", entityId: sId } });
    await prisma.site.delete({ where: { id: sId } }).catch(() => {});
  }
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "domain" } });
  await prisma.client.delete({ where: { id: client.id } });
  await prisma.client.delete({ where: { id: client2.id } });

  if (problems.length) {
    console.error(`DOMAIN VERIFY FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Domain verification OK: gate refuses unverified, only a confirmed token match verifies (with evidence), approval and re-check enforced.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
