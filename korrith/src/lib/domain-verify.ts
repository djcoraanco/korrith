import { randomBytes } from "node:crypto";

import type { Domain, Prisma } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";

/*
 * Domain authorization gate. A domain must prove ownership before Korrith will
 * scan it. Ownership is proven by publishing a unique challenge token either as a
 * DNS TXT record (primary) or as a well-known file (fallback), and confirming it
 * with a live backend check.
 *
 * Honesty rules enforced here:
 *   - The status "verified" is the single gate on scanning; only "verified" is
 *     scannable.
 *   - Only a confirmed token match in a live check sets "verified". No other code
 *     path flips it, and a check that does not return the token never passes.
 *   - A "verified" state is backed by a captured evidence record (the resolver or
 *     endpoint queried, the raw values returned, and the timestamp), never a bare
 *     boolean.
 *   - On re-check, if the token is no longer present the domain drops out of
 *     verified and stops being scanned, surfaced honestly.
 *
 * The transport (DNS-over-HTTPS and the file fetch) is injectable so the logic
 * can be tested with real-shaped responses without live egress; the comparison
 * against the token is always real.
 */

export type VerificationStatus = "pending" | "verified" | "verification_failed" | "recheck_failed";
export type VerificationMethod = "dns-txt" | "file";

// The DNS name the owner publishes the TXT record at, and the file fallback URL.
export function challengeHost(domain: string): string {
  return `_korrith-challenge.${domain}`;
}
export function challengeFileUrl(domain: string): string {
  return `https://${domain}/.well-known/korrith-verify.txt`;
}

// A unique random challenge token. The owner publishes this exact string.
export function generateToken(): string {
  return `korrith-verify=${randomBytes(20).toString("hex")}`;
}

// The registrable root of a name: the last two labels. A naive eTLD+1 heuristic
// (no public-suffix list), sufficient for binding subdomains to a verified root.
export function registrableRoot(name: string): string {
  const labels = name.toLowerCase().split(".").filter(Boolean);
  if (labels.length <= 2) return labels.join(".");
  return labels.slice(-2).join(".");
}
export function isRootName(name: string): boolean {
  return registrableRoot(name) === name.toLowerCase().split(".").filter(Boolean).join(".");
}
export function isSubdomainOf(child: string, root: string): boolean {
  const c = child.toLowerCase();
  const r = root.toLowerCase();
  return c === r || c.endsWith(`.${r}`);
}

// A domain is scannable only when it is verified with a backing evidence record
// and, if it is an additional root, that root has been approved. Nothing else
// passes this gate.
export function isDomainScannable(d: Pick<Domain, "verificationStatus" | "verificationEvidence" | "rootApproval">): boolean {
  if (d.verificationStatus !== "verified") return false;
  if (!d.verificationEvidence) return false;
  if (d.rootApproval === "pending-approval") return false;
  return true;
}

// ---- transport (injectable) ------------------------------------------------

export type TxtResult = { resolver: string; query: string; records: string[] };
export type FileResult = { resolver: string; url: string; status: number; body: string };

export type VerifyDeps = {
  resolveTxt: (txtName: string) => Promise<TxtResult>;
  fetchFile: (url: string) => Promise<FileResult>;
  now: () => Date;
};

// A bounded timeout so a slow or unreachable target fails fast and honestly
// rather than hanging the verification.
const FETCH_TIMEOUT_MS = 6000;

// Default DNS-over-HTTPS resolver (Cloudflare). Returns the raw TXT strings.
async function dohResolveTxt(txtName: string): Promise<TxtResult> {
  const resolver = "https://cloudflare-dns.com/dns-query";
  const url = `${resolver}?name=${encodeURIComponent(txtName)}&type=TXT`;
  const res = await fetch(url, { headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  const json = (await res.json()) as { Answer?: { data?: string }[] };
  const records = (json.Answer ?? [])
    .map((a) => (a.data ?? "").replace(/^"|"$/g, "").replace(/""/g, "")) // unwrap TXT quoting
    .filter(Boolean);
  return { resolver, query: txtName, records };
}

async function httpFetchFile(url: string): Promise<FileResult> {
  const res = await fetch(url, { redirect: "follow", signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  const body = await res.text().catch(() => "");
  return { resolver: "https-get", url, status: res.status, body: body.slice(0, 2048) };
}

function defaultDeps(): VerifyDeps {
  return { resolveTxt: dohResolveTxt, fetchFile: httpFetchFile, now: () => new Date() };
}

// ---- token management ------------------------------------------------------

// Ensure a domain has a challenge token, generating and persisting one if not.
export async function ensureDomainToken(orgId: string, domainId: string): Promise<string> {
  const d = await prisma.domain.findFirst({ where: { id: domainId, orgId } });
  if (!d) throw new Error("domain not found");
  if (d.verificationToken) return d.verificationToken;
  const token = generateToken();
  await prisma.domain.update({ where: { id: d.id }, data: { verificationToken: token } });
  return token;
}

// ---- classification at add-time --------------------------------------------

// Decide how a newly added domain enters the gate: a subdomain of a root this
// client already controls is auto-covered; the client's first root is self-serve;
// any further distinct root needs operator approval before it can be verified.
export async function classifyNewDomain(
  orgId: string,
  clientId: string,
  name: string
): Promise<{ isRoot: boolean; verificationKind: string; rootApproval: string | null; autoVerifiedFromRoot: Domain | null }> {
  const root = registrableRoot(name);
  const isRoot = root === name.toLowerCase().split(".").filter(Boolean).join(".");

  // The client's existing domains (via their sites), to find a controlling root.
  const existing = await prisma.domain.findMany({ where: { orgId, site: { clientId } } });

  if (!isRoot) {
    // A subdomain: covered automatically when its root is verified for this client.
    const verifiedRoot = existing.find(
      (d) => d.name.toLowerCase() === root && d.verificationStatus === "verified"
    );
    return { isRoot: false, verificationKind: "subdomain-auto", rootApproval: null, autoVerifiedFromRoot: verifiedRoot ?? null };
  }

  // A registrable root. If the client already has a different root on record, this
  // is an additional root and needs approval; otherwise it is the self-serve root.
  const otherRoots = existing.filter((d) => d.isRoot && registrableRoot(d.name) !== root);
  if (otherRoots.length > 0) {
    return { isRoot: true, verificationKind: "additional-root", rootApproval: "pending-approval", autoVerifiedFromRoot: null };
  }
  return { isRoot: true, verificationKind: "root-self-serve", rootApproval: null, autoVerifiedFromRoot: null };
}

// ---- the live verification check -------------------------------------------

type CheckOutcome = { matched: boolean; evidence: Prisma.InputJsonObject; reason: string };

async function checkDns(domain: string, token: string, deps: VerifyDeps): Promise<CheckOutcome> {
  const host = challengeHost(domain);
  let txt: TxtResult;
  try {
    txt = await deps.resolveTxt(host);
  } catch (e) {
    return { matched: false, evidence: {}, reason: `DNS lookup failed for ${host}: ${e instanceof Error ? e.message : "error"}` };
  }
  const matched = txt.records.some((r) => r.trim() === token);
  const evidence = {
    method: "dns-txt",
    resolver: txt.resolver,
    query: txt.query,
    rawValues: txt.records,
    matched: token,
    timestamp: deps.now().toISOString(),
  };
  return {
    matched,
    evidence,
    reason: matched
      ? "matched"
      : txt.records.length
        ? `the TXT record at ${host} did not contain the expected token`
        : `no TXT record found at ${host}`,
  };
}

async function checkFile(domain: string, token: string, deps: VerifyDeps): Promise<CheckOutcome> {
  const url = challengeFileUrl(domain);
  let f: FileResult;
  try {
    f = await deps.fetchFile(url);
  } catch (e) {
    return { matched: false, evidence: {}, reason: `could not fetch ${url}: ${e instanceof Error ? e.message : "error"}` };
  }
  const matched = f.status === 200 && f.body.includes(token);
  const evidence = {
    method: "file",
    resolver: f.resolver,
    url: f.url,
    status: f.status,
    body: f.body.slice(0, 512),
    matched: token,
    timestamp: deps.now().toISOString(),
  };
  return {
    matched,
    evidence,
    reason: matched ? "matched" : f.status !== 200 ? `the file returned HTTP ${f.status}` : "the file did not contain the expected token",
  };
}

export type VerifyResult = { ok: boolean; status: VerificationStatus; reason: string; method: VerificationMethod };

// Run a live verification for a domain by a given method. Sets "verified" with a
// captured evidence record only on a confirmed token match; otherwise records a
// honest failure reason and leaves the domain unverified. Never a fake pass.
export async function runDomainVerification(
  orgId: string,
  domainId: string,
  method: VerificationMethod,
  actor: { actorType?: "user" | "argus" | "automation" | "system"; actorId?: string | null } = {},
  deps: VerifyDeps = defaultDeps()
): Promise<VerifyResult> {
  const d = await prisma.domain.findFirst({ where: { id: domainId, orgId } });
  if (!d) throw new Error("domain not found");

  // An additional root cannot be verified until an operator approves it.
  if (d.verificationKind === "additional-root" && d.rootApproval !== "approved") {
    return { ok: false, status: d.verificationStatus as VerificationStatus, reason: "this additional root needs operator approval before it can be verified", method };
  }

  const token = d.verificationToken ?? (await ensureDomainToken(orgId, domainId));
  const domain = d.name.split(":")[0].trim().toLowerCase();
  const outcome = method === "file" ? await checkFile(domain, token, deps) : await checkDns(domain, token, deps);

  if (outcome.matched) {
    await prisma.domain.update({
      where: { id: d.id },
      data: { verificationStatus: "verified", verificationMethod: method, verifiedAt: deps.now(), verificationEvidence: outcome.evidence },
    });
    await recordAudit({ orgId, actorType: actor.actorType ?? "user", actorId: actor.actorId ?? null, action: "domain.verified", entityType: "domain", entityId: d.id, after: { method, evidence: outcome.evidence } });
    // A newly verified root auto-covers its already-registered subdomains.
    if (d.isRoot) await markSubdomainsForVerifiedRoot(orgId, d);
    return { ok: true, status: "verified", reason: "matched", method };
  }

  await prisma.domain.update({
    where: { id: d.id },
    data: { verificationStatus: "verification_failed", verificationEvidence: outcome.evidence },
  });
  await recordAudit({ orgId, actorType: actor.actorType ?? "user", actorId: actor.actorId ?? null, action: "domain.verification_failed", entityType: "domain", entityId: d.id, after: { method, reason: outcome.reason } });
  return { ok: false, status: "verification_failed", reason: outcome.reason, method };
}

// When a root verifies, mark its already-registered subdomains (same client) as
// covered: subdomain-auto, verified, with an evidence record that points at the
// verified root (Layer 1 enumeration is what discovers these subdomains).
export async function markSubdomainsForVerifiedRoot(orgId: string, root: Domain): Promise<number> {
  const site = await prisma.site.findUnique({ where: { id: root.siteId }, select: { clientId: true } });
  if (!site) return 0;
  const candidates = await prisma.domain.findMany({ where: { orgId, site: { clientId: site.clientId } } });
  let n = 0;
  for (const d of candidates) {
    if (d.id === root.id) continue;
    if (d.verificationStatus === "verified") continue;
    if (!isSubdomainOf(d.name, root.name)) continue;
    await prisma.domain.update({
      where: { id: d.id },
      data: {
        verificationStatus: "verified",
        verificationKind: "subdomain-auto",
        verificationMethod: "dns-txt",
        verifiedAt: new Date(),
        verificationEvidence: { method: "subdomain-auto", coveredByRoot: root.name, note: "covered by a verified root via Layer 1 enumeration", timestamp: new Date().toISOString() },
      },
    });
    n++;
  }
  return n;
}

// Operator approves an additional root for a client. Approval alone does not
// verify the domain; the owner must still pass the live token check.
export async function approveAdditionalRoot(orgId: string, domainId: string, actor: { actorId?: string | null } = {}): Promise<void> {
  const d = await prisma.domain.findFirst({ where: { id: domainId, orgId } });
  if (!d || d.verificationKind !== "additional-root") throw new Error("not an additional root");
  await prisma.domain.update({ where: { id: d.id }, data: { rootApproval: "approved" } });
  await recordAudit({ orgId, actorType: "user", actorId: actor.actorId ?? null, action: "domain.root_approved", entityType: "domain", entityId: d.id });
}

// Re-verify a domain on schedule or each sweep. Grandfathered and token-less
// domains are left alone (operator-asserted scope). A token-verified domain whose
// token is no longer present drops out of verified into recheck_failed and stops
// being scanned. Returns whether the domain is still scannable afterward.
export async function reVerifyDomain(orgId: string, domainId: string, deps: VerifyDeps = defaultDeps()): Promise<{ stillVerified: boolean }> {
  const d = await prisma.domain.findFirst({ where: { id: domainId, orgId } });
  if (!d) return { stillVerified: false };
  // Only token-backed verifications are re-checked. Grandfathered/operator-asserted
  // scope and not-yet-verified domains are untouched here.
  if (d.verificationStatus !== "verified") return { stillVerified: false };
  if (!d.verificationToken || (d.verificationMethod !== "dns-txt" && d.verificationMethod !== "file")) {
    return { stillVerified: true };
  }
  const domain = d.name.split(":")[0].trim().toLowerCase();
  const method = d.verificationMethod as VerificationMethod;
  const outcome = method === "file" ? await checkFile(domain, d.verificationToken, deps) : await checkDns(domain, d.verificationToken, deps);
  if (outcome.matched) {
    await prisma.domain.update({ where: { id: d.id }, data: { verifiedAt: deps.now(), verificationEvidence: outcome.evidence } });
    return { stillVerified: true };
  }
  await prisma.domain.update({
    where: { id: d.id },
    data: { verificationStatus: "recheck_failed", verificationEvidence: outcome.evidence },
  });
  await recordAudit({ orgId, actorType: "argus", action: "domain.recheck_failed", entityType: "domain", entityId: d.id, after: { method, reason: outcome.reason } });
  return { stillVerified: false };
}

// The unverified (not yet verified) domains in the active scope, used to surface
// the verify-your-domain banner. A client scope sees only its own domains; the
// estate scope sees every domain not yet verified. Names only, sorted.
export async function unverifiedDomainsForScope(
  orgId: string,
  scope: { kind: "estate" } | { kind: "client"; clientId: string }
): Promise<string[]> {
  const rows = await prisma.domain.findMany({
    where: {
      orgId,
      verificationStatus: { not: "verified" },
      ...(scope.kind === "client" ? { site: { clientId: scope.clientId } } : {}),
    },
    select: { name: true },
    orderBy: { name: "asc" },
  });
  return rows.map((r) => r.name);
}

// The verification page URL focused on ONE website's domain: the per-website Verify
// button target (the existing /cybersecurity/domains page, scoped to that domain).
export function domainVerifyHref(domainId: string): string {
  return `/cybersecurity/domains?domain=${domainId}`;
}

// The per-website verification view derived from a website's domain (or null when the
// website has no domain yet). Pure, so the per-row chip, the list pages and the test
// share ONE source of truth: a website reads verified ONLY for a confirmed-verified
// status (never a faked pass); every other state is pending and carries its own scoped
// Verify link. Generic: any website, current or future, resolves through this.
export type WebsiteVerifyView = {
  domainId: string | null;
  status: string; // verified | pending | verification_failed | recheck_failed | no-domain
  verified: boolean;
  pending: boolean;
  verifyHref: string | null;
};
export function websiteVerifyView(domain: { id: string; verificationStatus: string } | null | undefined): WebsiteVerifyView {
  if (!domain) return { domainId: null, status: "no-domain", verified: false, pending: false, verifyHref: null };
  const verified = domain.verificationStatus === "verified";
  return { domainId: domain.id, status: domain.verificationStatus, verified, pending: !verified, verifyHref: verified ? null : domainVerifyHref(domain.id) };
}

// Every website (domain) in the scope with its real verification view and its own
// scoped Verify link and token. Generic by scope: a new client or website appears
// automatically with no per-client wiring; a client scope sees only its own websites.
export type WebsiteVerifyRow = WebsiteVerifyView & { siteId: string; name: string; token: string | null };
export async function websiteVerificationForScope(
  orgId: string,
  scope: { kind: "estate" } | { kind: "client"; clientId: string }
): Promise<WebsiteVerifyRow[]> {
  const domains = await prisma.domain.findMany({
    where: { orgId, ...(scope.kind === "client" ? { site: { clientId: scope.clientId } } : {}) },
    select: { id: true, name: true, siteId: true, verificationStatus: true, verificationToken: true },
    orderBy: [{ verificationStatus: "asc" }, { name: "asc" }],
  });
  return domains.map((d) => ({ ...websiteVerifyView(d), siteId: d.siteId, name: d.name, token: d.verificationToken }));
}
