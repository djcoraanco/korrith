import { NextResponse } from "next/server";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { z } from "zod";

import { authorizeServiceRequest } from "@/lib/service-auth";
import { runVulnScan } from "@/lib/agents/vuln-scan";
import { buildRemediationProposal, openRemediationPR, isPrOpenerConfigured, type ScaFindingInput } from "@/lib/argus/remediation-pr";

/*
 * Remediation-PR / autofix hook (opt-in, extends the CI/CD shift-left gate). It runs the dependency scan
 * against a ref (side-effect-free), and prepares a human-reviewable pull request applying ONLY the safe,
 * deterministic subset of the fix set: dependency bumps grounded in a real finding and a known fixed version.
 * It NEVER auto-merges and never applies a speculative refactor; uncertain fixes stay advisory. Authenticated
 * with the service token, exactly like the gate. Opening the real PR is an opt-in deploy-time integration
 * behind a git provider that reads honest-unavailable until wired; until then the patch is returned for the
 * operator to review and apply. SCORE-DISCIPLINE: producing a PR moves no score.
 */

const bodySchema = z.object({ orgId: z.string().optional(), ref: z.string().optional(), repoPath: z.string().optional() }).default({});

function resolveCwd(repoPath: string | undefined): { cwd: string } | { error: string } {
  if (!repoPath) return { cwd: process.cwd() };
  const root = process.env.KORRITH_CI_SCAN_ROOT?.trim();
  if (!root) return { error: "repoPath is not permitted unless KORRITH_CI_SCAN_ROOT is configured on the host" };
  const resolvedRoot = path.resolve(root);
  const resolved = path.resolve(repoPath);
  if (resolved !== resolvedRoot && !resolved.startsWith(resolvedRoot + path.sep)) return { error: "repoPath must be within KORRITH_CI_SCAN_ROOT" };
  return { cwd: resolved };
}

export async function POST(request: Request) {
  let json: unknown = {};
  try { json = await request.json(); } catch { /* empty body ok for a session caller */ }
  const parsed = bodySchema.safeParse(json ?? {});
  if (!parsed.success) return NextResponse.json({ error: "Invalid payload" }, { status: 400 });
  const { orgId: bodyOrgId, ref, repoPath } = parsed.data;

  const auth = await authorizeServiceRequest(request, bodyOrgId);
  if (!auth) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const target = resolveCwd(repoPath);
  if ("error" in target) return NextResponse.json({ error: target.error }, { status: 400 });

  try {
    // The dependency findings drive the only safe deterministic fix (a bump). Side-effect-free.
    const sca = await runVulnScan(auth.orgId, { cwd: target.cwd, persist: false });
    const findings: ScaFindingInput[] = sca.findings.map((f) => ({ id: f.id, package: f.package, version: f.version, fixedVersion: f.fixedVersion, severity: f.severity, title: f.title }));
    let packageJsonText = "{}";
    try { packageJsonText = await readFile(path.join(target.cwd, "package.json"), "utf8"); } catch { /* no package.json: no dependency bumps possible */ }
    const proposal = buildRemediationProposal(findings, packageJsonText, { ref });
    const prOpen = await openRemediationPR(proposal);
    return NextResponse.json({ ok: true, scaStatus: sca.status, prAutomation: isPrOpenerConfigured() ? "configured" : "unavailable", prOpen, proposal });
  } catch (error) {
    const message = error instanceof Error ? error.message : "remediation hook failed";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
