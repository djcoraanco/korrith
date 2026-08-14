import { NextResponse } from "next/server";
import path from "node:path";
import { z } from "zod";

import { authorizeServiceRequest } from "@/lib/service-auth";
import { runCodeSecurityAssessment, referenceGithubAction } from "@/lib/ci-gate";

/*
 * CI/CD shift-left code-security gate. An authenticated endpoint a customer's pipeline (a GitHub Action, a
 * release job) calls to run the real code-security scan set (SAST, SCA, secrets, IaC config) against a ref
 * and get back the findings plus a transparent pass / fail gate, so issues are caught before merge.
 *
 * Auth reuses the service-token surface (SERVICE_API_TOKEN, Authorization: Bearer ...), exactly like the
 * sweep trigger. Honest states: a clean pass means the scanners actually ran and nothing tripped the
 * threshold; a scanner that cannot run reads honest-unavailable (verdict "unavailable"), never a fabricated
 * clean pass. SCORE-DISCIPLINE: the gate runs the scanners side-effect-free (persist=false), so a transient
 * PR-ref scan moves no posture score and pollutes no estate finding stream.
 */

const bodySchema = z.object({
  orgId: z.string().optional(),
  ref: z.string().optional(),
  // An optional path to the checked-out code to scan. For safety it must sit under KORRITH_CI_SCAN_ROOT;
  // without that env, only the deployed workspace (the server cwd) is scanned.
  repoPath: z.string().optional(),
}).default({});

// Resolve and constrain the scan target. Returns the cwd to scan, or an error string when the requested
// repoPath is not allowed (never scan an arbitrary host path).
function resolveScanCwd(repoPath: string | undefined): { cwd: string } | { error: string } {
  if (!repoPath) return { cwd: process.cwd() };
  const root = process.env.KORRITH_CI_SCAN_ROOT?.trim();
  if (!root) return { error: "repoPath is not permitted unless KORRITH_CI_SCAN_ROOT is configured on the host" };
  const resolvedRoot = path.resolve(root);
  const resolved = path.resolve(repoPath);
  if (resolved !== resolvedRoot && !resolved.startsWith(resolvedRoot + path.sep)) {
    return { error: "repoPath must be within KORRITH_CI_SCAN_ROOT" };
  }
  return { cwd: resolved };
}

export async function POST(request: Request) {
  let json: unknown = {};
  try { json = await request.json(); } catch { /* empty body is fine for a session caller */ }
  const parsed = bodySchema.safeParse(json ?? {});
  if (!parsed.success) return NextResponse.json({ error: "Invalid payload" }, { status: 400 });
  const { orgId: bodyOrgId, ref, repoPath } = parsed.data;

  const auth = await authorizeServiceRequest(request, bodyOrgId);
  if (!auth) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const target = resolveScanCwd(repoPath);
  if ("error" in target) return NextResponse.json({ error: target.error }, { status: 400 });

  try {
    const assessment = await runCodeSecurityAssessment(auth.orgId, { cwd: target.cwd, ref });
    // pass mirrors verdict === "pass" for a simple boolean gate; the verdict carries the honest third state.
    return NextResponse.json({ ok: true, pass: assessment.verdict === "pass", ...assessment });
  } catch (error) {
    const message = error instanceof Error ? error.message : "code-security gate failed";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}

// The reference GitHub Action snippet that calls this endpoint and fails the job on a non-pass verdict.
export async function GET() {
  return new NextResponse(referenceGithubAction(), { status: 200, headers: { "content-type": "text/plain; charset=utf-8" } });
}
