import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import type { ActiveScope } from "@/lib/profile";

/*
 * cloud-posture (CSPM): Cloud Security Posture Management, a native Layer 2-style ASSESSMENT of a cloud
 * account's security-relevant configuration, closing the AWS Security / CCSP capability gap and the UAE
 * cloud-mandate demand. It READS the cloud configuration through an authorized READ-ONLY role and grades a
 * high-value, CIS-aligned check set (public storage, over-permissive IAM, internet-open security groups,
 * unencrypted storage, disabled logging, public databases and machine images). It is read-only assessment,
 * never active testing: it only reads cloud configuration and NEVER mutates a cloud resource.
 *
 * INJECTABLE PROVIDER (load-bearing): the cloud read sits behind an injectable interface, config-gated by
 * READ-ONLY cloud credentials. AWS is the first provider; Azure and GCP are drop-in providers later (the
 * interface is shaped for them, they are not built here). The default is honest-unavailable / no-op when no
 * cloud credentials are configured, exactly like the optional data feeds; tests inject a stub provider.
 *
 * READ-ONLY (structural): the CloudProvider interface exposes ONLY a snapshot() read. There is no mutation
 * method anywhere on the interface or the engine, so "read-only" is a property of the type, not a promise.
 *
 * OWNED-FIRST + AUTHORIZATION (load-bearing): the estate's own cloud is assessed first. Assessing a
 * CLIENT's cloud account requires that client's authorization and a client-granted read-only role; the
 * default env provider is the estate's own cloud only and is NEVER used to read a client account. A client
 * with no authorized role reads honest "not assessed" until a read-only role is granted.
 *
 * HONEST STATES (load-bearing): no cloud credentials configured reads honest-unavailable / not-assessed,
 * NEVER a fabricated clean; a connected account with no misconfiguration reads honest-empty (a real pass);
 * only real findings are recorded. SCORE DISCIPLINE: findings carry severity and feed the severity tiles
 * and findings list like the other Layer 2 agents, but they never move the locked Layer 1 posture score
 * (no special-case score movement). The amplification guard still governs escalation.
 */

export const CLOUD_POSTURE_AGENT = "cloud-posture";
export const CLOUD_POSTURE_EVENT = "cloud.scanned";

// The owned-first + authorization gate, stated where the capability is configured (the agent card).
export const CLOUD_AUTHORIZATION_NOTE =
  "owned-first: the estate's own cloud is assessed first. Assessing a client's cloud requires the client's authorization and a client-granted read-only role; read-only assessment only, never active testing, and no cloud resource is ever modified.";

export type CloudProviderId = "aws" | "azure" | "gcp";

// A READ-ONLY snapshot of the cloud account's security-relevant configuration. Every field is a read; no
// secret material is carried (only resource identifiers and boolean/port posture). The interface shape is
// AWS-first but provider-neutral, so Azure/GCP providers populate the same snapshot later.
export type CloudSnapshot = {
  provider: CloudProviderId;
  accountId: string; // the cloud account / subscription / project id (opaque identifier)
  s3Buckets: { name: string; publicAccess: boolean; encrypted: boolean }[];
  iam: {
    rootMfaEnabled: boolean;
    rootAccessKeys: boolean; // a root account with active access keys (CIS: none)
    usersWithoutMfa: string[]; // console users without MFA (identifiers only)
    wildcardAdminPolicies: string[]; // customer-managed policies granting Action:* / Resource:* (admin)
  };
  securityGroups: { id: string; openIngress: { port: number; cidr: string }[] }[]; // ingress from 0.0.0.0/0
  volumes: { id: string; encrypted: boolean }[];
  rdsInstances: { id: string; publiclyAccessible: boolean; encrypted: boolean }[];
  rdsSnapshots: { id: string; public: boolean }[];
  amis: { id: string; public: boolean }[];
  cloudTrail: { enabled: boolean; multiRegion: boolean };
};

// The injectable provider. configured is config-gated by READ-ONLY cloud credentials. snapshot() READS
// only; it THROWS on an outage so the run records honest-unavailable (never a fabricated clean).
export type CloudProvider = {
  id: CloudProviderId;
  configured: boolean;
  snapshot: () => Promise<CloudSnapshot>;
};

// AWS read-only credentials are configured at the deploy boundary when a read-only security-audit role ARN
// or a read-only access key is set. Mirrors the data-feed gating (an ABSENT variable is the disabled
// state, never a placeholder). The presence of credentials marks the provider configured.
export function isAwsCspmConfigured(): boolean {
  return Boolean(
    (process.env.CSPM_AWS_ROLE_ARN && process.env.CSPM_AWS_ROLE_ARN.trim()) ||
      (process.env.CSPM_AWS_ACCESS_KEY_ID && process.env.CSPM_AWS_ACCESS_KEY_ID.trim())
  );
}

// The default env-gated AWS provider for the ESTATE's own cloud. Honest-unavailable by default: with no
// read-only credentials it is not configured (no-op), and even when credentials are present the live AWS
// read-only adapter is wired at the deploy boundary (the SDK/SigV4 reader is a deploy-time integration, not
// bundled offline), so until that adapter is wired snapshot() throws an honest-unavailable reason rather
// than fabricating a result. Tests inject a stub provider that returns a real snapshot.
export function cloudProviderFromEnv(): CloudProvider {
  if (!isAwsCspmConfigured()) {
    return { id: "aws", configured: false, snapshot: async () => { throw new Error("no read-only cloud credentials configured"); } };
  }
  return {
    id: "aws",
    configured: true,
    snapshot: async () => {
      throw new Error("the read-only AWS CSPM adapter is not wired at this deploy boundary; bind the read-only security-audit role reader to enable the live cloud read");
    },
  };
}

export type CloudFinding = {
  checkId: string; // a stable CSPM check id (e.g. CSPM-S3-PUBLIC)
  title: string;
  severity: Severity;
  evidence: string; // safe evidence (resource identifier and posture), never secret material
  remediation: string;
  cisControl: string; // the specific CIS AWS Foundations control this maps to
  exposed: boolean; // true for a genuine internet exposure (a graph node), false for a control gap
};

// Sensitive ingress ports that should never be open to the whole internet (admin / data planes).
const SENSITIVE_PORTS = new Set([22, 3389, 3306, 5432, 1433, 27017, 6379, 9200, 23, 21]);

// Pure: evaluate a read-only cloud snapshot into grounded findings. Each finding traces to a real resource
// in the snapshot; an empty result is an honest pass (the account is connected and clean). Severity is
// aligned to the curated scale and capped at "high" (a posture check never auto-escalates to critical).
export function evaluateCloudSnapshot(snap: CloudSnapshot): CloudFinding[] {
  const out: CloudFinding[] = [];

  // Public S3 buckets (CIS AWS Foundations 2.1.5 - S3 Block Public Access).
  for (const b of snap.s3Buckets) {
    if (b.publicAccess) {
      out.push({ checkId: "CSPM-S3-PUBLIC", title: `Public S3 bucket ${b.name} (internet-exposed)`, severity: "high", evidence: `bucket ${b.name}: public access is allowed`, remediation: "Enable S3 Block Public Access on the bucket and the account, and remove any public bucket policy or ACL, then re-assess.", cisControl: "CIS AWS Foundations 2.1.5 - block public access to S3 buckets", exposed: true });
    }
    if (!b.encrypted) {
      out.push({ checkId: "CSPM-S3-UNENCRYPTED", title: `Unencrypted S3 bucket ${b.name}`, severity: "medium", evidence: `bucket ${b.name}: default encryption is not enabled`, remediation: "Enable default server-side encryption (SSE-S3 or SSE-KMS) on the bucket, then re-assess.", cisControl: "CIS AWS Foundations 2.1.1 - ensure S3 default encryption", exposed: false });
    }
  }

  // IAM: root MFA, root access keys, console users without MFA, wildcard/admin policies.
  if (!snap.iam.rootMfaEnabled) {
    out.push({ checkId: "CSPM-IAM-ROOT-NOMFA", title: "Root account without MFA", severity: "high", evidence: "the account root user does not have MFA enabled", remediation: "Enable hardware or virtual MFA on the root user immediately and avoid using root for daily operations.", cisControl: "CIS AWS Foundations 1.5 - ensure MFA is enabled for the root user", exposed: false });
  }
  if (snap.iam.rootAccessKeys) {
    out.push({ checkId: "CSPM-IAM-ROOT-KEYS", title: "Root account has active access keys", severity: "high", evidence: "the root user has active access keys", remediation: "Delete the root user's access keys; use scoped IAM roles/users instead, then re-assess.", cisControl: "CIS AWS Foundations 1.4 - ensure no root user access keys exist", exposed: false });
  }
  if (snap.iam.usersWithoutMfa.length > 0) {
    const users = snap.iam.usersWithoutMfa.slice(0, 12).join(", ");
    out.push({ checkId: "CSPM-IAM-USER-NOMFA", title: `${snap.iam.usersWithoutMfa.length} IAM user(s) without MFA`, severity: "high", evidence: `console users without MFA: ${users}`, remediation: "Enforce MFA for every console user (an IAM policy that denies actions without MFA), then re-assess.", cisControl: "CIS AWS Foundations 1.10 - ensure MFA is enabled for all IAM users with a console password", exposed: false });
  }
  for (const p of snap.iam.wildcardAdminPolicies) {
    out.push({ checkId: "CSPM-IAM-ADMIN-WILDCARD", title: `Over-permissive IAM policy ${p} (Action/Resource wildcard)`, severity: "high", evidence: `policy ${p} grants Action:* on Resource:* (full admin)`, remediation: "Scope the policy to the specific actions and resources required (least privilege); remove the Action:* / Resource:* grant, then re-assess.", cisControl: "CIS AWS Foundations 1.16 - ensure IAM policies that allow full admin privileges are not attached", exposed: false });
  }

  // Security groups open to 0.0.0.0/0 on a sensitive port.
  for (const sg of snap.securityGroups) {
    const sensitive = sg.openIngress.filter((i) => i.cidr === "0.0.0.0/0" && SENSITIVE_PORTS.has(i.port));
    if (sensitive.length > 0) {
      const ports = sensitive.map((i) => i.port).join(", ");
      out.push({ checkId: "CSPM-SG-OPEN", title: `Security group ${sg.id} open to 0.0.0.0/0 on sensitive port(s) ${ports}`, severity: "high", evidence: `security group ${sg.id}: ingress from 0.0.0.0/0 on port(s) ${ports}`, remediation: "Restrict the ingress rule to known IP ranges or a bastion/VPN; never expose an admin or database port to 0.0.0.0/0, then re-assess.", cisControl: "CIS AWS Foundations 5.2 - ensure no security group allows ingress from 0.0.0.0/0 to remote server administration ports", exposed: true });
    }
  }

  // Unencrypted EBS volumes.
  for (const v of snap.volumes) {
    if (!v.encrypted) {
      out.push({ checkId: "CSPM-EBS-UNENCRYPTED", title: `Unencrypted EBS volume ${v.id}`, severity: "medium", evidence: `volume ${v.id}: encryption at rest is not enabled`, remediation: "Enable EBS encryption (and account-level default encryption) and re-create the volume from an encrypted snapshot, then re-assess.", cisControl: "CIS AWS Foundations 2.2.1 - ensure EBS volume encryption is enabled", exposed: false });
    }
  }

  // RDS: public instances, unencrypted instances, public snapshots.
  for (const r of snap.rdsInstances) {
    if (r.publiclyAccessible) {
      out.push({ checkId: "CSPM-RDS-PUBLIC", title: `Publicly accessible RDS database ${r.id} (internet-exposed)`, severity: "high", evidence: `RDS instance ${r.id}: publicly accessible`, remediation: "Set the RDS instance to not publicly accessible and place it in a private subnet behind a security group, then re-assess.", cisControl: "CIS AWS Foundations - ensure RDS instances are not publicly accessible", exposed: true });
    }
    if (!r.encrypted) {
      out.push({ checkId: "CSPM-RDS-UNENCRYPTED", title: `Unencrypted RDS database ${r.id}`, severity: "medium", evidence: `RDS instance ${r.id}: storage encryption is not enabled`, remediation: "Enable storage encryption (restore from an encrypted snapshot) on the RDS instance, then re-assess.", cisControl: "CIS AWS Foundations - ensure RDS instances have encryption at rest enabled", exposed: false });
    }
  }
  for (const s of snap.rdsSnapshots) {
    if (s.public) {
      out.push({ checkId: "CSPM-RDS-SNAPSHOT-PUBLIC", title: `Public RDS snapshot ${s.id} (internet-exposed)`, severity: "high", evidence: `RDS snapshot ${s.id}: shared publicly`, remediation: "Make the RDS snapshot private (remove the 'all' restore permission) immediately, then re-assess.", cisControl: "CIS AWS Foundations - ensure RDS snapshots are not public", exposed: true });
    }
  }

  // Public AMIs.
  for (const a of snap.amis) {
    if (a.public) {
      out.push({ checkId: "CSPM-AMI-PUBLIC", title: `Public AMI ${a.id} (machine image, internet-exposed)`, severity: "high", evidence: `AMI ${a.id}: shared publicly`, remediation: "Make the AMI private (remove the public launch permission) and confirm it carries no embedded secret, then re-assess.", cisControl: "CIS AWS Foundations - ensure AMIs are not public", exposed: true });
    }
  }

  // CloudTrail / audit logging.
  if (!snap.cloudTrail.enabled) {
    out.push({ checkId: "CSPM-CLOUDTRAIL-OFF", title: "CloudTrail audit logging disabled", severity: "medium", evidence: "no enabled CloudTrail trail was found for the account", remediation: "Enable a multi-region CloudTrail trail with log file validation and ship logs to a protected bucket, then re-assess.", cisControl: "CIS AWS Foundations 3.1 - ensure CloudTrail is enabled in all regions", exposed: false });
  } else if (!snap.cloudTrail.multiRegion) {
    out.push({ checkId: "CSPM-CLOUDTRAIL-SINGLE", title: "CloudTrail is not multi-region", severity: "low", evidence: "the enabled CloudTrail trail is single-region", remediation: "Convert the trail to multi-region so activity in every region is logged, then re-assess.", cisControl: "CIS AWS Foundations 3.1 - ensure CloudTrail is enabled in all regions", exposed: false });
  }

  return out;
}

export type CloudStatus = "found" | "clean" | "unavailable";
export type CloudResult = { findings: CloudFinding[]; status: CloudStatus; provider: CloudProviderId | null; accountId: string | null };

// The (entityType, entityId) a scope's cloud findings record against: the estate's own cloud is
// estate-scoped (platform/orgId); a client's authorized cloud is client-scoped (client/clientId).
function scopeEntity(orgId: string, scope: ActiveScope): { entityType: string; entityId: string } {
  return scope.kind === "client" ? { entityType: "client", entityId: scope.clientId } : { entityType: "platform", entityId: orgId };
}

// Run the cloud-posture assessment for a scope. Estate uses the env-gated provider (the estate's own
// cloud); a CLIENT requires an explicitly-authorized provider (a client-granted read-only role) and is
// never read with the estate's credentials. Honest-unavailable when no provider is configured/authorized;
// honest-empty when connected and clean; only real findings otherwise. Read-only throughout.
export async function runCloudPosture(
  orgId: string,
  scope: ActiveScope,
  opts: { provider?: CloudProvider; now?: Date } = {}
): Promise<CloudResult> {
  // Owned-first + authorization: a client account is read ONLY through an explicitly-provided authorized
  // provider, never the estate's env credentials. The estate falls back to its own env-gated provider.
  const provider = opts.provider ?? (scope.kind === "estate" ? cloudProviderFromEnv() : null);

  if (!provider || !provider.configured) {
    // No read-only role configured/authorized: honest-unavailable / not-assessed, like an unwired data
    // feed. Record the honest state but DO NOT raise a coverage-gap finding (there is nothing to assess
    // yet), and never a clean bill. A prior real finding is never resolved here (scanRan is false).
    const reason = scope.kind === "client"
      ? "client cloud not assessed: authorize a client-granted read-only role to assess this client's cloud (owned-first; the estate's own cloud is assessed first)"
      : "no read-only cloud credentials configured (CSPM is honest-unavailable until a read-only role is wired at the deploy boundary)";
    await recordCloudFindings(orgId, scope, [], "unavailable", provider?.id ?? null, null, reason, false);
    return { findings: [], status: "unavailable", provider: provider?.id ?? null, accountId: null };
  }

  let snap: CloudSnapshot;
  try {
    snap = await provider.snapshot();
  } catch (e) {
    // Configured but the read FAILED: a real assurance gap. Record honest-unavailable AND raise the
    // coverage-gap finding (no clean bill implied over the cloud account).
    const reason = `the read-only cloud read was unavailable: ${e instanceof Error ? e.message.slice(0, 240) : "snapshot failed"}`;
    await recordCloudFindings(orgId, scope, [], "unavailable", provider.id, null, reason, true);
    return { findings: [], status: "unavailable", provider: provider.id, accountId: null };
  }

  const findings = evaluateCloudSnapshot(snap);
  const status: CloudStatus = findings.length > 0 ? "found" : "clean";
  await recordCloudFindings(orgId, scope, findings, status, provider.id, snap.accountId, null, true);
  return { findings, status, provider: provider.id, accountId: snap.accountId };
}

// Record the cloud-posture findings as scope-scoped insights and a coverage event, reconciled through the
// Layer 2 verification loop (a finding that no longer reproduces on a scan that ACTUALLY RAN auto-resolves;
// a scan that could not run never resolves a prior finding, so no fake clean bill). Evidence is safe
// metadata only (resource identifiers and posture), never secret material.
export async function recordCloudFindings(
  orgId: string,
  scope: ActiveScope,
  findings: CloudFinding[],
  status: CloudStatus,
  provider: CloudProviderId | null,
  accountId: string | null,
  error: string | null,
  emitCoverage: boolean = true
): Promise<void> {
  const clean = (s: string) => s.replace(/\s*[—–]\s*/g, " - ").replace(/\s{2,}/g, " ").trim();
  const { entityType, entityId } = scopeEntity(orgId, scope);

  const ev = await recordEvent({
    orgId,
    source: CLOUD_POSTURE_AGENT,
    type: CLOUD_POSTURE_EVENT,
    severity: "info",
    entityType,
    entityId,
    payload: {
      scope: scope.kind,
      provider,
      accountId,
      status,
      findingCount: findings.length,
      exposedCount: findings.filter((f) => f.exposed).length,
      bySeverity: findings.reduce((m, f) => ({ ...m, [f.severity]: (m[f.severity] ?? 0) + 1 }), {} as Record<string, number>),
      checks: [...new Set(findings.map((f) => f.checkId))].slice(0, 24),
      error: status === "unavailable" ? error : null,
    },
  });

  const inputs: CapabilityFindingInput[] = [];
  if (status === "unavailable" && emitCoverage) {
    inputs.push({
      title: "Cloud-posture coverage unavailable",
      severity: "low",
      recommendation: clean(`The cloud-security posture assessment (CSPM) could not run, so no cloud configuration is asserted clean (no clean bill implied). Reason: ${error ?? "no read-only cloud provider configured"}. ${CLOUD_AUTHORIZATION_NOTE}`),
    });
  }
  for (const f of findings) {
    inputs.push({
      title: clean(`${f.checkId}: ${f.title}`).slice(0, 200),
      severity: f.severity,
      recommendation: clean(`Cloud misconfiguration (${f.severity})${f.exposed ? ", internet-exposed" : ""}. Evidence: ${f.evidence}. ${f.remediation} Control mapping: ${f.cisControl}; NIST SP 800-53 AC-3/SC-7, ISO 27001 A.5.23. Read-only assessment, no cloud resource is modified.`),
    });
  }

  await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: CLOUD_POSTURE_AGENT, entityType, entityId },
    { scanRan: status !== "unavailable", findings: inputs, scanEventId: ev.id }
  );
}

export type CloudStateInfo = {
  state: "live" | "available" | "unavailable";
  status: CloudStatus | null;
  findingCount: number;
  exposedCount: number;
  provider: CloudProviderId | null;
  accountId: string | null;
  error: string | null;
  scannedAt: Date | null;
};

// The latest cloud-posture state for a scope, driving the honest agent card. "available" when nothing has
// run yet (ready, awaiting a read-only role); "unavailable" when a scan could not run; "live" on a real
// found/clean read. Scope-bound: a client reads only its own cloud event, never the estate's.
export async function cloudPostureForScope(orgId: string, scope: ActiveScope): Promise<CloudStateInfo> {
  const { entityType, entityId } = scopeEntity(orgId, scope);
  const ev = await prisma.event.findFirst({
    where: { orgId, source: CLOUD_POSTURE_AGENT, type: CLOUD_POSTURE_EVENT, entityType, entityId },
    orderBy: { createdAt: "desc" },
    select: { payload: true, createdAt: true },
  });
  if (!ev) {
    return { state: "available", status: null, findingCount: 0, exposedCount: 0, provider: null, accountId: null, error: null, scannedAt: null };
  }
  const p = (ev.payload ?? {}) as Record<string, unknown>;
  const status: CloudStatus = p.status === "found" || p.status === "clean" || p.status === "unavailable" ? p.status : "unavailable";
  return {
    state: status === "unavailable" ? "unavailable" : "live",
    status,
    findingCount: typeof p.findingCount === "number" ? p.findingCount : 0,
    exposedCount: typeof p.exposedCount === "number" ? p.exposedCount : 0,
    provider: (p.provider as CloudProviderId) ?? null,
    accountId: typeof p.accountId === "string" ? p.accountId : null,
    error: typeof p.error === "string" ? p.error : null,
    scannedAt: ev.createdAt,
  };
}
