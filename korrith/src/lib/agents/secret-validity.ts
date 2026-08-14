/*
 * Deeper secret detection: a VALIDITY signal for a detected secret, behind an injectable, non-destructive
 * validator. Most detected secrets read "unknown"; where a SAFE, read-only check exists (and is wired) the
 * secret is tagged "active" or "inactive". This deepens the existing secret-scan without changing its hard
 * redaction.
 *
 * SECRET-NEVER-READ (load-bearing): the raw value is used TRANSIENTLY for the check and is NEVER stored,
 * returned, logged or persisted. Only the validity tag (active / inactive / unknown) leaves this module; the
 * value goes nowhere. The validator is honest-unavailable by default, so without it every secret is
 * "unknown", never a fabricated active/inactive.
 */

export type SecretValidity = "active" | "inactive" | "unknown";

// The injectable, non-destructive validity check. configured:false is the honest "no validator wired" state
// (the repo default), which yields "unknown". A wired validator performs a SAFE, read-only check (for
// example a provider's identity endpoint that 200s for a live key and 401s for a dead one) using the value
// TRANSIENTLY; it returns only active/inactive and NEVER the value.
export type SecretValidator = {
  id: string;
  configured: boolean;
  check: (kind: string, value: string) => Promise<"active" | "inactive">;
};

export const unavailableValidator: SecretValidator = {
  id: "none",
  configured: false,
  check: async () => { throw new Error("no secret validator configured"); },
};

export function isSecretValidationConfigured(env: NodeJS.ProcessEnv = process.env): boolean {
  return typeof env.KORRITH_SECRET_VALIDATOR === "string" && env.KORRITH_SECRET_VALIDATOR.trim().length > 0;
}

// The deepened secret-type taxonomy (broader than the gitleaks rule id alone), and whether a SAFE
// non-destructive validity check is even possible for the kind. Pure.
export function classifySecretKind(ruleId: string): { kind: string; checkable: boolean } {
  const r = (ruleId || "").toLowerCase();
  if (/private[\s_-]?key|-----begin|\brsa\b|\bssh\b|\bpgp\b/.test(r)) return { kind: "private-key", checkable: false };
  if (/aws/.test(r)) return { kind: "aws-credential", checkable: true };
  if (/(gcp|google)/.test(r)) return { kind: "gcp-credential", checkable: true };
  if (/azure/.test(r)) return { kind: "azure-credential", checkable: true };
  if (/github|gh[_-]?pat|ghp_/.test(r)) return { kind: "github-token", checkable: true };
  if (/gitlab|glpat/.test(r)) return { kind: "gitlab-token", checkable: true };
  if (/slack|xox/.test(r)) return { kind: "slack-token", checkable: true };
  if (/stripe|sk_live|rk_live/.test(r)) return { kind: "stripe-key", checkable: true };
  if (/openai|anthropic|sk-/.test(r)) return { kind: "llm-api-key", checkable: true };
  if (/twilio|sendgrid|mailgun|sg\./.test(r)) return { kind: "messaging-api-key", checkable: true };
  if (/jwt|bearer/.test(r)) return { kind: "jwt", checkable: false };
  if (/database|db[\s_-]?url|postgres|mysql|mongo|conn(ection)?[\s_-]?string/.test(r)) return { kind: "database-credential", checkable: false };
  if (/generic|high[\s_-]?entropy|\bentropy\b/.test(r)) return { kind: "generic-high-entropy", checkable: false };
  return { kind: "api-key", checkable: true };
}

export type SecretValidityResult = { kind: string; checkable: boolean; validity: SecretValidity };

// Tag a detected secret's validity. SECRET-NEVER-READ: the value (when present) is passed TRANSIENTLY to the
// validator and never returned. Default "unknown" when no validator is wired, the kind is not safely
// checkable, or the validator errors (honest-unknown, never a fabricated active/inactive). The returned
// object carries ONLY the tag and the kind, never the value.
export async function tagSecretValidity(
  input: { ruleId: string; value?: string },
  validator: SecretValidator = unavailableValidator
): Promise<SecretValidityResult> {
  const { kind, checkable } = classifySecretKind(input.ruleId);
  if (!validator.configured || !checkable || !input.value) {
    return { kind, checkable, validity: "unknown" };
  }
  try {
    const v = await validator.check(kind, input.value);
    return { kind, checkable, validity: v };
  } catch {
    return { kind, checkable, validity: "unknown" }; // a failed check is honest-unknown, never a fabricated state
  }
}
