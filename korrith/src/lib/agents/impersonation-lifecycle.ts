/*
 * Phase 3.1 -- the impersonation KILL CHAIN over the existing brand-impersonation candidates. It
 * correlates the signals already collected by brand-impersonation-scan (dns/ct/whois/content) plus DNS/MX
 * (on by default) and an OFF-by-default HTTP login-form probe into an honest, evidenced lifecycle:
 *   registered -> weaponized -> live.
 *
 * OBSERVATION-ONLY (load-bearing): the on-by-default signals are reads of PUBLIC infrastructure (DNS
 * resolvers, Certificate Transparency logs, RDAP registries) -- never a connection to the attacker's
 * server. The lookalike's OWN page is fetched only behind an explicit flag (impersonationHttpProbeEnabled),
 * because fetching attacker-controlled infrastructure has real OpSec consequences (it can tip the attacker
 * off via the source IP and be logged/fingerprinted). Nothing is ever submitted, no form is filled, no
 * credential is sent: the credential-form detection READS the returned HTML only.
 *
 * HONEST STATES (load-bearing): a stage is asserted ONLY on real probe evidence. When the HTTP flag is off,
 * the HTTP-dependent stages read a distinct "not-probed" status -- NEVER "absent"/"clean" -- so the chain
 * shows exactly what it actually checked. The per-stage timestamps are set ONCE, the first time the stage
 * is genuinely reached, and never moved, so the state-change timeline is grounded. This is an ASSESSMENT:
 * it moves no posture score.
 */

export type ImpersonationStage = "registered" | "weaponized" | "live";

// The honest three-state for any single stage of the chain. "unknown" NEVER collapses to "clear": a stage
// we could not verify (probe off, or a lookup that errored/timed out) is distinct from a stage we verified
// and found genuinely absent.
export type StageState = "confirmed" | "clear" | "unknown";

// The mail (MX) stage state. On by default (a passive public DNS query). "confirmed" = MX records exist;
// "clear" = a real absence (NXDOMAIN / no MX records); "unknown" = the lookup errored or timed out (a
// DNS-timeout is unknown, NOT a real absence).
export type MailStatus = StageState;

// The HTTP page-probe outcome. "not-probed" (the flag is off; we deliberately did not connect to the
// attacker's server) is DISTINCT from "clean" (we fetched and found no kit) and "unreachable" (we tried and
// could not fetch) -- honesty about exactly what was checked, never conflated with absence.
export type HttpProbeStatus = "not-probed" | "unreachable" | "clean" | "content" | "kit";

// Stored additively under ImpersonationDomain.evidence.lifecycle (no migration; the evidence column is Json).
export type ImpersonationLifecycle = {
  stage: ImpersonationStage; // the CURRENT provable stage (from this pass's signals + probe status)
  registeredAt: string; // ISO; when the domain first proved real (= the row's firstSeenAt)
  weaponizedAt: string | null; // ISO; first time an mx or content signal appeared (set once, immutable)
  liveAt: string | null; // ISO; first time a live credential-kit signal appeared (set once, immutable)
  httpProbed: boolean; // whether the OFF-by-default HTTP page probe ran this pass
  httpStatus: HttpProbeStatus; // honest: not-probed vs unreachable vs clean vs content vs kit
  mailStatus: MailStatus; // the mail (MX) stage: confirmed vs clear (real absence) vs unknown (lookup error)
};

// The HTTP page probe is OFF by default. Fetching a lookalike's page is a direct connection to attacker-
// controlled infrastructure, so it is opt-in and deliberate. Enable with IMPERSONATION_HTTP_PROBE=1.
export function impersonationHttpProbeEnabled(): boolean {
  const v = (process.env.IMPERSONATION_HTTP_PROBE || "").trim().toLowerCase();
  return v === "1" || v === "true" || v === "on";
}

// Pure: detect a credential-harvesting form in a fetched page body. OBSERVATION-ONLY: this reads the
// returned HTML; nothing is ever submitted. A password input is the strongest signal; otherwise a form with
// login language plus an email/username field.
export function detectsCredentialForm(body: string): boolean {
  if (!body) return false;
  if (/<input[^>]+type\s*=\s*["']?password["']?/i.test(body)) return true;
  const hasForm = /<form[\s>]/i.test(body);
  const login = /(log\s?in|sign\s?in|password|username|credential)/i.test(body);
  const userField = /<input[^>]+(type\s*=\s*["']?(email|text)["']?|name\s*=\s*["']?(email|user(name)?|login)["']?)/i.test(body);
  return hasForm && login && userField;
}

// Pure: the current provable stage from the real signals + the HTTP probe status. Grounded -- a stage is
// only reached on its proving signal:
//   live       <- a live credential kit was actually observed on the page (HTTP-proved this pass)
//   weaponized <- the lookalike is mail-configured (mx) OR is serving the brand's content (HTTP-proved)
//   registered <- the lookalike merely exists (resolves in DNS or has a cert in CT)
// When the page was NOT probed, the chain honestly stops at what the passive signals prove; it never
// fabricates a weaponized-by-content or live stage without the probe evidence.
export function impersonationStageOf(signals: string[], httpStatus: HttpProbeStatus): ImpersonationStage {
  if (httpStatus === "kit") return "live";
  if (signals.includes("mx") || httpStatus === "content") return "weaponized";
  return "registered";
}

// Pure: fold this pass's signals + probe status into the lifecycle, preserving the immutable per-stage
// timestamps from the prior lifecycle. weaponizedAt/liveAt are set ONCE (the first time the stage is
// reached) and never moved -- the grounded state-change timeline. The CURRENT stage reflects only what this
// pass proves, so a stage never advances without its proving signal, and a not-probed pass never asserts a
// higher stage than the passive signals support.
export function foldLifecycle(
  prior: Partial<ImpersonationLifecycle> | null | undefined,
  input: { signals: string[]; httpProbed: boolean; httpStatus: HttpProbeStatus; mailStatus: MailStatus; firstSeenAtIso: string; nowIso: string }
): ImpersonationLifecycle {
  const stage = impersonationStageOf(input.signals, input.httpStatus);
  const registeredAt = prior?.registeredAt ?? input.firstSeenAtIso;
  const weaponizedAt = prior?.weaponizedAt ?? ((stage === "weaponized" || stage === "live") ? input.nowIso : null);
  const liveAt = prior?.liveAt ?? (stage === "live" ? input.nowIso : null);
  return { stage, registeredAt, weaponizedAt, liveAt, httpProbed: input.httpProbed, httpStatus: input.httpStatus, mailStatus: input.mailStatus };
}

// Pure: the honest three-state of each stage of the chain for rendering. registered is always confirmed for
// a stored domain (it proved real). The mail stage carries its own confirmed/clear/unknown. The content and
// live stages are derived from the HTTP probe status: a not-probed or unreachable probe reads "unknown"
// (NEVER "clear"), so a reader sees exactly what was and was not verified. A domain is "armed" only when a
// weaponization or live signal is genuinely CONFIRMED (never on an unknown).
export function killChainStates(l: Pick<ImpersonationLifecycle, "httpStatus" | "mailStatus">): {
  registered: StageState; mail: StageState; content: StageState; live: StageState; armed: boolean;
} {
  const registered: StageState = "confirmed";
  const mail = l.mailStatus;
  const content: StageState = l.httpStatus === "content" || l.httpStatus === "kit" ? "confirmed" : l.httpStatus === "clean" ? "clear" : "unknown";
  const live: StageState = l.httpStatus === "kit" ? "confirmed" : l.httpStatus === "clean" || l.httpStatus === "content" ? "clear" : "unknown";
  const armed = mail === "confirmed" || content === "confirmed" || live === "confirmed";
  return { registered, mail, content, live, armed };
}

// The highest stage ever reached (from the immutable timeline), distinct from the current provable stage.
// A domain last seen live but not probed this pass reads stage "registered"/"weaponized" with httpStatus
// "not-probed" AND peakStage "live" -- the history is preserved, the current status is honest.
export function peakStageOf(l: Pick<ImpersonationLifecycle, "weaponizedAt" | "liveAt">): ImpersonationStage {
  if (l.liveAt) return "live";
  if (l.weaponizedAt) return "weaponized";
  return "registered";
}

// A short, honest human label for a stage + probe status, for findings/recommendations/UI.
export function stageLabel(stage: ImpersonationStage, httpStatus: HttpProbeStatus): string {
  const base = stage === "live" ? "live credential kit" : stage === "weaponized" ? "weaponized" : "registered";
  if (httpStatus === "not-probed" && stage !== "live") return `${base} (page not probed -- HTTP probe off)`;
  return base;
}
