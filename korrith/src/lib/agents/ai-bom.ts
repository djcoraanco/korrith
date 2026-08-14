import { Prisma } from "@prisma/client";
import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { maskSecret } from "@/lib/agents/secret-scan";
import type { OAuthPosture } from "@/lib/agents/identity-access";

/*
 * AI exposure / AI-BOM (ai-bom): detect the estate's own AI surface and produce an AI bill
 * of materials (CycloneDX ML-BOM), alongside the existing SBOM. It extends the secret-scan
 * and config-posture reads: exposed LLM/provider API keys (REDACTED on detection, never
 * displayed), exposed model or inference endpoints, and over-privileged AI service
 * accounts. Host-internal (the estate's own source/config), so a client reads the honest
 * client-host-agent roadmap until its host agent connects.
 *
 * Honest states: found (AI surface with an exposure), clean (AI surface, no exposure),
 * not-applicable (no AI surface detected), unavailable (could not read). Secrets are
 * redacted; PII rules unchanged.
 */

export const AI_BOM_AGENT = "ai-bom";
export const AI_BOM_EVENT = "ai-bom.scanned";

// EU AI Act context: high-risk obligations enforcement from 2 Aug 2026.
export const EU_AI_ACT_CONTEXT = "EU AI Act: high-risk obligations enforcement from 2 Aug 2026. In scope where an AI surface is detected; not applicable otherwise. This is context, not a conformity declaration.";

type Json = Record<string, unknown>;

// Provider API-key patterns. The raw value is read ONLY to derive a redacted reference and
// is never stored or displayed. Pure and exported so the redaction guarantee is testable.
const AI_KEY_PATTERNS: { provider: string; re: RegExp }[] = [
  { provider: "OpenAI", re: /\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}\b/g },
  { provider: "Anthropic", re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { provider: "Google AI", re: /\bAIza[A-Za-z0-9_-]{30,}\b/g },
  { provider: "Hugging Face", re: /\bhf_[A-Za-z0-9]{20,}\b/g },
  { provider: "Cohere", re: /\bco-[A-Za-z0-9]{30,}\b/g },
  { provider: "Replicate", re: /\br8_[A-Za-z0-9]{30,}\b/g },
];

export type AiKeyExposure = { provider: string; maskedRef: string; severity: Severity };

// Detect exposed AI/provider API keys, returning REDACTED references only (never the key).
export function detectAiKeys(text: string): AiKeyExposure[] {
  const out: AiKeyExposure[] = [];
  const seen = new Set<string>();
  for (const { provider, re } of AI_KEY_PATTERNS) {
    for (const m of text.matchAll(re)) {
      const masked = maskSecret(m[0]) ?? `${provider} key (redacted)`;
      const key = `${provider}:${masked}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ provider, maskedRef: masked, severity: "high" });
    }
  }
  return out;
}

export type AiEndpointExposure = { url: string; kind: string; severity: Severity };

// Detect exposed model or inference endpoints from config (a passive read of config text).
export function detectAiEndpoints(config: string): AiEndpointExposure[] {
  const out: AiEndpointExposure[] = [];
  const seen = new Set<string>();
  const re = /\bhttps?:\/\/[^\s"'`]*(?:\/v1\/(?:chat\/)?completions|\/v1\/embeddings|\/inference|\/predict|ollama|:11434|triton|tgi|vllm|\/generate)[^\s"'`]*/gi;
  for (const m of config.matchAll(re)) {
    const url = m[0].replace(/[.,;)]+$/, "");
    if (seen.has(url)) continue;
    seen.add(url);
    const kind = /:11434|ollama/i.test(url) ? "Ollama runtime" : /completions|chat/i.test(url) ? "LLM completion endpoint" : /embeddings/i.test(url) ? "embedding endpoint" : "inference endpoint";
    out.push({ url, kind, severity: "medium" });
  }
  return out;
}

export type AiServiceAccount = { name: string; scopes: string[]; overPrivileged: boolean };

// Flag over-privileged AI service accounts (an account with broad/admin scopes).
export function flagOverPrivilegedAiAccounts(accounts: AiServiceAccount[]): AiServiceAccount[] {
  return accounts.filter((a) => a.overPrivileged || a.scopes.some((s) => /\*|admin|owner|full|all/i.test(s)));
}

// Shadow AI: an OAuth grant to an unsanctioned AI SaaS app, composed from the IdP OAuth-app-risk signal. The
// app name only is read (PII-minimized, exactly like the identity OAuth posture), never user data.
// The AI-SaaS boundary regex. Exported so the C3/X1 seam is ONE shared partition: ai-bom (X1) counts AI-SaaS
// OAuth grants as shadow-AI; nhi-posture (C3, non-AI machine identity) EXCLUDES the same set, so they compose
// without overlapping. A single source of truth for "is this grant an AI-SaaS app".
export const AI_SAAS_RE = /\b(openai|chatgpt|gpt-?[0-9]|anthropic|claude|gemini|bard|copilot|perplexity|midjourney|stability ?ai|stable ?diffusion|hugging ?face|cohere|replicate|notion ai|jasper|writer\.com|elevenlabs|runway|mistral|character\.ai|poe\b)/i;

export type ShadowAiGrant = { appName: string; scopes: string[]; grantedAt: string; highRisk: boolean };

// Surface unsanctioned AI SaaS in use from the IdP OAuth grants: an OAuth grant whose app name matches a
// known AI SaaS. App name, scope names and grant date only; never user data. Pure and exported.
export function detectShadowAi(oauth: OAuthPosture): ShadowAiGrant[] {
  const out: ShadowAiGrant[] = [];
  for (const g of oauth.grants) {
    if (!AI_SAAS_RE.test(g.appName)) continue;
    out.push({ appName: g.appName, scopes: g.scopes.slice(0, 8), grantedAt: g.grantedAt, highRisk: g.highRiskScopes.length > 0 });
  }
  return out;
}

// A reachable model endpoint that accepts a generation request (a chat/completion, a generic generate, an
// Ollama or generic inference endpoint, but NOT a pure embeddings endpoint) carries prompt-injection
// exposure: untrusted input reaches the model. Pure.
export function endpointHasPromptInjectionExposure(e: { url: string; kind: string }): boolean {
  const s = `${e.kind} ${e.url}`.toLowerCase();
  // A pure embeddings endpoint does not take a free-form generation prompt, so it carries no prompt-injection
  // exposure; every other detected model endpoint (completion / generate / inference / Ollama) does.
  return !/embedding/.test(s);
}

export type MlBomComponent = { name: string; version: string | null; type: "machine-learning-model" | "library" | "application"; provider: string | null };

// Build a CycloneDX ML-BOM (an AI bill of materials) inventorying AI components, models
// and provider dependencies. Pure and exported so the format is tested directly.
export function buildMlBom(components: MlBomComponent[]): Prisma.InputJsonObject {
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    version: 1,
    metadata: { component: { type: "application", name: "korrith-estate" } },
    components: components.map((c) => ({
      type: c.type,
      name: c.name,
      ...(c.version ? { version: c.version } : {}),
      ...(c.provider ? { publisher: c.provider } : {}),
      ...(c.type === "machine-learning-model" ? { modelCard: { properties: [{ name: "provider", value: c.provider ?? "unknown" }] } } : {}),
    })),
  };
}

export type AiBomStatus = "found" | "clean" | "not-applicable" | "unavailable";

export type AiBomScanDeps = {
  // Injectable reads (the estate's own source/config/deps), so the gate uses fixtures.
  fetchSource?: () => Promise<string | null>;
  fetchConfig?: () => Promise<string | null>;
  fetchAiComponents?: () => Promise<MlBomComponent[] | null>;
  fetchAiAccounts?: () => Promise<AiServiceAccount[] | null>;
  // The IdP OAuth posture for the shadow-AI lens. null is honest-unavailable (the IdP is not wired), never a
  // fabricated empty grant set.
  fetchOAuth?: () => Promise<OAuthPosture | null>;
};

export type AiBomResult = {
  status: AiBomStatus;
  keys: AiKeyExposure[];
  endpoints: AiEndpointExposure[];
  overPrivileged: AiServiceAccount[];
  shadowAi: ShadowAiGrant[];
  shadowAvailable: boolean; // the IdP ran (configured); false is honest-unavailable, never a clean
  promptInjection: boolean; // an exposed endpoint accepts untrusted generation input
  mlBom: Prisma.InputJsonObject | null;
  componentCount: number;
};

export async function runAiBom(orgId: string, deps: AiBomScanDeps = {}): Promise<AiBomResult> {
  const source = deps.fetchSource ? await deps.fetchSource() : null;
  const config = deps.fetchConfig ? await deps.fetchConfig() : null;
  const components = deps.fetchAiComponents ? await deps.fetchAiComponents() : null;
  const accounts = deps.fetchAiAccounts ? await deps.fetchAiAccounts() : null;
  const oauth = deps.fetchOAuth ? await deps.fetchOAuth() : null;

  // Nothing could be read at all: unavailable, never a fabricated clean.
  if (source == null && config == null && components == null && accounts == null && oauth == null) {
    const empty: AiBomResult = { status: "unavailable", keys: [], endpoints: [], overPrivileged: [], shadowAi: [], shadowAvailable: false, promptInjection: false, mlBom: null, componentCount: 0 };
    await recordAiBom(orgId, empty);
    return empty;
  }

  const keys = source ? detectAiKeys(source) : [];
  const endpoints = config ? detectAiEndpoints(config) : [];
  const overPrivileged = accounts ? flagOverPrivilegedAiAccounts(accounts) : [];
  // Shadow AI is honest-unavailable when the IdP is not wired (oauth null): never asserted clean.
  const shadowAvailable = oauth != null;
  const shadowAi = oauth ? detectShadowAi(oauth) : [];
  const promptInjection = endpoints.some(endpointHasPromptInjectionExposure);
  const comps = components ?? [];
  const mlBom = comps.length ? buildMlBom(comps) : null;

  // AI surface = any AI component, key, endpoint, account or shadow-AI grant observed. No AI surface at all
  // reads not-applicable (the estate's own app may legitimately use no AI).
  const hasAiSurface = comps.length > 0 || keys.length > 0 || endpoints.length > 0 || (accounts?.length ?? 0) > 0 || shadowAi.length > 0;
  const exposures = keys.length + endpoints.length + overPrivileged.length + shadowAi.length;
  const status: AiBomStatus = !hasAiSurface ? "not-applicable" : exposures > 0 ? "found" : "clean";

  const result: AiBomResult = { status, keys, endpoints, overPrivileged, shadowAi, shadowAvailable, promptInjection, mlBom, componentCount: comps.length };
  await recordAiBom(orgId, result);
  return result;
}

// The AI-governance control mapping carried in every AI exposure recommendation. A MAPPING, never a
// conformity declaration, exactly like the other capabilities' CIS/NIST recommendation-text mappings.
const AI_GOV_MAP = "Maps to the EU AI Act high-risk AI obligations (a mapping for awareness, not a conformity declaration; enforcement from 2 Aug 2026, in scope only where AI is in use), your AI acceptable-use policy (AUP), and NIST AI RMF (Govern/Map/Measure/Manage).";

async function recordAiBom(orgId: string, result: AiBomResult): Promise<void> {
  const ev = await recordEvent({
    orgId, source: AI_BOM_AGENT, type: AI_BOM_EVENT, severity: "info", entityType: "platform", entityId: orgId,
    payload: {
      status: result.status,
      keys: result.keys.map((k) => ({ provider: k.provider, maskedRef: k.maskedRef })),
      endpoints: result.endpoints.map((e) => ({ url: e.url, kind: e.kind })),
      overPrivileged: result.overPrivileged.map((a) => ({ name: a.name, scopes: a.scopes })),
      shadowAi: result.shadowAi.map((s) => ({ appName: s.appName, scopes: s.scopes, grantedAt: s.grantedAt, highRisk: s.highRisk })),
      shadowAvailable: result.shadowAvailable,
      promptInjection: result.promptInjection,
      componentCount: result.componentCount,
      mlBom: result.mlBom,
    },
  });

  const findings: CapabilityFindingInput[] = [];
  for (const k of result.keys) {
    findings.push({ title: `Exposed ${k.provider} API key (${k.maskedRef})`, severity: k.severity, recommendation: `Rotate the exposed ${k.provider} key immediately, remove it from source/config, and move it to a secrets manager. Then re-scan. The key value is never stored or displayed (redacted on detection). ${AI_GOV_MAP}` });
  }
  for (const e of result.endpoints) {
    const promptInj = endpointHasPromptInjectionExposure(e) ? " This endpoint accepts untrusted generation input, so it carries prompt-injection exposure: an attacker-controlled prompt can exfiltrate context or abuse downstream tools." : "";
    findings.push({ title: `Exposed AI ${e.kind}: ${e.url}`, severity: e.severity, recommendation: `Restrict the ${e.kind} to a private network or require authentication; an open model/inference endpoint can be abused for prompt-injection, data exfiltration or cost abuse.${promptInj} Then re-scan. ${AI_GOV_MAP}` });
  }
  for (const a of result.overPrivileged) {
    findings.push({ title: `Over-privileged AI service account: ${a.name}`, severity: "medium", recommendation: `Scope the ${a.name} AI service account to least privilege (remove admin/owner/wildcard scopes) so a compromised key cannot reach beyond its task. Then re-scan. ${AI_GOV_MAP}` });
  }
  // Shadow AI: an unsanctioned AI SaaS OAuth grant. Advisory; app name, scope names and grant date only.
  for (const s of result.shadowAi) {
    findings.push({ title: `Shadow AI: unsanctioned AI SaaS grant (${s.appName})`, severity: s.highRisk ? "medium" : "low", recommendation: `An OAuth grant to the AI SaaS app "${s.appName}" (scopes: ${s.scopes.slice(0, 6).join(", ") || "none read"}; granted ${s.grantedAt}${s.highRisk ? "; high-risk scopes" : ""}) indicates unsanctioned AI use. Review whether this AI app is sanctioned, restrict or revoke the grant if not, and bring the AI use under your governance and data-handling policy. App name, scope names and grant date only; no user data is read. ${AI_GOV_MAP}` });
  }

  await reconcileCapabilityFindings(orgId, { sourceAgent: AI_BOM_AGENT, entityType: "platform", entityId: orgId }, { scanRan: result.status !== "unavailable", findings, scanEventId: ev.id });
}

export type AiBomStateInfo = { status: AiBomStatus; keyCount: number; endpointCount: number; overPrivilegedCount: number; shadowAiCount: number; shadowAvailable: boolean; promptInjection: boolean; componentCount: number; scannedAt: Date };

export async function aiBomState(orgId: string): Promise<AiBomStateInfo | null> {
  const ev = await prisma.event.findFirst({ where: { orgId, source: AI_BOM_AGENT, type: AI_BOM_EVENT }, orderBy: { createdAt: "desc" }, select: { payload: true, createdAt: true } });
  if (!ev) return null;
  const p = (ev.payload ?? {}) as Json;
  const status = (p.status === "found" || p.status === "clean" || p.status === "not-applicable" || p.status === "unavailable" ? p.status : "unavailable") as AiBomStatus;
  const arr = (v: unknown) => (Array.isArray(v) ? v : []);
  return {
    status,
    keyCount: arr(p.keys).length,
    endpointCount: arr(p.endpoints).length,
    overPrivilegedCount: arr(p.overPrivileged).length,
    shadowAiCount: arr(p.shadowAi).length,
    shadowAvailable: p.shadowAvailable === true,
    promptInjection: p.promptInjection === true,
    componentCount: typeof p.componentCount === "number" ? p.componentCount : 0,
    scannedAt: ev.createdAt,
  };
}
