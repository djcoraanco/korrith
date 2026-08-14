import Anthropic from "@anthropic-ai/sdk";
import type { Severity } from "@prisma/client";

import { capSeverity } from "@/lib/argus/evidence-invariant";

/*
 * Argus reasoning client. Server side only. Reads ANTHROPIC_API_KEY from the
 * environment, never hardcoded, and fails soft when it is absent: callers get a
 * sensible deterministic fallback rather than an error. Results are cached for a
 * short window and calls are rate limited so a burst of agent runs cannot hammer
 * the API.
 *
 * Phase 4.5 -- the proportionate-evidence invariant applied to this reasoning surface: the LLM may agree with
 * or LOWER the caller's grounded severity, but it may NEVER raise a finding above the grounded severity the
 * caller asserts (the LLM has no new evidence, only reasoning). Its returned severity is clamped to <= the
 * fallback (the caller's grounded, evidence-supported severity). This is a NO-OP whenever the model is not
 * configured (the fallback is returned unchanged) or the model already agrees; it only bars an inflated claim.
 */

const MODEL = process.env.ARGUS_MODEL || "claude-opus-4-8";
const CACHE_TTL_MS = 5 * 60 * 1000;
const MIN_INTERVAL_MS = 1200; // at most ~50 calls/min

type Ranked = { severity: Severity; recommendation: string };

const cache = new Map<string, { expires: number; value: Ranked }>();
let lastCallAt = 0;

export function reasoningConfigured(): boolean {
  return Boolean(process.env.ANTHROPIC_API_KEY);
}

const SCHEMA = {
  type: "object",
  additionalProperties: false,
  properties: {
    severity: { type: "string", enum: ["info", "low", "medium", "high", "critical"] },
    recommendation: { type: "string" },
  },
  required: ["severity", "recommendation"],
} as const;

/**
 * Take a finding and its recent events for an entity and return a ranked
 * severity plus a drafted recommendation. Fails soft: returns the provided
 * fallback when the key is missing, on rate limit, or on any API error.
 */
export async function rankFinding(args: {
  cacheKey: string;
  entityLabel: string;
  finding: string;
  recentEvents: { type: string; severity: string; payload: unknown; createdAt: Date }[];
  fallback: Ranked;
}): Promise<Ranked> {
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) return args.fallback;

  const cached = cache.get(args.cacheKey);
  if (cached && cached.expires > Date.now()) return cached.value;

  // Simple rate limit: never fire faster than MIN_INTERVAL_MS apart.
  const wait = lastCallAt + MIN_INTERVAL_MS - Date.now();
  if (wait > 0) {
    if (wait > 3000) return args.fallback; // too contended, use the fallback
    await new Promise((r) => setTimeout(r, wait));
  }
  lastCallAt = Date.now();

  try {
    const client = new Anthropic({ apiKey });
    const events = args.recentEvents
      .slice(0, 10)
      .map((e) => `- ${e.type} (${e.severity}) ${JSON.stringify(e.payload)}`)
      .join("\n");
    const message = await client.messages.create({
      model: MODEL,
      max_tokens: 700,
      system:
        "You are Argus, ranking a security finding for one entity. Return a severity and a short, concrete recommendation of what to do. Do not use em dashes.",
      output_config: { format: { type: "json_schema", schema: SCHEMA } },
      messages: [
        {
          role: "user",
          content: `Entity: ${args.entityLabel}\nFinding: ${args.finding}\nRecent events:\n${events || "none"}\n\nRank the severity and draft a recommendation.`,
        },
      ],
    });
    const text = message.content.find((b) => b.type === "text");
    const raw = text && "text" in text ? text.text : "{}";
    const parsed = JSON.parse(raw) as Partial<Ranked>;
    const value: Ranked = {
      // The invariant: the LLM cannot inflate a finding above its grounded (fallback) severity -- it may only
      // agree or lower. capSeverity(x, fallback) = min(x, fallback), a no-op when the model agrees or lowers.
      severity: capSeverity((parsed.severity as Severity) || args.fallback.severity, args.fallback.severity),
      recommendation: parsed.recommendation || args.fallback.recommendation,
    };
    cache.set(args.cacheKey, { expires: Date.now() + CACHE_TTL_MS, value });
    return value;
  } catch {
    return args.fallback;
  }
}
