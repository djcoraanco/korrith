import { readFile as fsReadFile } from "node:fs/promises";
import path from "node:path";

import type { MlBomComponent } from "@/lib/agents/ai-bom";
import type { OAuthPosture } from "@/lib/agents/identity-access";
import { entraIdpConnector } from "@/lib/agents/idp-connector";

/*
 * ai-bom-readers: the estate-direct PRODUCERS that promote ai-bom from honest-unavailable into a real AI
 * exposure capability. They compose only genuinely-readable estate signals:
 *   - the AI component inventory (the ML-BOM) from the estate's OWN package.json dependencies (a real read,
 *     exactly like the reachability/SBOM reads of the dependency tree);
 *   - the leaked-LLM-key and exposed-endpoint scans from a CONFIG-GATED read-only source/config mount
 *     (honest-unavailable by default, so the repo's own test fixtures are never scanned and never produce a
 *     fabricated finding);
 *   - the shadow-AI signal composed from the injectable IdP OAuth-app-risk connector (honest-unavailable
 *     until the read-only IdP is wired).
 * READ-ONLY throughout; SECRET-NEVER-READ is preserved by ai-bom (keys are redacted on detection).
 */

// AI SDK / provider dependency names, mapped to the provider. Reading these from package.json is a real,
// genuinely-readable estate signal (just dependency NAMES, never any secret). The ML-BOM lights up live from
// the estate's own AI dependencies.
const AI_DEP_PROVIDERS: { match: (name: string) => boolean; provider: string }[] = [
  { match: (n) => n === "@anthropic-ai/sdk" || n.startsWith("@anthropic-ai/"), provider: "Anthropic" },
  { match: (n) => n === "openai", provider: "OpenAI" },
  { match: (n) => n.startsWith("@google/generative") || n.startsWith("@google-ai/"), provider: "Google" },
  { match: (n) => n === "cohere-ai" || n === "cohere", provider: "Cohere" },
  { match: (n) => n === "replicate", provider: "Replicate" },
  { match: (n) => n.startsWith("@huggingface/"), provider: "Hugging Face" },
  { match: (n) => n === "langchain" || n.startsWith("@langchain/"), provider: "LangChain" },
  { match: (n) => n === "llamaindex", provider: "LlamaIndex" },
  { match: (n) => n === "@mistralai/mistralai", provider: "Mistral" },
  { match: (n) => n === "ollama", provider: "Ollama" },
];

// Inventory the estate's AI components from its own package.json (dependencies + devDependencies). A real
// read of the dependency tree; returns [] when the manifest is readable but has no AI dependency (honest, an
// estate may use no AI), or null when the manifest cannot be read at all (honest-unavailable).
export async function estateAiComponents(cwd: string = process.cwd()): Promise<MlBomComponent[] | null> {
  let raw: string;
  try {
    raw = await fsReadFile(path.join(cwd, "package.json"), "utf8");
  } catch {
    return null;
  }
  let pkg: { dependencies?: Record<string, string>; devDependencies?: Record<string, string> };
  try {
    pkg = JSON.parse(raw);
  } catch {
    return null;
  }
  const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
  const out: MlBomComponent[] = [];
  for (const [name, version] of Object.entries(deps)) {
    const hit = AI_DEP_PROVIDERS.find((p) => p.match(name));
    if (hit) out.push({ name, version: typeof version === "string" ? version.replace(/^[\^~]/, "") : null, type: "library", provider: hit.provider });
  }
  return out;
}

// The leaked-LLM-key and exposed-endpoint reads are config-gated by KORRITH_AI_SCAN_DIR (a read-only mount of
// the source/config to scan). Honest-unavailable (null) by default, so the platform never scans its own repo
// (whose test fixtures contain non-real example keys) and never fabricates an exposure. ai-bom redacts any
// key it matches.
export function isAiSourceScanConfigured(env: NodeJS.ProcessEnv = process.env): boolean {
  return typeof env.KORRITH_AI_SCAN_DIR === "string" && env.KORRITH_AI_SCAN_DIR.trim().length > 0;
}

async function readScanFile(name: string, env: NodeJS.ProcessEnv): Promise<string | null> {
  if (!isAiSourceScanConfigured(env)) return null;
  try {
    return await fsReadFile(path.join(env.KORRITH_AI_SCAN_DIR!.trim(), name), "utf8");
  } catch {
    return null;
  }
}

// The estate source read for leaked LLM keys, honest-unavailable until KORRITH_AI_SCAN_DIR is configured.
export async function estateAiSource(env: NodeJS.ProcessEnv = process.env): Promise<string | null> {
  return readScanFile("source.txt", env);
}

// The estate config read for exposed model/inference endpoints, honest-unavailable until configured.
export async function estateAiConfig(env: NodeJS.ProcessEnv = process.env): Promise<string | null> {
  return readScanFile("config.txt", env);
}

// The shadow-AI OAuth posture, composed from the injectable read-only IdP connector. Honest-unavailable
// (null) until the read-only IdP credentials are wired at the deploy boundary, exactly like the identity
// OAuth-app-risk signal, never a fabricated empty grant set.
export async function defaultAiBomOAuth(): Promise<OAuthPosture | null> {
  try {
    return await entraIdpConnector()();
  } catch {
    return null;
  }
}
