import { readFileSync as fsReadFileSync } from "node:fs";

// A tiny, dependency-free .env parser/loader, shared by the dev-setup script and the gate so both read
// .env.test the same way. It is intentionally minimal: KEY=VALUE lines, optional surrounding quotes,
// `#` comments and blank lines ignored, `export ` prefixes tolerated. It never evaluates anything.

// Parse .env file content into a plain { KEY: value } object. Last value for a key wins.
export function parseEnvFile(content) {
  const out = {};
  for (const rawLine of String(content).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const withoutExport = line.startsWith("export ") ? line.slice("export ".length) : line;
    const eq = withoutExport.indexOf("=");
    if (eq <= 0) continue;
    const key = withoutExport.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let value = withoutExport.slice(eq + 1).trim();
    // Strip a single pair of surrounding quotes (double or single).
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    out[key] = value;
  }
  return out;
}

// Load a .env file into the given env object (process.env by default). By default an existing value is
// PRESERVED, so an explicit shell export always wins over the file (override:true flips that). Missing
// file is a no-op. Returns the keys that were applied.
export function loadEnvFileInto(filePath, env = process.env, { override = false, readFileSync = fsReadFileSync } = {}) {
  let content;
  try {
    content = readFileSync(filePath, "utf8");
  } catch {
    return []; // absent or unreadable: behave as if it was not there
  }
  const parsed = parseEnvFile(content);
  const applied = [];
  for (const [k, v] of Object.entries(parsed)) {
    if (override || env[k] == null || env[k] === "") {
      env[k] = v;
      applied.push(k);
    }
  }
  return applied;
}
