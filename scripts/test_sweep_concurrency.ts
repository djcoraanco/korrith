#!/usr/bin/env node
// Fire concurrent POST /api/argus/run requests to observe alreadyRunning behavior.

async function main() {
  try {
    const base =
      process.argv[2] || process.env.BASE_URL || "http://localhost:3000";
    const concurrency = parseInt(
      process.argv[3] || process.env.CONCURRENCY || "6",
      10,
    );
    const url = new URL("/api/argus/run", base).toString();
    console.log(`Firing ${concurrency} concurrent POSTs to ${url}`);
    const jobs = Array.from({ length: concurrency }, (_, i) =>
      fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({}),
      })
        .then(async (r) => ({
          idx: i,
          status: r.status,
          body: await r.json().catch(() => null),
        }))
        .catch((e) => ({ idx: i, error: String(e) })),
    );
    const results = await Promise.all(jobs);
    for (const r of results) console.log(r);
  } catch (e) {
    console.error("Error running concurrency test:", e);
    process.exit(3);
  }
}

void main();
