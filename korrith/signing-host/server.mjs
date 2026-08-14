#!/usr/bin/env node
/*
 * Korrith attestation SIGNING HOST (Part 2 -- DEPLOYED SEPARATELY, not run by the app or the gate).
 *
 * The narrowest possible service: it holds the Ed25519 private key and does ONE thing -- sign the exact bytes
 * it is given. No general-purpose API, NO key export, no attestation logic. It runs on a Tailscale-only host;
 * bind it to the tailnet interface (or 127.0.0.1 behind the tailscale proxy) so it is never publicly reachable.
 * A full compromise of the Korrith web VPS yields a SIGN-ORACLE while resident, never the key itself.
 *
 * ENV:
 *   KORRITH_SIGNER_PRIVATE_KEY_PATH  path to the Ed25519 PKCS8 PEM (0600, owned by the signer user)
 *   KORRITH_SIGNER_CREDENTIAL        the shared bearer credential the app presents (timing-safe compared)
 *   KORRITH_SIGNER_BIND              interface to bind (default 127.0.0.1; set to the tailnet IP)
 *   PORT                             default 8787
 *
 * ROUTES:
 *   POST /sign   { payloadB64 }  ->  { signature, publicKey, publicKeyId, algorithm, postQuantum:false }
 *   GET  /health                 ->  { ok:true, publicKeyId }   (kid is public; no auth, no key material)
 *
 * LOGS (one line per request): timestamp, method, path, remote, publicKeyId, sha256(payload), outcome.
 * It NEVER logs the private key, the payload bytes, or anything from which the key could be reconstructed.
 */
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { createHash, createPublicKey, sign as edSign, timingSafeEqual } from "node:crypto";

const KEY_PATH = process.env.KORRITH_SIGNER_PRIVATE_KEY_PATH;
const CREDENTIAL = process.env.KORRITH_SIGNER_CREDENTIAL;
const BIND = process.env.KORRITH_SIGNER_BIND || "127.0.0.1";
const PORT = Number(process.env.PORT || 8787);
if (!KEY_PATH || !CREDENTIAL) {
  console.error("[signer] FATAL: KORRITH_SIGNER_PRIVATE_KEY_PATH and KORRITH_SIGNER_CREDENTIAL are required");
  process.exit(1);
}

// Load the private key once, derive the public SPKI PEM + kid. The private key never leaves this process.
const privateKeyPem = readFileSync(KEY_PATH, "utf8");
const publicKeyPem = createPublicKey(privateKeyPem).export({ type: "spki", format: "pem" }).toString();
const publicKeyId = createHash("sha256").update(publicKeyPem).digest("hex");

function safeEqual(a, b) {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}
function log(method, path, remote, payloadSha, outcome) {
  // Timestamp from wall clock is fine here (a standalone service, not a resumable workflow).
  console.log(`[signer] ${new Date().toISOString()} ${method} ${path} remote=${remote} kid=${publicKeyId} payload=${payloadSha} ${outcome}`);
}

const server = createServer((req, res) => {
  const remote = req.socket.remoteAddress ?? "?";
  const send = (code, obj, outcome, payloadSha = "-") => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(obj)); log(req.method, req.url, remote, payloadSha, outcome); };

  if (req.method === "GET" && req.url === "/health") return send(200, { ok: true, publicKeyId }, "health");
  if (req.method !== "POST" || req.url !== "/sign") return send(404, { error: "not found" }, "404");

  const auth = req.headers["authorization"] || "";
  const presented = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!safeEqual(presented, CREDENTIAL)) return send(401, { error: "unauthorized" }, "401-auth");

  const chunks = [];
  let size = 0;
  req.on("data", (c) => { size += c.length; if (size > 1_000_000) req.destroy(); else chunks.push(c); });
  req.on("end", () => {
    let payloadB64;
    try { payloadB64 = JSON.parse(Buffer.concat(chunks).toString("utf8")).payloadB64; } catch { return send(400, { error: "bad json" }, "400-json"); }
    if (typeof payloadB64 !== "string" || !payloadB64) return send(400, { error: "payloadB64 required" }, "400-payload");
    const bytes = Buffer.from(payloadB64, "base64");
    const payloadSha = createHash("sha256").update(bytes).digest("hex").slice(0, 16);
    // Ed25519 over the opaque bytes -- deterministic (RFC 8032). The host applies NO canonicalization; it signs
    // exactly what it is given, so the app owns the signed-bytes contract.
    const signature = edSign(null, bytes, privateKeyPem).toString("base64");
    send(200, { signature, publicKey: publicKeyPem, publicKeyId, algorithm: "ed25519", postQuantum: false }, "signed", payloadSha);
  });
});

server.listen(PORT, BIND, () => console.log(`[signer] listening on ${BIND}:${PORT} kid=${publicKeyId} (tailnet-only; no key export)`));
