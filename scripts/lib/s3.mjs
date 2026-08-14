// Minimal S3 client over fetch with AWS Signature V4, path-style addressing so
// it works with any S3 compatible endpoint (AWS, Backblaze B2, Cloudflare R2,
// Wasabi, MinIO). Credentials are read from the environment, never hardcoded.
//
// Required env: S3_ENDPOINT, S3_BUCKET, S3_ACCESS_KEY, S3_SECRET_KEY.
// Optional env: S3_REGION (default us-east-1), S3_PREFIX (default korrith/).

import { createHash, createHmac } from "node:crypto";

export function s3Config() {
  const endpoint = process.env.S3_ENDPOINT;
  const bucket = process.env.S3_BUCKET;
  const accessKey = process.env.S3_ACCESS_KEY;
  const secretKey = process.env.S3_SECRET_KEY;
  if (!endpoint || !bucket || !accessKey || !secretKey) return null;
  return {
    endpoint: endpoint.replace(/\/+$/, ""),
    bucket,
    accessKey,
    secretKey,
    region: process.env.S3_REGION || "us-east-1",
    prefix: (process.env.S3_PREFIX || "korrith/").replace(/^\/+/, ""),
  };
}

const sha256hex = (data) => createHash("sha256").update(data).digest("hex");
const hmac = (key, data) => createHmac("sha256", key).update(data).digest();

function amzDates() {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  return { amzDate, dateStamp: amzDate.slice(0, 8) };
}

// Encode a path segment per AWS rules (do not encode the slash separators).
function encodePath(p) {
  return p
    .split("/")
    .map((seg) => encodeURIComponent(seg).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase()))
    .join("/");
}

function signingKey(secret, dateStamp, region, service) {
  const kDate = hmac("AWS4" + secret, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, service);
  return hmac(kService, "aws4_request");
}

async function signedRequest(cfg, { method, canonicalUri, query = "", body = "" }) {
  const url = new URL(cfg.endpoint);
  const host = url.host;
  const { amzDate, dateStamp } = amzDates();
  const payloadHash = sha256hex(body || "");

  const headers = {
    host,
    "x-amz-content-sha256": payloadHash,
    "x-amz-date": amzDate,
  };
  const signedHeaders = Object.keys(headers).sort().join(";");
  const canonicalHeaders = Object.keys(headers)
    .sort()
    .map((h) => `${h}:${headers[h]}\n`)
    .join("");

  const canonicalRequest = [
    method,
    canonicalUri,
    query,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const scope = `${dateStamp}/${cfg.region}/s3/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    scope,
    sha256hex(canonicalRequest),
  ].join("\n");

  const signature = createHmac("sha256", signingKey(cfg.secretKey, dateStamp, cfg.region, "s3"))
    .update(stringToSign)
    .digest("hex");

  const authorization = `AWS4-HMAC-SHA256 Credential=${cfg.accessKey}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const target = `${url.protocol}//${host}${canonicalUri}${query ? "?" + query : ""}`;
  const res = await fetch(target, {
    method,
    headers: { ...headers, Authorization: authorization },
    body: method === "PUT" ? body : undefined,
  });
  return res;
}

export async function putObject(cfg, key, body) {
  const canonicalUri = "/" + encodePath(`${cfg.bucket}/${key}`);
  const res = await signedRequest(cfg, { method: "PUT", canonicalUri, body });
  if (!res.ok) {
    throw new Error(`S3 PUT ${key} failed: ${res.status} ${await res.text()}`);
  }
  return `${cfg.endpoint}/${cfg.bucket}/${key}`;
}

export async function getObject(cfg, key) {
  const canonicalUri = "/" + encodePath(`${cfg.bucket}/${key}`);
  const res = await signedRequest(cfg, { method: "GET", canonicalUri });
  if (!res.ok) {
    throw new Error(`S3 GET ${key} failed: ${res.status} ${await res.text()}`);
  }
  return Buffer.from(await res.arrayBuffer());
}

// List object keys under a prefix, returning [{ key, lastModified }] newest first.
export async function listKeys(cfg, prefix) {
  const query = `list-type=2&prefix=${encodeURIComponent(prefix)}`;
  const canonicalUri = "/" + encodePath(cfg.bucket);
  const res = await signedRequest(cfg, { method: "GET", canonicalUri, query });
  if (!res.ok) {
    throw new Error(`S3 LIST failed: ${res.status} ${await res.text()}`);
  }
  const xml = await res.text();
  const items = [];
  const re = /<Contents>([\s\S]*?)<\/Contents>/g;
  let m;
  while ((m = re.exec(xml))) {
    const block = m[1];
    const key = (block.match(/<Key>([\s\S]*?)<\/Key>/) || [])[1];
    const lm = (block.match(/<LastModified>([\s\S]*?)<\/LastModified>/) || [])[1];
    if (key) items.push({ key, lastModified: lm ? new Date(lm) : new Date(0) });
  }
  items.sort((a, b) => b.lastModified - a.lastModified);
  return items;
}
