// Native Backblaze B2 client over fetch, used by the backup script to upload the
// gzipped pg_dump off-site. It uses the SAME four env vars the in-app backup-verify
// reads, so backup and verify share one configuration:
//   B2_KEY_ID, B2_APP_KEY (a read+write application key), B2_BUCKET, BACKUP_PREFIX.
// The native API auto-discovers the storage endpoints from b2_authorize_account, so
// no region/endpoint env is needed. Credentials are read from the environment,
// never hardcoded.

import { createHash } from "node:crypto";

export function b2Config() {
  const keyId = process.env.B2_KEY_ID;
  const appKey = process.env.B2_APP_KEY;
  const bucket = process.env.B2_BUCKET;
  if (!keyId || !appKey || !bucket) return null;
  return {
    keyId,
    appKey,
    bucket,
    // The folder inside the bucket the dump is written to. Trailing slash makes it a
    // folder; leading slash is stripped so the key is clean.
    prefix: (process.env.BACKUP_PREFIX || "db-backups/").replace(/^\/+/, ""),
  };
}

const sha1hex = (buf) => createHash("sha1").update(buf).digest("hex");

// Percent-encode a B2 file name, preserving the folder slashes.
function encodeFileName(name) {
  return name.split("/").map((seg) => encodeURIComponent(seg)).join("/");
}

async function authorize(cfg) {
  const res = await fetch("https://api.backblazeb2.com/b2api/v3/b2_authorize_account", {
    headers: { Authorization: `Basic ${Buffer.from(`${cfg.keyId}:${cfg.appKey}`).toString("base64")}` },
  });
  if (!res.ok) throw new Error(`b2_authorize_account failed: ${res.status} ${await res.text()}`);
  const a = await res.json();
  const apiUrl = a.apiInfo?.storageApi?.apiUrl ?? a.apiUrl;
  const downloadUrl = a.apiInfo?.storageApi?.downloadUrl ?? a.downloadUrl;
  if (!apiUrl) throw new Error("b2_authorize_account: no storage apiUrl in response");
  return { token: a.authorizationToken, accountId: a.accountId, apiUrl, downloadUrl };
}

async function bucketId(auth, bucketName) {
  const res = await fetch(`${auth.apiUrl}/b2api/v3/b2_list_buckets`, {
    method: "POST",
    headers: { Authorization: auth.token, "content-type": "application/json" },
    body: JSON.stringify({ accountId: auth.accountId, bucketName }),
  });
  if (!res.ok) throw new Error(`b2_list_buckets failed: ${res.status} ${await res.text()}`);
  const j = await res.json();
  const b = (j.buckets || []).find((x) => x.bucketName === bucketName);
  if (!b) throw new Error(`bucket "${bucketName}" not found for this key`);
  return b.bucketId;
}

// Upload a buffer to {prefix}{fileName} in the bucket. Returns { fileName, sizeBytes }.
export async function b2Upload(cfg, fileName, body) {
  const auth = await authorize(cfg);
  const id = await bucketId(auth, cfg.bucket);
  const up = await fetch(`${auth.apiUrl}/b2api/v3/b2_get_upload_url`, {
    method: "POST",
    headers: { Authorization: auth.token, "content-type": "application/json" },
    body: JSON.stringify({ bucketId: id }),
  });
  if (!up.ok) throw new Error(`b2_get_upload_url failed: ${up.status} ${await up.text()}`);
  const u = await up.json();
  const key = `${cfg.prefix}${fileName}`;
  const res = await fetch(u.uploadUrl, {
    method: "POST",
    headers: {
      Authorization: u.authorizationToken,
      "X-Bz-File-Name": encodeFileName(key),
      "Content-Type": "application/gzip",
      "Content-Length": String(body.length),
      "X-Bz-Content-Sha1": sha1hex(body),
    },
    body,
  });
  if (!res.ok) throw new Error(`b2_upload_file failed: ${res.status} ${await res.text()}`);
  const f = await res.json();
  return { fileName: f.fileName ?? key, sizeBytes: f.contentLength ?? body.length, location: `b2://${cfg.bucket}/${f.fileName ?? key}` };
}
