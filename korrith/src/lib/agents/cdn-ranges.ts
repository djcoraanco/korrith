/*
 * Detect when a resolved IPv4 belongs to a CDN or reverse-proxy edge (Cloudflare,
 * Fastly) rather than the site's origin. When a domain is proxy fronted the edge
 * IP is meaningless for host linkage: it is not the origin, so we must not treat
 * it as such or raise a "no host assigned" finding from it. Ranges are the public,
 * published edge blocks. Real signal only; an empty match means "not a known CDN
 * edge", never a guess.
 */

// [networkBase, prefixBits, provider]. Cloudflare IPv4 (published) and Fastly.
const CDN_CIDRS: [string, number, string][] = [
  ["173.245.48.0", 20, "Cloudflare"],
  ["103.21.244.0", 22, "Cloudflare"],
  ["103.22.200.0", 22, "Cloudflare"],
  ["103.31.4.0", 22, "Cloudflare"],
  ["141.101.64.0", 18, "Cloudflare"],
  ["108.162.192.0", 18, "Cloudflare"],
  ["190.93.240.0", 20, "Cloudflare"],
  ["188.114.96.0", 20, "Cloudflare"],
  ["197.234.240.0", 22, "Cloudflare"],
  ["198.41.128.0", 17, "Cloudflare"],
  ["162.158.0.0", 15, "Cloudflare"],
  ["104.16.0.0", 13, "Cloudflare"],
  ["104.24.0.0", 14, "Cloudflare"],
  ["172.64.0.0", 13, "Cloudflare"],
  ["131.0.72.0", 22, "Cloudflare"],
  ["151.101.0.0", 16, "Fastly"],
];

function ipToInt(ip: string): number | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const o of parts) {
    const x = Number(o);
    if (!Number.isInteger(x) || x < 0 || x > 255) return null;
    n = n * 256 + x;
  }
  return n >>> 0;
}

// The CDN provider name when the IP is in a known edge block, else null.
export function cdnProvider(ip: string | null | undefined): string | null {
  if (!ip) return null;
  const n = ipToInt(ip);
  if (n == null) return null;
  for (const [base, bits, name] of CDN_CIDRS) {
    const b = ipToInt(base);
    if (b == null) continue;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    if ((n & mask) === (b & mask)) return name;
  }
  return null;
}

export function isCdnIp(ip: string | null | undefined): boolean {
  return cdnProvider(ip) != null;
}
