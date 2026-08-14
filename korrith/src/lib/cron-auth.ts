import { timingSafeEqual } from "node:crypto";

/*
 * Cron authorisation. The unattended sweep route is closed by default and opened
 * only by a shared secret read from the KORRITH_CRON_SECRET environment variable,
 * never hardcoded. If the variable is unset the route rejects every call, so a
 * misconfigured deploy fails closed rather than exposing an open trigger. The
 * secret may be presented either as an `Authorization: Bearer <secret>` header or
 * an `x-korrith-cron-secret` header. The comparison is timing-safe.
 */

type HeaderBag = { get(name: string): string | null };

export function authorizeCronRequest(req: { headers: HeaderBag }): boolean {
  const secret = process.env.KORRITH_CRON_SECRET;
  if (!secret) return false;
  const bearer = req.headers.get("authorization") ?? "";
  const presented = /^bearer /i.test(bearer)
    ? bearer.slice(7).trim()
    : (req.headers.get("x-korrith-cron-secret") ?? "").trim();
  if (!presented) return false;
  return safeEqual(presented, secret);
}

function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}
