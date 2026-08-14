/*
 * TASK 3 test (runs under tsx, no browser, no DB).
 *
 * The dashboard cert-watch row showed "cert expires just now" for a certificate
 * that actually expires weeks out, because it reused relativeTime (which is for
 * past events and reads any future date as "just now"). certExpiryLabel reports
 * the real days to expiry and an honest expired state, matching the Transport
 * card and the report. This pins that down so a future cert near expiry never
 * renders as "just now" or "expired" again.
 */
import assert from "node:assert/strict";

import { certExpiryLabel } from "@/lib/utils";

const DAY = 86400000;
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

// The exact case from the report: a cert ~36 days out (2026-07-23 from 2026-06-17).
const in36 = new Date(Date.now() + 36 * DAY);
const label36 = certExpiryLabel(in36);
check(/expires in 3[56]d/.test(label36), `a cert ~36 days out should read 'expires in ~36d', got '${label36}'`);
check(!/just now/.test(label36), `a future cert must never read 'just now', got '${label36}'`);
check(!/expired/.test(label36), `a future cert must never read 'expired', got '${label36}'`);

// A cert far out (1 year) still reads as a positive days count, never "just now".
const farLabel = certExpiryLabel(new Date(Date.now() + 365 * DAY));
check(/expires in 36[45]d/.test(farLabel), `a cert ~1y out should read 'expires in ~365d', got '${farLabel}'`);
check(!/just now|expired/.test(farLabel), `a far-future cert must never read 'just now' or 'expired', got '${farLabel}'`);

// An expired cert reads honestly as expired, not "just now".
const past = certExpiryLabel(new Date(Date.now() - 5 * DAY));
check(/expired 5d ago/.test(past), `a cert 5 days past should read 'expired 5d ago', got '${past}'`);
check(!/just now/.test(past), `an expired cert must never read 'just now', got '${past}'`);

// A cert expiring today reads as "today".
const today = certExpiryLabel(new Date(Date.now() + 60 * 1000));
check(/expires today/.test(today), `a cert expiring within the day should read 'expires today', got '${today}'`);

// String input (the dashboard passes an ISO string) behaves the same.
const strLabel = certExpiryLabel(new Date(Date.now() + 10 * DAY).toISOString());
check(/expires in 1[01]d/.test(strLabel), `string input should behave like Date input, got '${strLabel}'`);

if (problems.length) {
  console.error(`CERT EXPIRY LABEL FAILED (${problems.length}):`);
  for (const p of problems) console.error("  - " + p);
  process.exit(1);
}
assert.ok(true);
console.log("Cert expiry label OK: a future cert reports real days to expiry (never 'just now' or 'expired'), an expired cert reads as expired, and a same-day cert reads as 'today'.");
