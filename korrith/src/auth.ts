import NextAuth from "next-auth";
import Credentials from "next-auth/providers/credentials";

import { authConfig } from "@/auth.config";
import { authenticateCredential, secondFactorSatisfied } from "@/lib/auth-credentials";
import {
  getRateLimitStore,
  isRateLimited,
  recordRateLimitFailure,
  clearRateLimit,
  clientIpFromHeaders,
  logRateLimitBlock,
  LOGIN_EMAIL_LIMIT,
  LOGIN_IP_LIMIT,
} from "@/lib/rate-limit";

export const { handlers, auth, signIn, signOut } = NextAuth({
  ...authConfig,
  providers: [
    // Credentials provider. Operator and client principals both authenticate here; OIDC providers can be
    // added to this array later without changing the rest of the app.
    Credentials({
      credentials: {
        email: { label: "Email", type: "email" },
        password: { label: "Password", type: "password" },
      },
      async authorize(raw, request) {
        // S3e RATE LIMIT (the bypass-proof, pre-bcrypt point). This is the ONE chokepoint both the /login server
        // action AND a direct POST to /api/auth/callback/credentials funnel through, so limiting HERE cannot be
        // bypassed. @auth/core forwards the original request headers into `request`, so x-forwarded-for is the
        // real client IP on both paths. FAILURES-ONLY: check both buckets first; if either is over, return null
        // BEFORE any bcrypt runs; otherwise verify, count a failure on both buckets, and clear the email bucket
        // on success so a legitimate user who mistyped is never throttled. Over-limit returns the SAME null as a
        // bad password -> the existing generic "Invalid email or password." (a 429 would confirm the bucket
        // exists; null leaks strictly less).
        const emailRaw = (raw as { email?: unknown } | null)?.email;
        const email = typeof emailRaw === "string" ? emailRaw.trim().toLowerCase() : "";
        const ip = clientIpFromHeaders(request?.headers);
        const store = getRateLimitStore();
        const overEmail = email ? isRateLimited(store, "login-email", email, LOGIN_EMAIL_LIMIT) : false;
        const overIp = ip ? isRateLimited(store, "login-ip", ip, LOGIN_IP_LIMIT) : false;
        if (overEmail || overIp) {
          logRateLimitBlock("login", overEmail ? "login-email" : "login-ip", overEmail ? email : (ip ?? "unknown"));
          return null; // before authenticateCredential -> verifyPassword -> bcrypt.compare
        }

        const recordFailure = () => {
          if (email) recordRateLimitFailure(store, "login-email", email, LOGIN_EMAIL_LIMIT);
          if (ip) recordRateLimitFailure(store, "login-ip", ip, LOGIN_IP_LIMIT);
        };

        // S3c factoring, two inert seams: (1) AUTH-METHOD -- authenticateCredential dispatches on the credential
        // method; only "password" is implemented, so an operator/client password login is byte-identical to the
        // old steps 1-4. (2) SECOND-FACTOR (MFA) -- always satisfied now; a future check inserts here. Both are
        // real insertion points that change no password behavior today.
        const user = await authenticateCredential(raw);
        if (!user) {
          recordFailure();
          return null;
        }
        const code = typeof (raw as { code?: unknown } | null)?.code === "string" ? (raw as { code: string }).code : undefined;
        if (!secondFactorSatisfied(user, code)) {
          recordFailure(); // a failed second factor is a failed attempt too
          return null;
        }
        // Success: clear the per-email failures so an earlier fumble does not throttle a real user.
        if (email) clearRateLimit(store, "login-email", email, LOGIN_EMAIL_LIMIT);
        return user;
      },
    }),
  ],
});
