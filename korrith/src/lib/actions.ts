"use server";

import { headers } from "next/headers";
import { AuthError } from "next-auth";

import { signIn, signOut } from "@/auth";
import { consumeClientUserInvite } from "@/lib/client-provisioning";
import {
  getRateLimitStore,
  isRateLimited,
  recordRateLimitFailure,
  clientIpFromHeaders,
  logRateLimitBlock,
  CONSUME_IP_LIMIT,
} from "@/lib/rate-limit";

export async function signOutAction() {
  await signOut({ redirectTo: "/login" });
}

// Credentials sign in for the login form. Returns an error string on failure so
// the form can show it; on success Auth.js redirects to the dashboard.
export async function authenticate(
  _prevState: string | undefined,
  formData: FormData
): Promise<string | undefined> {
  try {
    await signIn("credentials", {
      email: formData.get("email"),
      password: formData.get("password"),
      redirectTo: "/dashboard",
    });
  } catch (error) {
    if (error instanceof AuthError) {
      return "Invalid email or password.";
    }
    // signIn throws a redirect on success; rethrow so Next can handle it.
    throw error;
  }
}

// Client-login S3c: consume a set-password invite, then sign the new client user in. The token (from the URL)
// is the gate: consumeClientUserInvite fails closed on an invalid / expired / used token -> no user is created
// and no session is minted (we return the reason and never reach signIn). On success it creates the client
// User (role='client', bound to the invite's existing clientId) and we signIn with those exact credentials, so
// the very same authorize() path the client will use forever mints the session. Returns an error string on
// failure so the form can show it; on success Auth.js redirects to the dashboard.
export async function setPasswordAction(
  _prevState: string | undefined,
  formData: FormData
): Promise<string | undefined> {
  const token = String(formData.get("token") ?? "");
  const password = String(formData.get("password") ?? "");

  // S3e RATE LIMIT (per-IP hygiene). Consume is NOT a bcrypt-DoS -- consumeClientUserInvite hashes the password
  // AFTER token validation + the atomic single-use claim, so a bad-token flood costs only a sha256 + an indexed
  // lookup, never bcrypt. This just bounds cheap abuse. The server action is the sole entry (no NextAuth-style
  // callback route), so it is not bypassable. Over-limit returns a GENERIC message that never confirms whether
  // the token was valid. FAILURES-ONLY: only a rejected consume counts. Fail-open on a store error.
  const ip = clientIpFromHeaders(await headers());
  const store = getRateLimitStore();
  if (ip && isRateLimited(store, "consume-ip", ip, CONSUME_IP_LIMIT)) {
    logRateLimitBlock("consume", "consume-ip", ip);
    return "Too many attempts. Please wait a few minutes and try again.";
  }

  const res = await consumeClientUserInvite(token, password);
  if (!res.ok) {
    if (ip) recordRateLimitFailure(store, "consume-ip", ip, CONSUME_IP_LIMIT);
    return res.reason; // fail-closed: no user created, no signIn, no session
  }

  try {
    await signIn("credentials", { email: res.email, password, redirectTo: "/dashboard" });
  } catch (error) {
    if (error instanceof AuthError) {
      // The user was created but the immediate sign-in failed; they can sign in from /login.
      return "Your password was set. Please sign in.";
    }
    // signIn throws a redirect on success; rethrow so Next can handle it.
    throw error;
  }
}
