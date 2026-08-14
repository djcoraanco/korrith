"use server";

import { AuthError } from "next-auth";

import { signIn, signOut } from "@/auth";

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
