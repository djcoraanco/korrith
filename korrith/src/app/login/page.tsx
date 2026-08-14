import type { Metadata } from "next";

import { LoginForm } from "./login-form";

export const metadata: Metadata = {
  title: "Sign in to Korrith",
};

// Public login page. Auth is handled by Auth.js; this page only collects
// credentials and hands them to the authenticate server action.
export default function LoginPage() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-muted/30 p-4">
      <LoginForm />
    </div>
  );
}
