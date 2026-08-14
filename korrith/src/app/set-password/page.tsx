import type { Metadata } from "next";

import { SetPasswordForm } from "./set-password-form";

export const metadata: Metadata = {
  title: "Set your Korrith password",
};

// Client-login S3c: the public set-password page. An invited client reaches it via their single-use kinv_
// link (?token=...). The page only carries the token into the form; consumeClientUserInvite (server action)
// is the gate -- an invalid / expired / used token creates no user and mints no session. Public by design and
// allowlisted in auth.config.ts (like /authorize), so an un-authenticated invitee can reach it.
export default async function SetPasswordPage({ searchParams }: { searchParams: Promise<{ token?: string }> }) {
  const { token } = await searchParams;
  return (
    <div className="flex min-h-screen items-center justify-center bg-muted/30 p-4">
      <SetPasswordForm token={token ?? ""} />
    </div>
  );
}
