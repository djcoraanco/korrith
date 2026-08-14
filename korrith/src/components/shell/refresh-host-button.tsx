"use client";

import * as React from "react";
import { useFormStatus } from "react-dom";
import { RefreshCw } from "lucide-react";

import { refreshInfraAction } from "@/app/(dashboard)/infra-actions";

/*
 * Owner-only refresh for the Infrastructure and security panel. It refreshes the
 * panel's own data IN PLACE and stays on the current route: the server action clears
 * the Hostinger cache, forces an uncached re-read, and revalidates /dashboard, so the
 * panel re-renders where it is with no navigation side effect (the action never
 * redirects). The icon spins only while the request is pending.
 */
function Button() {
  const { pending } = useFormStatus();
  return (
    <button
      type="submit"
      data-refresh-host
      disabled={pending}
      aria-label="Refresh host data"
      title="Refresh host data"
      className="flex items-center justify-center"
      style={{
        width: 24,
        height: 24,
        border: "1px solid var(--k-line)",
        background: "var(--k-panel)",
        cursor: pending ? "default" : "pointer",
        opacity: pending ? 0.6 : 1,
      }}
    >
      <RefreshCw size={12} color="var(--k-sub)" className={pending ? "animate-spin" : undefined} />
    </button>
  );
}

export function RefreshHostButton() {
  return (
    <form action={refreshInfraAction}>
      <Button />
    </form>
  );
}
