"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { ScanLine, RefreshCw, Loader2 } from "lucide-react";

/*
 * Client-scoped run controls. Both post to the real run paths (the site-posture
 * agent and a client-scoped Argus sweep), show a scanning state while in flight,
 * and refresh the route on completion so the new grades and findings appear. No
 * simulated runs. Every color resolves to a token.
 */

function usePost(url: string, body: object) {
  const router = useRouter();
  const [pending, setPending] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const run = React.useCallback(async () => {
    setPending(true);
    setError(null);
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.error || "Run failed");
      }
      router.refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Run failed");
    } finally {
      setPending(false);
    }
  }, [router, url, body]);
  return { pending, error, run };
}

export function ReScanButton({ siteId }: { siteId: string }) {
  const { pending, error, run } = usePost("/api/sites/rescan", { siteId });
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
      {error ? (
        <span className="font-mono" style={{ fontSize: 10, color: "var(--k-red)" }}>{error}</span>
      ) : null}
      <button
        onClick={run}
        disabled={pending}
        className="font-mono"
        style={{
          display: "flex",
          alignItems: "center",
          gap: 5,
          background: "transparent",
          color: "var(--k-blue)",
          border: "1px solid var(--k-line)",
          padding: "4px 9px",
          fontSize: 11,
          cursor: pending ? "default" : "pointer",
          opacity: pending ? 0.6 : 1,
        }}
      >
        {pending ? <Loader2 size={12} className="animate-spin" /> : <RefreshCw size={12} />}
        {pending ? "scanning" : "re-scan"}
      </button>
    </div>
  );
}

export function ClientSweepButton({ clientId }: { clientId: string }) {
  const { pending, error, run } = usePost("/api/clients/sweep", { clientId });
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
      {error ? (
        <span className="font-mono" style={{ fontSize: 10, color: "var(--k-red)" }}>{error}</span>
      ) : null}
      <button
        onClick={run}
        disabled={pending}
        className="flex items-center gap-1.5 px-3 py-1.5"
        style={{
          background: "var(--k-blue)",
          color: "var(--k-on-blue)",
          fontSize: 12,
          fontWeight: 500,
          opacity: pending ? 0.7 : 1,
          cursor: pending ? "default" : "pointer",
        }}
      >
        {pending ? <Loader2 size={13} className="animate-spin" /> : <ScanLine size={13} />}
        {pending ? "Sweeping" : "Run sweep"}
      </button>
    </div>
  );
}
