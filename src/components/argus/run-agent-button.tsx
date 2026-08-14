"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { Loader2, Play } from "lucide-react";

// Triggers an agent run for the current org through the authenticated API route,
// then refreshes. The agent logic runs server side. Instrument styled.
export function RunAgentButton({ agent, label }: { agent: string; label: string }) {
  const router = useRouter();
  const [pending, setPending] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  async function run() {
    setPending(true);
    setError(null);
    try {
      const res = await fetch("/api/agents/run", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ agent }),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.error || "Agent run failed");
      }
      router.refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Agent run failed");
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="flex items-center gap-2">
      {error ? (
        <span className="font-mono" style={{ fontSize: 10, color: "var(--k-red)" }}>
          {error}
        </span>
      ) : null}
      <button
        onClick={run}
        disabled={pending}
        className="flex items-center gap-1.5 px-3 py-1.5"
        style={{
          border: "1px solid var(--k-line)",
          background: "var(--k-panel)",
          color: "var(--k-sub)",
          fontSize: 12,
          opacity: pending ? 0.7 : 1,
        }}
      >
        {pending ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
        {label}
      </button>
    </div>
  );
}
