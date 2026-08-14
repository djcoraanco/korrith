"use client";

import * as React from "react";
import { useActionState } from "react";
import { useRouter } from "next/navigation";
import { Plus, X, Loader2 } from "lucide-react";

import { buildAgentAction, type BuildAgentState } from "@/app/(dashboard)/agents/actions";

/*
 * Build an agent. Defines a new internal agent and persists it as a real
 * AgentDefinition on the spine. Its executor is a harmless heartbeat, so the
 * register, schedule and run loop is real while the agent does no harm until its
 * logic exists. Every color resolves to a token; the copy is sentence case.
 */

const initialState: BuildAgentState = { ok: false };

const labelStyle: React.CSSProperties = {
  fontSize: 11,
  color: "var(--k-sub)",
  marginBottom: 4,
  display: "block",
};

const inputStyle: React.CSSProperties = {
  width: "100%",
  background: "var(--k-ink)",
  border: "1px solid var(--k-line)",
  color: "var(--k-text)",
  fontSize: 13,
  padding: "7px 9px",
  outline: "none",
};

export function BuildAgent() {
  const [open, setOpen] = React.useState(false);
  const router = useRouter();
  const [state, action, pending] = useActionState(buildAgentAction, initialState);
  const formRef = React.useRef<HTMLFormElement>(null);

  React.useEffect(() => {
    if (state.ok) {
      formRef.current?.reset();
      setOpen(false);
      router.refresh();
    }
  }, [state, router]);

  if (!open) {
    return (
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="font-mono"
        style={{
          display: "flex",
          alignItems: "center",
          gap: 6,
          background: "var(--k-blue)",
          color: "var(--k-on-blue)",
          border: "none",
          padding: "6px 11px",
          fontSize: 12,
          fontWeight: 500,
          cursor: "pointer",
        }}
      >
        <Plus size={14} /> Build an agent
      </button>
    );
  }

  return (
    <form
      ref={formRef}
      action={action}
      style={{
        borderTop: "1px solid var(--k-line)",
        background: "var(--k-panel-hi)",
        padding: 16,
        display: "flex",
        flexDirection: "column",
        gap: 12,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
        <span style={{ fontSize: 13, color: "var(--k-text)", flex: 1 }}>Define a new internal agent</span>
        <button
          type="button"
          onClick={() => setOpen(false)}
          aria-label="Cancel"
          style={{ background: "transparent", border: "none", color: "var(--k-faint)", cursor: "pointer", display: "flex" }}
        >
          <X size={15} />
        </button>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: 12 }}>
        <div>
          <label style={labelStyle} htmlFor="agent-name">
            Name
          </label>
          <input id="agent-name" name="name" required maxLength={80} placeholder="e.g. dns-watch" style={inputStyle} />
        </div>
        <div>
          <label style={labelStyle} htmlFor="agent-cadence">
            Cadence in minutes
          </label>
          <input
            id="agent-cadence"
            name="cadenceMinutes"
            type="number"
            min={5}
            defaultValue={1440}
            required
            style={inputStyle}
          />
        </div>
      </div>

      <div>
        <label style={labelStyle} htmlFor="agent-target">
          What it targets
        </label>
        <input id="agent-target" name="target" maxLength={200} placeholder="e.g. DNS records on every site domain" style={inputStyle} />
      </div>

      <div>
        <label style={labelStyle} htmlFor="agent-description">
          Description
        </label>
        <textarea
          id="agent-description"
          name="description"
          maxLength={400}
          rows={2}
          placeholder="What this agent will do once its logic is implemented."
          style={{ ...inputStyle, resize: "vertical" }}
        />
      </div>

      <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", lineHeight: 1.5 }}>
        On save it registers on the spine and emits only a heartbeat on its schedule. It does nothing
        destructive until its logic is implemented.
      </div>

      {state.error ? (
        <span className="font-mono" style={{ fontSize: 11, color: "var(--k-red)" }}>
          {state.error}
        </span>
      ) : null}

      <div style={{ display: "flex", gap: 8 }}>
        <button
          type="submit"
          disabled={pending}
          className="font-mono"
          style={{
            display: "flex",
            alignItems: "center",
            gap: 6,
            background: "var(--k-blue)",
            color: "var(--k-on-blue)",
            border: "none",
            padding: "6px 12px",
            fontSize: 12,
            fontWeight: 500,
            cursor: pending ? "default" : "pointer",
            opacity: pending ? 0.6 : 1,
          }}
        >
          {pending ? <Loader2 size={13} className="animate-spin" /> : null}
          {pending ? "Creating" : "Create agent"}
        </button>
        <button
          type="button"
          onClick={() => setOpen(false)}
          className="font-mono"
          style={{
            background: "transparent",
            color: "var(--k-sub)",
            border: "1px solid var(--k-line)",
            padding: "6px 12px",
            fontSize: 12,
            cursor: "pointer",
          }}
        >
          Cancel
        </button>
      </div>
    </form>
  );
}
