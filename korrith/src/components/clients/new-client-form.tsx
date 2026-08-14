"use client";

import * as React from "react";
import { useActionState } from "react";
import { CircleCheck, TriangleAlert, Plus } from "lucide-react";

import { LabeledInput, LabeledSelect, fieldStyle, labelStyle } from "@/components/instrument/forms";
import { InlineLoader } from "@/components/loader/inline-loader";
import { NavLink } from "@/components/loader/nav-link";
import { createClientAction, type CreateClientState } from "@/app/(dashboard)/clients/actions";

/*
 * New client form, brought to parity with the new-site form (925a6c8b): a submit
 * loader, an honest success or error confirmation, and a guard against a double
 * submit (the disabled button plus an in-flight ref). The server action is the
 * source of truth for the result shown below.
 */
export function NewClientForm() {
  const [state, formAction, isPending] = useActionState<CreateClientState, FormData>(createClientAction, null);
  const [name, setName] = React.useState("");
  // Remount key clears the uncontrolled fields after a successful create.
  const [formKey, setFormKey] = React.useState(0);
  // In-flight ref: belt and suspenders with the disabled button so a fast double
  // click cannot dispatch two create requests.
  const inflight = React.useRef(false);

  const valid = name.trim() !== "";

  const lastOk = React.useRef<string | null>(null);
  React.useEffect(() => {
    if (state?.ok && state.client && lastOk.current !== state.client.id) {
      lastOk.current = state.client.id;
      setName("");
      setFormKey((k) => k + 1);
    }
  }, [state]);

  React.useEffect(() => {
    if (!isPending) inflight.current = false;
  }, [isPending]);

  const onAction = (formData: FormData) => {
    if (inflight.current) return; // drop a second submit already in flight
    inflight.current = true;
    formAction(formData);
  };

  return (
    <form key={formKey} action={onAction} className="grid gap-3 p-4" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))" }}>
      <label className="font-mono" style={{ display: "block" }}>
        <span style={labelStyle}>Name</span>
        <input
          name="name"
          value={name}
          onChange={(e) => setName(e.target.value)}
          required
          placeholder="Acme Industries"
          style={fieldStyle}
        />
      </label>
      <LabeledSelect
        label="Status"
        name="status"
        defaultValue="active"
        options={[
          { value: "active", label: "active" },
          { value: "prospect", label: "prospect" },
          { value: "paused", label: "paused" },
          { value: "archived", label: "archived" },
        ]}
      />
      <LabeledInput label="Primary contact (optional)" name="contactName" placeholder="Jane Doe" />
      <LabeledInput label="Contact email (optional)" name="contactEmail" type="email" placeholder="jane@acme.com" />
      <div style={{ gridColumn: "1 / -1" }}>
        <label className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", display: "block", marginBottom: 4 }} htmlFor="new-client-logo">
          Brand logo (optional)
        </label>
        <input
          id="new-client-logo"
          type="file"
          name="logo"
          accept="image/png,image/jpeg,image/webp,image/svg+xml"
          className="font-mono"
          style={{ fontSize: 12, color: "var(--k-sub)" }}
        />
        <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 4 }}>
          png, jpeg, webp or svg, up to 256 kb. Used as the white-label mark on this client&apos;s profile.
        </div>
      </div>
      <div style={{ gridColumn: "1 / -1" }}>
        <button
          type="submit"
          disabled={!valid || isPending}
          data-client-create
          className="font-mono"
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: 6,
            background: "var(--k-blue)",
            color: "var(--k-on-blue)",
            border: "none",
            padding: "7px 14px",
            fontSize: 12,
            fontWeight: 500,
            cursor: valid && !isPending ? "pointer" : "not-allowed",
            opacity: valid && !isPending ? 1 : 0.5,
          }}
        >
          {isPending ? <InlineLoader size={13} /> : <Plus size={13} />}
          {isPending ? "creating client" : "Create client"}
        </button>

        {state && !isPending ? (
          state.ok && state.client ? (
            <div data-client-create-success className="font-mono" style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 10, fontSize: 11.5, color: "var(--k-green)" }}>
              <CircleCheck size={13} />
              <span style={{ color: "var(--k-sub)" }}>{state.message}</span>
              <NavLink href={`/clients/${state.client.id}`} style={{ color: "var(--k-blue)" }}>
                open {state.client.name}
              </NavLink>
            </div>
          ) : (
            <div data-client-create-error className="font-mono" style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 10, fontSize: 11.5, color: "var(--k-red)" }}>
              <TriangleAlert size={13} /> {state.message}
            </div>
          )
        ) : null}
      </div>
    </form>
  );
}
