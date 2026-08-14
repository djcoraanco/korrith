"use client";

import * as React from "react";
import { useActionState } from "react";
import { CircleCheck, TriangleAlert, Plus } from "lucide-react";

import {
  LabeledInput,
  LabeledSelect,
  fieldStyle,
  labelStyle,
} from "@/components/instrument/forms";
import { InlineLoader } from "@/components/loader/inline-loader";
import { NavLink } from "@/components/loader/nav-link";
import { createSiteAction, type CreateSiteState } from "@/app/(dashboard)/websites/actions";

/*
 * New site form, shared by the estate /websites surface and a client profile
 * (where lockClientId fixes the site to that client). The domain or URL is
 * validated in JS, not with an HTML pattern attribute: browsers compile the
 * pattern attribute as a unicodeSets (v flag) regex, under which an unescaped
 * hyphen in a character class is a syntax error that crashes the page. This regex
 * is a plain JS literal with the hyphen escaped, used only to enable or block the
 * submit and show an honest inline error. The server still normalizes the input
 * to a real host and is the source of truth for the success, error and duplicate
 * states shown below.
 */
const TARGET_RE = /^(https?:\/\/)?([a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}(\/.*)?$/;

export function NewSiteForm({
  clients,
  assets,
  lockClientId,
}: {
  clients: { id: string; name: string }[];
  assets: { id: string; name: string }[];
  lockClientId?: string;
}) {
  const [state, formAction, isPending] = useActionState<CreateSiteState, FormData>(createSiteAction, null);
  const [target, setTarget] = React.useState("");
  const [touched, setTouched] = React.useState(false);
  // Remount key clears the uncontrolled fields after a successful create.
  const [formKey, setFormKey] = React.useState(0);
  // In-flight ref: belt and suspenders with the disabled button, so a fast double
  // click cannot dispatch two create requests.
  const inflight = React.useRef(false);

  const trimmed = target.trim();
  const valid = trimmed !== "" && TARGET_RE.test(trimmed);
  const showError = touched && trimmed !== "" && !valid;

  // On a successful create, clear the form (controlled domain and the uncontrolled
  // fields via the remount key). Keyed on the returned site id so it runs once.
  const lastOk = React.useRef<string | null>(null);
  React.useEffect(() => {
    if (state?.ok && state.site && lastOk.current !== state.site.id) {
      lastOk.current = state.site.id;
      setTarget("");
      setTouched(false);
      setFormKey((k) => k + 1);
    }
  }, [state]);

  // Release the in-flight guard once the request settles.
  React.useEffect(() => {
    if (!isPending) inflight.current = false;
  }, [isPending]);

  const onAction = (formData: FormData) => {
    if (inflight.current) return; // drop a second submit already in flight
    inflight.current = true;
    formAction(formData);
  };

  return (
    <form key={formKey} action={onAction} className="grid gap-3 p-4" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))" }}>
      <LabeledInput label="Name" name="name" required placeholder="Marketing site" />
      {lockClientId ? (
        <input type="hidden" name="clientId" value={lockClientId} />
      ) : (
        <LabeledSelect label="Client" name="clientId" options={clients.map((c) => ({ value: c.id, label: c.name }))} />
      )}

      <label className="font-mono" style={{ display: "block" }}>
        <span style={labelStyle}>Domain or URL</span>
        <input
          name="target"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          onBlur={() => setTouched(true)}
          required
          placeholder="example.com or https://example.com"
          aria-invalid={showError || undefined}
          style={{ ...fieldStyle, borderColor: showError ? "var(--k-red)" : "var(--k-line)" }}
        />
        {showError ? (
          <span className="font-mono" style={{ fontSize: 10, color: "var(--k-red)", display: "block", marginTop: 4 }}>
            Enter a valid domain or URL, for example example.com or https://example.com.
          </span>
        ) : null}
      </label>

      <LabeledInput label="Label" name="label" placeholder="marketing" />
      <LabeledSelect
        label="Status"
        name="status"
        defaultValue="active"
        options={[
          { value: "active", label: "active" },
          { value: "staging", label: "staging" },
          { value: "offline", label: "offline" },
          { value: "archived", label: "archived" },
        ]}
      />
      <div>
        <LabeledSelect
          label="Asset"
          name="assetId"
          defaultValue=""
          options={[{ value: "", label: "none" }, ...assets.map((a) => ({ value: a.id, label: a.name }))]}
        />
        <span className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", display: "block", marginTop: 4 }}>
          Optional link to a known estate host for Layer 2 host posture. Leave it as none for an external-only
          assessment: the domain is the scan target.
        </span>
      </div>

      <div style={{ gridColumn: "1 / -1" }}>
        <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginBottom: 8 }}>
          A domain or URL is required so the site has a real scan target. It becomes scannable as soon
          as it is added.
        </div>
        <button
          type="submit"
          disabled={!valid || isPending}
          data-site-create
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
          {isPending ? "creating site" : "Create site"}
        </button>

        {state && !isPending ? (
          state.ok && state.site ? (
            <div data-site-create-success className="font-mono" style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 10, fontSize: 11.5, color: "var(--k-green)" }}>
              <CircleCheck size={13} />
              <span style={{ color: "var(--k-sub)" }}>{state.message}</span>
              <NavLink href={`/websites/${state.site.id}`} style={{ color: "var(--k-blue)" }}>
                open {state.site.name}
              </NavLink>
            </div>
          ) : (
            <div data-site-create-error className="font-mono" style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 10, fontSize: 11.5, color: "var(--k-red)" }}>
              <TriangleAlert size={13} /> {state.message}
            </div>
          )
        ) : null}
      </div>
    </form>
  );
}
