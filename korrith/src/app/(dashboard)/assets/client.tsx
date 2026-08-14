"use client";

import * as React from "react";
import { useActionState } from "react";
import { Loader2, Plus, Gem, CircleCheck, TriangleAlert, Share2 } from "lucide-react";

import { LabeledInput, LabeledSelect, fieldStyle, labelStyle } from "@/components/instrument/forms";
import { registerAssetAction, markAssetAction, declareRelationshipAction, type RegisterState, type MarkState, type DeclareState } from "@/app/(dashboard)/assets/actions";
import { ASSET_TYPES } from "@/app/(dashboard)/assets/asset-types";

const btnStyle: React.CSSProperties = { display: "inline-flex", alignItems: "center", gap: 6, background: "var(--k-ink)", border: "1px solid var(--k-line)", color: "var(--k-text)", fontSize: 12, padding: "6px 11px", cursor: "pointer", borderRadius: 4 };

/*
 * Register an asset of ANY type. The identifier is honest: its help text says where a network identifier
 * belongs and that an asset with none is left blank (honest-null), never fabricated. Ownership is
 * candidate-until-verified: a website/domain-bearing asset auto-verifies only from a scannable domain, and
 * everything else is operator-asserted, shown as asserted (the server returns which on success).
 */
export function RegisterAssetForm({ clients, lockClientId }: { clients: { id: string; name: string }[]; lockClientId?: string }) {
  const [state, action, pending] = useActionState<RegisterState, FormData>(registerAssetAction, null);
  const [formKey, setFormKey] = React.useState(0);
  const lastOk = React.useRef<string | null>(null);
  React.useEffect(() => {
    if (state?.ok && state.asset && lastOk.current !== state.asset.id) {
      lastOk.current = state.asset.id;
      setFormKey((k) => k + 1);
    }
  }, [state]);

  return (
    <form key={formKey} action={action} className="grid gap-3 p-4" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))" }}>
      {lockClientId ? (
        <input type="hidden" name="clientId" value={lockClientId} />
      ) : (
        <LabeledSelect label="Client" name="clientId" options={clients.map((c) => ({ value: c.id, label: c.name }))} />
      )}
      <LabeledSelect label="Type" name="type" defaultValue="other" options={ASSET_TYPES.map((t) => ({ value: t.value, label: t.label }))} />
      <LabeledInput label="Name" name="name" required placeholder="Customer database" />
      <div>
        <LabeledInput label="Identifier" name="identifier" placeholder="db.internal.example or 10.0.3.4" />
        <span className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", display: "block", marginTop: 4 }}>
          The asset&apos;s network identifier (a domain, hostname, or address) where it has one. Leave it blank for
          an asset with no network identifier: it stays honest-null, never invented.
        </span>
      </div>

      <div style={{ gridColumn: "1 / -1" }}>
        <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginBottom: 8 }}>
          A website or domain-bearing asset auto-verifies ownership only from a verified, scannable domain. Any
          other asset is registered with operator-asserted ownership, shown honestly as asserted, never
          auto-verified.
        </div>
        <button type="submit" disabled={pending} style={btnStyle} className="font-mono">
          {pending ? <Loader2 size={13} className="animate-spin" /> : <Plus size={13} />} Register asset
        </button>
        {state && !pending ? (
          state.ok ? (
            <div className="font-mono" style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 10, fontSize: 11.5, color: "var(--k-green)" }}>
              <CircleCheck size={13} /> <span style={{ color: "var(--k-sub)" }}>{state.message}</span>
            </div>
          ) : (
            <div className="font-mono" style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 10, fontSize: 11.5, color: "var(--k-red)" }}>
              <TriangleAlert size={13} /> {state.message}
            </div>
          )
        ) : null}
      </div>
    </form>
  );
}

/*
 * Asset-neutral crown-jewel + data-sensitivity controls (the AssetRecord's first UI home). Works on any
 * AssetRecord. Marking a website asset crown-jewel syncs its linked site so the exposure timelines see it
 * at once; a non-website asset is recorded honestly on the asset. The lifetime feeds harvest-now /
 * decrypt-later forward dating; left blank it stays honest-null.
 */
export function MarkAssetControl({ assetId, type, crownJewel, dataSensitivityYears }: { assetId: string; type: string; crownJewel: boolean; dataSensitivityYears: number | null }) {
  const [state, action, pending] = useActionState<MarkState, FormData>(markAssetAction, null);
  const [crown, setCrown] = React.useState(crownJewel);

  return (
    <form action={action} className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10, padding: "10px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
      <input type="hidden" name="assetId" value={assetId} />
      <input type="hidden" name="crownJewel" value={crown ? "true" : "false"} />
      <label style={{ display: "inline-flex", alignItems: "center", gap: 6, cursor: "pointer", color: crown ? "var(--k-amber)" : "var(--k-sub)" }}>
        <input type="checkbox" checked={crown} onChange={(e) => setCrown(e.target.checked)} />
        <Gem size={12} /> crown jewel
      </label>
      <label style={{ display: "inline-flex", alignItems: "center", gap: 6, color: "var(--k-sub)" }}>
        data-sensitivity years
        <input
          name="dataSensitivityYears"
          type="number"
          min={1}
          max={200}
          defaultValue={dataSensitivityYears ?? ""}
          placeholder="none"
          style={{ ...fieldStyle, width: 90, fontSize: 12, padding: "5px 7px" }}
        />
      </label>
      <button type="submit" disabled={pending} style={btnStyle}>
        {pending ? <Loader2 size={12} className="animate-spin" /> : <CircleCheck size={12} />} save
      </button>
      <span style={{ color: "var(--k-faint)", fontSize: 10, flexBasis: "100%" }}>
        Mark the site, system, app, or data store that holds your most sensitive data. The years it stays
        sensitive feed the harvest-now / decrypt-later timeline; leave it blank when the lifetime is unknown
        (honest-null, never assumed).
        {type !== "website" ? " A non-website asset is recorded here and composes into the exposure graph in a later step." : ""}
      </span>
      {state && !pending ? (
        <span style={{ color: state.ok ? "var(--k-green)" : "var(--k-red)", fontSize: 10.5, flexBasis: "100%" }}>{state.message}</span>
      ) : null}
    </form>
  );
}

// Honest label and tone for the ownership state: auto-verified vs operator-asserted (candidate).
export function OwnershipChip({ verified }: { verified: boolean }) {
  return (
    <span className="font-mono" style={{ fontSize: 10, color: verified ? "var(--k-green)" : "var(--k-amber)" }}>
      {verified ? "ownership verified" : "ownership asserted"}
    </span>
  );
}

/*
 * Declare a grounded relationship in the exposure graph (additive structure). The source is a non-website
 * asset; the target is another non-website asset or a website (its site). The edge is operator-declared, so
 * it is shown honestly as a candidate-until-verified link. Existing graph reasoning does not read it yet;
 * it composes into the exposure graph in a later step. No node-level reachability is fabricated.
 */
export function DeclareRelationshipForm({
  assets,
  sites,
}: {
  assets: { id: string; name: string }[]; // non-website assets only (the graph nodes)
  sites: { id: string; name: string }[]; // the client's websites (a valid target via their site)
}) {
  const [state, action, pending] = useActionState<DeclareState, FormData>(declareRelationshipAction, null);
  const [targetKind, setTargetKind] = React.useState<"asset" | "site">("asset");
  const [formKey, setFormKey] = React.useState(0);
  const lastOk = React.useRef(0);
  React.useEffect(() => {
    if (state?.ok) {
      lastOk.current += 1;
      setFormKey((k) => k + 1);
    }
  }, [state]);

  if (assets.length === 0) {
    return (
      <div className="px-5 py-6 font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
        Register a non-website asset first, then declare how it connects to another asset or a website.
      </div>
    );
  }

  const targetOptions = targetKind === "asset" ? assets : sites;

  return (
    <form key={formKey} action={action} className="grid gap-3 p-4" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))" }}>
      <LabeledSelect label="From asset" name="fromAssetId" options={assets.map((a) => ({ value: a.id, label: a.name }))} />
      <label className="font-mono" style={{ display: "block" }}>
        <span style={labelStyle}>Target type</span>
        <select name="targetKind" value={targetKind} onChange={(e) => setTargetKind(e.target.value as "asset" | "site")} style={fieldStyle}>
          <option value="asset">another asset</option>
          <option value="site">a website</option>
        </select>
      </label>
      {targetOptions.length === 0 ? (
        <div className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", alignSelf: "center" }}>
          {targetKind === "asset" ? "No other asset to link to yet." : "No website to link to yet."}
        </div>
      ) : (
        <LabeledSelect label="Target" name="targetId" options={targetOptions.map((o) => ({ value: o.id, label: o.name }))} />
      )}
      <LabeledInput label="Relationship" name="relation" required placeholder="reads from / hosted on" />

      <div style={{ gridColumn: "1 / -1" }}>
        <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginBottom: 8 }}>
          The link is operator-declared, so it is a candidate until verified. It is recorded as graph
          structure; a later step composes declared relationships into the exposure graph. No reachability is
          assumed in the meantime.
        </div>
        <button type="submit" disabled={pending || targetOptions.length === 0} style={btnStyle} className="font-mono">
          {pending ? <Loader2 size={13} className="animate-spin" /> : <Share2 size={13} />} Declare relationship
        </button>
        {state && !pending ? (
          <div className="font-mono" style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 10, fontSize: 11.5, color: state.ok ? "var(--k-green)" : "var(--k-red)" }}>
            {state.ok ? <CircleCheck size={13} /> : <TriangleAlert size={13} />}
            <span style={{ color: state.ok ? "var(--k-sub)" : "var(--k-red)" }}>{state.message}</span>
          </div>
        ) : null}
      </div>
    </form>
  );
}

// A single declared relationship row: the relation, its target, and an honest candidate / observed badge.
export function RelationshipChip({ relation, toLabel, toKind, candidate }: { relation: string; toLabel: string; toKind: "asset" | "site"; candidate: boolean }) {
  return (
    <span className="font-mono" style={{ fontSize: 10.5, color: "var(--k-sub)", display: "inline-flex", alignItems: "center", gap: 5 }}>
      <Share2 size={11} color="var(--k-faint)" />
      {relation} {"->"} {toLabel} <span style={{ color: "var(--k-faint)" }}>({toKind})</span>
      <span style={{ color: candidate ? "var(--k-amber)" : "var(--k-green)" }}>{candidate ? "operator-declared, candidate" : "evidence-observed"}</span>
    </span>
  );
}
