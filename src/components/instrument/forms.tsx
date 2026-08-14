import * as React from "react";

/*
 * Tokenized form primitives for the instrument surfaces. Native elements so they
 * work inside server-action forms with no client JS. Every color is a token.
 */

export const fieldStyle: React.CSSProperties = {
  width: "100%",
  background: "var(--k-panel)",
  border: "1px solid var(--k-line)",
  color: "var(--k-text)",
  fontSize: 13,
  padding: "7px 9px",
  outline: "none",
};

export const labelStyle: React.CSSProperties = {
  display: "block",
  fontSize: 11,
  color: "var(--k-sub)",
  marginBottom: 4,
};

export function LabeledInput({
  label,
  name,
  type = "text",
  defaultValue,
  placeholder,
  required,
}: {
  label: string;
  name: string;
  type?: string;
  defaultValue?: string;
  placeholder?: string;
  required?: boolean;
}) {
  return (
    <label className="font-mono" style={{ display: "block" }}>
      <span style={labelStyle}>{label}</span>
      <input
        name={name}
        type={type}
        defaultValue={defaultValue}
        placeholder={placeholder}
        required={required}
        style={fieldStyle}
      />
    </label>
  );
}

export function LabeledTextarea({
  label,
  name,
  defaultValue,
}: {
  label: string;
  name: string;
  defaultValue?: string;
}) {
  return (
    <label className="font-mono" style={{ display: "block" }}>
      <span style={labelStyle}>{label}</span>
      <textarea name={name} defaultValue={defaultValue} rows={3} style={fieldStyle} />
    </label>
  );
}

export function LabeledSelect({
  label,
  name,
  options,
  defaultValue,
}: {
  label: string;
  name: string;
  options: { value: string; label: string }[];
  defaultValue?: string;
}) {
  return (
    <label className="font-mono" style={{ display: "block" }}>
      <span style={labelStyle}>{label}</span>
      <select name={name} defaultValue={defaultValue} style={fieldStyle}>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}

export function FormButton({
  children,
  variant = "primary",
}: {
  children: React.ReactNode;
  variant?: "primary" | "ghost" | "danger";
}) {
  const styles: Record<string, React.CSSProperties> = {
    primary: { background: "var(--k-blue)", color: "var(--k-on-blue)", border: "1px solid var(--k-blue)" },
    ghost: { background: "transparent", color: "var(--k-sub)", border: "1px solid var(--k-line)" },
    danger: { background: "transparent", color: "var(--k-red)", border: "1px solid var(--k-line)" },
  };
  return (
    <button
      type="submit"
      className="font-mono"
      style={{ ...styles[variant], fontSize: 12, fontWeight: 500, padding: "7px 12px", cursor: "pointer" }}
    >
      {children}
    </button>
  );
}

export function statusTone(status: string): string {
  if (status === "active" || status === "live") return "var(--k-green)";
  if (status === "archived" || status === "offline") return "var(--k-faint)";
  return "var(--k-amber)";
}
