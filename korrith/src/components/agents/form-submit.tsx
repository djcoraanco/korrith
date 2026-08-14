"use client";

import * as React from "react";
import { useFormStatus } from "react-dom";

/*
 * Submit button that reflects the parent form's pending state. Lives inside a
 * server-rendered form so the toggle action shows progress without a full client
 * island. Every color resolves to a token.
 */
export function FormSubmit({
  children,
  pendingLabel,
  style,
  title,
}: {
  children: React.ReactNode;
  pendingLabel?: React.ReactNode;
  style?: React.CSSProperties;
  title?: string;
}) {
  const { pending } = useFormStatus();
  return (
    <button
      type="submit"
      disabled={pending}
      title={title}
      className="font-mono"
      style={{ cursor: pending ? "default" : "pointer", opacity: pending ? 0.6 : 1, ...style }}
    >
      {pending && pendingLabel != null ? pendingLabel : children}
    </button>
  );
}
