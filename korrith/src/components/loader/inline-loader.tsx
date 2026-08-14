"use client";

import * as React from "react";

/*
 * Inline branded loader: the same cyan Argus scan arc the full-page loader uses,
 * at a small size, for in-flight buttons and rows. Not a new spinner, the brand's
 * own loading mark. Reduced-motion stops the animation.
 */
export function InlineLoader({ size = 14 }: { size?: number }) {
  return (
    <span aria-hidden="true" style={{ display: "inline-flex", width: size, height: size, flex: "none" }}>
      <style>{`
        @keyframes kl-inline-spin { to { transform: rotate(360deg) } }
        .kl-inline { animation: kl-inline-spin 1.3s linear infinite; transform-origin: 50% 50% }
        @media (prefers-reduced-motion: reduce){ .kl-inline { animation: none } }
      `}</style>
      <svg className="kl-inline" width={size} height={size} viewBox="0 0 84 84">
        <circle cx="42" cy="42" r="36" fill="none" stroke="var(--k-line)" strokeWidth="7" opacity="0.5" />
        <path d="M42 6 A36 36 0 0 1 78 42" fill="none" stroke="var(--k-cyan)" strokeWidth="7" strokeLinecap="round" />
      </svg>
    </span>
  );
}
