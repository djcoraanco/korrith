import * as React from "react";

/*
 * Full-page branded loading screen. A fixed takeover on the app background that
 * centers the active profile's mark (a client logo or the Korrith icon), a slow
 * cyan Argus scan arc, a soft pulse ring, a "loading {name}" label in JetBrains
 * Mono, and a thin indeterminate progress bar. The estate profile shows the
 * "argus listening" line; a client profile hides it to keep the moment white
 * labeled. Pure presentation: CSS animations only, every color a token, and a
 * reduced-motion path with a static mark and a steady bar.
 */
export function FullPageLoader({
  name,
  markKind,
  logo,
  showListening,
}: {
  name: string;
  markKind: "korrith" | "client";
  logo: string | null;
  showListening: boolean;
}) {
  return (
    <div
      role="status"
      aria-live="polite"
      aria-label={`loading ${name}`}
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 9999,
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        background: "var(--k-app-bg)",
        color: "var(--k-text)",
      }}
    >
      <style>{`
        @keyframes kl-spin { to { transform: rotate(360deg) } }
        @keyframes kl-pulse { 0%{transform:scale(.85);opacity:.55} 70%{transform:scale(1.3);opacity:0} 100%{opacity:0} }
        @keyframes kl-bar { 0%{left:-42%} 100%{left:100%} }
        .kl-spin{animation:kl-spin 2.4s linear infinite}
        .kl-pulse{animation:kl-pulse 2.2s ease-out infinite}
        .kl-bar{animation:kl-bar 1.1s ease-in-out infinite}
        @media (prefers-reduced-motion: reduce){
          .kl-spin,.kl-pulse{animation:none}
          .kl-bar{animation:none;left:0;right:0;width:auto;opacity:.5}
        }
      `}</style>

      <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 18 }}>
        <div style={{ position: "relative", width: 96, height: 96, display: "flex", alignItems: "center", justifyContent: "center" }}>
          {/* Soft pulse ring */}
          <span
            className="kl-pulse"
            aria-hidden="true"
            style={{ position: "absolute", width: 64, height: 64, borderRadius: "50%", border: "1px solid var(--k-cyan)" }}
          />
          {/* Slow cyan Argus scan arc */}
          <svg className="kl-spin" width="84" height="84" viewBox="0 0 84 84" aria-hidden="true" style={{ position: "absolute" }}>
            <circle cx="42" cy="42" r="38" fill="none" stroke="var(--k-line)" strokeWidth="1" opacity="0.5" />
            <path d="M42 4 A38 38 0 0 1 80 42" fill="none" stroke="var(--k-cyan)" strokeWidth="2" strokeLinecap="round" />
          </svg>
          {/* Active profile mark: a client logo in both themes, otherwise the
              Korrith icon, colored on light and white on dark. */}
          {markKind === "client" && logo ? (
            // eslint-disable-next-line @next/next/no-img-element
            <img src={logo} alt={name} width={40} height={40} style={{ objectFit: "contain", maxWidth: 40, maxHeight: 40 }} />
          ) : (
            <>
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img src="/brand/icon-color.png" alt="Korrith" width={40} height={40} className="block dark:hidden" style={{ objectFit: "contain" }} />
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img src="/brand/icon-white.png" alt="" aria-hidden="true" width={40} height={40} className="hidden dark:block" style={{ objectFit: "contain" }} />
            </>
          )}
        </div>

        <div className="font-mono" style={{ fontSize: 12, color: "var(--k-text)", letterSpacing: "0.04em" }}>
          loading{name ? ` ${name}` : ""}
        </div>
        {showListening ? (
          <div className="font-mono" style={{ fontSize: 10, color: "var(--k-cyan)", letterSpacing: "0.12em", marginTop: -10 }}>
            argus · listening
          </div>
        ) : null}

        {/* Thin indeterminate progress bar */}
        <div style={{ position: "relative", width: 168, height: 2, background: "var(--k-line)", overflow: "hidden" }}>
          <span className="kl-bar" style={{ position: "absolute", top: 0, bottom: 0, width: "42%", background: "var(--k-cyan)" }} />
        </div>
      </div>
    </div>
  );
}
