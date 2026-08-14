import { PublicVerifier } from "./client";

/*
 * PUBLIC no-account verifier (Phase 5, "verify, don't trust"). Outside the dashboard auth group and allowlisted
 * in auth.config, so a relying party (an underwriter or a third-party-risk team) with NO Korrith account can
 * verify a shared Trust Bundle, attestation, or proof on its own cryptographic merits. Pure crypto over pasted
 * content: no database read, no write, reveals only what was pasted. This surface asserts nothing; it lets the
 * proof speak for itself.
 */
export const dynamic = "force-dynamic";

export const metadata = { title: "Verify · Korrith", robots: { index: false } };

export default function VerifyPage() {
  return (
    <main style={{ minHeight: "100vh", background: "#070a0f", color: "#c9d3e0", padding: "40px 20px" }}>
      <div style={{ maxWidth: 820, margin: "0 auto", display: "flex", flexDirection: "column", gap: 18 }}>
        <header style={{ display: "flex", flexDirection: "column", gap: 6 }}>
          <div style={{ fontFamily: "monospace", fontSize: 12, color: "#5b6577", letterSpacing: 1 }}>KORRITH · TRUST CENTER</div>
          <h1 style={{ fontSize: 22, margin: 0, color: "#e6ecf3" }}>Verify a Korrith proof</h1>
          <p style={{ fontFamily: "monospace", fontSize: 12.5, color: "#9aa3b4", lineHeight: 1.7, margin: 0 }}>
            Paste a shared Trust Bundle (or a single attestation or proof). It is verified here on its own cryptography &mdash; the content hash is recomputed, the hash-chain link is checked, and the Ed25519 signature is verified against the embedded key. No Korrith account, no Korrith lookup. Pin the expected signing-key fingerprint to confirm it is genuinely Korrith&rsquo;s. The verdict comes from the proof, not from Korrith&rsquo;s word.
          </p>
        </header>
        <PublicVerifier />
        <footer style={{ fontFamily: "monospace", fontSize: 10.5, color: "#5b6577", lineHeight: 1.6, borderTop: "1px solid #1c2330", paddingTop: 12 }}>
          This is an independent verification of a shared assessment. What a relying party may rely upon is governed by the versioned reliance language carried inside the bundle. An attestation past its signed validity window reads expired; a tampered one reads invalid.
        </footer>
      </div>
    </main>
  );
}
