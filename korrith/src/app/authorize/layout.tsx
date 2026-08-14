/*
 * The public client-signing chrome: deliberately minimal and operator-free. It carries no
 * dashboard navigation, no session, and no client-account surface. A client only ever reaches
 * their own authorization here, via their secure signing link.
 */
export const metadata = {
  title: "Authorize Korrith",
  description: "Review and e-sign the read-only Korrith agent authorization for your organization.",
};

export default function AuthorizeLayout({ children }: { children: React.ReactNode }) {
  return (
    <div style={{ minHeight: "100vh", background: "var(--k-app-bg)", color: "var(--k-text)", display: "flex", justifyContent: "center", padding: "32px 16px" }}>
      <div style={{ width: "100%", maxWidth: 680 }}>{children}</div>
    </div>
  );
}
