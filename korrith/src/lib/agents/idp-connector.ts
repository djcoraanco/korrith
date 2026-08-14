import type { IdpConnector, OAuthGrantMeta, OAuthPosture } from "@/lib/agents/identity-access";

/*
 * IdP connector (enablement, Part B): a first identity-provider connector behind the injectable IdpConnector
 * interface identity-access already consumes. ONE provider (Microsoft Entra / Azure AD); Google Workspace
 * and others are drop-in later (the interface is shaped for them, they are not built here). READ-ONLY: it
 * reads OAuth app grants and IdP token signals; it has NO write / consent / revoke path. Config-gated by
 * READ-ONLY IdP credentials (a read-only app registration). Default honest-unavailable / no-op when
 * unconfigured, exactly like the data feeds / CSPM / breach-intel: it returns null until wired, never a
 * fabricated empty grant set.
 *
 * PII-minimization: it feeds identity-depth the OAuth app-risk and IdP token signals as app name, scope
 * NAMES and grant date only - never user data. The high-risk scope set is the documented broad/admin Graph
 * scopes; a grant unused past the staleness window is stale.
 */

// Documented high-risk Microsoft Graph scopes (broad / admin / write-all): a grant carrying one of these is
// high-risk. Anchored on real Graph permission names, not a guess.
const HIGH_RISK_SCOPE = /(\.readwrite\.all|directory\.readwrite|mail\.(send|readwrite)|full_access|application\.readwrite|roleManagement|user\.readwrite\.all|files\.readwrite\.all|sites\.fullcontrol)/i;
const OAUTH_STALE_DAYS = 180;

export function isEntraConfigured(env: NodeJS.ProcessEnv = process.env): boolean {
  return Boolean(
    env.ENTRA_TENANT_ID && env.ENTRA_TENANT_ID.trim() &&
      env.ENTRA_CLIENT_ID && env.ENTRA_CLIENT_ID.trim() &&
      env.ENTRA_CLIENT_SECRET && env.ENTRA_CLIENT_SECRET.trim()
  );
}

// The raw OAuth grant rows a read-only IdP fetch returns (app name, scope names, grant date). The live fetch
// (Graph oauth2PermissionGrants + servicePrincipals, read-only) is wired at the deploy boundary; this is the
// pure mapper, exported so the risk classification is tested without a live IdP.
export type RawOAuthGrant = { appName: string; scopes: string[]; grantedAt: string | null; lastUsedAt?: string | null };

export function classifyOAuthGrant(g: RawOAuthGrant, now: Date = new Date()): OAuthGrantMeta {
  const scopes = (g.scopes ?? []).map((s) => String(s)).filter(Boolean).slice(0, 24);
  const highRiskScopes = scopes.filter((s) => HIGH_RISK_SCOPE.test(s));
  // Stale: granted (or last used) longer ago than the staleness window.
  const ref = g.lastUsedAt ?? g.grantedAt;
  const refMs = ref ? Date.parse(ref) : NaN;
  const stale = Number.isFinite(refMs) ? (now.getTime() - refMs) / 86_400_000 > OAUTH_STALE_DAYS : false;
  return {
    appName: String(g.appName ?? "unknown app").slice(0, 120),
    scopes,
    grantedAt: g.grantedAt ? String(g.grantedAt).slice(0, 10) : "unknown",
    highRiskScopes,
    stale,
  };
}

export type EntraConnectorDeps = {
  // Injectable read-only fetch of the tenant's OAuth grants. The default live adapter (Graph, read-only) is
  // wired at the deploy boundary; tests inject a stub. THROWS on an outage so the connector reads honest-
  // unavailable, never a fabricated empty grant set.
  fetchGrants?: () => Promise<RawOAuthGrant[]>;
  now?: Date;
};

// The Microsoft Entra IdP connector. configured is config-gated by READ-ONLY Entra credentials; the
// connector READS grants only (no write/consent/revoke). Returns null (honest-unavailable) when unconfigured
// or on an outage, an OAuthPosture when a real read-only fetch returns grants.
export function entraIdpConnector(deps: EntraConnectorDeps = {}): IdpConnector {
  return async (): Promise<OAuthPosture | null> => {
    if (!isEntraConfigured() && !deps.fetchGrants) return null; // honest-unavailable until wired
    const now = deps.now ?? new Date();
    const fetchGrants = deps.fetchGrants ?? liveEntraFetch;
    try {
      const raw = await fetchGrants();
      return { source: "microsoft-entra", grants: raw.map((g) => classifyOAuthGrant(g, now)) };
    } catch {
      return null; // outage: honest-unavailable, never a fabricated clean
    }
  };
}

// The default env-wired connector for identity-access. Honest-unavailable (null) until READ-ONLY Entra
// credentials are configured at the deploy boundary; the live Graph adapter is the deploy-time integration.
export function idpConnectorFromEnv(): IdpConnector {
  return entraIdpConnector();
}

// The live, READ-ONLY Graph fetch is wired at the deploy boundary (a read-only app registration calling
// oauth2PermissionGrants / servicePrincipals). It is not bundled offline; until it is wired the connector is
// honest-unavailable. This stub throws so a misconfigured-but-credentialed deploy reads honest-unavailable
// rather than a fabricated empty grant set.
async function liveEntraFetch(): Promise<RawOAuthGrant[]> {
  throw new Error("the read-only Microsoft Entra (Graph) adapter is not wired at this deploy boundary; bind the read-only app-registration fetch to enable the live OAuth read");
}
