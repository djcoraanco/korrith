import { Rocket, CheckCircle2, Circle } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import { alertDeliveryConfigured } from "@/lib/alerts";
import { isEpssConfigured } from "@/lib/agents/exploited-now";
import { isRdapConfigured } from "@/lib/agents/rdap";
import { isVulnCheckConfigured } from "@/lib/agents/vulncheck";
import { Panel } from "@/components/instrument/instrument";
import { NavLink } from "@/components/loader/nav-link";

/*
 * Startup Guide: an ordered, step-by-step getting-started guide that reflects the REAL platform flow and
 * the honest-states ethos. Each step states what to do, why it matters, and links to the page where it
 * happens. Nothing is invented: every step maps to a capability that actually exists.
 *
 * State-aware where it is cheap and honest: a few steps carry a "done" / "to do" chip computed from
 * GENUINE state (scope added, a sweep has run, alert delivery configured, a free feed wired). A step with
 * no reliable, cheap signal carries no chip rather than a fabricated "done". The chip is read scope-bound,
 * so a client profile reflects only its own scope, never another's (client-boundary).
 */
export const dynamic = "force-dynamic";

type StepStatus = "done" | "todo" | null;

type Step = {
  n: number;
  title: string;
  doIt: string;
  why: string;
  href: string;
  hrefLabel: string;
  status: StepStatus;
  note?: string;
};

function StatusChip({ status }: { status: StepStatus }) {
  if (status === null) return null;
  const done = status === "done";
  const Icon = done ? CheckCircle2 : Circle;
  return (
    <span
      className="font-mono"
      data-step-status={status}
      style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 10, color: done ? "var(--k-green)" : "var(--k-faint)", textTransform: "uppercase", letterSpacing: ".06em" }}
    >
      <Icon size={12} color={done ? "var(--k-green)" : "var(--k-faint)"} />
      {done ? "done" : "to do"}
    </span>
  );
}

export default async function StartupGuidePage() {
  const t = await requireOperator();
  const scope = await getActiveScope(t);

  // Scope-bound, cheap state for the honest "done" chips. A client profile reads only its own scope.
  const clientWhere = scope.kind === "client" ? { orgId: t.orgId, clientId: scope.clientId } : { orgId: t.orgId };
  const [siteCount, clientCount, sweepCount] = await Promise.all([
    prisma.site.count({ where: clientWhere }),
    scope.kind === "client" ? Promise.resolve(1) : prisma.client.count({ where: { orgId: t.orgId } }),
    prisma.sweepRun.count({ where: scope.kind === "client" ? { orgId: t.orgId, clientId: scope.clientId } : { orgId: t.orgId } }),
  ]);
  const scopeReady = siteCount > 0 && clientCount > 0;
  const sweepRan = sweepCount > 0;
  const alertReady = alertDeliveryConfigured();
  const feeds = { epss: isEpssConfigured(), rdap: isRdapConfigured(), vulncheck: isVulnCheckConfigured() };
  const anyFeed = feeds.epss || feeds.rdap || feeds.vulncheck;

  const steps: Step[] = [
    {
      n: 1,
      title: "Add your scope",
      doIt: "Add the clients and the websites or assets you want under watch. A website is scanned only after it proves domain ownership, and any asset discovered outside-in stays a candidate, never scanned or scored, until you verify ownership for it.",
      why: "Scope is the foundation: Korrith assesses only the domains you have added and verified, so nothing is touched without your say-so.",
      href: "/clients",
      hrefLabel: "Open Clients",
      status: scopeReady ? "done" : "todo",
      note: scopeReady ? undefined : "No client and website pair is in scope yet.",
    },
    {
      n: 2,
      title: "Register and mark your assets",
      doIt: "Open Assets to register anything you want under watch, of any type: a website, web app, system, host, database, data store, cloud account, network device, API, or other asset. An asset with no network address carries an honest-null identifier, and ownership is shown as verified (a website whose domain proved ownership) or operator-asserted. Mark the assets that hold your most sensitive, long-lived data as crown jewels and give each a data-sensitivity lifetime.",
      why: "The asset record is the single source of truth for what matters most. Crown-jewel and data-sensitivity marking is what drives the harvest-now / decrypt-later (quantum) exposure timeline on Quantum Net, and a non-website asset composes into the exposure graph only along a relationship you declare (candidate until verified). Marking is your own assertion, never a fabricated assessment, and it moves no posture score; a website asset is still scanned only once its domain proves ownership.",
      href: "/assets",
      hrefLabel: "Open Assets",
      status: null,
    },
    {
      n: 3,
      title: "Run your first sweep",
      doIt: "Kick off Argus to run a full assessment. A sweep populates the findings, the deterministic posture score and the exposure graph for everything in scope.",
      why: "A fresh estate reads honest-empty until the first sweep has run: empty is the truthful starting state, not a clean bill. The first sweep is what turns the surfaces live.",
      href: "/argus",
      hrefLabel: "Open Argus",
      status: sweepRan ? "done" : "todo",
      note: sweepRan ? undefined : "No sweep has run for this scope yet, so the surfaces read honest-empty.",
    },
    {
      n: 4,
      title: "Review posture and findings",
      doIt: "Read Cybersecurity for the graded Layer 1 surface, the posture score, and Quantum Net for the cryptographic exposure. Open any finding for its evidence, why it matters, and the fix.",
      why: "This is where the honest-states ethos shows: honest-empty (a scan ran and found nothing) and honest-unavailable (a scan could not run) are both passes, never a fabricated clean. Live means a real read happened; roadmap means not yet, clearly labelled.",
      href: "/cybersecurity",
      hrefLabel: "Open Cybersecurity",
      status: null,
    },
    {
      n: 5,
      title: "Enrich with the free data feeds",
      doIt: "Wire the optional, free intelligence feeds at the deploy boundary: EPSS (set EPSS_ENDPOINT), RDAP (set RDAP_ENABLED=1), and VulnCheck Community KEV (set VULNCHECK_API_TOKEN). The exact variables and the one-line live-check for each are in DEPLOY-FEEDS.md; the Instructions page explains what each feed adds.",
      why: "Each feed is config-gated and reads honest-unavailable until wired, never a fabricated result. Breach-intel stays disabled until counsel review and the client DPA, so it is a deliberate decision, not a code change.",
      href: "/instructions",
      hrefLabel: "See the feed guide in Instructions",
      status: anyFeed ? "done" : "todo",
      note: `EPSS ${feeds.epss ? "wired" : "not wired"}, RDAP ${feeds.rdap ? "wired" : "not wired"}, VulnCheck ${feeds.vulncheck ? "wired" : "not wired"}. Breach-intel stays disabled until the DPA.`,
    },
    {
      n: 6,
      title: "Configure alert delivery",
      doIt: "Connect the delivery channel (a webhook) so alerts dispatch when a real breach condition fires. With no channel configured an alert is still recorded in-app and honestly marked not dispatched, never a fabricated send.",
      why: "Alerting closes the loop on a sweep: a certificate nearing expiry, a new high or critical finding, a posture drop, a new impersonation domain or discovered asset reach you instead of waiting to be noticed. Dispatching an alert never moves the posture score.",
      href: "/automation",
      hrefLabel: "Open Automation",
      status: alertReady ? "done" : "todo",
      note: alertReady ? undefined : "No delivery channel is configured, so alerts are recorded in-app only (honest-unavailable).",
    },
    {
      n: 7,
      title: "Review Argus recommendations",
      doIt: "Open Recommendations for the prioritized, forward-looking action list: remediate now, assess deeper, validate (gated and propose-only), and anticipate the next moves.",
      why: "Argus turns what it sees on sweeps and host-agent evidence into a ranked plan, so you work the highest-leverage fixes first instead of a flat list.",
      href: "/recommendations",
      hrefLabel: "Open Recommendations",
      status: null,
    },
    {
      n: 8,
      title: "Remediate and re-sweep",
      doIt: "Fix the prioritized items, then run another sweep. Each finding is re-checked every sweep and clears itself once the fix is in place; watch the posture trend move as it does.",
      why: "Posture is earned by closing real findings, not asserted. Re-sweeping is how a fix is proven and the trend reflects genuine progress.",
      href: "/cybersecurity",
      hrefLabel: "Open Cybersecurity",
      status: null,
    },
    {
      n: 9,
      title: "Advanced and gated: active validation (Layer 3)",
      doIt: "Only on assets you own and control, enroll a host agent, then countersign the active-testing authorization. Active validation confirms whether a finding is genuinely exploitable rather than merely present.",
      why: "This gate is plain and load-bearing: signed scope, owned-staging-first, and counsel sign-off before any client engagement. It is never automatic and never destructive; it runs only with an active, armed authorization and produces a harmless proof. Until a finding is validated this way it reads detected, not validated, never confirmed exploitable.",
      href: "/active-testing",
      hrefLabel: "Open Active Testing",
      status: null,
    },
    {
      n: 10,
      title: "Generate the audit-grade report",
      doIt: "Export the client report (PDF), the deck, and the one-pager from Cybersecurity. Each is the same grounded model in a shareable form, and a client document carries only that client's data.",
      why: "The report is how the assessment leaves the platform for an audit, a board, or a client, with the evidence and the prioritized fixes intact.",
      href: "/cybersecurity",
      hrefLabel: "Open Cybersecurity",
      status: null,
    },
    {
      n: 11,
      title: "Run the assurance loop",
      doIt: "Open Assurance for the closed find, validate, remediate, re-validate, prove cycle: the audit-grade ledger of actively proven exposures, remediation prioritized by validated risk, and the compliance-grade evidence mapping with its tamper-evident chain.",
      why: "Assurance is the proof, not just the assessment: it consolidates the Layer 3 validations into auditable evidence and shows risk actually closing over time.",
      href: "/assurance",
      hrefLabel: "Open Assurance",
      status: null,
    },
  ];

  const doneCount = steps.filter((s) => s.status === "done").length;
  const trackedCount = steps.filter((s) => s.status !== null).length;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-startup-guide data-scope={scope.kind}>
      <Panel
        icon={Rocket}
        title="Startup Guide"
        right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{doneCount}/{trackedCount} tracked steps done</span>}
      >
        <div className="px-5 py-4" style={{ fontSize: 12.5, color: "var(--k-sub)", lineHeight: 1.75 }}>
          A step-by-step path from a fresh estate to a proven, audit-grade posture. Work the steps in order. The honest-states ethos holds throughout: a fresh estate reads honest-empty until the first sweep, and honest-empty and honest-unavailable are both passes, never a fabricated clean. A few steps below carry a live status read from your genuine state; the rest are an ordered checklist.
        </div>
      </Panel>

      <Panel title="Getting started, in order">
        <ol style={{ listStyle: "none", margin: 0, padding: 0 }}>
          {steps.map((s, i) => (
            <li
              key={s.n}
              data-step={s.n}
              className="px-5 py-4"
              style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none", display: "flex", gap: 14, alignItems: "flex-start" }}
            >
              <span
                className="font-mono"
                aria-hidden="true"
                style={{ flex: "0 0 auto", width: 24, height: 24, borderRadius: 12, border: "1px solid var(--k-line)", display: "inline-flex", alignItems: "center", justifyContent: "center", fontSize: 11, color: "var(--k-text)", marginTop: 1 }}
              >
                {s.n}
              </span>
              <div style={{ minWidth: 0, flex: 1 }}>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "baseline", justifyContent: "space-between" }}>
                  <span style={{ fontSize: 13.5, color: "var(--k-text)" }}>
                    <span className="font-mono" style={{ color: "var(--k-faint)" }}>Step {s.n}. </span>
                    {s.title}
                  </span>
                  <StatusChip status={s.status} />
                </div>
                <div style={{ fontSize: 12.5, color: "var(--k-sub)", lineHeight: 1.7, marginTop: 6 }}>{s.doIt}</div>
                <div className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.6, marginTop: 6 }}>
                  <span style={{ textTransform: "uppercase", letterSpacing: ".06em" }}>why</span> {s.why}
                </div>
                {s.note ? (
                  <div className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", lineHeight: 1.6, marginTop: 6 }}>{s.note}</div>
                ) : null}
                <div style={{ marginTop: 8 }}>
                  <NavLink href={s.href} className="font-mono" style={{ fontSize: 11, color: "var(--k-blue)" }}>
                    {s.hrefLabel} &rarr;
                  </NavLink>
                </div>
              </div>
            </li>
          ))}
        </ol>
      </Panel>
    </div>
  );
}
