# vuln-scan: first Layer 2 capability (SCA)

vuln-scan is the first Layer 2 capability: real software composition analysis
(SCA) on the Korrith deployment's own software. It is **live on the estate only**.
The installable client-host agent is roadmap; the client profile never surfaces
vuln-scan as live and never sees its findings.

## What is scanned (honest coverage)

The scanner reports exactly what it scanned and what it did not:

- **Application dependency tree.** In development and any environment where npm
  and the lockfile are present, via `npm audit` against the npm advisory
  database. In the production standalone image, where npm is absent, Trivy's
  filesystem scan covers the bundled `package-lock.json` (copied into the image).
- **Container image.** Via Trivy when `TRIVY_IMAGE_REF` is set and the Trivy
  binary is installed (it is, in the production image). The Docker socket / host
  image list is only scanned if reachable; otherwise coverage says so.

It never implies host coverage it did not achieve. When Trivy is not installed
(for example the sandbox, which cannot fetch the Trivy binary or its vuln DB), the
coverage explicitly records the container image as not scanned, and the
dependency-tree scan still runs via npm audit.

## Findings

Each finding is real and carries: CVE/GHSA id (reported honestly as whichever the
source provides), affected package and version, severity, fixed-version when
known, CVSS when the source provides it, and a control mapping (NIST SP 800-53
SI-2, ISO 27001 A.8.8, CIS Control 7, SOC 2 CC7.1). Findings are recorded as
estate-only insights (`sourceAgent=vuln-scan`, `entityType=platform`,
`entityId=orgId`) and surface in the estate Argus, the findings index and the
report. Redaction: only the id, package, version, severity and fixed-version are
reported; never source, file contents or secrets.

Fixed-version accuracy: npm audit's `fixAvailable` can point at a different parent
package to upgrade (that is how "postcss fix 9.3.3" once appeared, where 9.3.3 is
a `next` version). The per-advisory fixed version is therefore read from the
advisory's own vulnerable range (the upper bound of a `<X` clause: `<8.5.10` is
fixed in 8.5.10), and `fixAvailable.version` is trusted only when it is the same
package. Trivy's `FixedVersion` is already per-package and is read directly.

A re-scan supersedes the prior set, so resolved vulnerabilities drop out rather
than piling up. The scan runs as part of the estate sweep (manual or scheduled).

## Three honest scan states

The capability never conflates a clean result with a failed one:

- **found** - a scan ran and found vulnerabilities (the card reads "live").
- **clean** - a scan ran successfully and found none, a real all-clear (the card
  reads "live", note "no vulnerabilities found").
- **unavailable** - no scanner could run (binary missing, vuln DB unreachable, no
  access). The card reads "scan unavailable" (amber), never "live" and never a
  clean bill of health.

A scanner only counts as having run when its output is the shape it produces on a
successful run (npm audit's `vulnerabilities` object, Trivy's `Results` array); a
binary that is present but cannot reach its DB produces no result and is recorded
as not-scanned, never as clean. The card's "live" and any all-clear reading
require a successful scan.

## Posture score

The Layer 1 posture score (TLS, headers, email, DNS, attack surface) has no SCA
input, so SCA findings are surfaced **without moving the score**; they are listed
as security findings. Folding SCA into the score is a deliberate later step once
the score model can take it deterministically.

## Estate-only, by construction

`insightsForClient` only returns client- and site-scoped findings, so the
`platform`-scoped SCA findings never reach any client view. The vuln-scan agent
card reads "live" for the estate only after a real scan has run (live only where
it actually ran), and "coming soon" (roadmap) for a client.

## Production install

The runtime image installs the Trivy static binary (non-fatal: a transient
download failure never breaks a deploy, and the app checks for the binary before
shelling out) and copies the dependency manifest so `trivy fs` can scan it. Set
`TRIVY_IMAGE_REF` to also scan the deployed container image. The vuln DB downloads
to `TRIVY_CACHE_DIR` on first scan.

## Tests

`tsx test/vuln-scan.test.mts` asserts the npm-audit and Trivy parsers map real
scanner output to well-formed findings (id, package, version, severity, fix),
pins a known advisory (postcss GHSA-qx2v-qp2m-jg93) to its real fixed version
(8.5.10, never the cross-package 9.3.3) so a wrong field cannot regress, asserts
the three scan states (found / clean / unavailable) including an injected failing
scanner that reads "unavailable" not clean, that runs record estate-only findings
a client never sees, that the agent card is live for the estate only and roadmap
(or unavailable) for a client, and that a re-scan supersedes rather than piles up.

## Reproducible smoke fixtures

The smoke gate's seeded state (verified demo domains with a posture scan,
pending-domain and sweep-history sentinels, the cross-client additional-root, and
a real SCA run) is committed in `prisma/smoke-fixtures.ts` and applied by
`prisma/seed.ts`. A fresh DB plus `npm run db:seed` yields a 48/48-ready state
with no manual reconstruction; the seed prints the `SMOKE_CLIENT_ID` (the demo
Northwind client) the gate uses for the client-profile cells. These are demo
fixtures for the fictional .example clients, never real customer data.
