-- 0009 domain verification (prod-safe, idempotent).
--
-- Adds the authorization-gate fields to Domain and makes Domain.name globally
-- unique (the authorization boundary). A global-unique index cannot be built
-- while duplicate domain rows exist (an earlier dupe incident left several copies
-- of the same domain), so this migration first collapses duplicates the same way
-- the app removes a site, then builds the index. Every step is written to be safe
-- to run more than once: a re-run adds nothing, collapses nothing, and does not
-- re-grandfather domains the app later created in a pending state.

-- 1. New columns, with safe defaults so existing rows are valid immediately. NOT
-- NULL columns carry a default, so the add never fails on existing data.
ALTER TABLE "Domain" ADD COLUMN IF NOT EXISTS "verificationStatus" TEXT NOT NULL DEFAULT 'pending';
ALTER TABLE "Domain" ADD COLUMN IF NOT EXISTS "verificationToken" TEXT;
ALTER TABLE "Domain" ADD COLUMN IF NOT EXISTS "verificationMethod" TEXT;
ALTER TABLE "Domain" ADD COLUMN IF NOT EXISTS "verifiedAt" TIMESTAMP(3);
ALTER TABLE "Domain" ADD COLUMN IF NOT EXISTS "verificationEvidence" JSONB;
ALTER TABLE "Domain" ADD COLUMN IF NOT EXISTS "isRoot" BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE "Domain" ADD COLUMN IF NOT EXISTS "verificationKind" TEXT NOT NULL DEFAULT 'root-self-serve';
ALTER TABLE "Domain" ADD COLUMN IF NOT EXISTS "rootApproval" TEXT;
ALTER TABLE "Domain" ADD COLUMN IF NOT EXISTS "signedScopeRef" TEXT;

-- 2. Collapse duplicate domains (same name) to a single row so the global-unique
-- index can be built. The survivor is the row whose site carries the most recent
-- posture scan (the app's own dedup keeps the latest scan), falling back to the
-- most recently created row, deterministically. The losing sites and their
-- dependent insights, initiatives and events are removed the same way the app
-- deletes a site (initiatives, then insights, then events, then the site); the
-- Domain row cascades with its Site. Idempotent: with no duplicates this is a
-- no-op. Runs inside the migration transaction, so the temp table is scoped to it.
DROP TABLE IF EXISTS "_dup_domain_losers";
CREATE TEMPORARY TABLE "_dup_domain_losers" AS
SELECT site_id FROM (
  SELECT d."siteId" AS site_id,
         row_number() OVER (
           PARTITION BY d."name"
           ORDER BY p.last_scan DESC NULLS LAST, d."createdAt" DESC, d."id" DESC
         ) AS rn
  FROM "Domain" d
  LEFT JOIN (
    SELECT "entityId" AS site_id, max("createdAt") AS last_scan
    FROM "Event"
    WHERE source = 'site-posture' AND type = 'posture.checked' AND "entityType" = 'site'
    GROUP BY "entityId"
  ) p ON p.site_id = d."siteId"
) ranked
WHERE ranked.rn > 1;

DELETE FROM "Initiative" WHERE "insightId" IN (
  SELECT id FROM "Insight" WHERE "entityType" = 'site' AND "entityId" IN (SELECT site_id FROM "_dup_domain_losers")
);
DELETE FROM "Insight" WHERE "entityType" = 'site' AND "entityId" IN (SELECT site_id FROM "_dup_domain_losers");
DELETE FROM "Event" WHERE "entityType" = 'site' AND "entityId" IN (SELECT site_id FROM "_dup_domain_losers");
DELETE FROM "Site" WHERE id IN (SELECT site_id FROM "_dup_domain_losers");
DROP TABLE IF EXISTS "_dup_domain_losers";

-- 3. isRoot from the label count (more than two labels is a subdomain). Good
-- enough for the registrable-root heuristic the app uses.
UPDATE "Domain" SET "isRoot" = (array_length(string_to_array("name", '.'), 1) <= 2);

-- 4. Grandfather pre-existing domains to verified with an honest evidence note
-- (operator-asserted scope, not a token match). Only domains that have neither an
-- evidence record nor a challenge token are grandfathered, so a re-run does not
-- re-stamp already-grandfathered rows and never grandfathers a domain the app
-- later created in a pending state (those carry a token).
UPDATE "Domain" SET
  "verificationStatus" = 'verified',
  "verifiedAt" = now(),
  "verificationMethod" = 'grandfathered',
  "verificationKind" = CASE WHEN (array_length(string_to_array("name", '.'), 1) <= 2) THEN 'root-self-serve' ELSE 'subdomain-auto' END,
  "verificationEvidence" = jsonb_build_object(
    'method', 'grandfathered',
    'note', 'Scope established before domain verification existed; operator-asserted, not a token match.',
    'timestamp', to_char(now() at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
  )
WHERE "verificationEvidence" IS NULL AND "verificationToken" IS NULL;

-- 5. Indexes. The global-unique name index is now safe to build. IF NOT EXISTS so
-- a re-run does not error on an already-created index.
CREATE UNIQUE INDEX IF NOT EXISTS "Domain_name_key" ON "Domain"("name");
CREATE INDEX IF NOT EXISTS "Domain_orgId_verificationStatus_idx" ON "Domain"("orgId", "verificationStatus");
