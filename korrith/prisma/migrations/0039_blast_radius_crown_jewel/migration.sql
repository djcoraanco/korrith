-- Blast-radius and impact assessment: operator-designated crown jewel.
-- A site flagged crownJewel holds a sensitive asset / data the operator most cares about. The
-- blast-radius assessment flags when a graph-reachable set touches a crown jewel, grounding
-- "high-value" in operator truth rather than only a node-kind heuristic. It moves no posture score.
ALTER TABLE "Site" ADD COLUMN "crownJewel" BOOLEAN NOT NULL DEFAULT false;
