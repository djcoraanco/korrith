-- Cloud attack-path validation: per-client authorization for reading cloud posture (a read-only cloud
-- role). Off by default; cloud attack-path exposure and validation for a client are honest-unavailable
-- until the client has authorized cloud reads. Owned-cloud (estate) is owned-first and needs no flag.
ALTER TABLE "Client" ADD COLUMN "cloudAuthorized" BOOLEAN NOT NULL DEFAULT false;
