-- AddColumn
ALTER TABLE "Client" ADD COLUMN "credentialTestAuthorized" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "Client" ADD COLUMN "alertContact" TEXT;
