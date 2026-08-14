import { PrismaClient } from "@prisma/client";
import bcrypt from "bcryptjs";

import { seedSmokeFixtures } from "./smoke-fixtures";
import { backfillAssetRecords } from "@/lib/asset-record";

// Seeds one operator org and one owner user, plus a couple of sample records so
// Dashboard Home and Argus have something to show on first boot. Idempotent:
// safe to run repeatedly.
const prisma = new PrismaClient();

async function main() {
  const orgName = process.env.SEED_ORG_NAME || "Korrith";
  const ownerEmail = process.env.SEED_OWNER_EMAIL || "owner@korrith.com";
  const ownerName = process.env.SEED_OWNER_NAME || "Korrith Owner";
  const ownerPassword = process.env.SEED_OWNER_PASSWORD || "change-me-on-first-login";

  const org = await prisma.org.upsert({
    where: { id: "seed-operator-org" },
    update: { name: orgName },
    create: { id: "seed-operator-org", name: orgName, type: "operator" },
  });

  const passwordHash = await bcrypt.hash(ownerPassword, 12);
  const owner = await prisma.user.upsert({
    where: { email: ownerEmail },
    update: { name: ownerName, role: "owner", orgId: org.id },
    create: {
      email: ownerEmail,
      name: ownerName,
      role: "owner",
      orgId: org.id,
      passwordHash,
    },
  });

  // A shared asset the sites can live on.
  let asset = await prisma.asset.findFirst({ where: { orgId: org.id, name: "edge-1" } });
  asset =
    asset ??
    (await prisma.asset.create({
      data: { orgId: org.id, name: "edge-1", kind: "server", provider: "hostinger", status: "live" },
    }));

  // Two example clients with a few sites each, so the dashboard has real rows.
  const fixtures = [
    {
      name: "Northwind",
      contact: { name: "Dana Reyes", email: "dana@northwind.example", role: "primary" },
      sites: [
        { name: "Northwind marketing", label: "marketing", url: "https://northwind.example", domain: "northwind.example" },
        { name: "Northwind app", label: "app", url: "https://app.northwind.example", domain: "app.northwind.example" },
      ],
    },
    {
      name: "Harbor Dental",
      contact: { name: "Sam Okoye", email: "sam@harbor-dental.example", role: "primary" },
      sites: [
        { name: "Harbor Dental site", label: "marketing", url: "https://harbor-dental.example", domain: "harbor-dental.example" },
      ],
    },
  ];

  for (const f of fixtures) {
    let client = await prisma.client.findFirst({ where: { orgId: org.id, name: f.name } });
    client =
      client ??
      (await prisma.client.create({ data: { orgId: org.id, name: f.name, status: "active" } }));

    const hasContact = await prisma.contact.findFirst({
      where: { clientId: client.id, email: f.contact.email },
    });
    if (!hasContact) {
      await prisma.contact.create({ data: { orgId: org.id, clientId: client.id, ...f.contact } });
    }

    for (const s of f.sites) {
      const exists = await prisma.site.findFirst({ where: { orgId: org.id, name: s.name } });
      if (exists) continue;
      const site = await prisma.site.create({
        data: {
          orgId: org.id,
          clientId: client.id,
          assetId: asset.id,
          name: s.name,
          label: s.label,
          url: s.url,
          status: "active",
        },
      });
      await prisma.domain.create({ data: { orgId: org.id, siteId: site.id, name: s.domain } });
    }
  }

  // A first Version Log entry recording the platform bootstrap.
  const existingLog = await prisma.versionLogEntry.findFirst({
    where: { orgId: org.id, title: "Platform initialized" },
  });
  if (!existingLog) {
    await prisma.versionLogEntry.create({
      data: {
        orgId: org.id,
        authorType: "automation",
        authorName: "Seed",
        scope: "platform",
        targetType: "platform",
        changeType: "major",
        title: "Platform initialized",
        description: "Korrith dashboard scaffolded with the operator org and owner user.",
      },
    });
  }

  // Smoke fixtures (committed so the gate is reproducible after a container reset):
  // verified demo domains with a posture scan, pending-domain and sweep-history
  // sentinels, a cross-client additional-root, and a real SCA run on our own
  // software. Demo data only, idempotent.
  await seedSmokeFixtures(prisma, org.id);

  // Asset-model parity: give every Site its linked `website` AssetRecord, exactly as migration 0050's
  // backfill does in prod, so the local seed mirrors prod's asset-model state. Run LAST, after all sites
  // (including the smoke-fixture sentinels) exist. Idempotent (keyed on the unique sourceSiteId), so a
  // re-seed creates no duplicates. Since Phase E, the AssetRecord is the source of truth for crown-jewel
  // and data-sensitivity, so a Site with no linked website AssetRecord is invisible to those readers;
  // seeding the records keeps the test DB faithful to prod.
  const backfill = await backfillAssetRecords(org.id);

  const smokeClient = await prisma.client.findFirst({ where: { orgId: org.id, name: "Northwind" }, select: { id: true } });

  console.log("Seed complete:");
  console.log(`  Org:   ${org.name} (${org.id})`);
  console.log(`  Owner: ${owner.email}`);
  console.log(`  Asset backfill: ${backfill.created} website AssetRecords created, ${backfill.existing} already present`);
  // The smoke client profile cells view the estate as this client; the gate sets
  // SMOKE_CLIENT_ID to it.
  if (smokeClient) console.log(`  SMOKE_CLIENT_ID=${smokeClient.id}`);
}

main()
  .catch((e) => {
    console.error(e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
