// Production boot seed. Runs at container start from the entrypoint with plain
// node and the Prisma toolchain in migrator/node_modules. No npm, no tsx.
//
// Creates the operator org and the owner user from the SEED_* environment
// variables, but only if they do not already exist, so it is safe to run on
// every boot. It never fails the boot: any error is logged and the process
// still exits 0.
//
// The owner password is hashed with bcryptjs, the exact library the login route
// uses to verify it (bcrypt.compare in src/auth.ts), so the seeded owner can
// actually sign in.

const { PrismaClient } = require("@prisma/client");
const bcrypt = require("bcryptjs");

const OPERATOR_ORG_ID = "seed-operator-org";

async function main() {
  const ownerEmail = process.env.SEED_OWNER_EMAIL;
  const ownerPassword = process.env.SEED_OWNER_PASSWORD;

  // Without an owner email and password there is nothing to create.
  if (!ownerEmail || !ownerPassword) {
    console.log(
      "Seed skipped: set SEED_OWNER_EMAIL and SEED_OWNER_PASSWORD to create the owner."
    );
    return;
  }

  const orgName = process.env.SEED_ORG_NAME || "Korrith";
  const ownerName = process.env.SEED_OWNER_NAME || "Korrith Owner";

  const prisma = new PrismaClient();
  try {
    // Find or create the operator org. We never overwrite an existing org, so a
    // later rename in the UI is not undone on the next restart.
    let org = await prisma.org.findUnique({ where: { id: OPERATOR_ORG_ID } });
    if (!org) {
      org = await prisma.org.create({
        data: { id: OPERATOR_ORG_ID, name: orgName, type: "operator" },
      });
      console.log(`Seed: created operator org "${orgName}".`);
    }

    // Create the owner only if it does not already exist.
    const existing = await prisma.user.findUnique({
      where: { email: ownerEmail },
    });
    if (existing) {
      console.log(`Seed: owner ${ownerEmail} already exists, leaving as is.`);
      return;
    }

    const passwordHash = await bcrypt.hash(ownerPassword, 12);
    await prisma.user.create({
      data: {
        email: ownerEmail,
        name: ownerName,
        role: "owner",
        orgId: org.id,
        passwordHash,
      },
    });
    console.log(`Seed: created owner ${ownerEmail}.`);
  } finally {
    await prisma.$disconnect();
  }
}

main()
  .catch((error) => {
    // Never fail the boot. Log and let the server start.
    const message = error && error.message ? error.message : String(error);
    console.error(`Seed step did not complete (continuing boot): ${message}`);
  })
  .finally(() => {
    process.exit(0);
  });
