/**
 * Idempotent mock-data seeder for automated UI and API testing.
 *
 * Requires `DATABASE_URL` pointing at a migrated `hoie-database` instance
 * (`auth` booted or migrated).
 *
 * Usage:
 *   DATABASE_URL=database://auth:pass@localhost:5454 bun run seed
 */
import crypto from "crypto";
import {
  Client,
  Insert,
  KeyRange,
  Query,
  configFromUrl,
  now,
} from "@hoie/database-client";

export const hashPassword = (password: string): Promise<string> =>
  Bun.password.hash(password, {
    algorithm: "argon2id",
    memoryCost: 19456,
    timeCost: 2,
  });

const ensureUser = async (
  client: Client,
  id: string,
  username: string,
  name: string,
  email: string,
  password: string
): Promise<string> => {
  const existing = await client.queryOpt(
    Query.table("users").index("users_username_key", KeyRange.eq([username]))
  );
  if (existing) return existing.get("id") as string;

  await client.insert(
    Insert.into("users")
      .columns([
        "id",
        "username",
        "name",
        "email",
        "email_verified_at",
        "kind",
        "password_hash",
        "created_at",
        "updated_at",
      ])
      .values([
        id,
        username,
        name,
        email.toLowerCase(),
        now(),
        "person",
        await hashPassword(password),
        now(),
        now(),
      ])
      .onConflictDoNothing()
  );
  return id;
};

export const seedAuth = async (databaseUrl: string): Promise<{ users: number; access: number }> => {
  const client = await Client.connect(configFromUrl(databaseUrl));
  try {
    const adminPassword = process.env.ADMIN_PASSWORD || "authadmin123";
    const adminId = await ensureUser(
      client,
      "usr_seed_admin_0001",
      "admin",
      "Admin",
      "admin@example.com",
      adminPassword
    );
    const memberId = await ensureUser(
      client,
      "usr_seed_alice_0002",
      "alice",
      "Alice",
      "alice@example.com",
      "authalice123"
    );

    const accessGrants = [
      { userId: adminId, service: "auth", role: "admin" },
      { userId: adminId, service: "doc", role: "admin" },
      { userId: memberId, service: "doc", role: "member" },
    ];
    let access = 0;
    for (const grant of accessGrants) {
      const res = await client.insert(
        Insert.into("access")
          .columns(["user_id", "service", "role", "granted_by", "granted_at"])
          .values([grant.userId, grant.service, grant.role, adminId, now()])
          .onConflictDoNothing()
      );
      access += res.affected;
    }

    const tokenSecret = "seed_api_key_demo_only_not_for_prod";
    const tokenHash = crypto.createHash("sha256").update(tokenSecret).digest();
    await client.insert(
      Insert.into("credentials")
        .columns([
          "id",
          "user_id",
          "kind",
          "name",
          "service",
          "scopes",
          "token_hash",
          "prefix",
          "created_at",
        ])
        .values([
          "key_seed_demo_0001",
          adminId,
          "api_key",
          "Seed API Key",
          "doc",
          ["read", "write"],
          tokenHash,
          tokenSecret.slice(0, 12),
          now(),
        ])
        .onConflictDoNothing()
    );

    return { users: 2, access };
  } finally {
    await client.close();
  }
};

if (import.meta.main) {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) {
    console.error("ERROR: DATABASE_URL is required (e.g. database://auth:pass@localhost:5454)");
    process.exit(2);
  }
  const { users, access } = await seedAuth(databaseUrl);
  console.log(`Seeded auth mock data (${users} accounts ensured, ${access} new access grants).`);
}
