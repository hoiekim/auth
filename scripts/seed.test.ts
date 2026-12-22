import { describe, expect, test } from "bun:test";
import { hashPassword, SEED_CREDENTIAL_COLUMNS, SEED_SERVICES } from "./seed";

describe("auth seed helpers", () => {
  test("SEED_CREDENTIAL_COLUMNS uses secret_hash without token_hash or prefix", () => {
    expect(SEED_CREDENTIAL_COLUMNS).toContain("secret_hash");
    expect(SEED_CREDENTIAL_COLUMNS).not.toContain("token_hash" as never);
    expect(SEED_CREDENTIAL_COLUMNS).not.toContain("prefix" as never);
  });

  test("SEED_SERVICES uses generic example service names", () => {
    expect(SEED_SERVICES).toEqual(["auth", "wiki"]);
  });

  test("hashPassword emits argon2id PHC string", async () => {
    const hash = await hashPassword("authadmin123");
    expect(hash.startsWith("$argon2id$")).toBe(true);
  });
});
