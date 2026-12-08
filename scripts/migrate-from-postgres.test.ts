import { afterAll, beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import { SQL } from "bun";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Delete, Insert, Json, KeyRange, Query, Timestamp, type ast } from "@hoie/database-client";
import { b64u, enabled, hashPassword, newId, sha256, Stack } from "../conformance/harness";
import { copyOrder, Digest, migrateFromPostgres, selfReferences, sourceExpression, targetValue, type Output, type Source } from "./migrate-from-postgres";

// The cutover's copy (scripts/migrate-from-postgres.ts). Its parts need
// nothing; the schema check needs a database server (TEST_DATABASE_URL); the
// copy itself needs a Postgres too (TEST_POSTGRES_URL, a database the test
// may make a schema in), and is skipped without one.

setDefaultTimeout(60_000);

const TEST_POSTGRES_URL = process.env.TEST_POSTGRES_URL;

const column = (name: string, type: ast.Type, nullable = false): ast.ColumnSpec => ({ name, type, nullable, default: null, autoIncrement: false });
const table = (name: string, refs: string[] = [], selfRef?: string): ast.TableSpec => ({
  name,
  columns: [column("id", { kind: "text" })],
  primaryKey: ["id"],
  indexes: [],
  foreignKeys: [...refs.map((refTable) => ({ columns: [`${refTable}_id`], refTable, refColumns: ["id"], onDelete: "cascade" as const })), ...(selfRef ? [{ columns: [selfRef], refTable: name, refColumns: ["id"], onDelete: "restrict" as const }] : [])] as any,
  checks: [],
  volatile: false,
});

// Collects what the copy says.
function output(): Output & { lines: string[]; errors: string[] } {
  const lines: string[] = [];
  const errors: string[] = [];
  return { lines, errors, out: (l) => lines.push(l), err: (l) => errors.push(l) };
}

describe("its parts", () => {
  test("tables are copied after the tables their foreign keys point at, a table's own not counted", () => {
    const order = copyOrder([table("refresh_tokens", ["sessions", "users"]), table("sessions", ["users"]), table("users", [], "owner_id"), table("audit")]).map((t) => t.name);
    expect(order).toEqual(["audit", "users", "sessions", "refresh_tokens"]);
    expect(selfReferences(table("users", [], "owner_id"))).toEqual(["owner_id"]);
    expect(() => copyOrder([table("a", ["b"]), table("b", ["a"])])).toThrow("form a cycle");
  });

  test("each kind of column is read in a form that keeps it whole", () => {
    expect(sourceExpression("users", column("id", { kind: "text" }))).toBe('"id"');
    expect(sourceExpression("sessions", column("ip", { kind: "text" }, true))).toBe('host("ip") AS "ip"');
    expect(sourceExpression("totp", column("last_step", { kind: "int" }))).toBe('"last_step"::text AS "last_step"');
    expect(sourceExpression("users", column("created_at", { kind: "timestamp" }))).toBe('(extract(epoch FROM "created_at") * 1000000)::numeric(20, 0)::text AS "created_at"');
    expect(sourceExpression("totp", column("secret_enc", { kind: "bytes" }))).toBe(`encode("secret_enc", 'hex') AS "secret_enc"`);
    expect(sourceExpression("audit", column("detail", { kind: "json" }))).toBe('"detail"::text AS "detail"');
    expect(sourceExpression("sessions", column("amr", { kind: "list", of: { kind: "text" } }))).toBe('to_json("amr")::text AS "amr"');
    expect(() => sourceExpression("t", column("x", { kind: "uuid" }))).toThrow("no way to read a uuid");
  });

  test("and is written as the target stores it", () => {
    expect(targetValue(column("n", { kind: "int" }), "9007199254740993")).toBe(9007199254740993n);
    expect(targetValue(column("at", { kind: "timestamp" }), "1772706030123456")).toEqual(new Timestamp(1772706030123456n));
    expect(targetValue(column("b", { kind: "bytes" }), "00ff10")).toEqual(Buffer.from([0, 255, 16]));
    expect(targetValue(column("j", { kind: "json" }), '{"a":[1,"x"]}')).toEqual(new Json({ a: [1, "x"] }));
    expect(targetValue(column("l", { kind: "list", of: { kind: "text" } }), '["pwd","otp"]')).toEqual(["pwd", "otp"]);
    expect(targetValue(column("l", { kind: "list", of: { kind: "text" } }), null)).toEqual([]);
    expect(targetValue(column("l", { kind: "list", of: { kind: "text" } }, true), null)).toBeNull();
    expect(targetValue(column("f", { kind: "bool" }), false)).toBe(false);
    expect(targetValue(column("t", { kind: "text" }, true), null)).toBeNull();
  });

  test("a digest doesn't depend on the rows' order or on how a value was held", () => {
    const a = new Digest();
    a.add(["x", new Timestamp(5n), Buffer.from([1]), 3n, new Json({ b: 1, a: 2 })]);
    a.add(["y", null, Buffer.from([]), 4n, new Json([])]);
    const b = new Digest();
    b.add(["y", null, new Uint8Array([]), 4, []]);
    b.add(["x", new Timestamp(5n), new Uint8Array([1]), 3, { a: 2, b: 1 }]);
    expect(b.count).toBe(2);
    expect(b.value).toBe(a.value);
    const c = new Digest();
    c.add(["x", new Timestamp(6n), Buffer.from([1]), 3n, { a: 2, b: 1 }]);
    c.add(["y", null, Buffer.from([]), 4n, []]);
    expect(c.value).not.toBe(a.value);
  });
});

describe.skipIf(!enabled)("the schema check", () => {
  let stack: Stack;
  beforeAll(async () => {
    stack = await Stack.start({ start: false });
    expect((await stack.cli(["migrate"])).code).toBe(0);
  });
  afterAll(async () => {
    await stack.stop();
  });

  // A Postgres with the target's tables and columns, changed by `change`.
  async function source(change: (columns: Map<string, string[]>) => void): Promise<Source & { asked: string[] }> {
    const columns = new Map((await stack.db.describe()).map((t) => [t.name, t.columns.map((c) => c.name)] as [string, string[]]));
    change(columns);
    const asked: string[] = [];
    return {
      asked,
      query: async (sql) => {
        asked.push(sql);
        if (sql.includes("information_schema")) return [...columns].flatMap(([table_name, names]) => names.map((column_name) => ({ table_name, column_name })));
        return [];
      },
    };
  }

  test.each([
    ["a table the target doesn't have", (c: Map<string, string[]>) => c.set("legacy_logins", ["id"]), "the source has a table legacy_logins the target doesn't"],
    ["a column the target doesn't have", (c: Map<string, string[]>) => c.get("users")!.push("nickname"), "the source has a column users.nickname the target doesn't"],
    ["no column the target has", (c: Map<string, string[]>) => c.set("users", c.get("users")!.filter((n) => n !== "email")), "the source has no column users.email"],
    ["no table the target has", (c: Map<string, string[]>) => c.delete("throttle"), "the source has no table throttle"],
  ])("a source with %s is refused before anything is copied", async (_, change, problem) => {
    const src = await source(change);
    const io = output();
    await expect(migrateFromPostgres(src, stack.db, io)).rejects.toThrow(problem);
    expect(src.asked.filter((q) => !q.includes("information_schema"))).toEqual([]);
    expect(io.lines).toEqual([]);
  });

  test("schema_migrations is left behind", async () => {
    const io = output();
    const result = await migrateFromPostgres(await source((c) => c.set("schema_migrations", ["version", "applied_at"])), stack.db, io);
    expect(result.checks.map((c) => c.table)).not.toContain("schema_migrations");
    // An empty source, beside the row the target's schema starts with.
    expect(result.checks.filter((c) => !c.same)).toEqual([{ table: "services_revision", source: 0, target: 1, same: false }]);
  });

  test("a target without the schema is refused", async () => {
    const empty = await Stack.start({ start: false });
    try {
      await expect(migrateFromPostgres(await source(() => {}), empty.db, output())).rejects.toThrow("run `auth cli migrate` on it first");
    } finally {
      await empty.stop();
    }
  });
});

describe.skipIf(!enabled || !TEST_POSTGRES_URL)("a copy from Postgres", () => {
  const schema = `m_${randomBytes(6).toString("hex")}`;
  let stack: Stack;
  let pg: SQL;
  let src: Source;
  let first: Awaited<ReturnType<typeof migrateFromPostgres>>;
  let firstOutput: ReturnType<typeof output>;

  // The people and things the Postgres database holds.
  const alice = newId("usr");
  const bot = "usr_00000000000000000000000000"; // sorts before its owner
  const owner = "usr_zzzzzzzzzzzzzzzzzzzzzzzzzz";
  const sessionToken = randomBytes(32).toString("base64url");
  const sessionId = newId("ses");
  const signing = generateKeyPairSync("ed25519");
  const x = (signing.publicKey.export({ format: "jwk" }) as { x: string }).x;
  const kid = b64u(createHash("sha256").update(`{"crv":"Ed25519","kty":"OKP","x":"${x}"}`).digest());
  const jwk = { kty: "OKP", crv: "Ed25519", x, kid, alg: "EdDSA", use: "sig" };

  beforeAll(async () => {
    // No services file: the service is the database's own.
    stack = await Stack.start({ start: false, services: null });
    expect((await stack.cli(["migrate"])).code).toBe(0);
    pg = new SQL(TEST_POSTGRES_URL!, { max: 1 });
    await pg.unsafe(`CREATE SCHEMA ${schema}`);
    await pg.unsafe(`SET search_path TO ${schema}`);
    await pg.unsafe(readFileSync(join(import.meta.dir, "postgres-schema.sql"), "utf8"));
    src = { query: async (sql) => (await pg.unsafe(sql)) as Record<string, unknown>[] };

    const hash = await hashPassword("correct horse battery");
    const der = signing.privateKey.export({ format: "der", type: "pkcs8" });
    await pg`INSERT INTO users (id, username, name, email, email_verified_at, password_hash, created_at)
             VALUES (${alice}, 'alice', 'Alice Ünicode', 'Alice@Example.com', now(), ${hash}, '2026-03-05 10:20:30.123456+00'),
                    (${owner}, 'owner', '', NULL, NULL, ${hash}, now())`;
    await pg`INSERT INTO users (id, username, kind, owner_id) VALUES (${bot}, 'build-bot', 'bot', ${owner})`;
    await pg`INSERT INTO identities (provider, subject, user_id) VALUES ('apple', '001234.abcd', ${alice})`;
    await pg`INSERT INTO access (user_id, service, role, granted_by) VALUES (${alice}, 'notes', 'reader', 'host-cli'), (${bot}, 'notes', 'reader', ${owner})`;
    await pg`INSERT INTO totp (user_id, secret_enc, last_step) VALUES (${alice}, ${stack.crypt.encrypt(randomBytes(20), alice)}, ${9007199254740993n})`;
    await pg`INSERT INTO passkeys (id, user_id, credential_id, public_key, sign_count, name) VALUES (${newId("pk")}, ${alice}, ${randomBytes(16)}, ${randomBytes(77)}, 3, 'Laptop')`;
    await pg`INSERT INTO recovery_codes (user_id, code_hash, used_at) VALUES (${alice}, ${sha256("a")}, now()), (${alice}, ${sha256("b")}, NULL)`;
    await pg`INSERT INTO sessions (id, user_id, token_hash, auth_time, amr, ip, user_agent, expires_at, ends_at)
             VALUES (${sessionId}, ${alice}, ${sha256(sessionToken)}, now(), '{pwd,otp,mfa}', '2001:db8::1', 'Firefox', now() + interval '7 days', now() + interval '30 days')`;
    await pg`INSERT INTO refresh_tokens (token_hash, family_id, session_id, user_id, client_id, expires_at, amr)
             VALUES (${sha256("r1")}, ${sessionId}, ${sessionId}, ${alice}, 'notes', now() + interval '1 day', '{}'),
                    (${sha256("r2")}, 'fam_1', NULL, ${alice}, 'notes-ios', now() + interval '30 days', '{pwd}')`;
    await pg`INSERT INTO auth_codes (code_hash, client_id, session_id, redirect_uri, code_challenge, expires_at) VALUES (${sha256("c")}, 'notes', ${sessionId}, 'https://notes.example.com/cb', 'abc', now())`;
    await pg`INSERT INTO credentials (id, user_id, kind, service, scopes, name, secret_hash) VALUES (${newId("key")}, ${bot}, 'api_key', 'notes', '{notes:read,notes:write}', 'CI', ${sha256("k")})`;
    await pg`INSERT INTO client_secrets (client_id, secret_hash) VALUES ('notes', ${sha256("s")})`;
    await pg`INSERT INTO invites (id, email, service, role, token_hash, invited_by, expires_at, accepted_by, accepted_at)
             VALUES (${newId("inv")}, 'alice@example.com', 'notes', 'reader', ${sha256("i")}, 'host-cli', now(), ${alice}, now())`;
    await pg`INSERT INTO one_time_tokens (token_hash, purpose, user_id, email, expires_at) VALUES (${sha256("o")}, 'verify_email', ${alice}, 'alice@example.com', now())`;
    await pg`INSERT INTO signing_keys (kid, public_jwk, private_key_enc, publish_at, sign_from)
             VALUES (${kid}, ${JSON.stringify(jwk)}::text::jsonb, ${stack.crypt.encrypt(der, kid)}, now() - interval '2 days', now() - interval '1 day')`;
    await pg`INSERT INTO outbox (id, service, token, attempts, delivered_at) VALUES (5, 'notes', 'eyJ.a.b', 1, now()), (900, 'notes', 'eyJ.c.d', 0, NULL)`;
    await pg`INSERT INTO audit (id, actor, action, user_id, ip, detail) VALUES (7, ${alice}, 'login.ok', ${alice}, '192.0.2.1', '{"b": 1, "a": {"z": [1, 2.5], "y": null}}'), (42, NULL, 'login.fail', NULL, NULL, '{}')`;
    await pg`INSERT INTO throttle (key, window_start, hits) VALUES ('ip:192.0.2.1:login', now(), 3)`;
    await pg`INSERT INTO services (name, roles, mfa_roles, signup, default_role, manages_own_members, api_key_scopes, held, created_by)
             VALUES ('notes', '{reader,admin}', '{admin}', 'invite', 'reader', true, '{notes:read,notes:write}', true, 'host-cli')`;
    await pg`INSERT INTO clients (id, service, type, redirect_uris) VALUES ('notes', 'notes', 'confidential', '{https://notes.example.com/cb}'), ('notes-ios', 'notes', 'public', '{com.example.notes:/cb}')`;
    await pg`UPDATE services_revision SET revision = 7`;

    firstOutput = output();
    first = await migrateFromPostgres(src, stack.db, firstOutput);
  });
  afterAll(async () => {
    await pg?.unsafe(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
    await pg?.close();
    await stack?.stop();
  });

  test("every table is copied and checked the same", () => {
    expect(firstOutput.errors).toEqual([]);
    expect(first.ok).toBe(true);
    expect(first.checks).toHaveLength(20);
    expect(first.checks.every((c) => c.same)).toBe(true);
    expect(first.checks.find((c) => c.table === "users")).toEqual({ table: "users", source: 3, target: 3, same: true });
    expect(firstOutput.lines).toContain("copied audit: 2 rows read, 2 written");
    expect(firstOutput.lines).toContain("check signing_keys: 1 rows in Postgres, 1 in hoie-database, the same");
  });

  test("values keep what they held", async () => {
    const user = (await stack.row(Query.table("users").key([alice])))!;
    expect(user.name).toBe("Alice Ünicode");
    expect(user.email).toBe("Alice@Example.com");
    expect((await stack.db.queryOne(Query.table("users").key([alice]).columns(["created_at"]))).get("created_at")).toEqual(new Timestamp(1772706030123456n));
    expect((await stack.row(Query.table("users").key([bot])))!.owner_id).toBe(owner);
    expect((await stack.db.queryOne(Query.table("totp").key([alice]).columns(["last_step"]))).bigint("last_step")).toBe(9007199254740993n);
    expect((await stack.row(Query.table("sessions").key([sessionId])))!).toMatchObject({ ip: "2001:db8::1", amr: ["pwd", "otp", "mfa"], user_agent: "Firefox" });
    expect((await stack.rows(Query.table("audit"))).map((r) => [r.id, r.ip, r.detail])).toEqual([
      [7, "192.0.2.1", { a: { y: null, z: [1, 2.5] }, b: 1 }],
      [42, null, {}],
    ]);
    expect((await stack.row(Query.table("refresh_tokens").key([sha256("r1")])))!.amr).toEqual([]);
    expect((await stack.row(Query.table("services").key(["notes"])))!).toMatchObject({ roles: ["reader", "admin"], mfa_roles: ["admin"], manages_own_members: true, held: true, app_password_scopes: [] });
    expect((await stack.row(Query.table("services_revision").key([true])))!.revision).toBe(7);
    expect((await stack.rows(Query.table("signing_keys")))[0]!.public_jwk).toEqual(jwk);
  });

  test("a second run writes nothing and checks the same", async () => {
    const io = output();
    const again = await migrateFromPostgres(src, stack.db, io);
    expect(again.ok).toBe(true);
    for (const line of io.lines.filter((l) => l.startsWith("copied ") && !l.startsWith("copied services_revision"))) expect(line).toMatch(/, 0 written$/);
  });

  test("a row the target has that Postgres doesn't fails the check", async () => {
    await stack.db.insert(Insert.into("throttle").set("key", "extra").set("window_start", new Date()).set("hits", 1));
    try {
      const io = output();
      const result = await migrateFromPostgres(src, stack.db, io);
      expect(result.ok).toBe(false);
      expect(result.checks.filter((c) => !c.same)).toEqual([{ table: "throttle", source: 1, target: 2, same: false }]);
      expect(io.errors).toEqual(["check throttle: 1 rows in Postgres, 2 in hoie-database, DIFFERENT"]);
    } finally {
      await stack.db.delete(Delete.from("throttle").key(["extra"]));
    }
  });

  test("the server starts on the copy: the same signing key, sessions and passwords", async () => {
    await stack.boot();
    expect((await stack.jwks()).keys).toEqual([jwk]);
    const browser = stack.browser();
    browser.cookies.set("__Host-auth", sessionToken);
    const me = await browser.request("/v1/me");
    expect(me.status).toBe(200);
    expect(await me.json()).toMatchObject({ id: alice, username: "alice" });
    const res = await stack.browser().signIn("owner", "correct horse battery");
    expect(res.status).toBe(303);
    // New rows count on from the copied ids.
    const id = (await stack.db.insert(Insert.into("audit").set("action", "test.next").returning(["id"]))).one().int("id");
    expect(id).toBeGreaterThan(42);
    expect((await stack.rows(Query.table("access").range(KeyRange.eq([alice]))))[0]).toMatchObject({ service: "notes", role: "reader" });
  });
});
