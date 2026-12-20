import { afterAll, beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import { SQL } from "bun";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { closeSync, existsSync, mkdtempSync, openSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ColumnDef, Delete, Insert, Json, KeyRange, Query, Timestamp, Type, type ast } from "@hoie/database-client";
import { b64u, enabled, hashPassword, newId, sha256, Stack, waitFor } from "../conformance/harness";
import {
  copyOrder,
  diff,
  Digest,
  fingerprint,
  keyOf,
  keyValues,
  literal,
  main,
  migrateFromPostgres,
  readState,
  selfReferences,
  sourceExpression,
  targetValue,
  writeState,
  type Output,
  type Source,
  type State,
} from "./migrate-from-postgres";

// The cutover's copy (scripts/migrate-from-postgres.ts). Its parts and its
// command line need nothing; the schema check needs a database server
// (TEST_DATABASE_URL); the copy itself, in one phase or two, needs a Postgres
// too (TEST_POSTGRES_URL, a database the test may make schemas in), and is
// skipped without one.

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

  test("a key is matched with Postgres escape strings, each backslash and quote doubled", () => {
    expect(literal("usr_abc")).toBe("E'usr_abc'");
    expect(literal("it's")).toBe("E'it''s'");
    expect(literal("a\\b")).toBe("E'a\\\\b'");
    expect(literal("\\x01ff")).toBe("E'\\\\x01ff'");
    expect(literal("'\\'")).toBe("E'''\\\\'''");
    expect(literal("")).toBe("E''");
  });

  test("a key only the second reading has is new, one whose xmin moved changed, one only the first has removed", () => {
    const before = new Map([
      ["a", 1],
      ["b", 2],
      ["c", 3],
      ["e", 9],
    ]);
    const after = new Map([
      ["a", 1],
      ["b", 5],
      ["d", 7],
      ["e", 9],
    ]);
    expect(diff(before, after)).toEqual({ added: ["d"], changed: ["b"], removed: ["c"] });
    expect(diff(before, before)).toEqual({ added: [], changed: [], removed: [] });
    expect(diff(new Map(), after)).toEqual({ added: ["a", "b", "d", "e"], changed: [], removed: [] });
    expect(diff(before, new Map())).toEqual({ added: [], changed: [], removed: ["a", "b", "c", "e"] });
  });

  test("a key is the same string from either side, and gives back the values it was made of", () => {
    const keyed: ast.TableSpec = {
      ...table("t"),
      columns: [column("s", { kind: "text" }), column("n", { kind: "int" }), column("b", { kind: "bytes" }), column("f", { kind: "bool" }), column("at", { kind: "timestamp" }), column("x", { kind: "text" })],
      primaryKey: ["s", "n", "b", "f", "at"],
    };
    // As the copy converts Postgres's values, and as the target gives them back.
    const fromPostgres = keyOf(keyed.columns.slice(0, 5).map((c, i) => targetValue(c, ["it's \\", "9007199254740993", "01ff", true, "7"][i])));
    const fromTarget = keyOf(["it's \\", 9007199254740993n, new Uint8Array([1, 255]), true, new Timestamp(7n)]);
    expect(fromPostgres).toBe(fromTarget);
    expect(fromTarget).toBe(String.raw`["it's \\","n9007199254740993","b01ff",true,"t7"]`);
    expect(keyValues(keyed, fromTarget)).toEqual(["it's \\", 9007199254740993n, Buffer.from([1, 255]), true, new Timestamp(7n)]);
    expect(keyOf([5])).toBe(keyOf([5n]));
    expect(() => keyValues(keyed, '["x"]')).toThrow('["x"] is not a key of t');
    expect(() => keyValues(keyed, '["x","5","b01",true,"t7"]')).toThrow("is not a key of t");
  });

  test("the schema's fingerprint follows the columns, their types and nullability, and the keys, not the tables' order", () => {
    const tables = [table("users", [], "owner_id"), table("sessions", ["users"])];
    const base = fingerprint(tables);
    expect(fingerprint([...tables].reverse())).toBe(base);
    const changed = (change: (t: ast.TableSpec) => ast.TableSpec) => fingerprint([change(tables[0]!), tables[1]!]);
    expect(changed((t) => ({ ...t, checks: [], indexes: [] }))).toBe(base);
    for (const change of [
      (t: ast.TableSpec) => ({ ...t, columns: [...t.columns, column("name", { kind: "text" })] }),
      (t: ast.TableSpec) => ({ ...t, columns: [column("id", { kind: "text" }, true)] }),
      (t: ast.TableSpec) => ({ ...t, columns: [column("id", { kind: "bytes" })] }),
      (t: ast.TableSpec) => ({ ...t, name: "people" }),
      (t: ast.TableSpec) => ({ ...t, primaryKey: ["id", "owner_id"] }),
      (t: ast.TableSpec) => ({ ...t, foreignKeys: [] }),
      (t: ast.TableSpec) => ({ ...t, foreignKeys: t.foreignKeys.map((fk) => ({ ...fk, onDelete: "cascade" as const })) }),
      (t: ast.TableSpec) => ({ ...t, foreignKeys: t.foreignKeys.map((fk) => ({ ...fk, refColumns: ["username"] })) }),
    ]) {
      expect(changed(change)).not.toBe(base);
    }
  });

  test("STATE reads back as it was written, and is refused in any other form", () => {
    const dir = mkdtempSync(join(tmpdir(), "auth-state-"));
    try {
      const path = join(dir, "state");
      const many = Array.from({ length: 1234 }, (_, i): [string, number] => [keyOf([`k${i}`]), i + 1]);
      const state: State = {
        schema: "abc",
        tables: new Map<string, [string, number][]>([
          [
            "users",
            [
              [keyOf(["usr_a"]), 7],
              [keyOf(['quote " and \\']), 4294967295],
            ],
          ],
          ["audit", many],
          ["empty", []],
        ]),
      };
      const fd = openSync(path, "w");
      writeState(fd, state);
      closeSync(fd);
      expect(readState(readFileSync(path, "utf8"))).toEqual(state);
      expect(readFileSync(path, "utf8")).toStartWith(String.raw`{"version":1,"schema":"abc","tables":{"users":[["[\"usr_a\"]",7],["[\"quote \\\" and \\\\\"]",4294967295]],"audit":[`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    expect(() => readState('{"version":1,"schema":"x"')).toThrow("STATE isn't JSON: run live again");
    expect(() => readState("[]")).toThrow("STATE isn't one live wrote: run live again");
    expect(() => readState('{"schema":"x","tables":{}}')).toThrow("STATE is of version none, and this script reads version 1: run live again");
    expect(() => readState('{"version":2,"schema":"x","tables":{}}')).toThrow("STATE is of version 2, and this script reads version 1: run live again");
    expect(() => readState('{"version":1,"tables":{}}')).toThrow("STATE isn't one live wrote: run live again");
    expect(() => readState('{"version":1,"schema":"x","tables":{"users":[["k"]]}}')).toThrow("STATE's rows of users aren't as live writes them: run live again");
    expect(() => readState('{"version":1,"schema":"x","tables":{"users":[["k","7"]]}}')).toThrow("STATE's rows of users aren't as live writes them");
  });
});

describe("its command line", () => {
  test.each([[["copy"]], [["live"]], [["sync"]], [["live", ""]], [["sync", "state", "more"]]])("%j is refused with the usage", async (args) => {
    const io = output();
    expect(await main(args, { SOURCE_POSTGRES_URL: "postgres://x", TARGET_DATABASE_URL: "database://x" }, io)).toBe(2);
    expect(io.errors[0]).toStartWith("usage: bun scripts/migrate-from-postgres.ts ");
    expect(io.errors).toHaveLength(4);
    expect(io.lines).toEqual([]);
  });

  test("without both URLs it doesn't start", async () => {
    const io = output();
    expect(await main(["live", "state"], { SOURCE_POSTGRES_URL: "postgres://x" }, io)).toBe(2);
    expect(io.errors).toEqual(["SOURCE_POSTGRES_URL and TARGET_DATABASE_URL must both be set"]);
  });

  test("run as a command, it exits 2 with the usage on stderr", async () => {
    const proc = Bun.spawn([process.execPath, join(import.meta.dir, "migrate-from-postgres.ts"), "sync"], { env: { PATH: process.env.PATH }, stdout: "pipe", stderr: "pipe" });
    const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
    expect(code).toBe(2);
    expect(stderr).toStartWith("usage: bun scripts/migrate-from-postgres.ts ");
    expect(stdout).toBe("");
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
    expect((await stack.rows(Query.table("audit").whole())).map((r) => [r.id, r.ip, r.detail])).toEqual([
      [7, "192.0.2.1", { a: { y: null, z: [1, 2.5] }, b: 1 }],
      [42, null, {}],
    ]);
    expect((await stack.row(Query.table("refresh_tokens").key([sha256("r1")])))!.amr).toEqual([]);
    expect((await stack.row(Query.table("services").key(["notes"])))!).toMatchObject({ roles: ["reader", "admin"], mfa_roles: ["admin"], manages_own_members: true, held: true, app_password_scopes: [] });
    expect((await stack.row(Query.table("services_revision").key([true])))!.revision).toBe(7);
    expect((await stack.rows(Query.table("signing_keys").whole()))[0]!.public_jwk).toEqual(jwk);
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

describe.skipIf(!enabled || !TEST_POSTGRES_URL)("a copy in two phases", () => {
  const user = (n: number | string) => `usr_${String(n).padStart(26, "0")}`;
  const botOf = (n: number) => `usr_b${String(n).padStart(25, "0")}`;
  const session = (n: number | string) => `ses_${String(n).padStart(26, "0")}`;
  const dave = user("dave");

  // Rows in every table: 300 people, bots 1 to 20 owned by people 1 to 20,
  // two sessions each (session n is person n % 300 + 1's) with a refresh
  // token, invites accepted by the odd-numbered people, 1500 audit rows.
  const FILL = String.raw`
    INSERT INTO users (id, username, name, email, email_verified_at, password_hash, created_at)
      SELECT 'usr_' || lpad(g::text, 26, '0'), 'user-' || g, 'User ' || g, 'user' || g || '@example.com', CASE WHEN g % 2 = 0 THEN now() END, '$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaA', now() - g * interval '1 minute'
      FROM generate_series(1, 300) g;
    INSERT INTO users (id, username, kind, owner_id) SELECT 'usr_b' || lpad(g::text, 25, '0'), 'bot-' || g, 'bot', 'usr_' || lpad(g::text, 26, '0') FROM generate_series(1, 20) g;
    INSERT INTO identities (provider, subject, user_id) SELECT 'apple', 'sub.' || g, 'usr_' || lpad(g::text, 26, '0') FROM generate_series(1, 300, 3) g;
    INSERT INTO access (user_id, service, role, granted_by) SELECT 'usr_' || lpad(g::text, 26, '0'), 'notes', 'reader', 'host-cli' FROM generate_series(1, 300) g;
    INSERT INTO totp (user_id, secret_enc, last_step) SELECT 'usr_' || lpad(g::text, 26, '0'), sha256(('t' || g)::bytea), g FROM generate_series(1, 300, 5) g;
    INSERT INTO passkeys (id, user_id, credential_id, public_key, sign_count, name) SELECT 'pk_' || g, 'usr_' || lpad(g::text, 26, '0'), sha256(('pk' || g)::bytea), sha256(('pub' || g)::bytea), g, 'Key ' || g FROM generate_series(1, 300, 4) g;
    INSERT INTO recovery_codes (user_id, code_hash, used_at) SELECT 'usr_' || lpad((g % 300 + 1)::text, 26, '0'), sha256(('rc' || g)::bytea), CASE WHEN g % 3 = 0 THEN now() END FROM generate_series(1, 600) g;
    INSERT INTO sessions (id, user_id, token_hash, auth_time, amr, ip, user_agent, expires_at, ends_at)
      SELECT 'ses_' || lpad(g::text, 26, '0'), 'usr_' || lpad((g % 300 + 1)::text, 26, '0'), sha256(('s' || g)::bytea), now(), '{pwd,otp}', ('192.0.2.' || (g % 250))::inet, 'Firefox', now() + interval '7 days', now() + interval '30 days'
      FROM generate_series(1, 600) g;
    INSERT INTO refresh_tokens (token_hash, family_id, session_id, user_id, client_id, expires_at, amr)
      SELECT sha256(('r' || g)::bytea), 'fam_' || g, 'ses_' || lpad(g::text, 26, '0'), 'usr_' || lpad((g % 300 + 1)::text, 26, '0'), 'notes', now() + interval '1 day', '{pwd}' FROM generate_series(1, 600) g;
    INSERT INTO auth_codes (code_hash, client_id, session_id, redirect_uri, code_challenge, expires_at)
      SELECT sha256(('c' || g)::bytea), 'notes', 'ses_' || lpad(g::text, 26, '0'), 'https://notes.example.com/cb', 'abc', now() FROM generate_series(1, 600, 10) g;
    INSERT INTO credentials (id, user_id, kind, service, scopes, name, secret_hash) SELECT 'key_' || g, 'usr_b' || lpad(g::text, 25, '0'), 'api_key', 'notes', '{notes:read}', 'CI', sha256(('k' || g)::bytea) FROM generate_series(1, 20) g;
    INSERT INTO client_secrets (client_id, secret_hash) VALUES ('notes', sha256('s1'::bytea)), ('notes', sha256('s2'::bytea));
    INSERT INTO invites (id, email, service, role, token_hash, invited_by, expires_at, accepted_by, accepted_at)
      SELECT 'inv_' || g, 'user' || g || '@example.com', 'notes', 'reader', sha256(('i' || g)::bytea), 'host-cli', now(), 'usr_' || lpad(g::text, 26, '0'), now() FROM generate_series(1, 300, 2) g;
    INSERT INTO one_time_tokens (token_hash, purpose, user_id, email, expires_at) SELECT sha256(('o' || g)::bytea), 'verify_email', 'usr_' || lpad(g::text, 26, '0'), 'user' || g || '@example.com', now() FROM generate_series(1, 300, 7) g;
    INSERT INTO signing_keys (kid, public_jwk, private_key_enc, publish_at, sign_from) SELECT 'kid' || g, jsonb_build_object('kid', 'kid' || g, 'kty', 'OKP'), sha256(('sk' || g)::bytea), now(), now() FROM generate_series(1, 3) g;
    INSERT INTO outbox (service, token, attempts) SELECT 'notes', 'eyJ.' || g, g % 3 FROM generate_series(1, 200) g;
    INSERT INTO audit (actor, action, user_id, ip, detail) SELECT 'usr_' || lpad((g % 300 + 1)::text, 26, '0'), 'login.ok', 'usr_' || lpad((g % 300 + 1)::text, 26, '0'), '192.0.2.1', jsonb_build_object('n', g) FROM generate_series(1, 1500) g;
    INSERT INTO throttle (key, window_start, hits) VALUES ('ip:192.0.2.1:login', now(), 3), ($$user:it's a \ key$$, now(), 1);
    INSERT INTO services (name, roles, mfa_roles, signup, created_by) VALUES ('notes', '{reader,admin}', '{admin}', 'invite', 'host-cli'), ('wiki', '{member}', '{}', 'open', 'host-cli');
    INSERT INTO clients (id, service, type, redirect_uris) VALUES ('notes', 'notes', 'confidential', '{https://notes.example.com/cb}'), ('wiki', 'wiki', 'public', '{com.example.wiki:/cb}');
    UPDATE services_revision SET revision = 3;
  `;

  interface Cutover {
    url: string;
    pg: SQL;
    stack: Stack;
    state: string;
    run(...args: string[]): Promise<{ code: number; lines: string[]; errors: string[] }>;
    close(): Promise<void>;
  }

  // A schema of its own in TEST_POSTGRES_URL's database, as auth had it
  // (changed by `alter`) and filled, and a target with auth's schema; the
  // script run on both as the cutover runs it.
  async function cutover(alter?: (pg: SQL) => Promise<unknown>): Promise<Cutover> {
    const schema = `m_${randomBytes(6).toString("hex")}`;
    const url = new URL(TEST_POSTGRES_URL!);
    url.searchParams.set("search_path", schema);
    const stack = await Stack.start({ start: false, services: null });
    const admin = new SQL(TEST_POSTGRES_URL!, { max: 1 });
    const pg = new SQL(url.href, { max: 1 });
    const close = async () => {
      await pg.close();
      await admin.unsafe(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
      await admin.close();
      await stack.stop();
    };
    try {
      await admin.unsafe(`CREATE SCHEMA ${schema}`);
      expect((await stack.cli(["migrate"])).code).toBe(0);
      await pg.unsafe(readFileSync(join(import.meta.dir, "postgres-schema.sql"), "utf8"));
      await alter?.(pg);
      await pg.unsafe(FILL);
    } catch (e) {
      await close();
      throw e;
    }
    const env = { SOURCE_POSTGRES_URL: url.href, TARGET_DATABASE_URL: stack.databaseUrl };
    return {
      url: url.href,
      pg,
      stack,
      state: join(stack.dir, "state.json"),
      close,
      run: async (...args) => {
        const io = output();
        const code = await main(args, env, io);
        return { code, lines: io.lines, errors: io.errors };
      },
    };
  }

  // The tables whose rows differ between Postgres and the target, by the
  // copy's digest of every row.
  async function differences(c: Cutover): Promise<string[]> {
    const out: string[] = [];
    for (const t of await c.stack.db.describe()) {
      const from = new Digest();
      const rows = (await c.pg.unsafe(`SELECT ${t.columns.map((col) => sourceExpression(t.name, col)).join(", ")} FROM "${t.name}"`)) as Record<string, unknown>[];
      for (const row of rows) from.add(t.columns.map((col) => targetValue(col, row[col.name])));
      const to = new Digest();
      for (const row of await c.stack.db.query(Query.table(t.name).whole())) to.add(t.columns.map((col) => row.get(col.name)));
      if (from.count !== to.count || from.value !== to.value) out.push(`${t.name}: ${from.count} rows in Postgres, ${to.count} in hoie-database`);
    }
    return out;
  }

  const syncLines = (lines: string[]) => lines.filter((l) => l.startsWith("sync "));

  test("live, then sync with nothing changed: nothing new, changed or removed", async () => {
    const c = await cutover();
    try {
      const live = await c.run("live", c.state);
      expect(live.errors).toEqual([]);
      expect(live.code).toBe(0);
      expect(live.lines).toContain("check users: 320 rows in Postgres, 320 in hoie-database, the same");
      expect(live.lines.at(-1)).toBe(`wrote ${c.state}: the keys and xmins of 4640 rows`);
      expect(statSync(c.state).mode & 0o777).toBe(0o600);
      expect(existsSync(`${c.state}.tmp`)).toBe(false);
      const state = readState(readFileSync(c.state, "utf8"));
      expect(state.tables.size).toBe(20);
      expect(state.tables.get("users")).toHaveLength(320);
      expect(state.tables.get("users")!.map(([key]) => key)).toContain(keyOf([user(1)]));

      const sync = await c.run("sync", c.state);
      expect(sync.errors).toEqual([]);
      expect(sync.code).toBe(0);
      expect(syncLines(sync.lines)).toHaveLength(20);
      for (const line of syncLines(sync.lines)) expect(line).toMatch(/^sync [a-z_]+: 0 new, 0 changed, 0 removed$/);
      expect(sync.lines).toContain("check audit: 1500 rows in Postgres, 1500 in hoie-database, the same");
      expect(sync.lines.at(-1)).toBe("every change copied and the same: 20 tables, 0 new, 0 changed, 0 removed");
    } finally {
      await c.close();
    }
  });

  test("live, then rows added, changed and removed in Postgres: the sync leaves the target the same as Postgres", async () => {
    const c = await cutover();
    try {
      expect((await c.run("live", c.state)).code).toBe(0);
      await c.pg.unsafe(String.raw`
        -- A new parent with new children, in two pairs of tables.
        INSERT INTO users (id, username, email) VALUES ('${dave}', 'dave', 'dave@example.com');
        INSERT INTO sessions (id, user_id, token_hash, auth_time, amr, expires_at, ends_at) VALUES ('${session("dave")}', '${dave}', sha256('sdave'::bytea), now(), '{pwd}', now() + interval '1 day', now() + interval '2 days');
        INSERT INTO refresh_tokens (token_hash, family_id, session_id, user_id, client_id, expires_at) VALUES (sha256('rdave'::bytea), 'fam_dave', '${session("dave")}', '${dave}', 'notes', now() + interval '1 day');
        INSERT INTO access (user_id, service, role, granted_by) VALUES ('${dave}', 'notes', 'reader', 'host-cli');
        INSERT INTO services (name, roles, mfa_roles, signup, created_by) VALUES ('tasks', '{user}', '{}', 'open', 'host-cli');
        INSERT INTO clients (id, service, type, redirect_uris) VALUES ('tasks-ios', 'tasks', 'public', '{com.example.tasks:/cb}');
        INSERT INTO audit (action) VALUES ('test.sync'), ('test.sync');
        INSERT INTO outbox (service, token) VALUES ('tasks', 'eyJ.new');
        -- Changes, one of them to a self-reference, to the new row; one writes the same values again.
        UPDATE users SET owner_id = '${dave}' WHERE id = '${botOf(1)}';
        UPDATE users SET name = 'Renamed' WHERE id = '${user(2)}';
        UPDATE users SET updated_at = updated_at WHERE id = '${user(9)}';
        UPDATE sessions SET last_seen_at = now() + interval '1 second' WHERE id = '${session(3)}';
        UPDATE throttle SET hits = hits + 1 WHERE key = $$user:it's a \ key$$;
        UPDATE services_revision SET revision = revision + 1;
        UPDATE audit SET detail = '{"edited": true}' WHERE id = 10;
        -- Parents whose children Postgres removed with them, or set to null (person 25's invite).
        DELETE FROM users WHERE id = '${user(25)}';
        DELETE FROM services WHERE name = 'wiki';
        DELETE FROM audit WHERE id = 20;
        DELETE FROM outbox WHERE id = 30;
        DELETE FROM throttle WHERE key = 'ip:192.0.2.1:login';
        -- Rows removed, and others that take their unique values: a username and
        -- an email (in another case), a session's token hash, a passkey's credential.
        DELETE FROM users WHERE id = '${user(41)}';
        INSERT INTO users (id, username, email) VALUES ('${user("new41")}', 'user-41', 'USER41@example.com');
        INSERT INTO sessions (id, user_id, token_hash, auth_time, amr, expires_at, ends_at) VALUES ('${session("new41")}', '${user("new41")}', sha256('s40'::bytea), now(), '{pwd}', now() + interval '1 day', now() + interval '2 days');
        DELETE FROM passkeys WHERE id = 'pk_9';
        INSERT INTO passkeys (id, user_id, credential_id, public_key, name) VALUES ('pk_new', '${user(10)}', sha256('pk9'::bytea), sha256('pubnew'::bytea), 'New');
        -- Children moved to a new parent, then their old parent removed: an API
        -- key from bot 7, and bot 8 from its owner, whose foreign key restricts.
        UPDATE credentials SET user_id = '${dave}' WHERE id = 'key_7';
        DELETE FROM users WHERE id = '${botOf(7)}';
        UPDATE users SET owner_id = '${dave}' WHERE id = '${botOf(8)}';
        DELETE FROM users WHERE id = '${user(8)}';
      `);

      const sync = await c.run("sync", c.state);
      expect(sync.errors).toEqual([]);
      expect(sync.code).toBe(0);
      const lines = syncLines(sync.lines);
      expect(lines).toContain("sync users: 2 new, 4 changed, 4 removed");
      expect(lines).toContain("sync sessions: 2 new, 1 changed, 6 removed");
      expect(lines).toContain("sync refresh_tokens: 1 new, 0 changed, 6 removed");
      expect(lines).toContain("sync passkeys: 1 new, 0 changed, 3 removed");
      expect(lines).toContain("sync invites: 0 new, 2 changed, 0 removed");
      expect(lines).toContain("sync credentials: 0 new, 1 changed, 0 removed");
      expect(lines).toContain("sync clients: 1 new, 0 changed, 1 removed");
      expect(lines).toContain("sync throttle: 0 new, 1 changed, 1 removed");
      expect(lines).toContain("sync audit: 2 new, 1 changed, 1 removed");
      expect(lines).toContain("sync services_revision: 0 new, 1 changed, 0 removed");
      expect(lines).toContain("sync access: 1 new, 0 changed, 3 removed");
      expect(lines).toContain("sync recovery_codes: 0 new, 0 changed, 6 removed");
      expect(lines).toContain("sync auth_codes: 0 new, 0 changed, 0 removed");
      expect(sync.lines.at(-1)).toBe("every change copied and the same: 20 tables, 12 new, 11 changed, 36 removed");
      expect(await differences(c)).toEqual([]);
      expect((await c.stack.row(Query.table("users").key([botOf(8)])))!.owner_id).toBe(dave);
      expect((await c.stack.row(Query.table("credentials").key(["key_7"])))!.user_id).toBe(dave);

      // New rows count on from the ids the sync wrote, as they do after the copy.
      expect((await c.stack.db.insert(Insert.into("audit").set("action", "test.next").returning(["id"]))).one().int("id")).toBeGreaterThan(1502);
      expect((await c.stack.db.insert(Insert.into("outbox").set("service", "notes").set("token", "eyJ.next").returning(["id"]))).one().int("id")).toBeGreaterThan(201);
    } finally {
      await c.close();
    }
  });

  test("rows written while live reads are copied by the sync", async () => {
    const c = await cutover();
    const writer = new SQL(c.url, { max: 1 });
    // Each kind of write in turn, on rows the turn's number picks.
    const pick = (rows: string, i: number) => `(SELECT id FROM ${rows} ORDER BY md5(id::text || '${i}') LIMIT 1)`;
    const writes = [
      (i: number) =>
        `INSERT INTO users (id, username, email) VALUES ('usr_w${i}', 'writer-${i}', 'writer${i}@example.com');
         INSERT INTO sessions (id, user_id, token_hash, auth_time, amr, expires_at, ends_at) VALUES ('ses_w${i}', 'usr_w${i}', sha256('w${i}'::bytea), now(), '{pwd}', now() + interval '1 day', now() + interval '2 days')`,
      (i: number) => `UPDATE users SET name = 'Name ${i}' WHERE id = ${pick("users", i)}`,
      (i: number) => `DELETE FROM sessions WHERE id = ${pick("sessions", i)}`,
      (i: number) => `INSERT INTO audit (action, detail) VALUES ('writer', '{"i": ${i}}')`,
      (i: number) => `UPDATE audit SET detail = '{"edited": ${i}}' WHERE id = ${pick("audit", i)}`,
      (i: number) => `DELETE FROM audit WHERE id = ${pick("audit", i)}`,
      (i: number) => `UPDATE users SET owner_id = ${pick("users WHERE kind = 'person'", i)} WHERE id = ${pick("users WHERE kind = 'bot'", i)}`,
      (i: number) => `DELETE FROM users WHERE id = ${pick("users u WHERE kind = 'person' AND NOT EXISTS (SELECT FROM users b WHERE b.owner_id = u.id)", i)}`,
      () => "UPDATE services_revision SET revision = revision + 1",
    ];
    let done = 0;
    let stop = false;
    const writing = (async () => {
      for (let i = 0; !stop; i += 1) {
        await writer.unsafe(writes[i % writes.length]!(i));
        done += 1;
      }
    })();
    try {
      await waitFor(() => done >= writes.length, "the writer to start");
      const before = done;
      const live = await c.run("live", c.state);
      const during = done - before;
      stop = true;
      await writing;
      expect(live.errors).toEqual([]);
      expect(live.code).toBe(0);
      // Every kind of write, several times over, while live read.
      expect(during).toBeGreaterThan(3 * writes.length);

      const sync = await c.run("sync", c.state);
      expect(sync.errors).toEqual([]);
      expect(sync.code).toBe(0);
      const [, added, changed, removed] = /^every change copied and the same: 20 tables, (\d+) new, (\d+) changed, (\d+) removed$/.exec(sync.lines.at(-1)!)!.map(Number);
      expect([added! > 0, changed! > 0, removed! > 0]).toEqual([true, true, true]);
      expect(await differences(c)).toEqual([]);
    } finally {
      stop = true;
      await writing.catch(() => {});
      await writer.close();
      await c.close();
    }
  });

  test("two rows that swapped a unique value fail the sync, both named", async () => {
    const c = await cutover();
    try {
      expect((await c.run("live", c.state)).code).toBe(0);
      await c.pg.unsafe(
        `BEGIN; UPDATE users SET username = 'swapping' WHERE id = '${user(1)}'; UPDATE users SET username = 'user-1' WHERE id = '${user(2)}'; UPDATE users SET username = 'user-2' WHERE id = '${user(1)}'; COMMIT`,
      );
      const sync = await c.run("sync", c.state);
      expect(sync.code).toBe(1);
      expect(sync.errors).toEqual([
        `couldn't write users id=${user(1)}: a row of "users" with this key already exists (users_username_key)`,
        `couldn't write users id=${user(2)}: a row of "users" with this key already exists (users_username_key)`,
        "2 changes couldn't be applied",
      ]);
      expect(syncLines(sync.lines)).toContain("sync users: 0 new, 2 changed, 0 removed");
      expect(sync.lines.filter((l) => l.startsWith("check ") || l.startsWith("every "))).toEqual([]);
    } finally {
      await c.close();
    }
  });

  test("a target that isn't as live left it fails the sync's check", async () => {
    const c = await cutover();
    try {
      expect((await c.run("live", c.state)).code).toBe(0);
      // A row gone, and in another table a row gone and one in its place.
      await c.stack.db.delete(Delete.from("audit").key([700]));
      await c.stack.db.delete(Delete.from("throttle").key(["ip:192.0.2.1:login"]));
      await c.stack.db.insert(Insert.into("throttle").set("key", "extra").set("window_start", new Date()).set("hits", 1));
      const sync = await c.run("sync", c.state);
      expect(sync.code).toBe(1);
      expect(sync.errors).toEqual([
        "check audit: 1500 rows in Postgres, 1499 in hoie-database, DIFFERENT",
        "check throttle: 2 rows in Postgres, 2 in hoie-database, DIFFERENT",
        "2 of 20 tables differ",
      ]);
    } finally {
      await c.close();
    }
  });

  test("a STATE missing, unreadable, of another version or from another schema stops the sync before it writes", async () => {
    const c = await cutover();
    try {
      expect((await c.run("live", c.state)).code).toBe(0);
      await c.pg.unsafe(`UPDATE users SET name = 'Renamed' WHERE id = '${user(2)}'`);
      const none = join(c.stack.dir, "none.json");
      const bad = join(c.stack.dir, "bad.json");
      const text = readFileSync(c.state, "utf8");
      const refusals: [string, () => void, string][] = [
        [none, () => {}, `there is no STATE at ${none}: run live first`],
        [c.stack.dir, () => {}, `${c.stack.dir}: EISDIR: illegal operation on a directory, read`],
        [bad, () => writeFileSync(bad, text.slice(0, 200)), `${bad}: STATE isn't JSON: run live again`],
        [bad, () => writeFileSync(bad, text.replace('{"version":1,', '{"version":2,')), `${bad}: STATE is of version 2, and this script reads version 1: run live again`],
      ];
      for (const [path, arrange, error] of refusals) {
        arrange();
        expect(await c.run("sync", path)).toEqual({ code: 2, lines: [], errors: [error] });
      }
      // The target has a column it didn't have when live ran.
      await c.stack.db.addColumn("throttle", new ColumnDef("note", Type.Text).nullable());
      expect(await c.run("sync", c.state)).toEqual({ code: 2, lines: [], errors: ["STATE is from another schema: run live again"] });
      expect((await c.stack.row(Query.table("users").key([user(2)])))!.name).toBe("User 2");
    } finally {
      await c.close();
    }
  });

  test("a Postgres without one of the target's foreign keys stops live before it writes anything", async () => {
    const c = await cutover((pg) => pg.unsafe("ALTER TABLE invites DROP CONSTRAINT invites_accepted_by_fkey"));
    try {
      expect(await c.run("live", c.state)).toEqual({
        code: 2,
        lines: [],
        errors: ["the schemas differ, so nothing was copied:\n  - Postgres has no foreign key invites (accepted_by) references users (id), which the target has"],
      });
      expect(existsSync(c.state)).toBe(false);
      expect(existsSync(`${c.state}.tmp`)).toBe(false);
      const counts = await Promise.all((await c.stack.db.describe()).map(async (t) => [t.name, (await c.stack.db.query(Query.table(t.name).whole())).length] as const));
      expect(counts.filter(([, n]) => n > 0)).toEqual([["services_revision", 1]]);
      expect((await c.stack.row(Query.table("services_revision").key([true])))!.revision).toBe(0);
    } finally {
      await c.close();
    }
  });

  // The target's tables that hold rows: only the row its schema starts with
  // when nothing was copied.
  const filled = async (c: Cutover) =>
    (await Promise.all((await c.stack.db.describe()).map(async (t) => [t.name, (await c.stack.db.query(Query.table(t.name).whole())).length] as const))).filter(([, n]) => n > 0);

  test("rows with NULL in a column the target requires stop live before it writes anything, each column named", async () => {
    const c = await cutover();
    try {
      // A Postgres made by older code, looser than the schema it was given.
      await c.pg.unsafe("ALTER TABLE users ALTER COLUMN name DROP NOT NULL, ALTER COLUMN kind DROP NOT NULL");
      await c.pg.unsafe("UPDATE users SET name = NULL WHERE username IN ('user-1', 'user-2')");
      await c.pg.unsafe("UPDATE users SET kind = NULL WHERE username = 'user-3'");
      expect(await c.run("live", c.state)).toEqual({
        code: 2,
        lines: [],
        errors: [
          "the schemas differ, so nothing was copied:\n  - the source has 2 rows with no users.name, which the target requires\n  - the source has 1 row with no users.kind, which the target requires",
        ],
      });
      expect(existsSync(c.state)).toBe(false);
      expect(await filled(c)).toEqual([["services_revision", 1]]);
      // So does the copy in one phase.
      const io = output();
      await expect(migrateFromPostgres({ query: async (sql) => (await c.pg.unsafe(sql)) as Record<string, unknown>[] }, c.stack.db, io)).rejects.toThrow(
        "the source has 2 rows with no users.name, which the target requires",
      );
      expect(io.lines).toEqual([]);
      expect(await filled(c)).toEqual([["services_revision", 1]]);
    } finally {
      await c.close();
    }
  });

  test("a NULL list in a column the target requires is copied as an empty list", async () => {
    const c = await cutover();
    try {
      await c.pg.unsafe("ALTER TABLE sessions ALTER COLUMN amr DROP NOT NULL");
      await c.pg.unsafe(`UPDATE sessions SET amr = NULL WHERE id = 'ses_${"1".padStart(26, "0")}'`);
      const live = await c.run("live", c.state);
      expect(live.errors).toEqual([]);
      expect(live.code).toBe(0);
      expect(await differences(c)).toEqual([]);
      expect((await c.stack.row(Query.table("sessions").key([`ses_${"1".padStart(26, "0")}`])))!.amr).toEqual([]);
    } finally {
      await c.close();
    }
  });

  test("a NULL in a column the target requires that appears after live stops the sync before it writes", async () => {
    const c = await cutover();
    try {
      expect((await c.run("live", c.state)).code).toBe(0);
      await c.pg.unsafe("ALTER TABLE users ALTER COLUMN name DROP NOT NULL");
      await c.pg.unsafe(`UPDATE users SET name = NULL WHERE id = '${user(1)}'`);
      await c.pg.unsafe(`UPDATE users SET name = 'Changed' WHERE id = '${user(2)}'`);
      expect(await c.run("sync", c.state)).toEqual({
        code: 2,
        lines: [],
        errors: ["the schemas differ, so nothing was copied:\n  - the source has 1 row with no users.name, which the target requires"],
      });
      expect((await c.stack.row(Query.table("users").key([user(1)])))!.name).toBe("User 1");
      expect((await c.stack.row(Query.table("users").key([user(2)])))!.name).toBe("User 2");
    } finally {
      await c.close();
    }
  });
});
