// Copies auth's data from Postgres (SOURCE_POSTGRES_URL) into hoie-database
// (TARGET_DATABASE_URL), once, at the cutover.
//
//   SOURCE_POSTGRES_URL=postgres://auth:...@127.0.0.1:5432/auth \
//   TARGET_DATABASE_URL=database://auth:...@127.0.0.1:5454 \
//   bun scripts/migrate-from-postgres.ts
//
// The target's schema must be in place and its tables empty: run
// `auth cli migrate` on TARGET_DATABASE_URL first, and not the server, which
// would make a signing key of its own. Stop every copy of the server before:
// the source must not change while it is read.
//
// What it copies is read from the target's schema (src/schema.rs), so it
// follows the schema without a list of its own: every table, every column,
// parents before the tables whose foreign keys point at them. A column that
// points at its own table (users.owner_id) is written in a second pass. Each
// value is read from Postgres in a form that keeps it exactly: timestamps to
// the microsecond, bytea as hex, arrays and jsonb as JSON, inet as the bare
// address the server now stores. Rows already in the target are left as they
// are, so a run that stopped part way can be run again.
//
// Then it checks every table: the same number of rows on both sides, and the
// same rows, by a digest of their values that doesn't depend on their order.
// It exits 0 when every table matches, 1 when one doesn't, 2 when it can't
// start, and changes nothing in Postgres.

import { Client, type Db, Insert, Json, json, PRIMARY, Query, Timestamp, Update, type Value } from "@hoie/database-client";
import type { ast } from "@hoie/database-client";
import { SQL } from "bun";
import { createHash } from "node:crypto";

// Tables Postgres had that hoie-database doesn't, on purpose.
export const LEFT_BEHIND = ["schema_migrations"];

// Columns that were inet in Postgres and are text now.
const INET = new Set(["sessions.ip", "audit.ip"]);

// Tables whose one row the target's schema already holds: copied over it.
const OVERWRITTEN = new Set(["services_revision"]);

const PAGE = 500;
const BATCH = 100;

export interface Source {
  // Runs a statement on Postgres; its rows as objects.
  query(sql: string): Promise<Record<string, unknown>[]>;
}

export interface Output {
  out(line: string): void;
  err(line: string): void;
}

type Table = ast.TableSpec;
type Column = ast.ColumnSpec;

const ident = (name: string) => `"${name.replace(/"/g, '""')}"`;

// The tables in an order that puts each after the tables its foreign keys
// point at; ties by name, so the order is the same every run.
export function copyOrder(tables: Table[]): Table[] {
  const out: Table[] = [];
  const placed = new Set<string>();
  let left = [...tables].sort((a, b) => (a.name < b.name ? -1 : 1));
  while (left.length) {
    const ready = left.filter((t) => t.foreignKeys.every((fk) => fk.refTable === t.name || placed.has(fk.refTable)));
    if (!ready.length) throw new Error(`the foreign keys of ${left.map((t) => t.name).join(", ")} form a cycle`);
    for (const t of ready) {
      out.push(t);
      placed.add(t.name);
    }
    left = left.filter((t) => !placed.has(t.name));
  }
  return out;
}

// The columns of `table` that point at the table itself: written after
// every row is in.
export function selfReferences(table: Table): string[] {
  return table.foreignKeys.filter((fk) => fk.refTable === table.name).flatMap((fk) => fk.columns);
}

// How a column is read from Postgres: as text where the driver would lose
// something (a bigint's digits, a timestamp's microseconds), bytea as hex,
// arrays and jsonb as their JSON.
export function sourceExpression(table: string, column: Column): string {
  const c = ident(column.name);
  if (INET.has(`${table}.${column.name}`)) return `host(${c}) AS ${c}`;
  switch (column.type.kind) {
    case "int":
      return `${c}::text AS ${c}`;
    case "timestamp":
      return `(extract(epoch FROM ${c}) * 1000000)::numeric(20, 0)::text AS ${c}`;
    case "bytes":
      return `encode(${c}, 'hex') AS ${c}`;
    case "json":
      return `${c}::text AS ${c}`;
    case "list":
      return `to_json(${c})::text AS ${c}`;
    case "text":
    case "bool":
      return c;
    default:
      throw new Error(`${table}.${column.name}: no way to read a ${column.type.kind} from Postgres`);
  }
}

// A value as Postgres gave it (see sourceExpression), as the target stores it.
export function targetValue(column: Column, raw: unknown): Value {
  if (raw === null || raw === undefined) {
    // A NULL array where the column now has none holds no items.
    if (column.type.kind === "list" && !column.nullable) return [];
    return null;
  }
  switch (column.type.kind) {
    case "int":
      return BigInt(raw as string);
    case "timestamp":
      return new Timestamp(BigInt(raw as string));
    case "bytes":
      return Buffer.from(raw as string, "hex");
    case "json":
      return json(JSON.parse(raw as string));
    case "list":
      return JSON.parse(raw as string) as string[];
    case "bool":
      return Boolean(raw);
    default:
      return String(raw);
  }
}

// A value in one form whichever side it came from, for the digest.
function canonical(value: unknown): unknown {
  if (value === null || value === undefined) return null;
  if (value instanceof Timestamp) return `t${value.micros}`;
  if (value instanceof Uint8Array) return `b${Buffer.from(value).toString("hex")}`;
  if (typeof value === "bigint" || typeof value === "number") return `n${value}`;
  if (value instanceof Json) return canonical(value.value);
  if (Array.isArray(value)) return value.map(canonical);
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return Object.fromEntries(entries.map(([k, v]) => [k, canonical(v)]));
  }
  return value;
}

// A digest of a table's rows that doesn't depend on their order.
export class Digest {
  #rows: string[] = [];

  add(values: unknown[]): void {
    this.#rows.push(createHash("sha256").update(JSON.stringify(values.map(canonical))).digest("hex"));
  }

  get count(): number {
    return this.#rows.length;
  }

  get value(): string {
    return createHash("sha256").update(this.#rows.sort().join("\n")).digest("hex");
  }
}

// What the source has that the target's schema doesn't, or lacks: either
// would leave data behind or fail the copy, so nothing is copied.
async function compareSchemas(source: Source, tables: Table[]): Promise<string[]> {
  const rows = await source.query(
    "SELECT c.table_name, c.column_name FROM information_schema.columns c JOIN information_schema.tables t USING (table_schema, table_name) WHERE c.table_schema = current_schema() AND t.table_type = 'BASE TABLE'",
  );
  const sourceColumns = new Map<string, Set<string>>();
  for (const r of rows) {
    const table = String(r.table_name);
    if (!sourceColumns.has(table)) sourceColumns.set(table, new Set());
    sourceColumns.get(table)!.add(String(r.column_name));
  }
  const problems: string[] = [];
  for (const name of [...sourceColumns.keys()].sort()) {
    if (!tables.some((t) => t.name === name) && !LEFT_BEHIND.includes(name)) problems.push(`the source has a table ${name} the target doesn't`);
  }
  for (const table of tables) {
    const have = sourceColumns.get(table.name);
    if (!have) {
      problems.push(`the source has no table ${table.name}`);
      continue;
    }
    const want = new Set(table.columns.map((c) => c.name));
    for (const c of [...have].sort()) if (!want.has(c)) problems.push(`the source has a column ${table.name}.${c} the target doesn't`);
    for (const c of [...want].sort()) if (!have.has(c)) problems.push(`the source has no column ${table.name}.${c}`);
  }
  return problems;
}

async function copyTable(source: Source, target: Db, table: Table, io: Output): Promise<{ read: number; inserted: number; digest: Digest }> {
  const columns = table.columns;
  const names = columns.map((c) => c.name);
  const deferred = selfReferences(table);
  const later: { key: Value[]; values: Value[] }[] = [];
  const digest = new Digest();
  const select = `SELECT ${columns.map((c) => sourceExpression(table.name, c)).join(", ")} FROM ${ident(table.name)} ORDER BY ${table.primaryKey.map(ident).join(", ")}`;
  let read = 0;
  let inserted = 0;
  for (let offset = 0; ; offset += PAGE) {
    const rows = await source.query(`${select} LIMIT ${PAGE} OFFSET ${offset}`);
    for (let start = 0; start < rows.length; start += BATCH) {
      let insert = Insert.into(table.name).columns(names);
      for (const row of rows.slice(start, start + BATCH)) {
        const values = columns.map((c) => targetValue(c, row[c.name]));
        digest.add(values);
        if (deferred.some((c) => values[names.indexOf(c)] !== null)) {
          later.push({ key: table.primaryKey.map((k) => values[names.indexOf(k)]!), values: deferred.map((c) => values[names.indexOf(c)]!) });
          for (const c of deferred) values[names.indexOf(c)] = null;
        }
        insert = insert.values(values);
      }
      insert = OVERWRITTEN.has(table.name) ? insert.onConflictUpdate(PRIMARY).updateExcluded(names.filter((n) => !table.primaryKey.includes(n))) : insert.onConflictDoNothing();
      inserted += (await target.insert(insert)).affected;
    }
    read += rows.length;
    if (rows.length < PAGE) break;
    io.out(`  ${table.name}: ${read} rows read`);
  }
  for (const { key, values } of later) {
    let update = Update.table(table.name).key(key);
    deferred.forEach((c, i) => (update = update.set(c, values[i]!)));
    await target.update(update);
  }
  return { read, inserted, digest };
}

// The target's rows of `table`, digested as copyTable digests the source's.
async function targetDigest(target: Db, table: Table): Promise<Digest> {
  const digest = new Digest();
  const names = table.columns.map((c) => c.name);
  for (const row of await target.query(Query.table(table.name).columns(names))) digest.add(names.map((n) => row.get(n)));
  return digest;
}

export interface Check {
  table: string;
  source: number;
  target: number;
  same: boolean;
}

// Copies every table, then checks each. True when every table matches.
export async function migrateFromPostgres(source: Source, target: Db, io: Output): Promise<{ ok: boolean; checks: Check[] }> {
  const described = await target.describe();
  if (!described.length) throw new Error("the target has no tables: run `auth cli migrate` on it first");
  const tables = copyOrder(described);
  const problems = await compareSchemas(source, tables);
  if (problems.length) throw new Error(`the schemas differ, so nothing was copied:\n  - ${problems.join("\n  - ")}`);

  const digests = new Map<string, Digest>();
  for (const table of tables) {
    const { read, inserted, digest } = await copyTable(source, target, table, io);
    digests.set(table.name, digest);
    io.out(`copied ${table.name}: ${read} rows read, ${inserted} written`);
  }

  const checks: Check[] = [];
  for (const table of tables) {
    const from = digests.get(table.name)!;
    const to = await targetDigest(target, table);
    const check = { table: table.name, source: from.count, target: to.count, same: from.count === to.count && from.value === to.value };
    checks.push(check);
    const line = `check ${table.name}: ${check.source} rows in Postgres, ${check.target} in hoie-database, ${check.same ? "the same" : "DIFFERENT"}`;
    if (check.same) io.out(line);
    else io.err(line);
  }
  return { ok: checks.every((c) => c.same), checks };
}

async function main(): Promise<number> {
  const sourceUrl = process.env.SOURCE_POSTGRES_URL;
  const targetUrl = process.env.TARGET_DATABASE_URL;
  if (!sourceUrl || !targetUrl) {
    console.error("SOURCE_POSTGRES_URL and TARGET_DATABASE_URL must both be set");
    return 2;
  }
  const pg = new SQL(sourceUrl, { max: 1 });
  const target = Client.lazy(targetUrl);
  const io: Output = { out: (l) => console.log(l), err: (l) => console.error(l) };
  try {
    // One transaction, so every table is read as of the same moment.
    await pg.unsafe("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
    const source: Source = { query: async (sql) => (await pg.unsafe(sql)) as Record<string, unknown>[] };
    const { ok, checks } = await migrateFromPostgres(source, target, io);
    if (!ok) {
      console.error(`${checks.filter((c) => !c.same).length} of ${checks.length} tables differ`);
      return 1;
    }
    console.log(`every table copied and the same: ${checks.length} tables, ${checks.reduce((n, c) => n + c.target, 0)} rows`);
    return 0;
  } catch (e) {
    console.error(e instanceof Error ? e.message : String(e));
    return 2;
  } finally {
    await pg.close();
    target.close();
  }
}

if (import.meta.main) process.exit(await main());
