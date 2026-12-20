// Copies auth's data from Postgres (SOURCE_POSTGRES_URL) into hoie-database
// (TARGET_DATABASE_URL) at the cutover. It has three modes:
//
//   bun scripts/migrate-from-postgres.ts              every table, the app stopped
//   bun scripts/migrate-from-postgres.ts live STATE   every table, the app still serving
//   bun scripts/migrate-from-postgres.ts sync STATE   what changed since `live`, the app stopped
//
// each with
//
//   SOURCE_POSTGRES_URL=postgres://auth:...@127.0.0.1:5432/auth \
//   TARGET_DATABASE_URL=database://auth:...@127.0.0.1:5454
//
// A cutover in two phases keeps the app down only for the sync:
//
//   1. `auth cli migrate` on TARGET_DATABASE_URL, a new and empty database
//      (not the server, which would make a signing key of its own);
//   2. `live STATE`, while the app serves on Postgres;
//   3. stop every copy of the app;
//   4. `sync STATE`;
//   5. point the app at hoie-database, and start it.
//
// In one phase: step 1, stop the app, the mode-less run, step 5. Postgres
// must not change while that run reads it.
//
// Each mode reads Postgres in one REPEATABLE READ transaction, so every table
// as of one moment, and changes nothing there.
//
// What it copies is read from the target's schema (src/schema.rs), so it
// follows the schema without a list of its own: every table, every column,
// parents before the tables whose foreign keys point at them. A column that
// points at its own table (users.owner_id) is written in a second pass. Each
// value is read from Postgres in a form that keeps it exactly: timestamps to
// the microsecond, bytea as hex, arrays and jsonb as JSON, inet as the bare
// address the server now stores. Before it copies anything, every mode
// counts the rows that hold NULL in a column the target requires (a Postgres
// made by older code can let a column be NULL that the schema doesn't), and
// names each such column instead of failing on its first row part way
// through. Rows already in the target are left as they are, so a mode-less
// run that stopped part way can be run again. Then it checks every table: the
// same number of rows on both sides, and the same rows, by a digest of their
// values that doesn't depend on their order.
//
// `live` copies and checks the same way. Before it copies anything, it checks
// that each foreign key of the target is one Postgres has too: the same
// columns, to the same table and columns, whatever its ON DELETE. The sync
// relies on Postgres having removed or re-pointed every child of a row it
// removed; a foreign key only the target had could, on the sync's delete,
// cascade or set null on rows the sync doesn't check. With each row it reads
// the row's xmin, the transaction that wrote that version of it. Only when
// every table checks the same does it write STATE, to STATE.tmp with mode
// 0600 and then renamed:
//
//   {"version":1,"schema":"<hex>","tables":{"<table>":[["<key>",<xmin>],...],...}}
//
// `schema` is a SHA-256 of the target's tables, columns, types, nullability,
// primary keys and foreign keys. `<key>` is the JSON of a row's primary key
// values as the target stores them, in the digest's form: text and booleans
// as they are, ints as "n<digits>", bytes as "b<hex>", timestamps as
// "t<microseconds>". STATE holds keys such as token hashes: keep it private,
// and delete it after the cutover.
//
// `sync` reads every row's key and xmin again, in a new snapshot. A key STATE
// lacks is new; a key whose xmin moved is changed (perhaps written again with
// the same values); a key Postgres no longer has is removed. Every write sets
// a row's xmin, and freezing, VACUUM FULL and CLUSTER keep it, so a key with
// the same xmin is the row `live` copied and checked. The sync reads the new
// and changed rows whole and upserts them, parents first, then deletes the
// removed ones, children first. It never deletes a changed row to write it
// again: the target's ON DELETE would take its children with it. A row that a
// unique index or a foreign key refuses is put aside and tried again after
// the rest, until a pass gets no further; what is left fails the sync, each
// row named. Then it checks that each table holds the keys Postgres does, and
// that each row it wrote reads back the same. It opens no transaction on the
// target: a sync that fails leaves a target to drop and make again from step 1.
//
// It exits 0 when every table checks the same; 1 when one doesn't, or the
// sync couldn't apply a change; 2 when it can't start: settings, usage, a
// missing or invalid STATE, schemas that differ.

import { Client, type Db, DbError, Delete, ErrorCode, Insert, Json, json, PRIMARY, Query, Timestamp, Update, type Value } from "@hoie/database-client";
import type { ast } from "@hoie/database-client";
import { SQL } from "bun";
import { createHash } from "node:crypto";
import { closeSync, fsyncSync, openSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";

// Tables Postgres had that hoie-database doesn't, on purpose.
export const LEFT_BEHIND = ["schema_migrations"];

// Columns that were inet in Postgres and are text now.
const INET = new Set(["sessions.ip", "audit.ip"]);

// Tables whose one row the target's schema already holds: copied over it.
const OVERWRITTEN = new Set(["services_revision"]);

const PAGE = 500;
const BATCH = 100;
// Rows the sync reads a query when it reads only keys and xmins.
const KEY_PAGE = 10_000;

export const STATE_VERSION = 1;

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

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

function columnOf(table: Table, name: string): Column {
  const column = table.columns.find((c) => c.name === name);
  if (!column) throw new Error(`${table.name} has no column ${name}`);
  return column;
}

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

// A row's identity in STATE: its primary key's values, as the target stores
// them, in the digest's form, so a key read from Postgres and the same key
// read from the target are the same string.
export function keyOf(values: unknown[]): string {
  return JSON.stringify(values.map(canonical));
}

// The values of a key keyOf made, as the target takes them.
export function keyValues(table: Table, key: string): Value[] {
  const parts: unknown = JSON.parse(key);
  if (!Array.isArray(parts) || parts.length !== table.primaryKey.length) throw new Error(`${key} is not a key of ${table.name}`);
  return table.primaryKey.map((name, i) => {
    const part: unknown = parts[i];
    const kind = columnOf(table, name).type.kind;
    if (kind === "text" && typeof part === "string") return part;
    if (kind === "bool" && typeof part === "boolean") return part;
    if (typeof part === "string") {
      if (kind === "int" && part.startsWith("n")) return BigInt(part.slice(1));
      if (kind === "timestamp" && part.startsWith("t")) return new Timestamp(BigInt(part.slice(1)));
      if (kind === "bytes" && part.startsWith("b")) return Buffer.from(part.slice(1), "hex");
    }
    throw new Error(`${key} is not a key of ${table.name}`);
  });
}

// A key as a person reads it, for naming a row: bytes in Postgres's hex form.
function showKey(table: Table, key: string): string {
  const values = keyValues(table, key);
  return table.primaryKey
    .map((name, i) => {
      const v = values[i];
      return `${name}=${v instanceof Uint8Array ? `\\x${Buffer.from(v).toString("hex")}` : v instanceof Timestamp ? v.toISOString() : String(v)}`;
    })
    .join(", ");
}

// What STATE has to have been written against: the target's tables, their
// columns' names, types and nullability, primary keys and foreign keys.
export function fingerprint(tables: Table[]): string {
  const shape = [...tables]
    .sort((a, b) => (a.name < b.name ? -1 : 1))
    .map((t) => ({
      name: t.name,
      columns: t.columns.map((c) => ({ name: c.name, type: c.type, nullable: c.nullable })),
      primaryKey: t.primaryKey,
      foreignKeys: t.foreignKeys.map((fk) => JSON.stringify(canonical({ columns: fk.columns, refTable: fk.refTable, refColumns: fk.refColumns, onDelete: fk.onDelete }))).sort(),
    }));
  return createHash("sha256").update(JSON.stringify(canonical(shape))).digest("hex");
}

// The columns of each of the source's tables, each with whether Postgres lets
// it be NULL.
async function sourceColumns(source: Source): Promise<Map<string, Map<string, boolean>>> {
  const rows = await source.query(
    "SELECT c.table_name, c.column_name, c.is_nullable FROM information_schema.columns c JOIN information_schema.tables t USING (table_schema, table_name) WHERE c.table_schema = current_schema() AND t.table_type = 'BASE TABLE'",
  );
  const columns = new Map<string, Map<string, boolean>>();
  for (const r of rows) {
    const table = String(r.table_name);
    if (!columns.has(table)) columns.set(table, new Map());
    columns.get(table)!.set(String(r.column_name), r.is_nullable === "YES");
  }
  return columns;
}

// What the source has that the target's schema doesn't, or lacks: either
// would leave data behind or fail the copy, so nothing is copied.
function compareSchemas(sourceColumns: Map<string, Map<string, boolean>>, tables: Table[]): string[] {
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
    for (const c of [...have.keys()].sort()) if (!want.has(c)) problems.push(`the source has a column ${table.name}.${c} the target doesn't`);
    for (const c of [...want].sort()) if (!have.has(c)) problems.push(`the source has no column ${table.name}.${c}`);
  }
  return problems;
}

const foreignKeyName = (table: string, columns: string[], refTable: string, refColumns: string[]) => `${table} (${columns.join(", ")}) references ${refTable} (${refColumns.join(", ")})`;

// The target's foreign keys that Postgres doesn't have: the same columns, to
// the same table and columns, with any ON DELETE (see the top of the file).
async function missingForeignKeys(source: Source, tables: Table[]): Promise<string[]> {
  const names = (keys: string, table: string) =>
    `(SELECT to_json(array_agg(a.attname::text ORDER BY k.n))::text FROM unnest(c.${keys}) WITH ORDINALITY AS k(attnum, n) JOIN pg_attribute a ON a.attrelid = c.${table} AND a.attnum = k.attnum)`;
  const rows = await source.query(
    `SELECT t.relname AS table_name, ${names("conkey", "conrelid")} AS columns, r.relname AS ref_table, ${names("confkey", "confrelid")} AS ref_columns
     FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid JOIN pg_class r ON r.oid = c.confrelid JOIN pg_namespace n ON n.oid = t.relnamespace
     WHERE c.contype = 'f' AND n.nspname = current_schema() AND r.relnamespace = t.relnamespace`,
  );
  const have = new Set(rows.map((r) => foreignKeyName(String(r.table_name), JSON.parse(String(r.columns)), String(r.ref_table), JSON.parse(String(r.ref_columns)))));
  return tables.flatMap((t) =>
    t.foreignKeys
      .map((fk) => foreignKeyName(t.name, fk.columns, fk.refTable, fk.refColumns))
      .filter((name) => !have.has(name))
      .map((name) => `Postgres has no foreign key ${name}, which the target has`),
  );
}

// The rows that hold NULL in a column the target requires. A Postgres made
// by older code can let a column be NULL that the schema it was later given
// doesn't, and without this the copy would only find such a row when the
// target refused it, part way through. Only the columns Postgres lets be NULL
// are counted, and a list is left out: a NULL one is copied as an empty list
// (see targetValue).
async function missingValues(source: Source, sourceColumns: Map<string, Map<string, boolean>>, tables: Table[]): Promise<string[]> {
  const problems: string[] = [];
  for (const table of tables) {
    const nullable = sourceColumns.get(table.name);
    const required = table.columns.filter((c) => !c.nullable && c.type.kind !== "list" && nullable?.get(c.name) === true);
    if (!required.length) continue;
    const [counts] = await source.query(`SELECT ${required.map((c, i) => `count(*) FILTER (WHERE ${ident(c.name)} IS NULL)::text AS n${i}`).join(", ")} FROM ${ident(table.name)}`);
    required.forEach((c, i) => {
      const n = Number(counts?.[`n${i}`] ?? 0);
      if (n > 0) problems.push(`the source has ${n} ${n === 1 ? "row" : "rows"} with no ${table.name}.${c.name}, which the target requires`);
    });
  }
  return problems;
}

// Throws, naming each difference, unless Postgres's schema agrees with the
// target's tables, and with their foreign keys when asked, and its rows hold
// a value in every column the target requires.
async function checkSchemas(source: Source, tables: Table[], foreignKeys: boolean): Promise<void> {
  const columns = await sourceColumns(source);
  const problems = [...compareSchemas(columns, tables), ...(foreignKeys ? await missingForeignKeys(source, tables) : []), ...(await missingValues(source, columns, tables))];
  if (problems.length) throw new Error(`the schemas differ, so nothing was copied:\n  - ${problems.join("\n  - ")}`);
}

// The target's tables, in copy order.
async function targetTables(target: Db): Promise<Table[]> {
  const described = await target.describe();
  if (!described.length) throw new Error("the target has no tables: run `auth cli migrate` on it first");
  return copyOrder(described);
}

// Copies one table. `xmins`, when given, gets each row's key and xmin, read
// in the same SELECT as its values.
async function copyTable(source: Source, target: Db, table: Table, io: Output, xmins?: [string, number][]): Promise<{ read: number; inserted: number; digest: Digest }> {
  const columns = table.columns;
  const names = columns.map((c) => c.name);
  const deferred = selfReferences(table);
  const later: { key: Value[]; values: Value[] }[] = [];
  const digest = new Digest();
  const select = `SELECT ${columns.map((c) => sourceExpression(table.name, c)).join(", ")}${xmins ? ", xmin::text AS xmin" : ""} FROM ${ident(table.name)} ORDER BY ${table.primaryKey.map(ident).join(", ")}`;
  let read = 0;
  let inserted = 0;
  for (let offset = 0; ; offset += PAGE) {
    const rows = await source.query(`${select} LIMIT ${PAGE} OFFSET ${offset}`);
    for (let start = 0; start < rows.length; start += BATCH) {
      let insert = Insert.into(table.name).columns(names);
      for (const row of rows.slice(start, start + BATCH)) {
        const values = columns.map((c) => targetValue(c, row[c.name]));
        digest.add(values);
        xmins?.push([keyOf(table.primaryKey.map((k) => values[names.indexOf(k)])), Number(row.xmin)]);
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
  for (const row of await target.query(Query.table(table.name).whole().columns(names))) digest.add(names.map((n) => row.get(n)));
  return digest;
}

export interface Check {
  table: string;
  source: number;
  target: number;
  same: boolean;
}

function report(io: Output, check: Check): void {
  const line = `check ${check.table}: ${check.source} rows in Postgres, ${check.target} in hoie-database, ${check.same ? "the same" : "DIFFERENT"}`;
  if (check.same) io.out(line);
  else io.err(line);
}

// Copies every table, then checks each; `xmins`, when given, gets each
// table's rows' keys and xmins. True when every table matches.
async function copyAndCheck(source: Source, target: Db, tables: Table[], io: Output, xmins?: Map<string, [string, number][]>): Promise<{ ok: boolean; checks: Check[] }> {
  const digests = new Map<string, Digest>();
  for (const table of tables) {
    const seen: [string, number][] | undefined = xmins ? [] : undefined;
    const { read, inserted, digest } = await copyTable(source, target, table, io, seen);
    digests.set(table.name, digest);
    if (seen) xmins!.set(table.name, seen);
    io.out(`copied ${table.name}: ${read} rows read, ${inserted} written`);
  }

  const checks: Check[] = [];
  for (const table of tables) {
    const from = digests.get(table.name)!;
    const to = await targetDigest(target, table);
    const check = { table: table.name, source: from.count, target: to.count, same: from.count === to.count && from.value === to.value };
    checks.push(check);
    report(io, check);
  }
  return { ok: checks.every((c) => c.same), checks };
}

// Copies every table, then checks each. True when every table matches.
export async function migrateFromPostgres(source: Source, target: Db, io: Output): Promise<{ ok: boolean; checks: Check[] }> {
  const tables = await targetTables(target);
  await checkSchemas(source, tables, false);
  return copyAndCheck(source, target, tables, io);
}

// What `live` copied, for the sync: the target schema's fingerprint, and
// each table's rows' keys and xmins.
export interface State {
  schema: string;
  tables: Map<string, [key: string, xmin: number][]>;
}

// The copy and check, safe while the app writes to Postgres when the source
// is read in one snapshot, and the State of what it copied.
export async function live(source: Source, target: Db, io: Output): Promise<{ ok: boolean; checks: Check[]; state: State }> {
  const tables = await targetTables(target);
  await checkSchemas(source, tables, true);
  const xmins = new Map<string, [string, number][]>();
  const { ok, checks } = await copyAndCheck(source, target, tables, io, xmins);
  return { ok, checks, state: { schema: fingerprint(tables), tables: xmins } };
}

// Writes STATE in the form at the top of the file, a page of rows at a time.
export function writeState(fd: number, state: State): void {
  writeFileSync(fd, `{"version":${STATE_VERSION},"schema":${JSON.stringify(state.schema)},"tables":{`);
  let first = true;
  for (const [name, rows] of state.tables) {
    writeFileSync(fd, `${first ? "" : ","}${JSON.stringify(name)}:[`);
    for (let start = 0; start < rows.length; start += PAGE) {
      writeFileSync(fd, `${start ? "," : ""}${rows.slice(start, start + PAGE).map((r) => JSON.stringify(r)).join(",")}`);
    }
    writeFileSync(fd, "]");
    first = false;
  }
  writeFileSync(fd, "}}\n");
}

// STATE's text as writeState wrote it; throws, saying what's wrong, for
// anything else.
export function readState(text: string): State {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("STATE isn't JSON: run live again");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error("STATE isn't one live wrote: run live again");
  const { version, schema, tables } = parsed as Record<string, unknown>;
  if (version !== STATE_VERSION) throw new Error(`STATE is of version ${JSON.stringify(version) ?? "none"}, and this script reads version ${STATE_VERSION}: run live again`);
  if (typeof schema !== "string" || typeof tables !== "object" || tables === null || Array.isArray(tables)) throw new Error("STATE isn't one live wrote: run live again");
  const out = new Map<string, [string, number][]>();
  for (const [name, rows] of Object.entries(tables)) {
    const valid = Array.isArray(rows) && rows.every((r) => Array.isArray(r) && r.length === 2 && typeof r[0] === "string" && Number.isSafeInteger(r[1]));
    if (!valid) throw new Error(`STATE's rows of ${name} aren't as live writes them: run live again`);
    out.set(name, rows as [string, number][]);
  }
  return { schema, tables: out };
}

// A Postgres literal of `text`, as an escape string. Postgres gives an
// untyped literal the type of the column it is compared with, so a key
// matched against these still finds its rows through the primary key's index.
export function literal(text: string): string {
  return `E'${text.replace(/\\/g, "\\\\").replace(/'/g, "''")}'`;
}

export interface Changes {
  added: string[];
  changed: string[];
  removed: string[];
}

// What changed between two readings of a table's keys and xmins: a key only
// the second has is new, a key whose xmin moved is changed, a key only the
// first has is removed.
export function diff(before: Map<string, number>, after: Map<string, number>): Changes {
  const changes: Changes = { added: [], changed: [], removed: [] };
  for (const [key, xmin] of after) {
    const was = before.get(key);
    if (was === undefined) changes.added.push(key);
    else if (was !== xmin) changes.changed.push(key);
  }
  for (const key of before.keys()) if (!after.has(key)) changes.removed.push(key);
  return changes;
}

// Every row's key and xmin, in key order, KEY_PAGE rows a query: the key's
// columns as the copy reads them, for the key, and as text, for a literal
// that finds the row again. The text is kept only for the keys whose xmin
// isn't the one `before` has.
async function readKeys(source: Source, table: Table, before: Map<string, number>): Promise<{ after: Map<string, number>; texts: Map<string, string[]> }> {
  const keys = table.primaryKey.map((name) => columnOf(table, name));
  // Qualified, so that ORDER BY means the column and not the text it is read as.
  const columns = keys.map((c) => `src.${ident(c.name)}`).join(", ");
  const asText = (c: Column) => `${c.name}::text`;
  const select = `SELECT ${keys.map((c) => sourceExpression(table.name, c)).join(", ")}, ${keys.map((c) => `src.${ident(c.name)}::text AS ${ident(asText(c))}`).join(", ")}, src.xmin::text AS xmin FROM ${ident(table.name)} AS src`;
  const after = new Map<string, number>();
  const texts = new Map<string, string[]>();
  let last: string[] | null = null;
  for (;;) {
    const where: string = last ? ` WHERE (${columns}) > (${last.map(literal).join(", ")})` : "";
    const rows = await source.query(`${select}${where} ORDER BY ${columns} LIMIT ${KEY_PAGE}`);
    for (const row of rows) {
      const key = keyOf(keys.map((c) => targetValue(c, row[c.name])));
      const xmin = Number(row.xmin);
      const text = keys.map((c) => String(row[asText(c)]));
      after.set(key, xmin);
      if (before.get(key) !== xmin) texts.set(key, text);
      last = text;
    }
    if (rows.length < KEY_PAGE) break;
  }
  return { after, texts };
}

// A row the sync writes or deletes, and why it last couldn't.
interface Change {
  table: Table;
  key: string;
  // The row to write, its self-references null; null to delete the row.
  values: Value[] | null;
  error: string;
}

// An upsert by primary key that writes every other column, never a delete
// and an insert, which would take the row's children with it.
function upsert(table: Table, rows: Value[][]): Insert {
  const names = table.columns.map((c) => c.name);
  const rest = names.filter((n) => !table.primaryKey.includes(n));
  let insert = Insert.into(table.name).columns(names);
  for (const row of rows) insert = insert.values(row);
  // Only on the primary key: a row another unique index refuses still fails.
  return rest.length ? insert.onConflictUpdate(PRIMARY).updateExcluded(rest) : insert.onConflictDoNothingOn(PRIMARY);
}

// Applies changes of one table and kind in one statement.
async function apply(target: Db, changes: Change[]): Promise<void> {
  const table = changes[0]!.table;
  if (changes[0]!.values) await target.insert(upsert(table, changes.map((c) => c.values!)));
  else await target.delete(Delete.rows(Query.table(table.name).keys(changes.map((c) => keyValues(table, c.key)))));
}

// What a later write or delete can make right: a unique value another row
// still holds, or a parent not yet written or a child not yet removed.
function refused(e: unknown): e is DbError {
  return e instanceof DbError && (e.code === ErrorCode.UniqueViolation || e.code === ErrorCode.ForeignKeyViolation);
}

const reason = (e: DbError) => (e.constraint ? `${e.message} (${e.constraint})` : e.message);

// Applies changes in one statement, or, when that is refused, one at a time,
// putting aside each change still refused.
async function applyOrPutAside(target: Db, changes: Change[], aside: Change[]): Promise<void> {
  if (!changes.length) return;
  if (changes.length > 1) {
    try {
      return await apply(target, changes);
    } catch (e) {
      if (!refused(e)) throw e;
    }
  }
  for (const change of changes) {
    try {
      await apply(target, [change]);
    } catch (e) {
      if (!refused(e)) throw e;
      aside.push({ ...change, error: reason(e) });
    }
  }
}

// Tries what was put aside again, writes parents first and then deletes
// children first, until a pass gets no further. What is left.
async function retry(target: Db, tables: Table[], aside: Change[]): Promise<Change[]> {
  let left = aside;
  for (let moved = true; moved && left.length; ) {
    moved = false;
    const writes = tables.flatMap((t) => left.filter((c) => c.values && c.table === t));
    const deletes = [...tables].reverse().flatMap((t) => left.filter((c) => !c.values && c.table === t));
    const next: Change[] = [];
    for (const change of [...writes, ...deletes]) {
      try {
        await apply(target, [change]);
        moved = true;
      } catch (e) {
        if (!refused(e)) throw e;
        next.push({ ...change, error: reason(e) });
      }
    }
    left = next;
  }
  return left;
}

export interface Synced {
  ok: boolean;
  checks: Check[];
  added: number;
  changed: number;
  removed: number;
}

// Applies to the target what changed in Postgres since `live` wrote `state`,
// then checks it. The source must be read in one snapshot, and the target
// hold what `live` copied and nothing written since.
export async function sync(source: Source, target: Db, state: State, io: Output): Promise<Synced> {
  const tables = await targetTables(target);
  if (fingerprint(tables) !== state.schema) throw new Error("STATE is from another schema: run live again");
  for (const t of tables) if (!state.tables.has(t.name)) throw new Error(`STATE has no rows of ${t.name}: run live again`);
  await checkSchemas(source, tables, true);

  const read = new Map<string, { after: Map<string, number>; texts: Map<string, string[]>; changes: Changes }>();
  for (const table of tables) {
    const before = new Map(state.tables.get(table.name));
    const { after, texts } = await readKeys(source, table, before);
    const changes = diff(before, after);
    read.set(table.name, { after, texts, changes });
    io.out(`sync ${table.name}: ${changes.added.length} new, ${changes.changed.length} changed, ${changes.removed.length} removed`);
  }
  const all = [...read.values()].map((r) => r.changes);
  const counts = { added: all.reduce((n, c) => n + c.added.length, 0), changed: all.reduce((n, c) => n + c.changed.length, 0), removed: all.reduce((n, c) => n + c.removed.length, 0) };

  const digests = new Map<string, Digest>();
  try {
    const aside: Change[] = [];
    const later: { table: Table; key: Value[]; values: Value[] }[] = [];
    for (const table of tables) {
      const { texts } = read.get(table.name)!;
      const names = table.columns.map((c) => c.name);
      const deferred = selfReferences(table);
      const digest = new Digest();
      digests.set(table.name, digest);
      const keys = [...texts.values()];
      const columns = table.primaryKey.map((k) => `src.${ident(k)}`).join(", ");
      const select = `SELECT ${table.columns.map((c) => sourceExpression(table.name, c)).join(", ")} FROM ${ident(table.name)} AS src WHERE (${columns}) IN `;
      for (let start = 0; start < keys.length; start += PAGE) {
        const rows = await source.query(`${select}(${keys.slice(start, start + PAGE).map((k) => `(${k.map(literal).join(", ")})`).join(", ")}) ORDER BY ${columns}`);
        const changes = rows.map((row): Change => {
          const values = table.columns.map((c) => targetValue(c, row[c.name]));
          digest.add(values);
          const key = table.primaryKey.map((k) => values[names.indexOf(k)]!);
          if (deferred.some((c) => values[names.indexOf(c)] !== null)) {
            later.push({ table, key, values: deferred.map((c) => values[names.indexOf(c)]!) });
            for (const c of deferred) values[names.indexOf(c)] = null;
          }
          return { table, key: keyOf(key), values, error: "" };
        });
        for (let b = 0; b < changes.length; b += BATCH) await applyOrPutAside(target, changes.slice(b, b + BATCH), aside);
      }
    }
    for (const table of [...tables].reverse()) {
      const removed = read.get(table.name)!.changes.removed;
      for (let start = 0; start < removed.length; start += PAGE) {
        await applyOrPutAside(target, removed.slice(start, start + PAGE).map((key): Change => ({ table, key, values: null, error: "" })), aside);
      }
    }
    const left = await retry(target, tables, aside);
    if (left.length) {
      for (const c of left) io.err(`couldn't ${c.values ? "write" : "delete"} ${c.table.name} ${showKey(c.table, c.key)}: ${c.error}`);
      io.err(`${left.length} ${left.length === 1 ? "change" : "changes"} couldn't be applied`);
      return { ok: false, checks: [], ...counts };
    }
    for (const { table, key, values } of later) {
      let update = Update.table(table.name).key(key);
      selfReferences(table).forEach((c, i) => (update = update.set(c, values[i]!)));
      await target.update(update);
    }
  } catch (e) {
    io.err(`couldn't apply the changes: ${message(e)}`);
    return { ok: false, checks: [], ...counts };
  }

  // The target's keys against Postgres's, which catches a row a cascade took
  // that it shouldn't have, and each row written, read back.
  const checks: Check[] = [];
  for (const table of tables) {
    const { after, changes } = read.get(table.name)!;
    let count = 0;
    let same = true;
    for (const row of await target.query(Query.table(table.name).whole().columns(table.primaryKey))) {
      count += 1;
      if (!after.has(keyOf(table.primaryKey.map((k) => row.get(k))))) same = false;
    }
    const names = table.columns.map((c) => c.name);
    const written = [...changes.added, ...changes.changed];
    const back = new Digest();
    for (let start = 0; start < written.length; start += PAGE) {
      const keys = written.slice(start, start + PAGE).map((k) => keyValues(table, k));
      for (const row of await target.query(Query.table(table.name).keys(keys).columns(names))) back.add(names.map((n) => row.get(n)));
    }
    const sent = digests.get(table.name)!;
    const check = { table: table.name, source: after.size, target: count, same: same && count === after.size && back.count === sent.count && back.value === sent.value };
    checks.push(check);
    report(io, check);
  }
  return { ok: checks.every((c) => c.same), checks, ...counts };
}

const USAGE = [
  "usage: bun scripts/migrate-from-postgres.ts             copy every table, with the app stopped",
  "       bun scripts/migrate-from-postgres.ts live STATE  copy every table while the app serves, and write STATE",
  "       bun scripts/migrate-from-postgres.ts sync STATE  with the app stopped, apply what changed since live wrote STATE",
  "SOURCE_POSTGRES_URL is Postgres's URL, TARGET_DATABASE_URL hoie-database's.",
];

// The command line (see the top of the file); its exit code.
export async function main(args: string[], env: Record<string, string | undefined>, io: Output): Promise<number> {
  const [mode, path, ...extra] = args;
  if (mode !== undefined && ((mode !== "live" && mode !== "sync") || !path || extra.length)) {
    for (const line of USAGE) io.err(line);
    return 2;
  }
  const sourceUrl = env.SOURCE_POSTGRES_URL;
  const targetUrl = env.TARGET_DATABASE_URL;
  if (!sourceUrl || !targetUrl) {
    io.err("SOURCE_POSTGRES_URL and TARGET_DATABASE_URL must both be set");
    return 2;
  }

  let state: State | null = null;
  if (mode === "sync") {
    try {
      state = readState(readFileSync(path!, "utf8"));
    } catch (e) {
      io.err((e as NodeJS.ErrnoException).code === "ENOENT" ? `there is no STATE at ${path}: run live first` : `${path}: ${message(e)}`);
      return 2;
    }
  }
  // Opened before the copy, so a STATE that can't be written stops it before it starts.
  const tmp = `${path}.tmp`;
  let out: number | null = null;
  let written = false;
  if (mode === "live") {
    try {
      rmSync(tmp, { force: true });
      out = openSync(tmp, "wx", 0o600);
    } catch (e) {
      io.err(`can't write ${tmp}: ${message(e)}`);
      return 2;
    }
  }

  const pg = new SQL(sourceUrl, { max: 1 });
  const target = Client.lazy(targetUrl);
  try {
    // One transaction, so every table is read as of the same moment.
    await pg.unsafe("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
    const source: Source = { query: async (sql) => (await pg.unsafe(sql)) as Record<string, unknown>[] };
    if (mode === "sync") {
      const synced = await sync(source, target, state!, io);
      if (!synced.ok) {
        if (synced.checks.length) io.err(`${synced.checks.filter((c) => !c.same).length} of ${synced.checks.length} tables differ`);
        return 1;
      }
      io.out(`every change copied and the same: ${synced.checks.length} tables, ${synced.added} new, ${synced.changed} changed, ${synced.removed} removed`);
      return 0;
    }
    const copied = mode === "live" ? await live(source, target, io) : { ...(await migrateFromPostgres(source, target, io)), state: null };
    if (!copied.ok) {
      io.err(`${copied.checks.filter((c) => !c.same).length} of ${copied.checks.length} tables differ`);
      return 1;
    }
    io.out(`every table copied and the same: ${copied.checks.length} tables, ${copied.checks.reduce((n, c) => n + c.target, 0)} rows`);
    if (copied.state && out !== null) {
      writeState(out, copied.state);
      fsyncSync(out);
      renameSync(tmp, path!);
      written = true;
      io.out(`wrote ${path}: the keys and xmins of ${[...copied.state.tables.values()].reduce((n, rows) => n + rows.length, 0)} rows`);
    }
    return 0;
  } catch (e) {
    io.err(message(e));
    return 2;
  } finally {
    if (out !== null) {
      closeSync(out);
      if (!written) rmSync(tmp, { force: true });
    }
    await pg.close();
    target.close();
  }
}

if (import.meta.main) process.exit(await main(process.argv.slice(2), process.env, { out: (l) => console.log(l), err: (l) => console.error(l) }));
