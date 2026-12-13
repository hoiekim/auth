# auth

An identity and access service you can deploy anywhere, in front of whatever
apps you run: one account per person, one sign-in for every app they may use,
and one place to grant, change or remove that access. Apps speak a small subset
of OpenID Connect to it and verify its tokens locally, so serving a request
never waits on auth.

It covers what different kinds of app need:

- **Web apps**: sign-in by redirect, a role per app, and revocation that
  reaches open websockets and SSE streams.
- **Servers for password-only protocols** (IMAP, SMTP, CalDAV, WebDAV):
  scoped app passwords they check with auth.
- **APIs**: scoped API keys.
- **Native apps**: a public client with PKCE, and platform sign-in.
- **Apps with resources and members of their own** (workspaces, spaces,
  groups): the app keeps those and every role on them, while auth decides who
  may use the app at all, finds and invites people for it, and tells it when
  someone leaves.

auth is a product, not a deployment. Nothing in this repository names or
assumes a particular deployment or app. Each deployment's services, hostnames
and secrets are its own configuration (`docs/DESIGN.md` §2).

The design documents are the contract. Read them before changing behavior:

- [`docs/DESIGN.md`](docs/DESIGN.md): the principle, use cases, the access
  model, every endpoint, token and event, the schema, security, and how each
  kind of app integrates.
- [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md): the image, releases, and what a
  deployment needs.

## Status

Phases 1 to 3 of [`docs/DESIGN.md`](docs/DESIGN.md) §13 are built:

- **Sign-in:** passwords (argon2id, breached-password check), TOTP, recovery
  codes and passkeys; SSO sessions, devices and sign-out.
- **OpenID Connect:** the authorization code flow with PKCE, refresh
  (rotated for public clients), revocation, introspection of app passwords
  and API keys, userinfo, logout, discovery and JWKS, with Ed25519 keys that
  rotate every 90 days.
- **Access:** services registered on the admin page or declared in a
  services file, one role per user per service, invitations,
  bot users, and the management API with its scoped calls for apps that
  manage their own members.
- **Events** to apps through an outbox in its database; the audit log; alerts; rate
  limits shared across copies; hourly housekeeping.
- **Pages** for sign-in, sign-up, invitations, activation, reset, the account
  and administration; the break-glass CLI; and
  [`client/auth-client.ts`](client/auth-client.ts) for apps on Bun or Node.

Phase 4, platform sign-in through token exchange (§12.3), is designed but
not built, as §3 decides for v1.

## The server

The server is one Rust binary (`docs/DESIGN.md` §16): [`src/`](src) holds
its code, with its schema in `src/schema.rs` and the pages' assets in
`src/assets`, both built in. It keeps its data in
[hoie-database](https://github.com/hoiekim/database). Its image is [`Dockerfile`](Dockerfile); its
break-glass CLI is `auth cli`.

[`conformance/`](conformance) holds it to its behaviour: tests that start the
server as a process and reach it only over HTTP, SMTP, the CLI and the database.
[`conformance/README.md`](conformance/README.md) says how they check what it
answers and what it sends out.

## Configuration

Configuration comes from the environment only. The server refuses to start
when a value is missing or malformed, and lists every problem.
[`.env.example`](.env.example) has the same list, and
[`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) §3 what each means for a
deployment.

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `PORT` | no | `3000` | HTTP listen port |
| `DATABASE_URL` | yes | — | The auth database, `database://<database>:<password>@host[:5454]` (`docs/DEPLOYMENT.md` §3) |
| `ISSUER_URL` | yes | — | auth's own origin, the tokens' `iss` |
| `SERVICES_FILE` | no | none | Path to a services file, whose services are read-only on the admin page (`docs/DESIGN.md` §6.2) |
| `AUTH_ENCRYPTION_KEY` | yes | — | 32 bytes, base64, optionally as `v<N>:<base64>`; encrypts signing keys and TOTP secrets |
| `AUTH_DECRYPTION_KEYS` | during a key rotation | — | Other keys, `v<N>:<base64>`, comma-separated, that only decrypt |
| `API_KEY_PREFIX` | when a service has `api_key_scopes` | — | Prefix of API keys, for secret scanners |
| `TRUSTED_PROXIES` | no | none | IPs or CIDR ranges whose `X-Real-IP` is trusted |
| `SMTP_URL` | yes | — | `smtps://` or `smtp://` (STARTTLS) server for auth's emails |
| `EMAIL_FROM` | yes | — | The emails' sender |
| `AUDIT_RETENTION_DAYS` | no | `365` | Days of audit log kept |
| `ALLOW_ACCOUNT_DELETION` | no | `false` | Whether people may delete their own accounts |
| `ALERT_WEBHOOK_URL` | no | — | Webhook that receives alerts as `{"text": …}`; with a monitor set, only those the monitor can't take |
| `MONITOR_EVENTS_URL` | no | — | A monitor's events endpoint, one that reads an event's `threshold` (`docs/DEPLOYMENT.md` §2), which takes each alert first as a JSON event (`docs/DESIGN.md` §11); one it doesn't take, a `503` or `429` for its limits included, goes to `ALERT_WEBHOOK_URL` |
| `MONITOR_EVENTS_TOKEN` | with `MONITOR_EVENTS_URL` | — | The bearer token the monitor knows this deployment by, minted on its side (`openssl rand -hex 32`) |
| `BREACHED_PASSWORDS_URL` | no | `https://api.pwnedpasswords.com/range` | The range API the breached-password check asks, for a deployment that mirrors it |
| `TEST_DATABASE_URL` | tests only | — | The administrator's URL of a hoie-database server the tests make databases on, `database://:<admin password>@host:5454`; each test stack makes and drops one of its own, and they skip without it |
| `TEST_POSTGRES_URL` | tests only | — | A Postgres the cutover script's test (`scripts/migrate-from-postgres.test.ts`) makes a schema in; skipped without it |

## Development

Requires rustup, which installs the toolchain `rust-toolchain.toml` pins by
itself, and a hoie-database server (`docker run -p 5454:5454 -e
DATABASE_ADMIN_PASSWORD=admin hoie/database:0.1.5`, then `docker exec -e
DATABASE_PASSWORD=auth <container> database create auth`); the tests in
`conformance/` and `client/` also need
Bun 1.4.4, the version `packageManager` in `package.json` pins.

```sh
cp .env.example .env                # then set DATABASE_URL and AUTH_ENCRYPTION_KEY
set -a; . ./.env; set +a            # the server reads no .env file of its own
cargo run --release                 # the server, configured by the environment
cargo run --release -- cli help     # its break-glass CLI
cargo fmt --check && cargo clippy --release -- -D warnings && cargo test --release
bun install
bun run typecheck
TEST_DATABASE_URL=database://:admin@localhost:5454 bun run test   # the unit tests, then conformance/ against the server built, and the client's
```

`SMTP_URL` may point at a local mail catcher on a loopback port without TLS.
The first admin comes from the CLI, which prints an activation link:

```sh
cargo run --release -- cli user create --username alice --email alice@example.com --access auth:admin --print-link
cargo run --release -- cli client secret wiki    # a confidential client's secret, printed once (the admin page makes a registered client's)
cargo run --release -- cli import users users.jsonl --dry-run
cargo run --release -- cli help
```

## Contributing

1. **An issue is optional.** A PR can stand on its own. An issue, when there
   is one, cites the `docs/DESIGN.md` section it implements.
2. **The design changes with the code, never after it.** A change to the
   access model, an endpoint, a token or claim, an event, or the schema
   updates `docs/DESIGN.md` in the same PR as the code, or in a PR merged
   before it.
3. **Open a PR against `main`.** Start the description with a
   `## Design alignment` section naming the sections it implements or
   changes, then a summary. CI (format, lint, typecheck, unit tests and the
   conformance suite against hoie-database; the image built, started and
   stopped) must be green.
4. **The schema only grows.** `src/schema.rs` declares it whole: add a
   table, a nullable or defaulted column, or an index; never rename, drop or
   change one, and declare a new table's foreign keys and checks with it.
   During a deploy the previous image runs against the new schema.
5. **No secret in a log, an error or a response.** Passwords, codes, tokens,
   keys, cookies, `Authorization` headers and connection strings
   (`docs/DESIGN.md` §9.3).
6. **A product, not a deployment.** No code, default, test, CI step, doc,
   example or comment names or assumes a particular deployment or app: no real
   hostnames, domains, app names or figures from one setup. Examples use
   reserved names (`example.com`, `.test`, `.internal`, `wiki`, `alice`). Anything a
   deployment needs to differ is configuration. A feature is described by the
   kind of app that needs it, never by one app. The same holds for the apps
   that integrate with auth: they reach it through standard, configurable
   interfaces, never through knowledge of a particular deployment
   (`docs/DESIGN.md` §2).

Code review by agents follows [`AGENTS.md`](AGENTS.md).

## Security

Report vulnerabilities privately: see [`SECURITY.md`](SECURITY.md).

## License

[Apache License 2.0](LICENSE).
