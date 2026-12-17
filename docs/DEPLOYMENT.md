# Deployment

How the image is built and released, and what any deployment of it needs.
`docs/DESIGN.md` §11 sets the requirements this follows. Everything that
differs between deployments (the issuer URL, its services, secrets,
limits) is the deployment's own configuration (`docs/DESIGN.md` §2).

## 1. The image

`Dockerfile` builds it (`docker build .`), and CD publishes it (§2). Its
builder, on `rust:1.97.0-slim-bookworm` (the version `rust-toolchain.toml`
pins), runs the unit tests and compiles one binary from `Cargo.lock`'s exact
dependencies, with the schema and assets of `src/` built in. The
conformance suite, which needs a database server, runs in CI instead, and CD
publishes only commits whose CI passed. Its runtime, on
`debian:bookworm-slim`, holds that binary alone, owned by root and run as
`nobody`. `auth` is the server, `auth cli <command>` the break-glass CLI,
and `auth healthcheck` what its `HEALTHCHECK` runs.

**Health.** `HEALTHCHECK` runs `GET /healthz` every 30 seconds. It answers
200 when the database answers within two seconds, and 503 otherwise. At
start the server brings the schema up to date under the database's named
lock `auth.migrate` (`docs/DESIGN.md` §8) and makes sure a signing key
exists; until then `/healthz` answers 503 and every other request 503 with
`Retry-After`, so a copy starting before the database waits for it rather
than exiting. A copy waiting for another's migration logs `migrate: waiting
for the migration lock, held by another copy`, and gives up and starts over
after a minute. The lock goes with the connection that holds it, so a copy
that stopped holds nothing.

**Stopping.** On SIGTERM the server stops accepting connections, finishes
the requests in flight, closes its database pool and exits 0. The `CMD` is
in exec form, so the server (`auth`) is PID 1 and receives the signal. CI's
`image` job checks this on every PR: it starts the image with a services
file, waits for its own `HEALTHCHECK` to report healthy, runs the CLI inside
it, and stops it.

## 2. Releases

1. A PR merges to `main`.
2. CI runs on the push. Once it passes, CD builds the image of `main`'s tip
   (`Dockerfile`), pushes it to Docker Hub as
   `<namespace>/auth:latest` and `<namespace>/auth:sha-<short sha>`
   (the namespace is the account the CD secrets below name), and records the
   image digest in the run's summary.
3. When the repository has a `DEPLOY_URL` secret, CD then POSTs
   `{"sha", "digest", "repo"}` to it, `digest` being the image it just
   pushed, with `Authorization: Bearer <DEPLOY_SECRET>`, and waits for the
   answer. A refused or cut connection, 409, 502 and 504 are retried a
   minute apart, up to 10 tries; any other answer than 2xx fails the run.
   Only the status is printed, never the URL or the response. Without
   `DEPLOY_URL`, CD stops after publishing.

**The deploy hook.** What CD expects of the endpoint behind `DEPLOY_URL`:

- It deploys `<namespace>/auth@<digest>`, the image this run built. A hook
  that pulls `latest` instead runs whatever the tag holds when it pulls, so
  anyone who can push to the namespace can put an image there; for that
  deployment, the Docker Hub credential is as sensitive as the right to
  merge here.
- It answers when the deploy has ended: 2xx only if it succeeded, any
  other status if it failed.
- It answers 409 while another deploy is in flight.
- It finishes or gives up within 660 seconds, when CD stops waiting and
  fails the run without retrying.
- A repeated POST with the same digest is safe to deploy again: CD retries
  after a refused or cut connection, 502 and 504, any of which can follow a
  POST the hook already acted on.

A deployment chooses how releases reach it (`docs/DESIGN.md` §11):

- **Following releases**, with a hook behind `DEPLOY_URL` that deploys
  the posted digest and replaces its copies: every release that passes CI
  goes live minutes after its merge, so a merge here is a deploy, and this
  repository's review rules (§4) are what stand between a change and it.
- **Pinned by digest**: the deployment pulls the image it chooses and
  upgrades by moving the pin in its own configuration, where it reviews the
  change. A push to this repository can't reach it on its own.

**From a Bun image.** The `sha-<short sha>` tags before `sha-35e5e74` hold
an image of the service written in TypeScript on Bun. `sha-35e5e74` is the
one image checked serving side by side with a Bun copy on one database
(`docs/DESIGN.md` §16), so a deployment still on a Bun tag moves to
`sha-35e5e74` with a rolling deploy, its database and configuration as they
are, before it takes any later image. Check the deployment against §16's
list of what differs first: some `DATABASE_URL` parameters, the TLS
certificate the database presents, a `.env` file (the server reads none), the
CLI's name in runbooks (`auth cli`, below), and the user the image runs as,
`nobody` (65534), which must be able to read a mounted services file.

**A monitor that reads `threshold`.** Each alert is pushed to
`MONITOR_EVENTS_URL` with `threshold` `>0` and no `notify`, so the monitor
there must read an event's `threshold`. One that still reads `notify` takes
each event with a `2xx` and alarms only on errors: admin actions and warnings
stop reaching the operator, and nothing is logged here or posted to
`ALERT_WEBHOOK_URL`, since the monitor took them. One that reads `threshold`
answers an event with `notify` with a `400`, so an image from before alerts
carried `threshold` sends each alert to `ALERT_WEBHOOK_URL` instead, or loses
it when that is unset. A deployment with a monitor updates the monitor first,
with `ALERT_WEBHOOK_URL` set until this image is live; the same holds for a
rollback past it.

**Rolling back.** Following releases, revert the change here, which
releases and deploys the code before it, or pin the previous digest until a
fix lands. Pinned, move the pin back. The schema only grows, so the
previous image runs against the newer schema either way, back to the first
image on hoie-database; an image before that runs on Postgres (§3,
"Moving from Postgres"). An image from
before services could be registered on the admin page reads only the
services file: before rolling back to one, declare the registered services
in the file, or their apps stop signing people in. An image from before
alerts carried `threshold` gets a `400` for each alert from a monitor that
reads it, so its alerts go to `ALERT_WEBHOOK_URL`, or are lost without one
(above).

CD's repository secrets: `DOCKER_HUB_USERNAME`, and `DOCKER_HUB_ACCESS_TOKEN`,
a Docker Hub access token that can push to the `auth` repository; and, to
deploy, `DEPLOY_URL` and `DEPLOY_SECRET`, the deployment's hook and its
bearer token.

## 3. What the runtime needs

### Environment

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `PORT` | no | `3000` (the image sets it) | HTTP listen port |
| `DATABASE_URL` | yes | — | The auth database on hoie-database, `database://<database>:<password>@host[:port]`: TLS and other settings below |
| `ISSUER_URL` | yes | — | The issuer: the https origin browsers and apps reach auth at, with no path. It is every token's `iss` and the passkeys' RP ID, so changing it signs everyone out and invalidates every passkey. |
| `SERVICES_FILE` | no | none | Path to a services file inside the container (below) |
| `AUTH_ENCRYPTION_KEY` | yes | — | 32 random bytes, base64 (`openssl rand -base64 32`), optionally written `v<N>:<base64>` to give it a version (a bare key is version 1). Encrypts signing keys and TOTP secrets at rest. Keep a copy offline: a restored backup is useless without it. |
| `AUTH_DECRYPTION_KEYS` | during a key rotation | — | Other keys, `v<N>:<base64>`, comma-separated, that decrypt but never encrypt (below) |
| `API_KEY_PREFIX` | when a service declares `api_key_scopes` | — | The first part of every API key (`[a-z][a-z0-9]{1,15}`), so the deployment can register the pattern with a secret scanner |
| `TRUSTED_PROXIES` | no | none | The proxy's addresses, as IPs or CIDR ranges, comma-separated. Only these may set `X-Real-IP`. Behind a proxy, leaving it out puts every client in one rate-limit bucket. |
| `SMTP_URL` | yes | — | `smtps://user:password@host[:465]`, or `smtp://…[:587]` with STARTTLS required. Plain SMTP only to a loopback host. |
| `EMAIL_FROM` | yes | — | The sender of auth's emails: `auth@example.com` or `Example Auth <auth@example.com>` |
| `AUDIT_RETENTION_DAYS` | no | `365` | Days of audit log kept; lower it under a shorter retention rule |
| `ALLOW_ACCOUNT_DELETION` | no | `false` | `true` lets people delete their own accounts (U14), for example where a store requires it |
| `ALERT_WEBHOOK_URL` | no | — | An http(s) URL that receives `{"text": "…"}` on every change an `auth:admin` makes through the administration endpoints (`docs/DESIGN.md` §7.5), which the admin page calls; every change to who administers auth; every change the break-glass CLI makes to users, access, secrets, encryption or imported data; a held copy of a service taking effect; a reused refresh token; every event given up (after 24 hours, or at its next attempt once its service has no `events_url`); and server errors (unhandled 500s/panics, background job failures — with a 10-second grace window on consecutive transient database-reachability failures of the 1-second outbox poll, failed emails, and a full mail queue, rate-limited to once per error key per minute). With a monitor set below, it gets only what the monitor can't take. |
| `MONITOR_EVENTS_URL` | no | — | A monitor's events endpoint, an http(s) URL without credentials, that takes each of those alerts first, as a JSON event (`docs/DESIGN.md` §11); the monitor must read an event's `threshold` (§2). With it or `MONITOR_EVENTS_TOKEN` unset, alerts go to `ALERT_WEBHOOK_URL` alone. A push the monitor doesn't take (no answer, a timeout or a `5xx`, each tried once more a second later, or any other answer but a `2xx`) goes to `ALERT_WEBHOOK_URL` instead, as it would without a monitor, and the reason is logged at most once a minute. That includes the `503` a monitor answers when this deployment is over its rate or storage limits: its retry comes a second later, not after its `Retry-After`. A `429` holds pushes back for its `Retry-After` (at most 5 minutes), and the alerts meanwhile go to `ALERT_WEBHOOK_URL`; a monitor answers one only to a push with no event at threshold `>0`, and every alert auth raises is pushed at `>0`, so that the monitor alarms on each one. |
| `MONITOR_EVENTS_TOKEN` | with `MONITOR_EVENTS_URL` | — | The bearer token the monitor knows this deployment by, printable ASCII without spaces. It is minted on the monitor's side (for example `openssl rand -hex 32`) and registered there as this deployment's source. |
| `BREACHED_PASSWORDS_URL` | no | `https://api.pwnedpasswords.com/range` | The range API the breached-password check asks (`docs/DESIGN.md` §9.1), as `<URL>/<five hex characters of the SHA-1>`: an http(s) URL without credentials, a query or a fragment. A deployment sets it to its own mirror of the public API. |

Secrets (`DATABASE_URL`, `AUTH_ENCRYPTION_KEY` and `AUTH_DECRYPTION_KEYS`, the password in `SMTP_URL`,
a token in `ALERT_WEBHOOK_URL`, `MONITOR_EVENTS_TOKEN`) come from the deployment's secret store into
the environment, never from the image or the database.

### Connecting to the database

`DATABASE_URL` is `database://<database>:<password>@host[:port][?settings]`,
read by hoie-database's client: the port is 5454 unless given, the
database is the user part (or the path, `database://x:<password>@host/<database>`,
when there is one), and the database and password may be percent-encoded.
The administrator's URL, which names no database, is refused: auth never
holds the administrator's password. The settings:

- **TLS.** Without a setting the connection is in the clear, the password
  included, which is right only on a network nobody else can listen on,
  such as a host's own container network. `tls_ca=<file>` turns TLS on and
  verifies the server against the authorities in that PEM file and no
  other; `tls=on` verifies it against the system's (the public ones, or the
  file `SSL_CERT_FILE` names). The certificate must name the host, as a DNS
  name or an address: `tls_name=<name>` names what it must be for instead,
  when the host is an address or a name only a container network knows.
  `tls_cert=<file>` takes exactly the certificate in that file, whatever its
  name and dates. A client that asks for TLS never goes on without it, and a
  file that can't be read fails each connection, not the start. Over any
  network the deployment doesn't control, use `tls_ca`.
- **`pool`**, the connections the server keeps, 5 unless given, and at
  least 2: the migration and housekeeping locks each keep one while they
  work through another.
- `connect_timeout`, `statement_timeout` and `lock_wait`, in seconds, and
  `name`, which names the server's connections to the database.

Any other setting, a malformed URL or one that names no database refuses
the start, without echoing the URL.

### Services

An `auth:admin` registers each app as a service on the admin page's
Services tab (`docs/DESIGN.md` §6.2), with no shell on the host and no
restart. The tab then makes each confidential client's secret and shows it
once, with the other settings the app needs: the issuer, the client id, the
redirect URI and the audience. Every change reaches every copy at its next
request, needs a sign-in in the last 15 minutes with a second factor, and is
audited and alerted.

A deployment that keeps its services in configuration it reviews elsewhere
can declare some or all of them in a services file instead: a JSON file kept
with its own configuration and mounted read-only, for example at
`/etc/auth/services.json`, named by `SERVICES_FILE`. `docs/DESIGN.md` §6
defines its fields; the server checks it at start and refuses to start on
any problem, listing all of them. Its services are read-only on the admin
page and change with a restart, and their clients' secrets come from the
CLI, so they are out of an admin's reach.

To move a service from the file to the admin page with no outage, use
**Copy to the admin page** on its card: the copy is held while the file
still declares the service. Then remove it from the file and restart; the
copy takes over, and access, credentials and client secrets carry over. To
pin one the other way, add it to the file and restart, then delete the held
copy.

### First admin and client secrets

Run the CLI inside a running container (`docker exec <container> auth cli
…`). Every change it makes to users, access, secrets, encryption or
imported data is audited as `host-cli` and alerted. Every command but
`help` brings the schema up to date first, which is neither audited nor
alerted.

```sh
auth cli user create --username alice --email alice@example.com --access auth:admin
```

It emails an activation link (add `--print-link` to print it instead when
email isn't working yet). The admin then sets a password, signs in and
enrolls a second factor, which `auth:admin` always requires, and registers
services from there.

A registered service's confidential client gets its secret on the admin
page; a services file client gets its secret from
`auth cli client secret wiki`, which prints it once (the CLI makes either
kind). To rotate one, make a new one, move the app to it, then retire the
old one: **Retire older** on the admin page, or
`auth cli client retire-old-secrets wiki`.

### Rotating the encryption key

Every ciphertext carries its key's version (`docs/DESIGN.md` §9.3). A
rotation is four deploys, so the two copies of a rolling deploy can always
read what the other writes. With the current key at version 1 and a new key
made with `openssl rand -base64 32`:

1. Add `AUTH_DECRYPTION_KEYS=v2:<new key>` and deploy. Nothing is written
   under the new key yet, but every copy can read it.
2. Set `AUTH_ENCRYPTION_KEY=v2:<new key>` and
   `AUTH_DECRYPTION_KEYS=v1:<old key>`, and deploy. New secrets are written
   under version 2.
3. Run `auth cli encryption reencrypt` in a running container. It rewrites
   every TOTP secret and private signing key under version 2, and lists any
   value no configured key reads (it exits 1 then, and leaves the value as it
   was). `auth cli encryption status` should then show only `v2`.
4. Remove `AUTH_DECRYPTION_KEYS` and deploy. Keep the old key offline for as
   long as you keep backups taken before step 3: restoring one needs it.

Signed-in users stay signed in throughout: CSRF tokens and the short-lived
values handed to browsers are accepted under every configured key.

### Moving existing users and API keys

An app's users, with their password hashes, and its API keys can be
imported instead of re-created (`docs/DESIGN.md` §12.5, §13). Both commands
read JSON Lines, one object per line, from a file in the container or from
standard input (`-`), so a file on the operator's machine can be piped in:

```sh
docker exec -i <container> auth cli import users - --dry-run < users.jsonl
docker exec -i <container> auth cli import users - < users.jsonl
docker exec -i <container> auth cli import api-keys --service tasks - < keys.jsonl
```

- **Users:** `{"username", "email", "name"?, "email_verified"?, "password_hash"?, "access"?: {"<service>": "<role>"}}`.
  `password_hash` is an argon2 or bcrypt PHC string, which the first sign-in
  rehashes to today's parameters. Until then it is verified at its own cost,
  so only argon2 (`argon2id`, `argon2i` or `argon2d`) with at most
  `m=19456`, `t=3` and `p=4`, and bcrypt with a cost of at most 12, are
  taken (PHP's and some frameworks' argon2 defaults use more memory or
  parallelism); a bcrypt hash is checked against the password's first 72 bytes,
  as standard bcrypt does. Hashes made some other way (a pre-hash, a
  truncation, another algorithm, or over those costs) can't be imported:
  leave `password_hash` out, and the user gets an activation link by email,
  or printed with `--print-links`.
- **API keys:** `{"owner", "sha256", "scopes", "name"?, "expires_at"?, "revoked_at"?, "created_at"?, "last_used_at"?}`.
  `owner` is the user's `sub` or username, and must already hold a role on
  the service; `sha256` is the SHA-256 of the full key, in hex or base64.
  The keys keep their own format and keep working without reissue. An owner
  holds at most 100 live keys, imported and created together.

Each import checks every line first and writes all rows or none, listing
problems by line number without echoing a hash or an address. It takes at
most 10,000 lines and 8 MB; split a larger one into several files. Each row
is audited as `host-cli`, and the import is alerted.

### Database

hoie-database, with a database only auth uses. With the server's
administrator password (`DATABASE_ADMIN_PASSWORD`), make it and give it a
password of its own:

```sh
DATABASE_PASSWORD="$(openssl rand -hex 24)" database create auth
```

auth's `DATABASE_URL` is then `database://auth:<that password>@<host>:5454`.
The server creates the schema at its first start. The database server is
reachable only from the network auth runs on; no app's password opens the
`auth` database, and the administrator's password is never in auth's
environment. A dump of it (`database dump auth`) holds password hashes and
what `AUTH_ENCRYPTION_KEY` encrypts: back it up encrypted, off the host.

### Moving from Postgres

Images before the first on hoie-database kept the same data in Postgres.
`scripts/migrate-from-postgres.ts` from this repository (Bun, after
`bun install`) copies it, `SOURCE_POSTGRES_URL` the old `DATABASE_URL` and
`TARGET_DATABASE_URL` the new one:

```sh
export SOURCE_POSTGRES_URL='postgres://auth:<password>@<host>:5432/auth'
export TARGET_DATABASE_URL='database://auth:<password>@<host>:5454'
```

It copies in two phases, so the server is down only for the second: every
table while the server still serves on Postgres, then, with every copy
stopped, the rows written since. No copy runs on hoie-database before the
second phase is done: two copies on two databases would each miss what the
other wrote.

1. Make the database (above).
2. Create the schema with the new image's CLI, on the new `DATABASE_URL`
   and the rest of the deployment's environment: `auth cli migrate`. Not the
   server: it would make a signing key of its own.
3. With the server still serving on Postgres, copy every table:

   ```sh
   bun scripts/migrate-from-postgres.ts live cutover.state
   ```

   It first checks that Postgres has each foreign key hoie-database has, and
   that no row holds NULL in a column hoie-database requires (a Postgres made
   by older code can allow one there), and refuses, writing nothing, naming
   each column, if either fails. `sync` checks the same before it writes. It
   reads Postgres in one read-only snapshot, writes every table, checks every
   table holds the same rows on both sides, and only then writes
   `cutover.state`: each row's key and the Postgres transaction that last
   wrote it.
4. Stop every copy of the server.
5. Copy what changed since step 3, and check it:

   ```sh
   bun scripts/migrate-from-postgres.ts sync cutover.state
   ```

   It writes the rows Postgres added or changed, deletes the ones it
   removed, then checks that every table holds the rows Postgres does and
   that each row it wrote reads back the same. Its time grows with what
   changed, so step 4 follows step 3 closely. Changes that wait on each
   other, such as two accounts that swapped usernames, fail it, each row
   named.
6. Start the new image on the new `DATABASE_URL`. Sessions, refresh tokens,
   passkeys, keys and secrets carry over, so nobody is signed out and apps
   see the same signing keys.

Each run exits 0 only when every table checks the same; 1 when one doesn't,
or the sync couldn't apply a change; 2 when it couldn't start: its settings,
a `cutover.state` that is missing or from another schema, or a Postgres
whose tables don't match. After anything but 0, start the server on Postgres
again if it was stopped, drop the `auth` database, and start over from
step 1. `cutover.state` holds keys of rows, among them hashes of tokens: it
is written readable by its owner only; delete it once the server runs on
hoie-database.

To keep the server stopped for the whole move instead, stop it (step 4)
before step 3, and run `bun scripts/migrate-from-postgres.ts` in place of
steps 3 and 5. It copies and checks every table, and can be run again if it
stopped part way.

Postgres is left as it was. To go back, start the previous image on the
old `DATABASE_URL`; what was written since the move stays behind in
hoie-database.

### Network

- A hostname of the deployment's choosing, whose URL is the issuer, behind a
  TLS-terminating proxy. The proxy sets `X-Real-IP` from the connecting
  address.
- No ports published on the host.
- Apps make their back-channel calls over a private network where the
  deployment has one, or over HTTPS otherwise; browsers reach auth through the
  proxy.
- Outbound, auth reaches the SMTP server, the alert webhook, the monitor
  `MONITOR_EVENTS_URL` names, each service's `events_url`, and `https://api.pwnedpasswords.com`, or the mirror
  `BREACHED_PASSWORDS_URL` names, for the
  breached-password check (`docs/DESIGN.md` §9.1). That check allows the
  password when the API can't be reached, so blocking it turns the check
  off without an error.
- Emails go out from a queue in memory, two at a time and at most 200
  waiting. One that fails is logged and not retried, and a stopping copy
  waits at most 5 seconds for the queue: during an SMTP outage, activation,
  reset and invitation links are lost and must be sent again.

### Resources

Designed for 64 MB of memory and half a CPU. A deployment that expects
bursts of sign-ins should measure its peak during one and size the limit to
it (`docs/DESIGN.md` §10).

### Two copies

A rolling deploy can start the new copy beside the old one and stop the old
one once the new one is healthy, so both serve at once for a while. The
service keeps nothing in memory that another copy needs (`docs/DESIGN.md`
§8).

## 4. Settings of this repository

- **A branch ruleset on `main`:** changes only by pull request, code-owner
  review required (`.github/CODEOWNERS`), the `check` and `image` CI jobs
  required, no force pushes.
- **Private vulnerability reporting on** (`SECURITY.md`).
- **The CD secrets** from §2.
