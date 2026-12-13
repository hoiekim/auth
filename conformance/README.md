# Conformance suite

Tests that start the server as a process, configured through its
environment as a deployment would, and reach it only over HTTP, SMTP, the
CLI and the database (`docs/DESIGN.md` §16).

```sh
cargo build --release --locked
TEST_DATABASE_URL=database://:<admin password>@localhost:5454 bun test                           # every file, and the client's and scripts' tests
TEST_DATABASE_URL=database://:<admin password>@localhost:5454 bun test conformance/oauth.test.ts
```

`TEST_DATABASE_URL` is the administrator's URL of a hoie-database server
(it names no database): every file skips without it, and each `Stack` makes
a database of its own on it and drops it after. `TEST_POSTGRES_URL` adds the
cutover script's copy from Postgres (`scripts/migrate-from-postgres.test.ts`),
skipped without it. `AUTH_BIN` runs another binary in place of
`target/release/auth`. `bunfig.toml` preloads `preload.ts`, which fails a
test for what the header guard and the fakes below found during it.
`harness.ts` has the rest: `Stack` (a server with its own database, SMTP
server, webhooks and range API), `Browser`, `backChannel`, and the fakes.

## How answers are checked

Three checks, each failing the test that made the request:

1. **The test's assertions.** A test asserts what it is about: an answer
   whole (its status, and its body with `toEqual`, so a field the server
   stops sending fails), and the rows, audit entries, events, emails and log
   lines it leaves.
2. **The header guard.** Every answer a test reads is checked against the
   server's header policy, `header-policy.ts`, so no test has to assert a
   security header or a `Content-Type` to catch one going missing, or a
   header being added.
3. **Strict fakes.** The outside services the server calls are fakes that
   check every request the way the real service does, and record one it
   would refuse as a contract violation (`contract.ts`).

## The header guard

`header-policy.ts` is the server's header policy, read off the server code
(`src/http.rs` and the handlers that add headers), each rule naming the code
it comes from:

- **A kind per answer**, which fixes its body headers: a bare refusal before
  routing (none of the server's headers), a redirect (`Location`), a 204, a
  static file (its type, cached five minutes), a page (HTML and the pages'
  CSP), and JSON for everything else.
- **The security headers** on every routed answer (`docs/DESIGN.md` §9.2):
  `Cache-Control: no-store`, the API CSP, HSTS, `Referrer-Policy` and
  `nosniff`.
- **Rules by route or status**: discovery and the JWKS cached an hour,
  `Pragma` on a token answer, `Allow` on a 405, `Retry-After` on a 429 in
  the error shape, on the sign-in and reset-request pages' 429s and on the
  503s before the server is ready, and the `WWW-Authenticate` challenges of
  userinfo and of a failed Basic client authentication.
- **The cookies**, by name: `__Host-`, `Path=/; Secure; HttpOnly`, their
  `SameSite` and `Max-Age`, the shape of their value, and which ones the
  server ever clears.

Every header in `MANAGED` is checked both ways: present with the value a
rule gives where one applies, absent everywhere else. A header in neither
`MANAGED` nor `TRANSPORT` (what hyper writes itself: `Date`,
`Content-Length`, `Connection`) fails, so a header the server starts sending
needs a rule first. `SERVER_GAPS` lists where the server departs from a
standard it answers under (today: 401s without a challenge, RFC 9110
§15.5.2), so the suite passes and the gap stays visible; fixing the server
means deleting the entry.

What goes through it: the `Browser`, `backChannel`, the health poll of
`ServerProcess.ready`, `Stack.jwks`, `rawRequest`, the client library's
requests in `client.test.ts`, and a test's own requests, which use
`checked(url, init)` in place of `fetch`, `checkResponse(res, init)` on a
`Response` it fetched itself, or `checkRawAnswers(sent, received)` on bytes
it read from a socket (as `server.test.ts`'s `exchange` does). A violation
throws at the request and is recorded, so the test fails even where it
caught the error.

What no check sees, on purpose:

- an interim `100 Continue`, which hyper writes with no headers;
  `checkRawAnswers` skips it (one test sends `Expect: 100-continue`);
- an answer cut short: what a raw read holds only part of the head of,
  because the connection closed or the wait ran out first;
- the answers before the last of a redirect chain, when a `checked` call
  asks to follow it (`redirect: "follow"`; no test does): only the last
  answer is checked;
- `auth healthcheck`, the image's health check, which reads `/healthz`
  itself; no test runs it.

A full run (2,542 tests, measured with temporary logging on both sides)
has the server write 6,221 answers, and the checks see every one, plus the
16 hyper writes itself (its 400s for a request it can't parse, and 431s):
6,237 in all. None of the cases above but the `100 Continue` happens in it.

**To change the policy**, change the server and `header-policy.ts` in the
same diff: a header the server starts sending gets a rule (or joins a kind)
naming the code that sets it; one it stops sending loses its rule. The
policy is the server's header contract, so a change to it is reviewed as one
(`docs/agents/auth-reviewer.md` §D). `TRANSPORT` is only for what hyper
writes by itself.

## Strict fakes

| Fake | Stands in for | Checks, as the real one does |
|---|---|---|
| `HttpSink`, `/range/…` | the Pwned Passwords range API (`src/passwords.rs`) | `GET /range/<five hex characters>`; else its 400 "The hash prefix was not in a valid format" (405 for another method) |
| `HttpSink`, `/events/<service>` | an app's `events_url` (`src/events.rs`, `docs/DESIGN.md` §7.4) | RFC 8935 §2 and what `client/auth-client.ts` checks before it acts on an event: `POST`, `Content-Type: application/secevent+jwt`, a compact JWS with `alg` EdDSA, `typ` `secevent+jwt`, no `crit`, a `kid` the JWKS publishes and a signature that verifies under it, `iss` the issuer, `aud` the service, a numeric `iat` not in the future, a `jti`, exactly one event, and its payload's fields; else RFC 8935's 400 `{"err", "description"}` |
| `HttpSink`, `/alert`, and `mail.test.ts`'s own webhook (`refusedAlert`) | the alert webhook, a chat webhook (`src/alerts.rs` `post_alert`) | `POST`, `Content-Type: application/json`, a JSON body with a non-empty `"text"`; else 400 `invalid_payload` or `no_text` |
| `HttpSink`, `/monitor/events` | a monitor's events endpoint (`src/alerts.rs`, `docs/DESIGN.md` §11) | `POST` with `Authorization: Bearer` and the token it knows the deployment by (401 `{"error": "Unauthorized"}`), a body of at most 64 KiB (413), and one event or a list of 1 to 50, each with a `kind` of `[a-z0-9][a-z0-9_.-]*` up to 64, a `severity` of `info`, `warning` or `error`, a non-blank `title`, string `detail`, `key` and `id` (1 to 128 bytes), no `notify` (400 `notify is no longer read: …`), a `threshold` of `>0` or `>N/<window>` (N at most 100,000; the window a whole number of `s`, `m`, `h` or `d`, 1s to 7d; `>N` over 0 needs one), and `fields` of at most 20 names up to 64 characters with a string, number, boolean or null each; else 400 `{"error"}` naming the field. It answers 202 `{"accepted", "duplicates"}`, an id it already took counting as a duplicate |
| `SmtpSink` | the SMTP server (`src/mail.rs`) | RFC 5321 §4.1.4's order (EHLO with a name, then MAIL, RCPT, DATA; RSET), `MAIL FROM:<…>` and `RCPT TO:<…>`, AUTH only when offered and, once offered, before MAIL (RFC 4954), AUTH PLAIN's encoding (RFC 4616), no command it does not offer; else Postfix's reply |

A refused request gets the real service's error and is recorded in
`contract.ts`; `preload.ts` fails the test that was running, even when the
server coped with the error. A reply a test scripts (`smtp.replies`,
`http.onEvent`, `http.onRange`, `http.onPush`) comes only after the checks,
so it never hides a bad request.

A fake checks only what its real service enforces. What the service accepts
either way but the server promises is asserted by tests on what the fakes
recorded: the range request's `Add-Padding: true` (`flows.test.ts`,
`me.test.ts`) and an event's `Accept: application/json` (`jobs.test.ts`).

A test that makes the server send a refused request on purpose says so
first, and fails if none comes:

```ts
expectViolation(EVENTS_URL, /aud is/);
```

A token a test writes into the outbox itself is not the server's:
`stack.http.arranged.add(token)` delivers it unchecked.

**To add a fake rule**, or a fake for a new outside call: take what the real
service enforces from its documentation or RFC (for events, from what
`client/auth-client.ts` refuses), answer a refused request with its real
error, report it with `reportViolation`, and record each request so tests
can assert the rest. Don't add a rule the real service doesn't have.
