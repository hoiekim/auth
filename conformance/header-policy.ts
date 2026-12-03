// The server's response-header policy, and the check every answer a test
// reads goes through: the Browser, backChannel, the health poll, the JWKS
// read, a test's own fetch (`checked`, `checkResponse`) and raw sockets
// (`checkRawAnswers`). An answer that breaks the policy throws at the
// request, and is recorded so that preload.ts fails the test even where the
// test caught the error.
//
// The policy is read off the server code, not off what the server answers
// today; each rule names the code that sets the header. Every header in
// MANAGED is checked both ways on every answer: present with the value a rule
// gives where one applies, absent everywhere else. Any other header fails
// unless it is one hyper writes itself (TRANSPORT), so a header the server
// starts sending (CORS, Vary, Server, …) needs a rule here first. A change to
// this file is a change to the server's header contract, made on purpose
// (docs/agents/auth-reviewer.md §D).
//
// Where the server departs from a standard it answers under, the departure is
// an entry in SERVER_GAPS, with the code and the rule it departs from: the
// suite passes on today's server, and the gap stays visible.

/** One answer, as a test received it, with what the rules need of its request. */
export interface Answer {
  method: string;
  /** The path the router matched: the URL's pathname, dot segments resolved. */
  path: string;
  status: number;
  /** Header names lower-cased; a repeated header joined with ", ", as fetch joins it. Set-Cookie apart. */
  headers: Map<string, string>;
  setCookies: string[];
  /** The request carried a non-empty Authorization header. */
  authorization: boolean;
}

/**
 * What hyper writes on its own (src/server.rs `serve`, measured on the wire):
 * the framing, the date, and `Connection: close` when the client asked for it
 * or the server closes (src/server.rs `refuse`, HTTP/1.0 in `serve_request`).
 * No `Server`, no `Keep-Alive`, and no `Transfer-Encoding`, since every body
 * is a `Full` one of known length.
 */
export const TRANSPORT = ["date", "content-length", "connection"] as const;

/** The headers this policy owns. */
export const MANAGED = [
  "content-type",
  "cache-control",
  "content-security-policy",
  "strict-transport-security",
  "referrer-policy",
  "x-content-type-options",
  "location",
  "set-cookie",
  "allow",
  "retry-after",
  "www-authenticate",
  "pragma",
] as const;
type Managed = Exclude<(typeof MANAGED)[number], "set-cookie">;
type Want = string | RegExp;
type Wants = Partial<Record<Managed, Want>>;

// src/http.rs SECURITY_HEADERS: what `respond` starts every response from.
const API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";
const SECURITY: Wants = {
  "cache-control": "no-store",
  "content-security-policy": API_CSP,
  "referrer-policy": "no-referrer",
  "strict-transport-security": "max-age=63072000",
  "x-content-type-options": "nosniff",
};

// src/http.rs page_csp: the registered redirect origins after 'self', or none.
const PAGE_CSP = /^default-src 'self'; frame-ancestors 'none'; form-action 'self'(?: [^ ;]+)*; base-uri 'none'$/;

// The routes whose handlers answer with pages (src/routes.rs): the p!
// routes, whose refusals page_errors renders as pages (src/pages/signin.rs),
// and the account, admin, authorize and logout handlers, which answer with a
// page or a redirect. Their 405s, 500s and 503s are the router's JSON.
const PAGE_ROUTES = new Set([
  "/login",
  "/login/second-factor",
  "/signup",
  "/invite",
  "/activate",
  "/reset",
  "/reset/confirm",
  "/verify-email",
  "/mfa-required",
  "/account",
  "/admin",
  "/oauth/authorize",
  "/logout",
]);

// src/pages/app.rs ASSETS, served at /assets/<name>, and the favicon at /favicon.ico.
const ASSETS: Record<string, string> = {
  "style.css": "text/css; charset=utf-8",
  "signin.js": "text/javascript; charset=utf-8",
  "account.js": "text/javascript; charset=utf-8",
  "admin.js": "text/javascript; charset=utf-8",
  "icon.svg": "image/svg+xml",
  "apple-touch-icon.png": "image/png",
  "favicon.ico": "image/x-icon",
};
const assetOf = (path: string): string | undefined => (path === "/favicon.ico" ? ASSETS["favicon.ico"] : path.startsWith("/assets/") ? ASSETS[path.slice(8)] : undefined);

/** The kind of answer, which fixes its body headers. The first that applies wins. */
const KINDS: { kind: string; source: string; applies: (a: Answer) => boolean; headers: (a: Answer) => Wants }[] = [
  {
    // Refused before any handler sees it: a bad request line, Host or
    // framing (400), a body past 64 KiB (413), or a head past hyper's limits
    // (431, hyper's own answer). No body, no security headers, the
    // connection closed. A routed 400 always has a body.
    kind: "bare refusal",
    source: "src/server.rs refuse, and hyper's parse errors (max_header_size, max_headers)",
    applies: (a) => [400, 413, 431].includes(a.status) && a.headers.get("content-length") === "0",
    headers: () => ({}),
  },
  {
    kind: "redirect",
    source: "src/http.rs redirect, see_other",
    applies: (a) => a.status >= 300 && a.status < 400,
    headers: () => ({ ...SECURITY, location: /^(?:\/(?![/\\])|[A-Za-z][A-Za-z0-9+.-]*:)/ }),
  },
  {
    kind: "no content",
    source: "src/http.rs no_content",
    applies: (a) => a.status === 204,
    headers: () => SECURITY,
  },
  {
    // A built-in file: cached five minutes (docs/DESIGN.md §9.2).
    kind: "static file",
    source: "src/http.rs asset; src/pages/app.rs ASSETS, asset_route, favicon",
    applies: (a) => a.method === "GET" && a.status === 200 && assetOf(a.path) !== undefined,
    headers: (a) => ({ ...SECURITY, "content-type": assetOf(a.path)!, "cache-control": "public, max-age=300" }),
  },
  {
    kind: "page",
    source: "src/http.rs html, page_csp; src/pages/layout.rs page, message_page",
    applies: (a) => PAGE_ROUTES.has(a.path) && ![405, 500, 503].includes(a.status),
    headers: () => ({ ...SECURITY, "content-type": "text/html; charset=utf-8", "content-security-policy": PAGE_CSP }),
  },
  {
    // Every other answer: a route's JSON and the one error shape (§7.7),
    // the router's 404, 405 and 500, and the 503s before the server is ready.
    kind: "JSON",
    source: "src/http.rs json_with, error_response; src/server.rs handle, answer",
    applies: () => true,
    headers: () => ({ ...SECURITY, "content-type": "application/json" }),
  },
];

// A client's Basic credentials are read on these paths (src/clients.rs
// authenticate_client): the token endpoint, revocation and introspection, and
// /v1, where an Authorization header makes the caller a client (src/api.rs
// caller).
const basicAuthenticated = (a: Answer): boolean =>
  a.authorization && (a.path.startsWith("/v1/") || ["/oauth/token", "/oauth/revoke", "/oauth/introspect"].includes(a.path));

/** Headers that come with a route or a status, on top of the kind's. Not for bare refusals. */
const RULES: { rule: string; source: string; applies: (a: Answer) => boolean; headers: Wants }[] = [
  {
    // docs/DESIGN.md §7.2: discovery and the JWKS are cached an hour.
    rule: "discovery and the JWKS are cached an hour",
    source: "src/oauth.rs cached_for_an_hour, discovery, jwks",
    applies: (a) => a.method === "GET" && a.status === 200 && (a.path === "/.well-known/openid-configuration" || a.path === "/.well-known/jwks.json"),
    headers: { "cache-control": "public, max-age=3600" },
  },
  {
    // RFC 6749 §5.1.
    rule: "a token answer is not cached",
    source: "src/oauth.rs token",
    applies: (a) => a.method === "POST" && a.path === "/oauth/token" && a.status === 200,
    headers: { pragma: "no-cache" },
  },
  {
    rule: "a 405 lists the route's methods",
    source: "src/server.rs handle",
    applies: (a) => a.status === 405,
    headers: { allow: /^[A-Z]+(?:, [A-Z]+)*$/ },
  },
  {
    // docs/DESIGN.md §7.7: rate_limited 429 (with Retry-After).
    rule: "a 429 in the error shape says when to retry",
    source: "src/http.rs retry_after; src/oauth.rs token, introspect; src/api.rs; src/pages/signin.rs passkey_sign_in",
    applies: (a) => a.status === 429 && !PAGE_ROUTES.has(a.path),
    headers: { "retry-after": /^[1-9]\d*$/ },
  },
  {
    // The other pages' 429s carry none (RFC 6585 §4 leaves it optional):
    // the second-factor and reset-confirm pages end the attempt (sign in, or
    // ask for a link, again), and the sign-up and invitation pages answer
    // their account-creation and email limits with the form alone
    // (src/pages/flows.rs post_signup, post_invite).
    rule: "the sign-in and reset-request pages' 429s say when to retry",
    source: "src/pages/signin.rs post_login; src/pages/flows.rs post_reset, reset_with_recovery_code",
    applies: (a) => a.status === 429 && a.method === "POST" && (a.path === "/login" || a.path === "/reset"),
    headers: { "retry-after": /^[1-9]\d*$/ },
  },
  {
    // Every path but /healthz, whose own 503 is the database check.
    rule: "a 503 before the migrations have run says when to retry",
    source: "src/server.rs answer (Starting up); healthz",
    applies: (a) => a.status === 503 && a.path !== "/healthz",
    headers: { "retry-after": "5" },
  },
  {
    // RFC 9110 §15.5.2; see SERVER_GAPS for the 401s that carry none.
    rule: "a 401 carries a challenge",
    source: "RFC 9110 §15.5.2",
    applies: (a) => a.status === 401,
    headers: { "www-authenticate": /\S/ },
  },
  {
    // RFC 6750 §3.
    rule: "userinfo's 401 challenges for a bearer token",
    source: "src/oauth.rs userinfo",
    applies: (a) => a.status === 401 && a.path === "/oauth/userinfo",
    headers: { "www-authenticate": 'Bearer error="invalid_token"' },
  },
  {
    // RFC 6749 §5.2: a client that authenticated with the Authorization
    // header is answered 401 with a challenge. On /v1 an Authorization
    // header makes the caller a client (src/api.rs caller).
    rule: "a failed Basic client authentication is challenged",
    source: "src/clients.rs invalid_client, authenticate_client; src/api.rs caller",
    applies: (a) => a.status === 401 && basicAuthenticated(a),
    headers: { "www-authenticate": 'Basic realm="auth"' },
  },
];

/**
 * Where the server departs from a standard it answers under. Each entry
 * drops the headers it names from what the rules above expect, for the
 * answers it matches, so those must be absent: the suite passes on today's
 * server, and a fix fails here until the entry is deleted.
 */
export const SERVER_GAPS: { gap: string; source: string; applies: (a: Answer) => boolean; drop: Managed[] }[] = [
  {
    // RFC 9110 §15.5.2: a 401 MUST carry a WWW-Authenticate challenge. Only
    // userinfo's and a failed Basic authentication's do. A signed-out /v1
    // call ("Sign in first."), a client that named itself in the form (RFC
    // 6749 §5.2 asks for a challenge only after the Authorization header),
    // a failed passkey sign-in, and the sign-in and recovery pages'
    // wrong-credential 401s carry none.
    gap: "a 401 other than userinfo's and a failed Basic authentication carries no challenge",
    source: "src/api.rs caller; src/clients.rs invalid_client(false); src/pages/signin.rs post_login, post_second_factor, passkey_sign_in; src/pages/flows.rs",
    applies: (a) => a.status === 401 && a.path !== "/oauth/userinfo" && !basicAuthenticated(a),
    drop: ["www-authenticate"],
  },
];

// The cookies the server sets, all __Host- (src/http.rs set_cookie,
// clear_cookie; docs/DESIGN.md §9.2), by name: the value's shape, SameSite and
// Max-Age when set, and whether the server ever clears it.
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const SEALED = /^[A-Za-z0-9_-]+$/;
const COOKIES: Record<string, { source: string; value: RegExp; sameSite: "Lax" | "Strict"; maxAge: number | null; cleared: boolean }> = {
  "__Host-auth": { source: "src/sessions.rs session_cookie, clear_session_cookie", value: TOKEN, sameSite: "Lax", maxAge: 30 * 24 * 60 * 60, cleared: true },
  "__Host-csrf": { source: "src/pages/layout.rs form_token", value: TOKEN, sameSite: "Strict", maxAge: null, cleared: false },
  "__Host-pending": { source: "src/pages/signin.rs PENDING", value: SEALED, sameSite: "Lax", maxAge: 5 * 60, cleared: true },
  "__Host-webauthn": { source: "src/pages/signin.rs passkey_options, passkey_sign_in", value: SEALED, sameSite: "Lax", maxAge: 300, cleared: true },
  "__Host-device": { source: "src/pages/signin.rs complete_sign_in", value: TOKEN, sameSite: "Lax", maxAge: 400 * 24 * 60 * 60, cleared: false },
};
const SET_COOKIE = /^(__Host-[a-z]+)=([^;]*); Path=\/; Secure; HttpOnly; SameSite=(Lax|Strict)(?:; Max-Age=(\d+))?$/;

function cookieProblems(cookie: string): string[] {
  const m = SET_COOKIE.exec(cookie);
  if (!m) return [`set-cookie ${JSON.stringify(cookie)} is not "__Host-<name>=<value>; Path=/; Secure; HttpOnly; SameSite=<Lax|Strict>[; Max-Age=<n>]" (src/http.rs set_cookie)`];
  const [, name, value, sameSite, maxAge] = m;
  const rule = COOKIES[name!];
  if (!rule) return [`set-cookie for ${name} is not a cookie the server sets`];
  const age = maxAge === undefined ? null : Number(maxAge);
  if (value === "") {
    if (rule.cleared && sameSite === "Lax" && age === 0) return [];
    return [`set-cookie clearing ${name} is ${JSON.stringify(cookie)}: ${rule.cleared ? "want SameSite=Lax; Max-Age=0 (src/http.rs clear_cookie)" : `the server never clears it (${rule.source})`}`];
  }
  const problems: string[] = [];
  if (!rule.value.test(value!)) problems.push(`set-cookie ${name}'s value ${JSON.stringify(value)} is not ${rule.value} (${rule.source})`);
  if (sameSite !== rule.sameSite || age !== rule.maxAge) {
    problems.push(`set-cookie ${name} has SameSite=${sameSite}${age === null ? "" : `; Max-Age=${age}`}, want SameSite=${rule.sameSite}${rule.maxAge === null ? "" : `; Max-Age=${rule.maxAge}`} (${rule.source})`);
  }
  return problems;
}

/** What the policy expects of an answer's managed headers, each with why. */
export function expectedHeaders(a: Answer): { kind: string; headers: Partial<Record<Managed, { want: Want; why: string }>> } {
  const kind = KINDS.find((k) => k.applies(a))!;
  const headers: Partial<Record<Managed, { want: Want; why: string }>> = {};
  for (const [name, want] of Object.entries(kind.headers(a))) headers[name as Managed] = { want, why: `a ${kind.kind} answer (${kind.source})` };
  if (kind.kind !== "bare refusal") {
    for (const rule of RULES) {
      if (!rule.applies(a)) continue;
      for (const [name, want] of Object.entries(rule.headers)) headers[name as Managed] = { want, why: `${rule.rule} (${rule.source})` };
    }
    for (const gap of SERVER_GAPS) if (gap.applies(a)) for (const name of gap.drop) delete headers[name];
  }
  return { kind: kind.kind, headers };
}

/** The ways an answer breaks the policy; empty when it keeps it. */
export function headerProblems(a: Answer): string[] {
  const { kind, headers } = expectedHeaders(a);
  const problems: string[] = [];
  const known = new Set<string>([...MANAGED, ...TRANSPORT]);
  for (const [name, value] of a.headers) {
    if (!known.has(name)) problems.push(`${name} is not in the header policy (got ${JSON.stringify(value)}): add a rule for it first`);
  }
  for (const name of MANAGED) {
    if (name === "set-cookie") continue;
    const expected = headers[name];
    const value = a.headers.get(name);
    if (expected === undefined) {
      if (value !== undefined) problems.push(`${name} must be absent from a ${kind} answer, got ${JSON.stringify(value)}`);
    } else if (value === undefined) problems.push(`${name} is missing: ${expected.why}`);
    else if (typeof expected.want === "string" ? value !== expected.want : !expected.want.test(value)) {
      problems.push(`${name} is ${JSON.stringify(value)}, want ${typeof expected.want === "string" ? JSON.stringify(expected.want) : expected.want}: ${expected.why}`);
    }
  }
  if (kind === "bare refusal" && a.setCookies.length > 0) problems.push("set-cookie must be absent from a bare refusal");
  for (const cookie of a.setCookies) problems.push(...cookieProblems(cookie));
  return problems;
}

// Answers that broke the policy and have not failed a test yet (preload.ts).
const violations: string[] = [];

export function takeHeaderViolations(): string[] {
  return violations.splice(0);
}

/** Checks an answer; on a violation, records it and throws. */
export function enforceHeaderPolicy(a: Answer): void {
  const problems = headerProblems(a);
  if (problems.length === 0) return;
  const message = `${a.method} ${a.path} answered ${a.status} against the header policy (conformance/header-policy.ts):\n${problems.map((p) => `  - ${p}`).join("\n")}`;
  violations.push(message);
  throw new Error(message);
}

function pathOf(target: string): string {
  try {
    return new URL(target, "http://server.invalid").pathname;
  } catch {
    return "";
  }
}

/**
 * Checks an answer read with fetch, given the request as it was made (its
 * method and headers), and hands it back.
 */
export function checkResponse(res: Response, init: { method?: string; headers?: RequestInit["headers"] } = {}): Response {
  const headers = new Map<string, string>();
  res.headers.forEach((value, name) => {
    if (name !== "set-cookie") headers.set(name, value);
  });
  const authorization = new Headers(init.headers).get("Authorization");
  enforceHeaderPolicy({
    method: (init.method ?? "GET").toUpperCase(),
    path: pathOf(res.url),
    status: res.status,
    headers,
    setCookies: res.headers.getSetCookie(),
    authorization: authorization !== null && authorization !== "",
  });
  return res;
}

/**
 * fetch, with the answer checked. It never follows a redirect unless asked to
 * (`redirect: "follow"`), so the 3xx itself is what gets checked.
 */
export async function checked(url: string | URL, init: RequestInit = {}): Promise<Response> {
  return checkResponse(await fetch(url, { redirect: "manual", ...init }), init);
}

interface RawRequest {
  method: string;
  path: string;
  authorization: boolean;
}

// The requests in what a test wrote, in order, as far as they parse.
function rawRequests(sent: string): RawRequest[] {
  const out: RawRequest[] = [];
  let rest = sent;
  for (;;) {
    const line = /^([^ \r\n]+) ([^ \r\n]+) HTTP\/1\.[01]\r\n/.exec(rest);
    const end = rest.indexOf("\r\n\r\n");
    if (!line || end < 0) return out;
    const head = rest.slice(0, end);
    const auth = /^authorization:[ \t]*(\S.*)$/im.exec(head);
    out.push({ method: line[1]!, path: pathOf(line[2]!), authorization: auth !== null });
    rest = rest.slice(end + 4);
    const length = /^content-length:[ \t]*(\d+)[ \t]*$/im.exec(head);
    if (/^transfer-encoding:/im.test(head)) {
      const last = rest.indexOf("\r\n0\r\n\r\n");
      if (last < 0) return out;
      rest = rest.slice(last + 7);
    } else if (length) rest = rest.slice(Number(length[1]));
  }
}

/**
 * Checks every answer in bytes read from a socket (latin1), pairing each with
 * the request it answers in what was written. Interim 1xx answers carry no
 * headers of the server's and are skipped. Answers the bytes hold only part
 * of the head of are not checked.
 */
export function checkRawAnswers(sent: string | Uint8Array | (string | Uint8Array)[], received: string): string {
  const text = (Array.isArray(sent) ? sent : [sent]).map((s) => (typeof s === "string" ? s : Buffer.from(s).toString("latin1"))).join("");
  const requests = rawRequests(text);
  let rest = received;
  let i = 0;
  for (;;) {
    const end = rest.indexOf("\r\n\r\n");
    const line = /^HTTP\/1\.[01] (\d{3})[^\r\n]*\r\n/.exec(rest);
    if (!line || end < 0) break;
    const status = Number(line[1]);
    const head = rest.slice(line[0].length, end);
    rest = rest.slice(end + 4);
    if (status < 200) continue;
    const request = requests[i++] ?? { method: "", path: "", authorization: false };
    const headers = new Map<string, string>();
    const setCookies: string[] = [];
    for (const h of head === "" ? [] : head.split("\r\n")) {
      const colon = h.indexOf(":");
      const name = h.slice(0, colon).toLowerCase();
      const value = h.slice(colon + 1).trim();
      if (name === "set-cookie") setCookies.push(value);
      else headers.set(name, headers.has(name) ? `${headers.get(name)}, ${value}` : value);
    }
    enforceHeaderPolicy({ ...request, status, headers, setCookies });
    if (request.method !== "HEAD") rest = rest.slice(Number(headers.get("content-length") ?? 0));
  }
  return received;
}
