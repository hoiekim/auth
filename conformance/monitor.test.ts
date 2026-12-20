import { afterAll, beforeAll, beforeEach, describe, expect, setDefaultTimeout, test } from "bun:test";
import { randomBytes } from "node:crypto";
import net from "node:net";
import { IndexDef, Insert, KeyRange, Query, Update, col, now, seconds } from "@hoie/database-client";
import { expectViolation } from "./contract";
import { b64u, backChannel, Browser, checked, defaultServices, enabled, MONITOR, MONITOR_TOKEN, newId, sha256, signInTo, Stack, TEST_DATABASE_URL, waitFor, type ServerProcess, type TestUser } from "./harness";

// Alerts pushed to a monitor's events endpoint (docs/DESIGN.md §11,
// docs/DEPLOYMENT.md §3): the event each alert becomes, its token and id,
// and the alert webhook as the fallback for every answer but a 2xx.

setDefaultTimeout(30_000);

const unique = (prefix: string) => `${prefix}-${randomBytes(3).toString("hex")}`;
const ALERT_ID = /^alr_[0-9a-hjkmnp-tv-z]{26}$/;

// A Browser that talks to another copy of the server on the same database.
function browserOn(stack: Stack, copy: ServerProcess, from?: Browser): Browser {
  const view = Object.create(stack) as Stack;
  Object.defineProperty(view, "url", { value: copy.url });
  const browser = new Browser(view);
  for (const [k, v] of from?.cookies ?? []) browser.cookies.set(k, v);
  return browser;
}

describe.skipIf(!enabled)("alerts to a monitor", () => {
  let stack: Stack;
  let admin: { user: TestUser; browser: Browser };
  beforeAll(async () => {
    stack = await Stack.start();
    admin = await stack.admin();
  });
  afterAll(async () => {
    await stack.stop();
  });
  beforeEach(async () => {
    await stack.resetLimits();
    stack.http.onPush = () => null;
    stack.http.onAlert = () => 200;
    stack.smtp.advertiseAuth = false;
    stack.smtp.replies = {};
  });

  const monitored = (env: Record<string, string | undefined> = {}) => ({ MONITOR_EVENTS_URL: stack.http.monitorUrl, MONITOR_EVENTS_TOKEN: MONITOR_TOKEN, ...env });
  // A copy of the server with `env`, healthy; stopping it settles every alert it raised.
  const copyWith = async (env: Record<string, string | undefined>) => {
    const copy = await stack.spawn({ env });
    await copy.ready();
    return copy;
  };
  // An admin action through `copy`: the user it disabled, and the title of its alert.
  const disableVia = async (copy: ServerProcess) => {
    const user = await stack.user({ username: unique("target") });
    expect((await browserOn(stack, copy, admin.browser).api("PATCH", `/v1/users/${user.id}`, { disabled: true })).status).toBe(200);
    return { user, title: `${admin.user.username} disabled ${user.username}` };
  };
  const disabledEvent = (user: TestUser) => ({
    id: expect.stringMatching(ALERT_ID),
    kind: "admin.action",
    severity: "info",
    title: `${admin.user.username} disabled ${user.username}`,
    key: `admin:user.disable:${user.username}`,
    fields: { admin: admin.user.username, action: "user.disable", target: user.username },
    threshold: ">0",
  });
  const monitorLines = (copy: ServerProcess) => copy.logs.filter((l) => l.startsWith("monitor push"));

  test("an alert is pushed as one event, with the bearer token, and the webhook gets nothing", async () => {
    const copy = await copyWith(monitored());
    const { user, title } = await disableVia(copy);
    const push = await waitFor(() => stack.http.pushesOf(title)[0], "the push");
    await copy.stop();
    expect({ method: push.method, authorization: push.authorization, contentType: push.contentType }).toEqual({
      method: "POST",
      authorization: `Bearer ${MONITOR_TOKEN}`,
      contentType: "application/json",
    });
    expect(JSON.parse(push.body)).toEqual(disabledEvent(user));
    expect(stack.http.pushesOf(title)).toHaveLength(1);
    expect(stack.alerts).not.toContain(`auth: ${title}`);
    expect(monitorLines(copy)).toEqual([]);
    expect(copy.logText()).not.toContain(MONITOR_TOKEN);
  });

  test("the URL and the token are read trimmed", async () => {
    const copy = await copyWith(monitored({ MONITOR_EVENTS_URL: ` ${stack.http.monitorUrl}\t`, MONITOR_EVENTS_TOKEN: ` ${MONITOR_TOKEN} ` }));
    const { title } = await disableVia(copy);
    const push = await waitFor(() => stack.http.pushesOf(title)[0], "the push");
    await copy.stop();
    expect(push.authorization).toBe(`Bearer ${MONITOR_TOKEN}`);
    expect(stack.alerts).not.toContain(`auth: ${title}`);
  });

  test("each alert has an id of its own", async () => {
    const copy = await copyWith(monitored());
    const first = await disableVia(copy);
    const second = await disableVia(copy);
    const a = await waitFor(() => stack.http.pushesOf(first.title)[0], "the first push");
    const b = await waitFor(() => stack.http.pushesOf(second.title)[0], "the second push");
    await copy.stop();
    expect(JSON.parse(a.body).id).not.toBe(JSON.parse(b.body).id);
  });

  // The fake reads an event as the monitor does: `notify`, which `threshold`
  // replaced, is refused whole, and so is a threshold the monitor can't read.
  test("the monitor's fake refuses notify, and a threshold the monitor can't read, with the monitor's 400", async () => {
    expectViolation(MONITOR, /notify is no longer read/);
    expectViolation(MONITOR, /threshold must be|a threshold/);
    const push = async (event: Record<string, unknown>) => {
      const res = await fetch(stack.http.monitorUrl, {
        method: "POST",
        headers: { Authorization: `Bearer ${MONITOR_TOKEN}`, "Content-Type": "application/json" },
        body: JSON.stringify({ kind: "fake.check", severity: "error", title: unique("fake"), ...event }),
      });
      return [res.status, ((await res.json()) as { error?: string }).error] as const;
    };
    const notify = 'notify is no longer read: send threshold ">0" to alarm on every event';
    expect(await push({ notify: true })).toEqual([400, notify]);
    expect(await push({ notify: null, threshold: ">0" })).toEqual([400, notify]);
    const shape = 'threshold must be ">0", or ">N/<window>" such as ">20/1h"';
    for (const [threshold, error] of [
      [">5", 'a threshold over 0 needs a window: ">5/1h" alarms once more than 5 come within an hour'],
      [">100001/1h", "a threshold's N is at most 100000"],
      [">20/8d", "a threshold's window is 1s to 7d"],
      [">20/0s", "a threshold's window is 1s to 7d"],
      ["20/1h", shape],
      [">20/1w", shape],
      [">12345678/1h", shape],
      [5, "threshold must be a string"],
    ] as const) {
      expect([threshold, await push({ threshold })]).toEqual([threshold, [400, error]]);
    }
    for (const threshold of [">0", ">0/1h", ">20/1h", ">100000/7d", null]) {
      expect([threshold, (await push({ threshold }))[0]]).toEqual([threshold, 202]);
    }
  });

  describe("the webhook as the fallback", () => {
    test("a 404, from a monitor that doesn't know the source: not tried again, posted to the webhook, logged once a minute", async () => {
      stack.http.onPush = () => Response.json({ error: "Not found" }, { status: 404 });
      const copy = await copyWith(monitored());
      const first = await disableVia(copy);
      await stack.http.waitForAlert(`auth: ${first.title}`);
      const second = await disableVia(copy);
      await stack.http.waitForAlert(`auth: ${second.title}`);
      await copy.stop();
      expect(stack.http.pushesOf(first.title)).toHaveLength(1);
      expect(stack.http.pushesOf(second.title)).toHaveLength(1);
      expect(monitorLines(copy)).toEqual(["monitor push failed: answered 404"]);
    });

    test("a 401, for a token the monitor doesn't know: not tried again, posted to the webhook, the token never logged", async () => {
      expectViolation(MONITOR, /bearer token/);
      const copy = await copyWith(monitored({ MONITOR_EVENTS_TOKEN: "s3cret-wrong-token" }));
      const { title } = await disableVia(copy);
      await stack.http.waitForAlert(`auth: ${title}`);
      await copy.stop();
      const [push, ...more] = stack.http.pushesOf(title);
      expect(more).toEqual([]);
      expect(push!.authorization).toBe("Bearer s3cret-wrong-token");
      expect(monitorLines(copy)).toEqual(["monitor push failed: answered 401"]);
      expect(copy.logText()).not.toContain("s3cret-wrong-token");
    });

    test("a 500: tried again once, a second later, with the same id, then posted to the webhook", async () => {
      stack.http.onPush = () => Response.json({ error: "broken" }, { status: 500 });
      const copy = await copyWith(monitored());
      const { title } = await disableVia(copy);
      await stack.http.waitForAlert(`auth: ${title}`);
      await copy.stop();
      const pushes = stack.http.pushesOf(title);
      expect(pushes).toHaveLength(2);
      expect(pushes[1]!.body).toBe(pushes[0]!.body);
      expect(pushes[1]!.at - pushes[0]!.at).toBeGreaterThanOrEqual(900);
      expect(monitorLines(copy)).toEqual(["monitor push failed: answered 500"]);
    });

    test("a 503 then a 202: the retry is taken, and the webhook gets nothing", async () => {
      let answered = 0;
      stack.http.onPush = () => (++answered === 1 ? 503 : null);
      const copy = await copyWith(monitored());
      const { user, title } = await disableVia(copy);
      await waitFor(() => stack.http.pushesOf(title).length === 2, "the retry");
      await copy.stop();
      const pushes = stack.http.pushesOf(title);
      expect(pushes.map((p) => JSON.parse(p.body))).toEqual([disabledEvent(user), disabledEvent(user)]);
      expect(pushes[1]!.body).toBe(pushes[0]!.body);
      expect(stack.alerts).not.toContain(`auth: ${title}`);
      expect(monitorLines(copy)).toEqual([]);
    });

    test("a monitor that can't be reached: tried again a second later, then posted to the webhook", async () => {
      const closed = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response() });
      const port = closed.port;
      await closed.stop(true);
      const copy = await copyWith(monitored({ MONITOR_EVENTS_URL: `http://127.0.0.1:${port}/events` }));
      const raised = Date.now();
      const { title } = await disableVia(copy);
      await stack.http.waitForAlert(`auth: ${title}`);
      expect(Date.now() - raised).toBeGreaterThanOrEqual(900);
      await copy.stop();
      expect(monitorLines(copy)).toEqual(["monitor push failed: Error"]);
    });

    test("a 503 for the monitor's limits: tried again a second later, not after its Retry-After, then posted to the webhook, and the next alert is pushed", async () => {
      let refusals = 2;
      stack.http.onPush = () =>
        refusals-- > 0 ? Response.json({ error: "over the rate limit of 120 events a minute: post its alarms yourself" }, { status: 503, headers: { "Retry-After": "3600" } }) : null;
      const copy = await copyWith(monitored());
      const refused = await disableVia(copy);
      await stack.http.waitForAlert(`auth: ${refused.title}`);
      const next = await disableVia(copy);
      await waitFor(() => stack.http.pushesOf(next.title)[0], "the next push");
      await copy.stop();
      const pushes = stack.http.pushesOf(refused.title);
      expect(pushes).toHaveLength(2);
      expect(pushes[1]!.body).toBe(pushes[0]!.body);
      expect(pushes[1]!.at - pushes[0]!.at).toBeGreaterThanOrEqual(900);
      expect(pushes[1]!.at - pushes[0]!.at).toBeLessThan(3000);
      expect(stack.alerts).not.toContain(`auth: ${next.title}`);
      expect(monitorLines(copy)).toEqual(["monitor push failed: answered 503"]);
    });
  });

  // A monitor answers a 429 only to a push with no event whose threshold is
  // ">0", and every alert auth raises has that one (it answers those a 503);
  // auth handles one all the same. The Rust tests cover an alert with
  // another threshold.
  test('a 429 holds pushes back for its Retry-After, and the alerts meanwhile, at ">0", go to the webhook instead', async () => {
    let first = true;
    stack.http.onPush = () => {
      if (!first) return null;
      first = false;
      return Response.json({ error: "over the rate limit of 120 events a minute" }, { status: 429, headers: { "Retry-After": "2" } });
    };
    const copy = await copyWith(monitored());
    const refused = await disableVia(copy);
    await stack.http.waitForAlert(`auth: ${refused.title}`);
    const held = await disableVia(copy);
    await stack.http.waitForAlert(`auth: ${held.title}`);
    await Bun.sleep(2100);
    const after = await disableVia(copy);
    await waitFor(() => stack.http.pushesOf(after.title)[0], "the push after the hold");
    await copy.stop();
    expect(stack.http.pushesOf(refused.title)).toHaveLength(1);
    expect(stack.http.pushesOf(held.title)).toEqual([]);
    expect(stack.http.pushesOf(after.title)).toHaveLength(1);
    expect(stack.alerts).not.toContain(`auth: ${after.title}`);
    expect(monitorLines(copy)).toEqual(["monitor push answered 429: holding alerts back for 2 s"]);
  });

  test.each([
    ["MONITOR_EVENTS_URL alone", { MONITOR_EVENTS_TOKEN: undefined }],
    ["MONITOR_EVENTS_TOKEN alone", { MONITOR_EVENTS_URL: undefined }],
    ["both empty", { MONITOR_EVENTS_URL: "", MONITOR_EVENTS_TOKEN: " " }],
  ])("%s: the webhook alone, as without either", async (_, env) => {
    const copy = await copyWith(monitored(env));
    const { title } = await disableVia(copy);
    await stack.http.waitForAlert(`auth: ${title}`);
    await copy.stop();
    expect(stack.http.pushesOf(title)).toEqual([]);
    expect(monitorLines(copy)).toEqual([]);
  });

  describe("server errors", () => {
    // A copy whose emails fail at AUTH, and a reset asked for through it.
    const failingMail = async (env: Record<string, string | undefined>) => {
      stack.smtp.advertiseAuth = true;
      stack.smtp.replies = { AUTH: "535 5.7.8 bad credentials" };
      return copyWith({ ...env, SMTP_URL: `smtp://mailer:s3cret-pw@127.0.0.1:${stack.smtp.port}` });
    };
    const reason = "email failed: smtp: server answered 535 to AUTH";
    const failures = (copy: ServerProcess) => copy.logs.filter((l) => l === reason).length;

    test("pushed each time, as an error event under the error's key, and the webhook gets nothing", async () => {
      const copy = await failingMail(monitored());
      const before = stack.http.pushesOf(reason).length;
      const user = await stack.user({ username: unique("mailfail") });
      for (const n of [1, 2]) {
        expect((await browserOn(stack, copy).form("/reset", { login: user.username })).status).toBe(200);
        await waitFor(() => failures(copy) === n, `failure ${n}`);
      }
      await waitFor(() => stack.http.pushesOf(reason).length === before + 2, "both pushes");
      await copy.stop();
      const events = stack.http.pushesOf(reason).slice(before).map((p) => JSON.parse(p.body));
      const event = { id: expect.stringMatching(ALERT_ID), kind: "mail.failed", severity: "error", title: reason, key: "mail:smtp: server answered 535 to AUTH", threshold: ">0" };
      expect(events).toEqual([event, event]);
      expect(events[0].id).not.toBe(events[1].id);
      expect(stack.alerts).not.toContain(`auth: ${reason}`);
      expect(copy.logText()).not.toContain("s3cret-pw");
    });

    test("when the monitor fails them, the webhook still gets one per key per minute", async () => {
      stack.http.onPush = () => 404;
      const copy = await failingMail(monitored());
      const before = stack.alerts.length;
      const user = await stack.user({ username: unique("mailfail") });
      for (const n of [1, 2]) {
        expect((await browserOn(stack, copy).form("/reset", { login: user.username })).status).toBe(200);
        await waitFor(() => failures(copy) === n, `failure ${n}`);
      }
      await copy.stop();
      expect(stack.alerts.slice(before).filter((a) => a === `auth: ${reason}`)).toHaveLength(1);
    });
  });

  test("a held copy taking effect: a warning naming the service, its title cut as a monitor cuts it and whole in detail", async () => {
    const notes = defaultServices(() => "").services.find((s) => s.name === "notes")!;
    const uris = ["https://notes.example.com/auth/callback", "https://notes.example.com/new"];
    const held = { ...notes, clients: [{ ...notes.clients[0]!, redirect_uris: uris, post_logout_redirect_uris: ["https://notes.example.com/"] }] };
    expect((await admin.browser.api("POST", "/v1/services", held)).status).toBe(201);
    try {
      const file = { services: defaultServices((s) => stack.http.eventsUrl(s)).services.filter((s) => s.name !== "notes") };
      const copy = await stack.spawn({ services: file, env: monitored() });
      await copy.ready();
      // Over the 200 UTF-16 units a monitor shows of a title, and within the 4,000 it keeps of a detail.
      const title = `the held copy of the service notes took effect, the services file no longer declaring it; redirect URIs: ${[...uris, "https://notes.example.com/"].join(", ")}`;
      expect(title.length).toBeGreaterThan(200);
      const shown = `${title.slice(0, 199)}…`;
      const push = await waitFor(() => stack.http.pushesOf(shown)[0], "the push");
      await copy.stop();
      expect(JSON.parse(push.body)).toEqual({
        id: expect.stringMatching(ALERT_ID),
        kind: "service.held_copy_in_effect",
        severity: "warning",
        title: shown,
        detail: title,
        key: "service.held_copy_in_effect:notes",
        fields: { service: "notes" },
        threshold: ">0",
      });
      expect(stack.alerts).not.toContain(`auth: ${title}`);
    } finally {
      expect((await admin.browser.api("DELETE", "/v1/services/notes")).status).toBe(204);
    }
  });

  describe("the break-glass CLI", () => {
    test("its alert is pushed, and answered before it exits", async () => {
      const user = await stack.user({ username: unique("cli") });
      const title = `host-cli disabled ${user.username}`;
      let answeredAt = 0;
      stack.http.onPush = async (p) => {
        if (!p.body.includes(title)) return null;
        await Bun.sleep(400);
        answeredAt = Date.now();
        return null;
      };
      const exit = await stack.cli(["user", "disable", user.username], { env: monitored() });
      const exitedAt = Date.now();
      expect({ code: exit.code, out: exit.out }).toEqual({ code: 0, out: [`disabled ${user.username}`] });
      expect(answeredAt).toBeGreaterThan(0);
      expect(exitedAt).toBeGreaterThanOrEqual(answeredAt);
      const [push, ...more] = stack.http.pushesOf(title);
      expect(more).toEqual([]);
      expect(JSON.parse(push!.body)).toEqual({
        id: expect.stringMatching(ALERT_ID),
        kind: "admin.action",
        severity: "info",
        title,
        key: `admin:user.disable:${user.username}`,
        fields: { admin: "host-cli", action: "user.disable", target: user.username },
        threshold: ">0",
      });
      expect(stack.alerts).not.toContain(`auth (break-glass CLI): disabled ${user.username}`);
    });

    test("a change to who administers auth is a warning naming the user, the role and who gave it, answered before it exits", async () => {
      const username = unique("root");
      // Raised as the change commits, apart from the CLI's own alert, which
      // is answered at once: the CLI waits for this one too.
      let answeredAt = 0;
      stack.http.onPush = async (p) => {
        if (!p.body.includes('"kind":"auth_access.changed"')) return null;
        await Bun.sleep(400);
        answeredAt = Date.now();
        return null;
      };
      const exit = await stack.cli(["user", "create", "--username", username, "--email", `${username}@example.com`, "--access", "auth:admin", "--print-link"], { env: monitored() });
      const exitedAt = Date.now();
      expect(exit.code).toBe(0);
      expect(answeredAt).toBeGreaterThan(0);
      expect(exitedAt).toBeGreaterThanOrEqual(answeredAt);
      const userId: string = (await stack.row(Query.table("users").index("users_username_key", KeyRange.eq([username])).columns(["id"])))!.id;
      const title = `${userId} was given auth:admin by host-cli`;
      const [push, ...more] = stack.http.pushesOf(title);
      expect(more).toEqual([]);
      expect(JSON.parse(push!.body)).toEqual({
        id: expect.stringMatching(ALERT_ID),
        kind: "auth_access.changed",
        severity: "warning",
        title,
        key: `auth_access.changed:${userId}`,
        fields: { user: userId, role: "admin", actor: "host-cli" },
        threshold: ">0",
      });
      expect(stack.http.pushesOf(`host-cli created ${username} with auth:admin`)).toHaveLength(1);
    });

    test("when the monitor fails its push, the webhook gets the alert before it exits, and the output says why", async () => {
      stack.http.onPush = () => 404;
      const user = await stack.user({ username: unique("cli") });
      const exit = await stack.cli(["user", "disable", user.username], { env: monitored() });
      expect({ code: exit.code, out: exit.out }).toEqual({ code: 0, out: [`disabled ${user.username}`, "monitor push failed: answered 404"] });
      expect(stack.alerts).toContain(`auth (break-glass CLI): disabled ${user.username}`);
    });
  });
});

describe.skipIf(!enabled)("the alerts a monitored server raises", () => {
  let stack: Stack;
  beforeAll(async () => {
    stack = await Stack.start({ start: false });
    stack.env = { ...stack.env, MONITOR_EVENTS_URL: stack.http.monitorUrl, MONITOR_EVENTS_TOKEN: MONITOR_TOKEN };
    await stack.boot();
  });
  afterAll(async () => {
    await stack.stop();
  });

  test("a reused refresh token: a warning naming the user and the client", async () => {
    const user = await stack.user({ username: unique("mobile"), access: { tasks: "user" } });
    const { tokens } = await signInTo(stack, await stack.session(user), "tasks-ios");
    const refresh = () => backChannel(stack, "/oauth/token", { grant_type: "refresh_token", refresh_token: tokens.refresh_token!, client_id: "tasks-ios" });
    expect((await refresh()).status).toBe(200);
    await stack.db.update(Update.table("refresh_tokens").key([sha256(tokens.refresh_token!)]).set("rotated_at", now().sub(seconds(31))));
    expect((await refresh()).status).toBe(400);
    const title = `a reused refresh token ended a session family of ${user.id} (tasks-ios)`;
    const push = await waitFor(() => stack.http.pushesOf(title)[0], "the push");
    expect(JSON.parse(push.body)).toEqual({
      id: expect.stringMatching(ALERT_ID),
      kind: "refresh_token.reused",
      severity: "warning",
      title,
      key: `refresh_token.reused:${user.id}`,
      fields: { user: user.id, client: "tasks-ios" },
      threshold: ">0",
    });
  });

  test("an event given up: an error naming the service, the attempts and the outbox row", async () => {
    const iat = Math.floor(Date.now() / 1000) - 24 * 3600 - 60;
    const claims = { iss: stack.issuer, aud: "wiki", iat, jti: newId("usr").replace("usr", "evt"), events: { "user.disabled": { sub: newId("usr") } } };
    const token = `${b64u(JSON.stringify({ alg: "EdDSA", typ: "secevent+jwt", kid: "none" }))}.${b64u(JSON.stringify(claims))}.${b64u(sha256("unsigned"))}`;
    stack.http.arranged.add(token);
    stack.http.onEvent = (e) => (e.token === token ? 500 : 204);
    try {
      const id = Number((await stack.db.insert(Insert.into("outbox").set("service", "wiki").set("token", token).returning(["id"]))).one().get("id"));
      const title = "gave up delivering an event to wiki after 1 attempts";
      const push = await waitFor(() => stack.http.pushesOf(title).find((p) => JSON.parse(p.body).fields.outbox_id === id), "the push", 8000);
      expect(JSON.parse(push.body)).toEqual({
        id: expect.stringMatching(ALERT_ID),
        kind: "event.given_up",
        severity: "error",
        title,
        key: "event.given_up:wiki",
        fields: { service: "wiki", attempts: 1, outbox_id: id },
        threshold: ">0",
      });
    } finally {
      stack.http.onEvent = () => 204;
    }
  });

  test("an unhandled server error: an error under its key, naming the method, the route and the error", async () => {
    const browser = stack.browser();
    browser.cookies.set("__Host-auth", "a".repeat(43));
    // The index a session lookup reads by is gone for one request.
    await stack.db.dropIndex("sessions", "sessions_token_hash_key");
    try {
      expect((await browser.request("/v1/me")).status).toBe(500);
    } finally {
      await stack.db.createIndex("sessions", new IndexDef("sessions_token_hash_key").on(["token_hash"]).unique());
    }
    const line = await waitFor(() => stack.logs.find((l) => /^GET v1\.me threw \w+$/.test(l)), "the log line");
    const thrown = line.slice("GET v1.me threw ".length);
    const push = await waitFor(() => stack.http.pushesOf(line)[0], "the push");
    expect(JSON.parse(push.body)).toEqual({
      id: expect.stringMatching(ALERT_ID),
      kind: "request.failed",
      severity: "error",
      title: line,
      key: `http:GET:v1.me:${thrown}`,
      fields: { method: "GET", route: "v1.me", error: thrown },
      threshold: ">0",
    });
  });

  test("outbox transient database outage: brief drop logs without alerting, recovery resets, sustained outage alerts after 10 s", async () => {
    const upstream = new URL(TEST_DATABASE_URL!);
    let down = false;
    const sockets = new Set<net.Socket>();
    const track = (socket: net.Socket) => {
      sockets.add(socket);
      socket.on("close", () => sockets.delete(socket));
      socket.on("error", () => {});
      return socket;
    };
    const proxy = net.createServer((client) => {
      if (down) {
        client.destroy();
        return;
      }
      const target = track(net.connect(Number(upstream.port || 5454), upstream.hostname));
      track(client);
      client.pipe(target);
      target.pipe(client);
      client.on("close", () => target.destroy());
      target.on("close", () => client.destroy());
    });
    await new Promise<void>((done) => proxy.listen(0, "127.0.0.1", done));
    const proxyPort = (proxy.address() as net.AddressInfo).port;
    const cut = () => {
      down = true;
      for (const s of sockets) s.destroy();
    };
    const restore = () => {
      down = false;
    };

    const title = "outbox delivery failed: DatabaseError";
    const beforePushes = stack.http.pushesOf(title).length;
    const beforeAlerts = stack.alerts.filter((a) => a === `auth: ${title}`).length;
    const copy = await stack.spawn({
      env: {
        DATABASE_URL: `database://${stack.database}:${stack.databasePassword}@127.0.0.1:${proxyPort}`,
      },
    });
    try {
      await copy.ready();

      // Brief outage (~2-3 failed ticks): logged on every tick, no alert pushed.
      cut();
      await waitFor(() => copy.logs.filter((l) => l === title).length >= 2, "two outbox error log lines", 8000);
      expect(stack.http.pushesOf(title).slice(beforePushes)).toEqual([]);
      expect(stack.alerts.filter((a) => a === `auth: ${title}`).slice(beforeAlerts)).toEqual([]);

      // Recovery: DB answers again and clean outbox ticks reset the grace window.
      restore();
      await waitFor(async () => (await checked(`${copy.url}/healthz`)).status === 200, "healthy after reconnect", 8000);
      await Bun.sleep(2200);
      expect(stack.http.pushesOf(title).slice(beforePushes)).toEqual([]);

      // Sustained outage past the 10-second grace window: alerts once elapsed.
      const secondCut = Date.now();
      cut();
      const push = await waitFor(() => stack.http.pushesOf(title)[beforePushes], "sustained outbox outage alert", 20_000);
      const elapsed = Date.now() - secondCut;
      expect(elapsed).toBeGreaterThanOrEqual(9_000);
      expect(JSON.parse(push.body)).toEqual({
        id: expect.stringMatching(ALERT_ID),
        kind: "job.failed",
        severity: "error",
        title,
        key: "job:outbox:DatabaseError",
        fields: { job: "outbox", error: "DatabaseError" },
        threshold: ">0",
      });
    } finally {
      restore();
      await copy.stop();
      for (const s of sockets) s.destroy();
      await new Promise<void>((done) => proxy.close(() => done()));
    }
  });

  test("outbox non-transient database error: alerts on the first failed tick without waiting for grace", async () => {
    const title = "outbox delivery failed: DatabaseError";
    const before = stack.http.pushesOf(title).length;
    const started = Date.now();
    await stack.db.dropIndex("outbox", "outbox_pending");
    try {
      const push = await waitFor(() => stack.http.pushesOf(title)[before], "immediate non-transient outbox alert", 5000);
      expect(Date.now() - started).toBeLessThan(5000);
      expect(JSON.parse(push.body)).toEqual({
        id: expect.stringMatching(ALERT_ID),
        kind: "job.failed",
        severity: "error",
        title,
        key: "job:outbox:DatabaseError",
        fields: { job: "outbox", error: "DatabaseError" },
        threshold: ">0",
      });
    } finally {
      await stack.db.createIndex("outbox", new IndexDef("outbox_pending").on(["next_attempt_at"]).filter(col("delivered_at").isNull().and(col("failed_at").isNull())));
    }
  });
});
