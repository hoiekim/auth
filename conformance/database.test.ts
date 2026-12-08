import { afterAll, beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { Certificates, checked, enabled, Stack, TEST_DATABASE_URL, TlsFront, waitFor, type Certificate, type ServerProcess } from "./harness";

// DATABASE_URL (docs/DEPLOYMENT.md §3): how a database:// URL is read, and
// TLS to the database (DESIGN §16): which settings turn it on, and which
// certificates it accepts. A TlsFront stands in for a database server that
// speaks TLS, in front of the test one, and counts the handshakes it ends.
// What the server refuses to start with is config.test.ts's.

setDefaultTimeout(30_000);

const NOT_READY = /^start: database not ready \(.+\), retrying$/;

describe.skipIf(!enabled)("DATABASE_URL", () => {
  let stack: Stack;
  let keys: unknown;
  let certs: Certificates;
  const admin = new URL(TEST_DATABASE_URL ?? "database://localhost");
  const local = admin.hostname === "localhost" || admin.hostname === "127.0.0.1";

  beforeAll(async () => {
    stack = await Stack.start();
    keys = await (await checked(`${stack.url}/.well-known/jwks.json`)).json();
    certs = new Certificates(join(stack.dir, "certs"));
  });
  afterAll(async () => {
    await stack.stop();
  });

  // The stack's database at `host` (the test server's own unless given),
  // `query` after it.
  const url = (query = "", host = admin.host) => `database://${stack.database}:${stack.databasePassword}@${host}${query ? `?${query}` : ""}`;

  // Starts a copy on `url` and waits until it serves the stack's own keys:
  // its start ran to the end, on the stack's database. `meanwhile` runs
  // while it serves; the copy is stopped after.
  async function serves(url: string, env: Record<string, string | undefined> = {}, meanwhile?: (copy: ServerProcess) => Promise<void>): Promise<void> {
    const copy = await stack.spawn({ env: { DATABASE_URL: url, ...env } });
    try {
      const body = await waitFor(
        async () => {
          if (!copy.running) throw new Error(`the copy exited:\n${copy.logText()}`);
          if (copy.logs.some((l) => NOT_READY.test(l))) throw new Error(`the copy can't reach the database:\n${copy.logText()}`);
          const res = await checked(`${copy.url}/.well-known/jwks.json`).catch(() => null);
          return res?.status === 200 && (await res.json());
        },
        "the copy to serve",
        20_000,
      );
      expect(body).toEqual(keys);
      await meanwhile?.(copy);
    } finally {
      await copy.stop();
    }
  }

  // Starts a copy on `url` and waits until it says it can't reach the
  // database: it keeps trying, answers 503 meanwhile, and never shows the
  // password.
  async function cannotReach(url: string, env: Record<string, string | undefined> = {}): Promise<void> {
    const copy = await stack.spawn({ env: { DATABASE_URL: url, ...env } });
    try {
      await waitFor(
        () => {
          if (!copy.running) throw new Error(`the copy exited:\n${copy.logText()}`);
          return copy.logs.some((l) => NOT_READY.test(l));
        },
        "the copy to retry",
        20_000,
      );
      const health = await checked(`${copy.url}/healthz`);
      expect(health.status).toBe(503);
      expect(await health.json()).toEqual({ error: "temporarily_unavailable", error_description: "The database is unreachable." });
      const page = await checked(`${copy.url}/.well-known/openid-configuration`);
      expect(page.status).toBe(503);
      expect(await page.json()).toEqual({ error: "temporarily_unavailable", error_description: "Starting up." });
      // The password this copy was given, whichever it is.
      const password = decodeURIComponent(new URL(url).password);
      expect(password).not.toBe("");
      expect(copy.logText()).not.toContain(password);
    } finally {
      await copy.stop();
    }
  }

  describe("what the URL says", () => {
    test("the database is the user part, or the path when there is one", async () => {
      await serves(url());
      await serves(`database://someone-else:${stack.databasePassword}@${admin.host}/${stack.database}`);
    });

    test.skipIf(!local)("the host may be a name or an address", async () => {
      await serves(url("", `localhost:${admin.port || 5454}`));
      await serves(url("", `127.0.0.1:${admin.port || 5454}`));
    });

    test.skipIf((admin.port || "5454") !== "5454")("the port is 5454 unless given", async () => {
      await serves(url("", admin.hostname));
    });

    test("every part of the database and password may be percent-encoded", async () => {
      const every = (s: string) => [...s].map((c) => `%${c.charCodeAt(0).toString(16).padStart(2, "0")}`).join("");
      await serves(`database://${every(stack.database)}:${every(stack.databasePassword)}@${admin.host}`);
    });

    test.each([["pool=2"], ["pool=3&connect_timeout=5&statement_timeout=30&lock_wait=10"], ["connect_timeout=0.5&name=auth-copy"], ["tls=off"]])("?%s reaches the database", async (query) => {
      await serves(url(query));
    });

    test("a wrong password is retried, not echoed", async () => {
      await cannotReach(`database://${stack.database}:${randomBytes(8).toString("hex")}@${admin.host}`);
    });

    test("a database that isn't there is retried", async () => {
      await cannotReach(`database://c_${randomBytes(6).toString("hex")}:${stack.databasePassword}@${admin.host}`);
    });
  });

  describe("TLS", () => {
    // A certificate the test CA issued, for localhost and its address.
    let server: Certificate;
    let front: TlsFront;
    beforeAll(async () => {
      server = certs.issued("/CN=database", { san: "DNS:localhost,IP:127.0.0.1" });
      front = await TlsFront.start(server);
    });
    afterAll(async () => {
      await front.stop();
    });

    const through = (on: TlsFront, query: string, host = "127.0.0.1") => url(query, `${host}:${on.port}`);
    // How many TLS handshakes `on` ended while `run` ran.
    async function handshakes(on: TlsFront, run: () => Promise<void>): Promise<number> {
      const from = on.handshakes;
      await run();
      return on.handshakes - from;
    }

    test("without a setting the connection is in the clear, and a server that speaks TLS can't be reached", async () => {
      expect(await handshakes(front, () => cannotReach(through(front, "")))).toBe(0);
      await cannotReach(through(front, "tls=off"));
    });

    test("tls_ca turns TLS on, and verifies the server against that authority", async () => {
      expect(await handshakes(front, () => serves(through(front, `tls_ca=${certs.ca.cert}`)))).toBeGreaterThan(0);
      expect(await handshakes(front, () => serves(through(front, `tls=on&tls_ca=${certs.ca.cert}`, "localhost")))).toBeGreaterThan(0);
    });

    test("a server that speaks no TLS can't be reached by a URL that asks for it", async () => {
      await cannotReach(url(`tls_ca=${certs.ca.cert}`));
    });

    test("tls=on verifies the server against the system's authorities, which SSL_CERT_FILE names", async () => {
      await cannotReach(through(front, "tls=on"));
      expect(await handshakes(front, () => serves(through(front, "tls=on"), { SSL_CERT_FILE: certs.ca.cert }))).toBeGreaterThan(0);
    });

    test("a tls_ca file is the only authority trusted", async () => {
      const other = certs.selfSigned("/CN=Another CA");
      await cannotReach(through(front, `tls_ca=${other.cert}`), { SSL_CERT_FILE: certs.ca.cert });
    });

    test("a tls_ca that can't be read fails the connection, not the start", async () => {
      await cannotReach(through(front, `tls_ca=${join(stack.dir, "missing.pem")}`));
    });

    test("tls_name is the name the certificate must be for, in place of the host", async () => {
      const named = certs.issued("/CN=database", { san: "DNS:database.internal" });
      const on = await TlsFront.start(named);
      try {
        await cannotReach(through(on, `tls_ca=${certs.ca.cert}`));
        await serves(through(on, `tls_ca=${certs.ca.cert}&tls_name=database.internal`));
      } finally {
        await on.stop();
      }
    });

    describe("certificates", () => {
      // [what, how it's made, the host, the trust setting's file, reached]
      const cases: [string, () => Certificate, string, "ca" | "self" | "server", boolean][] = [
        ["issued, for the host's name", () => certs.issued("/CN=x", { san: "DNS:localhost" }), "localhost", "ca", true],
        ["issued, for the host's address", () => certs.issued("/CN=x", { san: "IP:127.0.0.1" }), "127.0.0.1", "ca", true],
        ["issued, for another name", () => certs.issued("/CN=x", { san: "DNS:other.internal" }), "localhost", "ca", false],
        ["issued, its name only its common name", () => certs.issued("/CN=localhost"), "localhost", "ca", false],
        ["issued, expired", () => certs.issued("/CN=x", { san: "DNS:localhost", expired: true }), "localhost", "ca", false],
        ["issued, but only itself trusted as an authority", () => certs.issued("/CN=x", { san: "DNS:localhost" }), "localhost", "self", false],
        ["pinned with tls_cert", () => certs.issued("/CN=x", { san: "DNS:localhost" }), "localhost", "server", true],
        ["pinned with tls_cert, for another name", () => certs.issued("/CN=x", { san: "DNS:other.internal" }), "localhost", "server", true],
        ["pinned with tls_cert, expired", () => certs.issued("/CN=x", { san: "DNS:localhost", expired: true }), "localhost", "server", true],
      ];
      test.each(cases)("%s", async (_, make, host, trust, reached) => {
        const cert = make();
        const on = await TlsFront.start(cert);
        try {
          const setting = trust === "ca" ? `tls_ca=${certs.ca.cert}` : trust === "self" ? `tls_ca=${cert.cert}` : `tls_cert=${cert.cert}`;
          const target = through(on, setting, host);
          if (reached) await serves(target);
          else await cannotReach(target);
        } finally {
          await on.stop();
        }
      });

      test("tls_cert takes only that certificate", async () => {
        const other = certs.issued("/CN=x", { san: "DNS:localhost" });
        await cannotReach(through(front, `tls_cert=${other.cert}`, "localhost"));
      });
    });
  });
});
