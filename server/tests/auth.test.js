import assert from "node:assert/strict";
import { after, before, describe, test } from "node:test";
import express from "express";
import { createApp } from "../src/app.js";
import { requireAuth, requireRole } from "../src/middleware/auth.js";
import { hashPassword } from "../src/services/auth.js";
import { createMemoryStore } from "../src/store/users.js";

process.env.JWT_SECRET = "test-secret-for-auth-tests";

let base;
let server;
let guardBase;
let guardServer;
let limitedBase;
let limitedServer;
const store = createMemoryStore();

async function listen(app) {
  return new Promise((resolve) => {
    const srv = app.listen(0, () => {
      resolve({ srv, url: `http://127.0.0.1:${srv.address().port}` });
    });
  });
}

before(async () => {
  ({ srv: server, url: base } = await listen(createApp({ store })));

  // A stand-in guardian-only route, so the role guard itself gets exercised.
  const guardApp = express();
  guardApp.use(express.json());
  guardApp.get(
    "/guardian-only",
    requireAuth,
    requireRole("guardian"),
    (req, res) => res.json({ ok: true })
  );
  ({ srv: guardServer, url: guardBase } = await listen(guardApp));

  ({ srv: limitedServer, url: limitedBase } = await listen(
    createApp({
      store: createMemoryStore(),
      authRateLimit: { windowMs: 60_000, max: 3 },
    })
  ));

  // Seed a member directly in the store, the way the seed script does.
  await store.create({
    name: "Demo Member",
    email: "member@scamshield.test",
    passwordHash: await hashPassword("member-pass-123"),
    role: "member",
    familyName: "Demo Family",
    guardianId: "guardian-1",
  });
});

after(async () => {
  await Promise.all(
    [server, guardServer, limitedServer].map(
      (srv) => new Promise((resolve) => srv.close(resolve))
    )
  );
});

async function post(url, body, token) {
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: await res.json().catch(() => ({})) };
}

async function get(url, token) {
  const res = await fetch(url, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  return { status: res.status, body: await res.json().catch(() => ({})) };
}

describe("health", () => {
  test("GET /health answers ok", async () => {
    const res = await get(`${base}/health`);
    assert.equal(res.status, 200);
    assert.equal(res.body.status, "ok");
  });

  test("unknown route answers JSON 404", async () => {
    const res = await get(`${base}/api/nope`);
    assert.equal(res.status, 404);
    assert.equal(res.body.message, "Not found");
  });
});

describe("register", () => {
  test("creates a guardian account and returns a token", async () => {
    const res = await post(`${base}/api/auth/register`, {
      name: "Ayesha Khan",
      email: "Ayesha@Example.com",
      password: "strong-pass-1",
      familyName: "Khan Family",
    });
    assert.equal(res.status, 201);
    assert.ok(res.body.token);
    assert.equal(res.body.user.role, "guardian");
    assert.equal(res.body.user.email, "ayesha@example.com");
    assert.equal(res.body.user.familyName, "Khan Family");
    assert.equal(res.body.user.passwordHash, undefined);
  });

  test("a role field in the request body cannot change the role", async () => {
    const res = await post(`${base}/api/auth/register`, {
      name: "Bilal Ahmed",
      email: "bilal@example.com",
      password: "strong-pass-1",
      role: "member",
    });
    assert.equal(res.status, 201);
    assert.equal(res.body.user.role, "guardian");
  });

  test("duplicate email is rejected with 409", async () => {
    const res = await post(`${base}/api/auth/register`, {
      name: "Ayesha Again",
      email: "ayesha@example.com",
      password: "strong-pass-1",
    });
    assert.equal(res.status, 409);
  });

  test("short password and bad email are rejected with 400", async () => {
    const short = await post(`${base}/api/auth/register`, {
      name: "Test User",
      email: "test@example.com",
      password: "short",
    });
    assert.equal(short.status, 400);

    const badEmail = await post(`${base}/api/auth/register`, {
      name: "Test User",
      email: "not-an-email",
      password: "strong-pass-1",
    });
    assert.equal(badEmail.status, 400);
  });
});

describe("login and session", () => {
  test("login works and /me returns the same user", async () => {
    const login = await post(`${base}/api/auth/login`, {
      email: "ayesha@example.com",
      password: "strong-pass-1",
    });
    assert.equal(login.status, 200);
    assert.ok(login.body.token);

    const me = await get(`${base}/api/auth/me`, login.body.token);
    assert.equal(me.status, 200);
    assert.equal(me.body.user.email, "ayesha@example.com");
    assert.equal(me.body.user.role, "guardian");
  });

  test("wrong password and unknown email get the same 401 message", async () => {
    const wrong = await post(`${base}/api/auth/login`, {
      email: "ayesha@example.com",
      password: "wrong-password",
    });
    const unknown = await post(`${base}/api/auth/login`, {
      email: "nobody@example.com",
      password: "wrong-password",
    });
    assert.equal(wrong.status, 401);
    assert.equal(unknown.status, 401);
    assert.equal(wrong.body.message, unknown.body.message);
  });

  test("/me without a token is 401, with a garbage token is 401", async () => {
    assert.equal((await get(`${base}/api/auth/me`)).status, 401);
    assert.equal((await get(`${base}/api/auth/me`, "garbage")).status, 401);
  });
});

describe("roles", () => {
  test("member can sign in but cannot use guardian-only routes", async () => {
    const login = await post(`${base}/api/auth/login`, {
      email: "member@scamshield.test",
      password: "member-pass-123",
    });
    assert.equal(login.status, 200);
    assert.equal(login.body.user.role, "member");

    const blocked = await get(`${guardBase}/guardian-only`, login.body.token);
    assert.equal(blocked.status, 403);
  });

  test("guardian can use guardian-only routes", async () => {
    const login = await post(`${base}/api/auth/login`, {
      email: "ayesha@example.com",
      password: "strong-pass-1",
    });
    const allowed = await get(`${guardBase}/guardian-only`, login.body.token);
    assert.equal(allowed.status, 200);
    assert.equal(allowed.body.ok, true);
  });
});

describe("rate limit", () => {
  test("auth routes return 429 after too many attempts", async () => {
    let last;
    for (let i = 0; i < 5; i += 1) {
      last = await post(`${limitedBase}/api/auth/login`, {
        email: "someone@example.com",
        password: "whatever-123",
      });
    }
    assert.equal(last.status, 429);
  });
});
