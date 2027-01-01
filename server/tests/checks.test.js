import assert from "node:assert/strict";
import { after, before, describe, test } from "node:test";
import { createApp } from "../src/app.js";
import { hashPassword } from "../src/services/auth.js";
import { createMemoryCheckStore } from "../src/store/checks.js";
import { createMemoryStore } from "../src/store/users.js";

process.env.JWT_SECRET = process.env.JWT_SECRET || "test-secret-for-checks";

let base;
let server;
let guardianToken;
let memberToken;
let strangerToken;
let memberCheckId;

const users = createMemoryStore();
const checks = createMemoryCheckStore();

async function call(method, path, { body, token } = {}) {
  const res = await fetch(`${base}${path}`, {
    method,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, body: await res.json().catch(() => ({})) };
}

before(async () => {
  server = createApp({ store: users, checkStore: checks }).listen(0);
  await new Promise((resolve) => server.once("listening", resolve));
  base = `http://127.0.0.1:${server.address().port}`;

  const guardian = await call("POST", "/api/auth/register", {
    body: {
      name: "Guardian One",
      email: "guardian@scamshield.test",
      password: "guardian-pass-1",
      familyName: "Test Family",
    },
  });
  guardianToken = guardian.body.token;
  const guardianId = guardian.body.user.id;

  await users.create({
    name: "Member One",
    email: "member@scamshield.test",
    passwordHash: await hashPassword("member-pass-123"),
    role: "member",
    familyName: "Test Family",
    guardianId,
  });
  const member = await call("POST", "/api/auth/login", {
    body: { email: "member@scamshield.test", password: "member-pass-123" },
  });
  memberToken = member.body.token;

  const stranger = await call("POST", "/api/auth/register", {
    body: {
      name: "Stranger One",
      email: "stranger@scamshield.test",
      password: "stranger-pass-1",
    },
  });
  strangerToken = stranger.body.token;
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
});

describe("creating checks", () => {
  test("checks require sign-in", async () => {
    const res = await call("POST", "/api/checks", {
      body: { text: "account band ho jayega OTP bhejein" },
    });
    assert.equal(res.status, 401);
  });

  test("member check is analysed, saved and returned", async () => {
    const res = await call("POST", "/api/checks", {
      token: memberToken,
      body: {
        text: "Aap ka account band ho jayega, foran OTP bhejein https://jazzcash-verify.xyz",
        inputType: "message",
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.body.check.verdict, "dangerous");
    assert.ok(res.body.check.riskScore >= 65);
    assert.ok(res.body.check.reasons.length > 0);
    memberCheckId = res.body.check.id;
  });

  test("empty and oversized text are rejected", async () => {
    const empty = await call("POST", "/api/checks", {
      token: memberToken,
      body: { text: "   " },
    });
    assert.equal(empty.status, 400);
    const huge = await call("POST", "/api/checks", {
      token: memberToken,
      body: { text: "x".repeat(5001) },
    });
    assert.equal(huge.status, 400);
  });
});

describe("history and access control", () => {
  test("guardian sees the member check in family history", async () => {
    const res = await call("GET", "/api/checks", { token: guardianToken });
    assert.equal(res.status, 200);
    assert.ok(res.body.checks.some((check) => check.id === memberCheckId));
  });

  test("member sees only their own checks", async () => {
    await call("POST", "/api/checks", {
      token: guardianToken,
      body: { text: "Ammi sham ko ghar aa raha hoon chai bana lein" },
    });
    const res = await call("GET", "/api/checks", { token: memberToken });
    assert.ok(res.body.checks.every((check) => check.id === memberCheckId));
  });

  test("verdict filter works", async () => {
    const res = await call("GET", "/api/checks?verdict=dangerous", {
      token: guardianToken,
    });
    assert.ok(res.body.checks.length >= 1);
    assert.ok(res.body.checks.every((check) => check.verdict === "dangerous"));
  });

  test("another family cannot read the check", async () => {
    const res = await call("GET", `/api/checks/${memberCheckId}`, {
      token: strangerToken,
    });
    assert.equal(res.status, 404);
    const own = await call("GET", `/api/checks/${memberCheckId}`, {
      token: guardianToken,
    });
    assert.equal(own.status, 200);
  });

  test("only the owner can delete a check", async () => {
    const byGuardian = await call("DELETE", `/api/checks/${memberCheckId}`, {
      token: guardianToken,
    });
    assert.equal(byGuardian.status, 404);
    const byOwner = await call("DELETE", `/api/checks/${memberCheckId}`, {
      token: memberToken,
    });
    assert.equal(byOwner.status, 200);
    const gone = await call("GET", `/api/checks/${memberCheckId}`, {
      token: memberToken,
    });
    assert.equal(gone.status, 404);
  });
});
