import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  analyzeLink,
  analyzeMessage,
  extractLinks,
  validateCheckInput,
} from "../src/services/scamEngine.js";

describe("link extraction", () => {
  test("finds full and bare links, ignores amounts", () => {
    const links = extractLinks(
      "Rs.5000 bhejein https://jazzcash-verify.xyz/login ya bit.ly/abc par"
    );
    assert.deepEqual(links, ["https://jazzcash-verify.xyz/login", "bit.ly/abc"]);
  });

  test("duplicate links are returned once", () => {
    assert.equal(extractLinks("bit.ly/x bit.ly/x").length, 1);
  });
});

describe("link analysis", () => {
  test("look-alike wallet domain scores high", () => {
    const result = analyzeLink("https://jazzcash-verify.xyz/login");
    assert.equal(result.official, false);
    assert.ok(result.score >= 45);
    assert.ok(result.signals.some((s) => s.code === "link-lookalike-brand"));
  });

  test("digit-swap look-alike is still caught", () => {
    const result = analyzeLink("http://jazzc4sh-secure.top");
    assert.ok(result.signals.some((s) => s.code === "link-lookalike-brand"));
  });

  test("official domain is recognised and scores zero", () => {
    const result = analyzeLink("https://www.jazzcash.com.pk/");
    assert.equal(result.official, true);
    assert.equal(result.score, 0);
  });

  test("shortener and IP hosts are flagged", () => {
    assert.ok(
      analyzeLink("bit.ly/claim-prize").signals.some(
        (s) => s.code === "link-shortener"
      )
    );
    assert.ok(
      analyzeLink("http://192.168.1.5/login").signals.some(
        (s) => s.code === "link-ip-host"
      )
    );
  });
});

describe("message analysis", () => {
  test("classic wallet scam is dangerous with Roman Urdu reasons", () => {
    const result = analyzeMessage(
      "Mubarak ho! Aap ka JazzCash account band ho jayega, foran is link par verify karein https://jazzcash-verify.xyz aur OTP bhejein"
    );
    assert.equal(result.verdict, "dangerous");
    assert.ok(result.riskScore >= 65);
    assert.ok(result.reasons.length >= 3);
    assert.ok(result.safeActions.length >= 3);
  });

  test("prize scam asking for a fee first is flagged", () => {
    const result = analyzeMessage(
      "Congratulations you have won a prize in lucky draw, pehle Rs. 2000 processing fee bhejein"
    );
    assert.notEqual(result.verdict, "safe");
    assert.equal(result.category, "prize-scam");
  });

  test("OTP request alone is never safe", () => {
    const result = analyzeMessage("Bank se bol raha hoon, apna OTP bata dein");
    assert.notEqual(result.verdict, "safe");
    assert.ok(result.reasons.some((r) => r.code === "asks-otp"));
  });

  test("fake government aid with a fee is flagged hard", () => {
    const result = analyzeMessage(
      "Benazir program se 25000 milenge, pehle 500 fee JazzCash par bhejein"
    );
    assert.ok(result.riskScore >= 50);
    assert.ok(result.reasons.some((r) => r.code === "gov-aid-promise"));
  });

  test("ordinary family message stays safe", () => {
    const result = analyzeMessage(
      "Ammi, main bazaar se sabzi le kar aa raha hoon, sham ko chai piyenge"
    );
    assert.equal(result.verdict, "safe");
    assert.equal(result.category, "safe");
    assert.ok(result.riskScore < 30);
  });

  test("official link without pressure stays low risk", () => {
    const result = analyzeMessage(
      "JazzCash ki asal website ye hai https://www.jazzcash.com.pk maloomat ke liye"
    );
    assert.equal(result.verdict, "safe");
    assert.ok(result.reasons.some((r) => r.code === "official-link"));
  });

  test("score never exceeds 100", () => {
    const result = analyzeMessage(
      "URGENT account band ho jayega foran OTP PIN password CNIC bhejein prize jeet gaye pehle fee bhejein https://easypaisa-verify.xyz/login kisi ko mat batana"
    );
    assert.ok(result.riskScore <= 100);
    assert.equal(result.verdict, "dangerous");
  });

  test("link-only check with no link says so honestly", () => {
    const result = analyzeMessage("ye wala message check karo", "link");
    assert.ok(result.reasons.some((r) => r.code === "no-link-found"));
  });
});

describe("validation", () => {
  test("empty, tiny, huge and bad-type inputs are rejected", () => {
    assert.ok(validateCheckInput({ text: "" }));
    assert.ok(validateCheckInput({ text: "hi" }));
    assert.ok(validateCheckInput({ text: "x".repeat(5001) }));
    assert.ok(validateCheckInput({ text: "theek message hai", inputType: "video" }));
    assert.equal(
      validateCheckInput({ text: "theek message hai", inputType: "call" }),
      null
    );
  });
});
