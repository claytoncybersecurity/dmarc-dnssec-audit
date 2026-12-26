import test from "node:test";
import assert from "node:assert/strict";
import { normalizeDomain, evaluatePosture } from "../src/index.mjs";

test("normalizeDomain extracts clean hostname from URLs and emails", () => {
  assert.equal(normalizeDomain("https://ClaytonCyber.com/tools/email-check/"), "claytoncyber.com");
  assert.equal(normalizeDomain("support@claytoncyber.com"), "claytoncyber.com");
  assert.throws(() => normalizeDomain("not a domain"), /Invalid domain/);
});

test("evaluatePosture awards A+ for hardened SPF -all, DMARC p=reject + rua, DNSSEC, MTA-STS, CAA", () => {
  const res = evaluatePosture("claytoncyber.com", {
    txt: ["v=spf1 include:_spf.mx.cloudflare.net -all"],
    dmarc: ["v=DMARC1; p=reject; rua=mailto:dmarc@claytoncyber.com; adkim=s; aspf=s"],
    mtaSts: ["v=STSv1; id=20261227"],
    bimi: [],
    dsCount: 1,
    caaCount: 2,
    mxCount: 2,
  });
  assert.equal(res.score, 100);
  assert.equal(res.grade, "A+");
  assert.equal(res.findings.length, 0);
});

test("evaluatePosture flags missing DMARC and softfail SPF", () => {
  const res = evaluatePosture("example.org", {
    txt: ["v=spf1 include:spf.protection.outlook.com ~all"],
    dmarc: [],
    mtaSts: [],
    bimi: [],
    dsCount: 0,
    caaCount: 0,
    mxCount: 1,
  });
  assert.equal(res.score, 20);
  assert.equal(res.grade, "F");
  assert.ok(res.findings.some((f) => f.control === "DMARC" && f.severity === "critical"));
});
