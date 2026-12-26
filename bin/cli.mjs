#!/usr/bin/env node
import { auditDomain } from "../src/index.mjs";

const args = process.argv.slice(2);
const jsonFlag = args.includes("--json");
const targets = args.filter((a) => !a.startsWith("-"));

if (targets.length === 0 || args.includes("--help") || args.includes("-h")) {
  console.log(`dmarc-dnssec-audit — Passive SPF, DMARC, DNSSEC, MTA-STS & CAA grader
Usage:
  npx github:claytoncybersecurity/dmarc-dnssec-audit <domain> [--json]

Browser report & full MCP suite:
  https://claytoncyber.com/tools/email-check/
  https://claytoncyber.com/mcp-security-suite/`);
  process.exit(targets.length === 0 ? 1 : 0);
}

let exitCode = 0;
const results = [];

for (const t of targets) {
  try {
    const r = await auditDomain(t);
    results.push(r);
    if (!jsonFlag) {
      console.log(`\n[${r.grade}] ${r.domain} — ${r.score}/100`);
      console.log(`  SPF: ${r.controls.spf.mode} (~${r.controls.spf.approx_lookups} lookups)`);
      console.log(`  DMARC: ${r.controls.dmarc.policy} (rua: ${r.controls.dmarc.aggregate_reporting ? "yes" : "no"})`);
      console.log(`  DNSSEC: ${r.controls.dnssec ? "signed" : "unsigned"} | MTA-STS: ${r.controls.mta_sts ? "yes" : "no"} | CAA: ${r.controls.caa ? "yes" : "no"} | BIMI: ${r.controls.bimi ? "yes" : "no"}`);
      for (const f of r.findings) {
        console.log(`  - [${f.severity.toUpperCase()}] ${f.control}: ${f.message}`);
      }
      console.log(`  Full browser check: ${r.web_report_url}`);
    }
  } catch (err) {
    exitCode = 1;
    console.error(`Error auditing ${t}: ${err.message}`);
  }
}

if (jsonFlag) {
  console.log(JSON.stringify(results.length === 1 ? results[0] : results, null, 2));
}
process.exit(exitCode);
