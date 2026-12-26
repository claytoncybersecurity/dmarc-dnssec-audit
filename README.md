# `@claytoncyber/dmarc-dnssec-audit`

Zero-dependency Node.js (`>= 18`) CLI and ESM library for passive email spoofing and DNS security posture auditing (**SPF**, **DMARC**, **DNSSEC**, **MTA-STS**, **BIMI**, **CAA**, and **MX**) over Cloudflare `1.1.1.1` DNS-over-HTTPS (RFC 8484 JSON).

Built and maintained by **[Clayton Cybersecurity LLC](https://claytoncyber.com)** (Aventura / Miami & South Florida · Nationwide U.S. Cybersecurity, Managed IT & Private AI).

- **Instant Browser Version (Zero Install):** [Free Domain Email, DMARC & DNSSEC Checker](https://claytoncyber.com/tools/email-check/)
- **AI-Agent & IDE Integration (Streamable HTTP MCP):** [Clayton Cybersecurity MCP Security Suite](https://claytoncyber.com/mcp-security-suite/) (`https://claytoncyber.com/mcp/secops` and `https://claytoncyber.com/mcp/osint`)
- **Primary Research & Remediation Clocks:** [Offensive Security Research & Advisories](https://claytoncyber.com/security-research/)

---

## Quick Start (Zero Dependencies)

Run directly from GitHub via `npx`:

```bash
npx github:claytoncybersecurity/dmarc-dnssec-audit claytoncyber.com
```

Machine-readable JSON output for CI/CD pipelines and compliance evidence packets:

```bash
npx github:claytoncybersecurity/dmarc-dnssec-audit claytoncyber.com --json
```

## Controls Graded (100-Point Deterministic Rubric)

| Control | Max Points | What Is Verified |
|---|---:|---|
| **SPF (`v=spf1`)** | `25` | Single apex record, `-all` hardfail vs `~all` softfail, and RFC 7208 10-DNS-lookup ceiling check |
| **DMARC (`_dmarc`)** | `35` | `p=reject` (`30`) vs `p=quarantine` (`22`) vs `p=none` (`8`), plus `rua=mailto:` aggregate reporting (`5`) |
| **DNSSEC (`DS`)** | `15` | Parent-zone Delegation Signer (`type=43`) presence |
| **MTA-STS (`_mta-sts`)** | `10` | `v=STSv1` record protecting inbound SMTP from STARTTLS downgrade |
| **CAA (`CAA`)** | `10` | `type=257` Certificate Authority Authorization restriction |
| **MX / Mail Hygiene** | `5` | Active `MX` routing or strict null-MX / `-all` non-sending enforcement |

## Programmatic ESM Usage

```js
import { auditDomain } from "@claytoncyber/dmarc-dnssec-audit";

const report = await auditDomain("claytoncyber.com");
console.log(report.grade, report.score, report.controls);
```

## Security & Privacy Guarantees

- **100% Passive Public DNS:** Sends zero SMTP packets, zero probe emails, and zero active port scans.
- **Zero Runtime Dependencies:** Pure Node.js standard library (`fetch`), eliminating transitive npm supply-chain risk.
- **Related Resources:**
  - [Sovereign Enterprise Reference Architecture](https://claytoncyber.com/architecture/)
  - [IT & Security Budget Estimator](https://claytoncyber.com/tools/security-budget-calculator/)
  - [Trust Center & RFC 9116 Vulnerability Disclosure Policy](https://claytoncyber.com/trust/#vdp)

## License

MIT © [Clayton Cybersecurity LLC](https://claytoncyber.com)
