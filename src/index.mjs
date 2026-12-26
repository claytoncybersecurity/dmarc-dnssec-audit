/**
 * Zero-dependency passive SPF, DMARC, MTA-STS, BIMI, DNSSEC, CAA & MX auditor
 * using Cloudflare 1.1.1.1 DNS-over-HTTPS (RFC 8484 JSON).
 * MIT License — Clayton Cybersecurity LLC (https://claytoncyber.com/tools/email-check/)
 */

const DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query";

export function normalizeDomain(raw) {
  const s = String(raw ?? "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/^[^@/]+@/, "")
    .split("/")[0]
    .split(":")[0]
    .replace(/\.$/, "");
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(s)) {
    throw new Error(`Invalid domain name: "${raw}"`);
  }
  return s;
}

export async function queryDoh(name, type, fetchImpl = fetch) {
  const url = `${DOH_ENDPOINT}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  const res = await fetchImpl(url, {
    headers: { accept: "application/dns-json" },
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) throw new Error(`DoH HTTP ${res.status} for ${name} ${type}`);
  return res.json();
}

function extractTxtStrings(pkt) {
  const answers = Array.isArray(pkt?.Answer) ? pkt.Answer : [];
  return answers
    .filter((a) => a.type === 16 && typeof a.data === "string")
    .map((a) => a.data.replace(/^"|"$/g, "").replace(/"\s*"/g, ""));
}

export function evaluatePosture(domain, records) {
  const findings = [];
  let score = 0;

  // 1. SPF (25 pts)
  const spfRecords = records.txt.filter((t) => /^v=spf1\b/i.test(t));
  let spfMode = "missing";
  let spfLookups = 0;
  if (spfRecords.length === 0) {
    findings.push({ severity: "high", control: "SPF", message: "No v=spf1 TXT record published on apex domain." });
  } else if (spfRecords.length > 1) {
    spfMode = "duplicate";
    findings.push({ severity: "high", control: "SPF", message: `Multiple v=spf1 records (${spfRecords.length}) cause RFC 7208 PermError.` });
  } else {
    const spf = spfRecords[0];
    spfLookups = (spf.match(/\b(?:include:|a\b|mx\b|ptr\b|exists:|redirect=)/gi) || []).length;
    if (/-all\b/i.test(spf)) {
      spfMode = "hardfail (-all)";
      score += 25;
    } else if (/~all\b/i.test(spf)) {
      spfMode = "softfail (~all)";
      score += 15;
      findings.push({ severity: "low", control: "SPF", message: "SPF uses ~all (softfail); tighten to -all once all senders are inventoried." });
    } else {
      spfMode = "permissive";
      findings.push({ severity: "critical", control: "SPF", message: "SPF lacks -all/~all enforcement (allows unauthorized spoofing)." });
    }
    if (spfLookups > 10) {
      score = Math.max(0, score - 10);
      findings.push({ severity: "high", control: "SPF", message: `SPF triggers ~${spfLookups} DNS mechanism lookups (exceeds RFC 7208 10-lookup ceiling).` });
    }
  }

  // 2. DMARC (35 pts)
  const dmarcRecords = records.dmarc.filter((t) => /^v=DMARC1\b/i.test(t));
  let dmarcPolicy = "missing";
  let dmarcRua = false;
  if (dmarcRecords.length === 0) {
    findings.push({ severity: "critical", control: "DMARC", message: `No _dmarc.${domain} record; exact-domain executive spoofing is unblocked.` });
  } else {
    const dm = dmarcRecords[0];
    const pMatch = dm.match(/(?:^|;\s*)p=([a-z]+)/i);
    dmarcPolicy = pMatch ? pMatch[1].toLowerCase() : "invalid";
    dmarcRua = /(?:^|;\s*)rua=mailto:/i.test(dm);
    if (dmarcPolicy === "reject") {
      score += 30;
    } else if (dmarcPolicy === "quarantine") {
      score += 22;
      findings.push({ severity: "low", control: "DMARC", message: "DMARC enforces p=quarantine; advance to p=reject after reviewing aggregate reports." });
    } else if (dmarcPolicy === "none") {
      score += 8;
      findings.push({ severity: "medium", control: "DMARC", message: "DMARC is monitoring-only (p=none) and does not block spoofed mail." });
    }
    if (dmarcRua) {
      score += 5;
    } else {
      findings.push({ severity: "low", control: "DMARC", message: "DMARC lacks rua=mailto: aggregate telemetry destination." });
    }
  }

  // 3. DNSSEC (15 pts)
  const hasDnssec = records.dsCount > 0;
  if (hasDnssec) {
    score += 15;
  } else {
    findings.push({ severity: "medium", control: "DNSSEC", message: "Zone has no DS record at parent TLD; DNS responses are not cryptographically signed." });
  }

  // 4. MTA-STS (10 pts)
  const hasMtaSts = records.mtaSts.some((t) => /^v=STSv1\b/i.test(t));
  if (hasMtaSts) {
    score += 10;
  } else {
    findings.push({ severity: "low", control: "MTA-STS", message: "No _mta-sts TXT record enforcing TLS against SMTP STARTTLS downgrade." });
  }

  // 5. CAA (10 pts)
  const hasCaa = records.caaCount > 0;
  if (hasCaa) {
    score += 10;
  } else {
    findings.push({ severity: "low", control: "CAA", message: "No DNS CAA record restricting which Certificate Authorities can issue TLS certificates." });
  }

  // 6. MX / BIMI (5 pts)
  const hasMx = records.mxCount > 0;
  const hasBimi = records.bimi.some((t) => /^v=BIMI1\b/i.test(t));
  if (hasMx || spfMode === "hardfail (-all)") score += 5;

  const grade =
    score >= 95 ? "A+" : score >= 85 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";

  return {
    domain,
    score,
    grade,
    controls: {
      spf: { mode: spfMode, approx_lookups: spfLookups },
      dmarc: { policy: dmarcPolicy, aggregate_reporting: dmarcRua },
      dnssec: hasDnssec,
      mta_sts: hasMtaSts,
      caa: hasCaa,
      bimi: hasBimi,
      mx_present: hasMx,
    },
    findings,
    web_report_url: `https://claytoncyber.com/tools/email-check/?domain=${encodeURIComponent(domain)}`,
  };
}

export async function auditDomain(rawDomain, fetchImpl = fetch) {
  const domain = normalizeDomain(rawDomain);
  const [txtPkt, dmarcPkt, mtaPkt, bimiPkt, dsPkt, caaPkt, mxPkt] = await Promise.all([
    queryDoh(domain, "TXT", fetchImpl),
    queryDoh(`_dmarc.${domain}`, "TXT", fetchImpl),
    queryDoh(`_mta-sts.${domain}`, "TXT", fetchImpl),
    queryDoh(`default._bimi.${domain}`, "TXT", fetchImpl),
    queryDoh(domain, "DS", fetchImpl),
    queryDoh(domain, "CAA", fetchImpl),
    queryDoh(domain, "MX", fetchImpl),
  ]);

  return evaluatePosture(domain, {
    txt: extractTxtStrings(txtPkt),
    dmarc: extractTxtStrings(dmarcPkt),
    mtaSts: extractTxtStrings(mtaPkt),
    bimi: extractTxtStrings(bimiPkt),
    dsCount: (dsPkt?.Answer || []).filter((a) => a.type === 43).length,
    caaCount: (caaPkt?.Answer || []).filter((a) => a.type === 257).length,
    mxCount: (mxPkt?.Answer || []).filter((a) => a.type === 15).length,
  });
}
