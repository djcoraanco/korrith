/*
 * External DNS-based posture checks for the site-posture agent: email
 * authentication (SPF / DKIM / DMARC) and DNS / domain hygiene (DNSSEC, CAA,
 * dangling CNAME). Lookups go over DNS-over-HTTPS (Cloudflare by default, a public
 * resolver reachable from the VPS) so we also get the DNSSEC AD flag, which the
 * node dns module does not expose.
 *
 * The probes do the network; the grade* functions are pure and deterministic so
 * they can be unit tested with representative records. Every result carries an
 * honest state: when a lookup cannot run the evidence is marked not-resolvable and
 * the grade is "?", never a fabricated letter.
 */

const DOH = process.env.DOH_URL || "https://cloudflare-dns.com/dns-query";

// DNS record type numbers used in the DoH JSON answers.
const T = { A: 1, CNAME: 5, TXT: 16, DS: 43, CAA: 257 } as const;

type DohResult = { ok: boolean; status: number; ad: boolean; answers: { type: number; data: string }[] };

async function doh(name: string, type: string): Promise<DohResult> {
  try {
    const res = await fetch(`${DOH}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`, {
      headers: { accept: "application/dns-json" },
      signal: AbortSignal.timeout(5000),
      cache: "no-store",
    });
    if (!res.ok) return { ok: false, status: -1, ad: false, answers: [] };
    const j = (await res.json()) as { Status?: number; AD?: boolean; Answer?: { type: number; data: string }[] };
    return {
      ok: true,
      status: typeof j.Status === "number" ? j.Status : -1,
      ad: Boolean(j.AD),
      answers: (j.Answer ?? []).map((a) => ({ type: a.type, data: a.data })),
    };
  } catch {
    return { ok: false, status: -1, ad: false, answers: [] };
  }
}

// DoH returns TXT data as one or more quoted strings; unquote and join.
export function txtValue(data: string): string {
  const parts = data.match(/"([^"]*)"/g);
  if (parts) return parts.map((p) => p.slice(1, -1)).join("");
  return data.replace(/^"|"$/g, "");
}

// ---- Email authentication ---------------------------------------------------

export type SpfAll = "fail" | "softfail" | "neutral" | "pass" | null;
export type DmarcPolicy = "none" | "quarantine" | "reject" | null;

export type EmailEvidence = {
  resolved: boolean;
  spf: { present: boolean; record: string | null; all: SpfAll };
  dmarc: { present: boolean; record: string | null; policy: DmarcPolicy };
  dkim: { found: { selector: string; record: string }[]; selectorsTried: string[] };
};

// Common DKIM selectors. Kept short so the check stays light; if none answer we
// report "selector unknown" rather than fail-grading the domain.
const DKIM_SELECTORS = ["google", "default", "selector1", "selector2"];

const ALL_QUALIFIER: Record<string, SpfAll> = { "-": "fail", "~": "softfail", "?": "neutral", "+": "pass" };

// Pure: extract the SPF facts from a domain's TXT records.
export function parseSpf(txts: string[]): EmailEvidence["spf"] {
  for (const v of txts) {
    if (/^\s*v=spf1\b/i.test(v)) {
      const m = v.match(/([-~+?])all\b/i);
      return { present: true, record: v.trim(), all: m ? ALL_QUALIFIER[m[1]] : null };
    }
  }
  return { present: false, record: null, all: null };
}

// Pure: extract the DMARC facts from the _dmarc TXT records.
export function parseDmarc(txts: string[]): EmailEvidence["dmarc"] {
  for (const v of txts) {
    if (/v=DMARC1/i.test(v)) {
      const m = v.match(/\bp\s*=\s*(none|quarantine|reject)\b/i);
      return { present: true, record: v.trim(), policy: m ? (m[1].toLowerCase() as DmarcPolicy) : null };
    }
  }
  return { present: false, record: null, policy: null };
}

export async function probeEmail(host: string): Promise<EmailEvidence> {
  const [base, dmarcTxt] = await Promise.all([doh(host, "TXT"), doh(`_dmarc.${host}`, "TXT")]);
  const resolved = base.ok || dmarcTxt.ok;
  const baseTxts = base.answers.filter((a) => a.type === T.TXT).map((a) => txtValue(a.data));
  const dmarcTxts = dmarcTxt.answers.filter((a) => a.type === T.TXT).map((a) => txtValue(a.data));

  const spf = parseSpf(baseTxts);
  const dmarc = parseDmarc(dmarcTxts);

  const found: { selector: string; record: string }[] = [];
  for (const sel of DKIM_SELECTORS) {
    const r = await doh(`${sel}._domainkey.${host}`, "TXT");
    const rec = r.answers.find((a) => a.type === T.TXT && /v=DKIM1|(^|;)\s*p=/i.test(txtValue(a.data)));
    if (rec) found.push({ selector: sel, record: txtValue(rec.data).slice(0, 140) });
  }
  return { resolved, spf, dmarc, dkim: { found, selectorsTried: DKIM_SELECTORS } };
}

export type Graded = { grade: string; tone: "green" | "amber" | "red" | "sub"; state: string; summary: string };

// Pure: grade email auth. DMARC reject (+ SPF) = A, quarantine = B, DMARC none or
// SPF only = C, nothing = F. An overly permissive SPF (+all) is called out and
// caps the grade. Honest "?" when the domain did not resolve.
export function gradeEmail(ev: EmailEvidence): Graded {
  if (!ev.resolved) return { grade: "?", tone: "sub", state: "not resolvable", summary: "domain did not resolve for email checks" };
  const spfOk = ev.spf.present;
  const permissive = ev.spf.all === "pass"; // +all
  const policy = ev.dmarc.present ? ev.dmarc.policy : null;

  let grade: string;
  let summary: string;
  if (policy === "reject") { grade = "A"; summary = spfOk ? "DMARC reject + SPF" : "DMARC reject"; }
  else if (policy === "quarantine") { grade = "B"; summary = "DMARC quarantine"; }
  else if (policy === "none") { grade = "C"; summary = spfOk ? "DMARC none + SPF" : "DMARC none"; }
  else if (spfOk) { grade = "C"; summary = "SPF only, no DMARC"; }
  else { grade = "F"; summary = "no SPF or DMARC"; }

  // A +all SPF is effectively no protection: never let it sit above C.
  if (permissive && "AB".includes(grade)) { grade = "C"; summary += " · SPF +all (permissive)"; }
  else if (permissive) summary += " · SPF +all (permissive)";

  const tone = grade === "A" || grade === "B" ? "green" : grade === "C" ? "amber" : "red";
  return { grade, tone, state: "graded", summary };
}

// ---- DNS / domain hygiene ---------------------------------------------------

// CNAME targets whose service is takeover-prone when the target itself is
// unclaimed (resolves to NXDOMAIN). Used to flag dangling delegations.
const TAKEOVER_SERVICES: { re: RegExp; service: string }[] = [
  { re: /\.s3([.-][a-z0-9-]+)?\.amazonaws\.com$/i, service: "AWS S3" },
  { re: /\.cloudfront\.net$/i, service: "CloudFront" },
  { re: /\.github\.io$/i, service: "GitHub Pages" },
  { re: /\.herokuapp\.com$/i, service: "Heroku" },
  { re: /\.herokudns\.com$/i, service: "Heroku" },
  { re: /\.azurewebsites\.net$/i, service: "Azure App Service" },
  { re: /\.trafficmanager\.net$/i, service: "Azure Traffic Manager" },
  { re: /\.netlify\.app$/i, service: "Netlify" },
  { re: /\.ghost\.io$/i, service: "Ghost" },
  { re: /\.wordpress\.com$/i, service: "WordPress.com" },
  { re: /\.fastly\.net$/i, service: "Fastly" },
  { re: /\.pantheonsite\.io$/i, service: "Pantheon" },
  { re: /\.readthedocs\.io$/i, service: "Read the Docs" },
];

export type DnsEvidence = {
  resolved: boolean;
  dnssec: { signed: boolean; ds: boolean; ad: boolean };
  caa: { present: boolean; records: string[] };
  cname: { target: string | null; service: string | null; dangling: boolean };
};

// Pure: classify a CNAME target. service is set when it matches a takeover-prone
// provider; dangling is true only when that target is itself unresolvable.
export function classifyCname(target: string | null, targetResolves: boolean | null): DnsEvidence["cname"] {
  if (!target) return { target: null, service: null, dangling: false };
  const hit = TAKEOVER_SERVICES.find((t) => t.re.test(target));
  return { target, service: hit ? hit.service : null, dangling: Boolean(hit) && targetResolves === false };
}

export async function probeDns(host: string): Promise<DnsEvidence> {
  const [ds, caa, cname, a] = await Promise.all([
    doh(host, "DS"),
    doh(host, "CAA"),
    doh(host, "CNAME"),
    doh(host, "A"),
  ]);
  const resolved = ds.ok || caa.ok || cname.ok || a.ok;

  const dsPresent = ds.answers.some((x) => x.type === T.DS);
  const ad = ds.ad || a.ad || caa.ad;
  const dnssec = { signed: dsPresent || ad, ds: dsPresent, ad };

  const caaRecords = caa.answers.filter((x) => x.type === T.CAA).map((x) => x.data);
  const caaInfo = { present: caaRecords.length > 0, records: caaRecords };

  const cnameTarget = cname.answers.find((x) => x.type === T.CNAME)?.data?.replace(/\.$/, "") ?? null;
  let targetResolves: boolean | null = null;
  if (cnameTarget && TAKEOVER_SERVICES.some((t) => t.re.test(cnameTarget))) {
    const t = await doh(cnameTarget, "A");
    targetResolves = t.ok ? t.status === 0 && t.answers.some((x) => x.type === T.A) : null;
  }
  return { resolved, dnssec, caa: caaInfo, cname: classifyCname(cnameTarget, targetResolves) };
}

// Pure: grade DNS hygiene. A dangling CNAME is an immediate F. Otherwise DNSSEC +
// CAA = A, DNSSEC only = B, CAA only = C, neither = D. Honest "?" when unresolved.
export function gradeDns(ev: DnsEvidence): Graded {
  if (!ev.resolved) return { grade: "?", tone: "sub", state: "not resolvable", summary: "domain did not resolve for DNS checks" };
  if (ev.cname.dangling) {
    return { grade: "F", tone: "red", state: "graded", summary: `dangling CNAME to ${ev.cname.service} (unclaimed)` };
  }
  const signed = ev.dnssec.signed;
  const caa = ev.caa.present;
  let grade: string;
  let summary: string;
  if (signed && caa) { grade = "A"; summary = "DNSSEC + CAA"; }
  else if (signed) { grade = "B"; summary = "DNSSEC, no CAA"; }
  else if (caa) { grade = "C"; summary = "CAA, no DNSSEC"; }
  else { grade = "D"; summary = "no DNSSEC or CAA"; }
  const tone = grade === "A" || grade === "B" ? "green" : grade === "C" ? "amber" : "red";
  return { grade, tone, state: "graded", summary };
}
