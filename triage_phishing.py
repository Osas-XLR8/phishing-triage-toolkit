#!/usr/bin/env python3
from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple


URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:[a-zA-Z]{2,})\b")

PHISH_KEYWORDS = {
    "verify", "urgent", "limited", "suspended", "password", "reset",
    "confirm", "security alert", "unusual activity", "login", "update"
}

SUSPICIOUS_TLDS = {".ru", ".cn", ".tk", ".top", ".xyz", ".zip", ".mov"}


@dataclass
class Finding:
    severity: str   # low/medium/high
    title: str
    detail: str


def norm(s: str) -> str:
    return (s or "").strip()


def parse_headers(raw: str) -> Dict[str, str]:
    """
    Very lightweight header parser: captures common headers (From, Reply-To, Return-Path, Subject, Date)
    Works with simple 'Key: Value' lines.
    """
    out: Dict[str, str] = {}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip().lower()
        val = val.strip()
        if key in {"from", "reply-to", "return-path", "subject", "date"}:
            out[key] = val
    return out


def extract_urls(text: str) -> List[str]:
    urls = [u.rstrip(").,;\"'") for u in URL_RE.findall(text or "")]
    # de-dupe while preserving order
    seen = set()
    out = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def extract_emails(text: str) -> List[str]:
    emails = [e.lower() for e in EMAIL_RE.findall(text or "")]
    seen = set()
    out = []
    for e in emails:
        if e not in seen:
            seen.add(e)
            out.append(e)
    return out


def domain_from_email(email: str) -> str:
    if "@" not in email:
        return ""
    return email.split("@", 1)[1].lower().strip(".")


def tld(domain: str) -> str:
    d = domain.lower().strip(".")
    parts = d.split(".")
    if len(parts) < 2:
        return ""
    return "." + parts[-1]


def domains_from_urls(urls: List[str]) -> List[str]:
    out = []
    seen = set()
    for u in urls:
        m = re.search(r"^https?://([^/]+)", u, re.IGNORECASE)
        if not m:
            continue
        host = m.group(1).lower()
        host = host.split("@")[-1]          # drop userinfo if present
        host = host.split(":")[0]           # drop port
        host = host.strip(".")
        if host and host not in seen:
            seen.add(host)
            out.append(host)
    return out


def score_findings(headers: Dict[str, str], body: str, urls: List[str]) -> Tuple[str, List[Finding]]:
    findings: List[Finding] = []

    from_field = headers.get("from", "")
    reply_to = headers.get("reply-to", "")
    return_path = headers.get("return-path", "")
    subject = headers.get("subject", "")

    # Extract emails from relevant header fields
    from_emails = extract_emails(from_field)
    reply_emails = extract_emails(reply_to)
    return_emails = extract_emails(return_path)

    from_domains = [domain_from_email(e) for e in from_emails]
    reply_domains = [domain_from_email(e) for e in reply_emails]
    return_domains = [domain_from_email(e) for e in return_emails]

    # Rule: Reply-To mismatch
    if from_domains and reply_domains and (from_domains[0] != reply_domains[0]):
        findings.append(Finding(
            severity="high",
            title="Reply-To domain mismatch",
            detail=f"From domain: {from_domains[0]} | Reply-To domain: {reply_domains[0]}"
        ))

    # Rule: Return-Path mismatch
    if from_domains and return_domains and (from_domains[0] != return_domains[0]):
        findings.append(Finding(
            severity="medium",
            title="Return-Path domain mismatch",
            detail=f"From domain: {from_domains[0]} | Return-Path domain: {return_domains[0]}"
        ))

    # Rule: suspicious TLDs in sender domains
    for d in set([*from_domains, *reply_domains, *return_domains]):
        if d and tld(d) in SUSPICIOUS_TLDS:
            findings.append(Finding(
                severity="medium",
                title="Suspicious sender TLD",
                detail=f"Sender domain '{d}' uses TLD '{tld(d)}'"
            ))

    # Rule: phishing keywords in subject/body
    combined = (subject + " " + (body or "")).lower()
    hits = sorted({k for k in PHISH_KEYWORDS if k in combined})
    if hits:
        sev = "medium" if len(hits) < 3 else "high"
        findings.append(Finding(
            severity=sev,
            title="Phishing-style urgency / credential language",
            detail=f"Keywords detected: {', '.join(hits)}"
        ))

    # Rule: links present (common in phishing)
    if urls:
        findings.append(Finding(
            severity="medium",
            title="Links present in message body",
            detail=f"Found {len(urls)} URL(s). Review destination domains carefully."
        ))

    # Rule: link domain vs sender domain mismatch
    url_domains = domains_from_urls(urls)
    if from_domains and url_domains:
        # If none of the URL domains share the sender domain, flag
        if all((from_domains[0] not in d) for d in url_domains):
            findings.append(Finding(
                severity="high",
                title="Link domain does not match sender domain",
                detail=f"Sender domain: {from_domains[0]} | Link domains: {', '.join(url_domains)}"
            ))

    # Rule: suspicious TLDs in URL domains
    for d in url_domains:
        if d and tld(d) in SUSPICIOUS_TLDS:
            findings.append(Finding(
                severity="high",
                title="Suspicious TLD in link domain",
                detail=f"URL domain '{d}' uses TLD '{tld(d)}'"
            ))

    # Verdict
    high = sum(1 for f in findings if f.severity == "high")
    med = sum(1 for f in findings if f.severity == "medium")

    if high >= 2:
        verdict = "Likely Phishing"
    elif high == 1 or med >= 2:
        verdict = "Suspicious"
    elif findings:
        verdict = "Needs Review"
    else:
        verdict = "Low Suspicion"

    return verdict, findings


def render_report(headers_raw: str, headers: Dict[str, str], body: str, urls: List[str], verdict: str, findings: List[Finding]) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")

    def get(k: str) -> str:
        return headers.get(k, "")

    report: List[str] = []
    report.append("# Phishing Triage Report")
    report.append("")
    report.append(f"- Generated (UTC): **{now}**")
    report.append(f"- Verdict: **{verdict}**")
    report.append("")
    report.append("## Key headers")
    report.append("")
    report.append(f"- From: {get('from')}")
    report.append(f"- Reply-To: {get('reply-to')}")
    report.append(f"- Return-Path: {get('return-path')}")
    report.append(f"- Subject: {get('subject')}")
    report.append(f"- Date: {get('date')}")
    report.append("")
    report.append("## URLs found")
    report.append("")
    if urls:
        for u in urls:
            report.append(f"- {u}")
    else:
        report.append("- None")
    report.append("")
    report.append("## Findings")
    report.append("")
    if findings:
        for f in findings:
            report.append(f"- **[{f.severity.upper()}] {f.title}** — {f.detail}")
    else:
        report.append("- No obvious red flags detected by simple heuristics.")
    report.append("")
    report.append("## Analyst next steps")
    report.append("")
    report.append("- Do not click links. Inspect URL domains carefully.")
    report.append("- Validate sender authenticity (known domain, prior conversation thread, expected context).")
    report.append("- If available, verify SPF/DKIM/DMARC results in full Authentication-Results headers.")
    report.append("- If suspicious: block domains, report to admin/SOC, and hunt for similar emails.")
    return "\n".join(report)


def main() -> int:
    ap = argparse.ArgumentParser(description="Simple phishing triage tool (headers + body -> report).")
    ap.add_argument("--headers", required=True, help="Path to a text file containing email headers.")
    ap.add_argument("--body", required=True, help="Path to a text file containing email body text.")
    ap.add_argument("--outdir", default="reports", help="Output directory (default: reports).")
    args = ap.parse_args()

    headers_path = Path(args.headers)
    body_path = Path(args.body)
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    headers_raw = headers_path.read_text(encoding="utf-8", errors="ignore")
    body = body_path.read_text(encoding="utf-8", errors="ignore")

    headers = parse_headers(headers_raw)
    urls = extract_urls(body)
    verdict, findings = score_findings(headers, body, urls)

    out_md = outdir / "report.md"
    out_md.write_text(render_report(headers_raw, headers, body, urls, verdict, findings), encoding="utf-8")

    print(f"[OK] Verdict: {verdict}")
    print(f"[OK] Wrote: {out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
