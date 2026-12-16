#!/usr/bin/env python3
"""Low-impact web security configuration checks for authorized assessments."""
from __future__ import annotations

import argparse
import html
import json
import socket
import ssl
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape
from typing import Any
from urllib.parse import urlparse

import requests
from requests.exceptions import RequestException

USER_AGENT = "WebSecurityMisconfigurationScanner/4.4 (authorized defensive assessment)"
HEADER_GUIDANCE = {
    "Content-Security-Policy": ("High", "Define a restrictive policy; avoid unsafe-inline and unsafe-eval where feasible."),
    "Strict-Transport-Security": ("Medium", "For HTTPS, set a suitable max-age; consider includeSubDomains only after reviewing all subdomains."),
    "X-Content-Type-Options": ("Low", "Set X-Content-Type-Options: nosniff."),
    "X-Frame-Options": ("Medium", "Set DENY or SAMEORIGIN, or use CSP frame-ancestors."),
    "Referrer-Policy": ("Low", "Consider strict-origin-when-cross-origin or a stricter policy."),
    "Permissions-Policy": ("Low", "Restrict browser features the application does not need."),
}
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def validate_target(target: str) -> str:
    parsed = urlparse(target)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Target must be an absolute http:// or https:// URL.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in URLs are not supported.")
    if any(ch.isspace() for ch in target):
        raise ValueError("Whitespace is not allowed in the target URL.")
    return target


def _finding(title: str, severity: str, status: str, evidence: str, recommendation: str) -> dict[str, str]:
    return {"title": title, "severity": severity, "status": status,
            "evidence": evidence, "recommendation": recommendation}


def _check_headers(headers: requests.structures.CaseInsensitiveDict, is_https: bool = True) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    results, findings = [], []
    for name, (severity, recommendation) in HEADER_GUIDANCE.items():
        value = headers.get(name, "")
        status, detail = "PASS", "Header present."
        if not value:
            status, detail = "WARN", "Header missing."
            if name != "Strict-Transport-Security" or is_https:
                findings.append(_finding(f"Missing {name}", severity, status, detail, recommendation))
        elif name == "Content-Security-Policy":
            directives = value.lower()
            weak = [token for token in ("'unsafe-inline'", "'unsafe-eval'", "*") if token in directives]
            if weak:
                status, detail = "WARN", "Potentially weak directive(s): " + ", ".join(weak)
                findings.append(_finding("Review Content-Security-Policy", "High", status, detail,
                    "Remove broad sources and unsafe directives where possible; use nonces or hashes for inline scripts."))
        elif name == "Strict-Transport-Security":
            import re
            match = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)", value, re.I)
            if not match or int(match.group(1)) < 15552000:
                status, detail = "WARN", "max-age is missing or shorter than 180 days."
                findings.append(_finding("Review HSTS max-age", "Medium", status, detail,
                    "Set a max-age of at least 15552000 seconds after confirming HTTPS readiness."))
        elif name == "X-Content-Type-Options" and value.strip().lower() != "nosniff":
            status, detail = "WARN", "Value is not nosniff."
            findings.append(_finding("Invalid X-Content-Type-Options value", "Low", status, detail,
                "Set the value to nosniff."))
        elif name == "X-Frame-Options" and value.strip().upper() not in {"DENY", "SAMEORIGIN"}:
            status, detail = "WARN", "Value is not DENY or SAMEORIGIN; validate CSP frame-ancestors."
            findings.append(_finding("Review X-Frame-Options value", "Medium", status, detail,
                "Use DENY or SAMEORIGIN, or enforce an appropriate CSP frame-ancestors directive."))
        results.append({"name": name, "status": status, "value": value,
                        "recommendation": recommendation})
    return results, findings


def _check_cookies(response: requests.Response, is_https: bool) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    results, findings = [], []
    for cookie in response.cookies:
        rest = {str(k).lower(): v for k, v in cookie._rest.items()}
        same_site = str(rest.get("samesite", "")).lower()
        flags = {"Secure": bool(cookie.secure), "HttpOnly": "httponly" in rest,
                 "SameSite": same_site or "MISSING"}
        missing = []
        if is_https and not flags["Secure"]:
            missing.append("Secure")
        if not flags["HttpOnly"]:
            missing.append("HttpOnly")
        if same_site not in {"lax", "strict", "none"}:
            missing.append("SameSite")
        status = "WARN" if missing else "PASS"
        results.append({"name": cookie.name, "flags": flags, "status": status})
        if missing:
            findings.append(_finding(f"Cookie {cookie.name}: review attributes", "Medium", status,
                "Missing or unsuitable: " + ", ".join(missing),
                "Set Secure on HTTPS cookies, HttpOnly where JavaScript access is unnecessary, and an intentional SameSite policy."))
        if same_site == "none" and not cookie.secure:
            findings.append(_finding(f"Cookie {cookie.name}: SameSite=None without Secure", "Medium", "WARN",
                "SameSite=None cookie lacks Secure.", "Browsers require Secure when SameSite=None is used."))
    return results, findings


def inspect_certificate(hostname: str, port: int = 443, timeout: float = 5.0) -> dict[str, Any]:
    context = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=hostname) as tls:
            cert = tls.getpeercert()
            expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (expiry - datetime.now(timezone.utc)).days
            return {"verified": True, "protocol": tls.version(), "subject": cert.get("subject", []),
                    "issuer": cert.get("issuer", []), "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"), "days_until_expiry": days_left,
                    "subject_alt_names": cert.get("subjectAltName", [])}


def scan(target: str, timeout: float = 10.0) -> dict[str, Any]:
    target = validate_target(target)
    scan_started = time.perf_counter()
    scan_id = uuid.uuid4().hex[:12].upper()
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        response = session.get(target, timeout=timeout, allow_redirects=True, verify=True)
    except RequestException as exc:
        raise RuntimeError(f"Request failed: {exc}") from exc
    finally:
        session.close()

    final_url = response.url
    parsed = urlparse(final_url)
    is_https = parsed.scheme == "https"
    headers, findings = _check_headers(response.headers, is_https)
    cookies, cookie_findings = _check_cookies(response, is_https)
    findings.extend(cookie_findings)
    certificate = None
    if is_https and parsed.hostname:
        try:
            certificate = inspect_certificate(parsed.hostname, parsed.port or 443, timeout)
            days = certificate["days_until_expiry"]
            if days < 0:
                findings.append(_finding("TLS certificate expired", "High", "WARN",
                    f"Certificate expired {-days} day(s) ago.", "Renew the TLS certificate immediately."))
            elif days <= 30:
                findings.append(_finding("TLS certificate expires soon", "Medium", "WARN",
                    f"Certificate expires in {days} day(s).", "Renew the certificate before its expiry date."))
        except (OSError, ssl.SSLError, socket.timeout, KeyError, ValueError) as exc:
            certificate = {"verified": False, "error": str(exc)}
            findings.append(_finding("TLS certificate inspection failed", "High", "WARN",
                str(exc), "Verify the certificate chain, hostname, and TLS endpoint configuration."))

    findings.sort(key=lambda item: SEVERITY_ORDER[item["severity"]])
    response.close()
    return {
        "scanner": "Web Security Misconfiguration Scanner",
        "version": "4.4",
        "scan_id": scan_id,
        "duration_seconds": round(time.perf_counter() - scan_started, 3),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "requested_url": target, "final_url": final_url,
        "http_status": response.status_code, "https": is_https,
        "redirect_count": len(response.history),
        "security_headers": headers, "cookies": cookies,
        "certificate": certificate, "findings": findings,
        "summary": {level: sum(1 for item in findings if item["severity"] == level)
                    for level in ("Critical", "High", "Medium", "Low", "Info")},
        "notes": ["Checks are heuristic and require manual validation.",
                  "Only cookies from the final response are reviewed.",
                  "One HTTP request is made; no crawling or exploit testing is performed."]
    }


def risk_interpretation(report: dict[str, Any]) -> str:
    counts = report["summary"]
    total = sum(counts.values())
    if counts.get("Critical", 0):
        return f"{total} potential configuration finding(s) were identified, including Critical-severity items. Prioritize immediate validation and remediation."
    if counts.get("High", 0):
        return f"{total} potential configuration finding(s) were identified, including High-severity items. Prioritize these first, then address remaining hardening opportunities."
    if counts.get("Medium", 0):
        return f"{total} potential configuration finding(s) were identified, with no Critical or High items. Review Medium-severity items and plan remaining hardening."
    if total:
        return f"{total} low-severity or informational finding(s) were identified. Review them as part of routine security hardening."
    return "No findings were identified by the checks performed. This does not establish that the website is free of security vulnerabilities."


def render_html(report: dict[str, Any]) -> str:
    esc = lambda value: html.escape(str(value))
    header_rows = "".join(
        f"<tr><td>{esc(x['name'])}</td><td>{esc(x['status'])}</td><td>{esc(x['value'])}</td><td>{esc(x['recommendation'])}</td></tr>"
        for x in report["security_headers"])
    cookie_rows = "".join(
        f"<tr><td>{esc(x['name'])}</td><td>{esc(x['flags']['Secure'])}</td><td>{esc(x['flags']['HttpOnly'])}</td><td>{esc(x['flags']['SameSite'])}</td><td>{esc(x['status'])}</td></tr>"
        for x in report["cookies"]) or "<tr><td colspan='5'>No cookies observed.</td></tr>"
    finding_rows = "".join(
        f"<tr><td><span class='badge {esc(x['severity'])}'>{esc(x['severity'])}</span></td><td>{esc(x['title'])}</td><td>{esc(x['evidence'])}</td><td>{esc(x['recommendation'])}</td></tr>"
        for x in report["findings"]) or "<tr><td colspan='4'>No findings from these checks.</td></tr>"
    summary = " | ".join(f"{esc(k)}: {esc(v)}" for k, v in report["summary"].items())
    interpretation = esc(risk_interpretation(report))
    cert = esc(json.dumps(report.get("certificate"), indent=2))
    notes = "".join(f"<li>{esc(x)}</li>" for x in report["notes"])
    template = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Web Security Scan Report</title><style>
body{{font:15px/1.5 system-ui,sans-serif;max-width:1150px;margin:2rem auto;padding:0 1rem;color:#18212f}}
h1,h2{{line-height:1.2}}pre{{background:#f3f5f7;padding:.7rem;border-radius:6px;overflow-wrap:anywhere}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}th,td{{border:1px solid #d7dce2;padding:.55rem;text-align:left;vertical-align:top}}
th{{background:#eef2f6}}.muted{{color:#536273}}.badge{{font-weight:700;padding:.15rem .45rem;border-radius:4px}}.Critical{{background:#fee2e2;color:#991b1b}}.High{{background:#ffedd5;color:#9a3412}}.Medium{{background:#fef3c7;color:#92400e}}.Low{{background:#dbeafe;color:#1e40af}}.Info{{background:#e5e7eb;color:#374151}}
</style></head><body><h1>Web Security Misconfiguration Scan</h1>
<p class="muted">Version {version} | Scan ID: {scan_id} | Generated: {generated} | Duration: {duration}s</p>
<p><b>Requested URL:</b> {requested}<br><b>Final URL:</b> {final}</p>
<p><b>HTTP status:</b> {status} | <b>HTTPS:</b> {https} | <b>Redirects:</b> {redirects}</p>
<h2>Finding summary</h2><p>{summary}</p><p><b>Executive interpretation:</b> {interpretation}</p>
<h2>Findings and remediation</h2><table><tr><th>Severity</th><th>Finding</th><th>Evidence</th><th>Recommendation</th></tr>{finding_rows}</table>
<h2>Security headers</h2><table><tr><th>Header</th><th>Status</th><th>Observed value</th><th>Recommendation</th></tr>{header_rows}</table>
<h2>Cookies (values omitted)</h2><table><tr><th>Name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Status</th></tr>{cookie_rows}</table>
<h2>TLS certificate</h2><pre>{certificate}</pre><h2>Notes</h2><ul>{notes}</ul>
<p class="muted">Authorized defensive assessment only. Findings require manual validation.</p></body></html>"""
    return template.format(version=esc(report["version"]), generated=esc(report["generated_at"]),
        scan_id=esc(report.get("scan_id", "N/A")), duration=esc(report.get("duration_seconds", "N/A")),
        requested=esc(report["requested_url"]), final=esc(report["final_url"]),
        status=esc(report["http_status"]), https=esc(report["https"]),
        redirects=esc(report["redirect_count"]), summary=summary, interpretation=interpretation, finding_rows=finding_rows,
        header_rows=header_rows, cookie_rows=cookie_rows, certificate=cert, notes=notes)


def write_pdf_report(report: dict[str, Any], pdf_path: Path) -> Path:
    """Create a polished PDF with a spacious cover and readable technical tables."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether

    navy = colors.HexColor("#183153")
    blue = colors.HexColor("#2563eb")
    pale = colors.HexColor("#eef3f9")
    border = colors.HexColor("#cbd5e1")
    severity_colors = {
        "Critical": colors.HexColor("#b91c1c"), "High": colors.HexColor("#c2410c"),
        "Medium": colors.HexColor("#a16207"), "Low": colors.HexColor("#1d4ed8"),
        "Info": colors.HexColor("#475569"),
    }
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="V44CoverTitle", parent=styles["Title"], fontSize=25,
                              leading=31, textColor=navy, alignment=1, spaceAfter=8))
    styles.add(ParagraphStyle(name="V44Subtitle", parent=styles["Normal"], fontSize=11,
                              leading=16, textColor=colors.HexColor("#64748b"), alignment=1))
    styles.add(ParagraphStyle(name="V44Cell", parent=styles["BodyText"], fontSize=7.5,
                              leading=9, wordWrap="CJK"))
    styles.add(ParagraphStyle(name="V44Meta", parent=styles["BodyText"], fontSize=9,
                              leading=12, wordWrap="CJK"))
    story = [
        Spacer(1, 15*mm),
        Paragraph("WEB SECURITY ASSESSMENT", ParagraphStyle(
            name="V44Eyebrow", parent=styles["Heading2"], textColor=blue, alignment=1, fontSize=11)),
        Spacer(1, 3*mm),
        Paragraph("Misconfiguration<br/>Assessment", styles["V43CoverTitle"]),
        Paragraph("Security configuration review", styles["V43Subtitle"]),
        Spacer(1, 14*mm),
    ]
    meta_rows = [
        [Paragraph("<b>SCAN ID</b>", styles["V43Cell"]), Paragraph(xml_escape(str(report.get("scan_id", "N/A"))), styles["V43Cell"]),
         Paragraph("<b>VERSION</b>", styles["V43Cell"]), Paragraph(xml_escape(str(report.get("version", "N/A"))), styles["V43Cell"])],
        [Paragraph("<b>GENERATED</b>", styles["V43Cell"]), Paragraph(xml_escape(str(report.get("generated_at", "N/A"))), styles["V43Cell"]),
         Paragraph("<b>DURATION</b>", styles["V43Cell"]), Paragraph(xml_escape(str(report.get("duration_seconds", "N/A"))) + " sec", styles["V43Cell"])],
        [Paragraph("<b>TARGET</b>", styles["V43Cell"]), Paragraph(xml_escape(str(report.get("requested_url", "N/A"))), styles["V43Cell"]),
         Paragraph("<b>HTTP</b>", styles["V43Cell"]), Paragraph(xml_escape(str(report.get("http_status", "N/A"))), styles["V43Cell"])],
    ]
    meta = Table(meta_rows, colWidths=[25*mm, 75*mm, 20*mm, 45*mm])
    meta.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(0,-1),pale), ("BACKGROUND",(2,0),(2,-1),pale),
        ("GRID",(0,0),(-1,-1),0.5,border), ("VALIGN",(0,0),(-1,-1),"MIDDLE"),
        ("LEFTPADDING",(0,0),(-1,-1),7), ("RIGHTPADDING",(0,0),(-1,-1),7),
        ("TOPPADDING",(0,0),(-1,-1),8), ("BOTTOMPADDING",(0,0),(-1,-1),8),
    ]))
    story.extend([meta, Spacer(1, 12*mm), Paragraph("Risk overview", styles["Heading2"])])
    levels = ["Critical", "High", "Medium", "Low", "Info"]
    risk_cells = [[Paragraph("<b>"+level.upper()+"</b><br/><font size='16'>"+
                             str(report["summary"].get(level, 0))+"</font>",
                             ParagraphStyle(name="V44Risk"+level, parent=styles["V43Meta"],
                                            textColor=colors.white, alignment=1, leading=19))
                   for level in levels]]
    risk = Table(risk_cells, colWidths=[36*mm]*5, rowHeights=[22*mm])
    risk_commands = [("VALIGN",(0,0),(-1,-1),"MIDDLE"),("BOX",(0,0),(-1,-1),0.5,colors.white)]
    for idx, level in enumerate(levels):
        risk_commands.append(("BACKGROUND",(idx,0),(idx,0),severity_colors[level]))
    risk.setStyle(TableStyle(risk_commands))
    story.extend([risk, Spacer(1, 10*mm), Paragraph("Executive interpretation", styles["Heading2"]),
                  Paragraph(xml_escape(risk_interpretation(report)), styles["V43Meta"]),
                  Spacer(1, 8*mm),
                  Paragraph("<b>Scope:</b> One HTTP request, selected response headers and cookies, and TLS certificate metadata where available.", styles["V43Cell"]),
                  Spacer(1, 3*mm),
                  Paragraph("Authorized defensive assessment only. Findings are heuristic and require manual validation.", styles["V43Cell"]),
                  PageBreak(),
                  Paragraph("Assessment details", styles["Heading1"]),
                  Paragraph("Findings and remediation", styles["Heading2"])])
    findings = [["Severity", "Finding", "Evidence", "Recommendation"]]
    for item in report["findings"]:
        findings.append([
            Paragraph("<b>"+xml_escape(str(item["severity"]))+"</b>", styles["V43Cell"]),
            Paragraph(xml_escape(str(item["title"])), styles["V43Cell"]),
            Paragraph(xml_escape(str(item["evidence"])), styles["V43Cell"]),
            Paragraph(xml_escape(str(item["recommendation"])), styles["V43Cell"]),
        ])
    if len(findings) == 1:
        findings.append(["Info", "No findings", "", "No findings from these checks."])
    finding_table = Table(findings, colWidths=[19*mm, 48*mm, 32*mm, 71*mm], repeatRows=1)
    finding_style = [
        ("BACKGROUND",(0,0),(-1,0),navy), ("TEXTCOLOR",(0,0),(-1,0),colors.white),
        ("GRID",(0,0),(-1,-1),0.4,border), ("VALIGN",(0,0),(-1,-1),"TOP"),
        ("LEFTPADDING",(0,0),(-1,-1),5), ("RIGHTPADDING",(0,0),(-1,-1),5),
        ("TOPPADDING",(0,0),(-1,-1),4), ("BOTTOMPADDING",(0,0),(-1,-1),4),
    ]
    for idx, item in enumerate(report["findings"], start=1):
        finding_style.append(("TEXTCOLOR",(0,idx),(0,idx),severity_colors[item["severity"]]))
    finding_table.setStyle(TableStyle(finding_style))
    story.extend([finding_table, Spacer(1,3*mm), Paragraph("Security headers", styles["Heading2"])])
    header_rows = [["Header","Status","Observed value","Recommendation"]]
    for item in report["security_headers"]:
        header_rows.append([Paragraph(xml_escape(str(item[k])), styles["V43Cell"])
                            for k in ("name","status","value","recommendation")])
    header_table = Table(header_rows, colWidths=[40*mm,18*mm,42*mm,68*mm], repeatRows=1)
    header_table.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(-1,0),pale), ("GRID",(0,0),(-1,-1),0.4,border),
        ("VALIGN",(0,0),(-1,-1),"TOP"), ("PADDING",(0,0),(-1,-1),3),
    ]))
    story.extend([header_table, Spacer(1,5*mm), Paragraph("Cookies (values omitted)", styles["Heading2"])])
    cookie_rows = [["Name","Secure","HttpOnly","SameSite","Status"]]
    for item in report["cookies"]:
        cookie_rows.append([Paragraph(xml_escape(str(item["name"])),styles["V43Cell"]),
                            str(item["flags"]["Secure"]),str(item["flags"]["HttpOnly"]),
                            xml_escape(str(item["flags"]["SameSite"])),item["status"]])
    if len(cookie_rows) == 1:
        cookie_rows.append(["No cookies observed","","","",""])
    cookie_table = Table(cookie_rows, colWidths=[42*mm,25*mm,25*mm,35*mm,25*mm], repeatRows=1)
    cookie_table.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(-1,0),pale), ("GRID",(0,0),(-1,-1),0.4,border),
        ("VALIGN",(0,0),(-1,-1),"TOP"), ("PADDING",(0,0),(-1,-1),5),
    ]))
    cert = report.get("certificate") or {}
    tls_status = "Verified" if cert.get("verified") else ("Not applicable" if not report["https"] else "Inspection failed")
    tls_rows = [
        [Paragraph("<b>TLS status</b>",styles["V43Cell"]), Paragraph(xml_escape(tls_status),styles["V43Cell"])],
        [Paragraph("<b>Protocol</b>",styles["V43Cell"]), Paragraph(xml_escape(str(cert.get("protocol","Unavailable"))),styles["V43Cell"])],
        [Paragraph("<b>Certificate expiry</b>",styles["V43Cell"]), Paragraph(xml_escape(str(cert.get("not_after","Unavailable"))),styles["V43Cell"])],
        [Paragraph("<b>Days remaining</b>",styles["V43Cell"]), Paragraph(xml_escape(str(cert.get("days_until_expiry","N/A"))),styles["V43Cell"])],
    ]
    tls_table = Table(tls_rows, colWidths=[42*mm,138*mm])
    tls_table.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(0,-1),pale), ("GRID",(0,0),(-1,-1),0.4,border),
        ("VALIGN",(0,0),(-1,-1),"MIDDLE"), ("LEFTPADDING",(0,0),(-1,-1),7),
        ("RIGHTPADDING",(0,0),(-1,-1),7), ("TOPPADDING",(0,0),(-1,-1),6),
        ("BOTTOMPADDING",(0,0),(-1,-1),4),
    ]))
    story.extend([Spacer(1,5*mm), KeepTogether([Paragraph("TLS certificate status",styles["Heading2"]),tls_table])])
    if cert.get("error"):
        story.append(Paragraph("Inspection detail: "+xml_escape(str(cert["error"])),styles["V43Cell"]))
    story.extend([Spacer(1,5*mm), Paragraph("Assessment notes and limitations",styles["Heading2"])])
    story.extend(Paragraph(xml_escape(str(note)),styles["V43Cell"]) for note in report["notes"])
    story.append(Paragraph("Authorized defensive assessment only. Findings require manual validation.",styles["Italic"]))
    def footer(canvas, document):
        canvas.saveState()
        canvas.setStrokeColor(border)
        canvas.line(15*mm,12*mm,A4[0]-15*mm,12*mm)
        canvas.setFont("Helvetica",8)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(15*mm,8*mm,"Web Security Misconfiguration Scanner v4.4 | Authorized assessment")
        canvas.drawRightString(A4[0]-15*mm,8*mm,f"Page {document.page}")
        canvas.restoreState()
    pdf_path.parent.mkdir(parents=True,exist_ok=True)
    SimpleDocTemplate(str(pdf_path),pagesize=A4,rightMargin=15*mm,leftMargin=15*mm,
                      topMargin=12*mm,bottomMargin=16*mm).build(story,onFirstPage=footer,onLaterPages=footer)
    return pdf_path


def write_reports(report: dict[str, Any], output_dir: Path) -> tuple[Path, Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    json_path = output_dir / f"scan-{stamp}.json"
    html_path = output_dir / f"scan-{stamp}.html"
    pdf_path = output_dir / f"scan-{stamp}.pdf"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    html_path.write_text(render_html(report), encoding="utf-8")
    write_pdf_report(report, pdf_path)
    history_path = output_dir / "history.jsonl"
    entry = {"generated_at": report["generated_at"], "requested_url": report["requested_url"],
             "final_url": report["final_url"], "http_status": report["http_status"],
             "summary": report["summary"], "json_report": json_path.name,
             "html_report": html_path.name, "pdf_report": pdf_path.name}
    with history_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")
    return json_path, html_path, pdf_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Low-impact checks for authorized web targets.")
    parser.add_argument("url", help="Absolute HTTP(S) URL you own or are authorized to assess")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--output-dir", type=Path, default=Path("reports"))
    args = parser.parse_args()
    if not 1 <= args.timeout <= 60:
        parser.error("--timeout must be between 1 and 60 seconds")
    try:
        report = scan(args.url, args.timeout)
        print(f"Target: {report['final_url']} | HTTP: {report['http_status']} | HTTPS: {report['https']}")
        for level, count in report["summary"].items():
            print(f"{level}: {count}")
        for finding in report["findings"]:
            print(f"[{finding['severity']}] {finding['title']}: {finding['evidence']}")
        json_path, html_path, pdf_path = write_reports(report, args.output_dir)
        print(f"JSON report: {json_path}\nHTML report: {html_path}\nPDF report: {pdf_path}")
        print(f"Scan history: {args.output_dir / 'history.jsonl'}")
        return 0
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
