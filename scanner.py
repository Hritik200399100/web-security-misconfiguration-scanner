#!/usr/bin/env python3
"""Low-impact HTTP security configuration scanner for authorized assessments."""

from __future__ import annotations

import argparse
import html
import json
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests
from requests.exceptions import RequestException


USER_AGENT = "WebSecurityMisconfigurationScanner/1.0 (authorized defensive assessment)"
SECURITY_HEADERS = {
    "Content-Security-Policy": {
        "description": "Helps restrict content sources and reduce the impact of XSS.",
        "recommendation": "Define a restrictive Content-Security-Policy appropriate for the application.",
    },
    "Strict-Transport-Security": {
        "description": "Instructs browsers to use HTTPS for future connections.",
        "recommendation": "For HTTPS sites, configure an appropriate max-age; consider includeSubDomains only after validating all subdomains.",
    },
    "X-Content-Type-Options": {
        "description": "Prevents MIME type sniffing.",
        "recommendation": "Set X-Content-Type-Options: nosniff.",
    },
    "X-Frame-Options": {
        "description": "Provides legacy clickjacking protection.",
        "recommendation": "Set X-Frame-Options: DENY or SAMEORIGIN, or use CSP frame-ancestors.",
    },
    "Referrer-Policy": {
        "description": "Controls referrer information sent by browsers.",
        "recommendation": "Consider strict-origin-when-cross-origin or a stricter policy.",
    },
    "Permissions-Policy": {
        "description": "Controls access to selected browser features.",
        "recommendation": "Define a Permissions-Policy that disables features the application does not need.",
    },
}


def validate_target(target: str) -> str:
    """Validate and normalize an absolute HTTP(S) URL."""
    parsed = urlparse(target)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Target must be an absolute http:// or https:// URL.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in URLs are not supported.")
    if any(ch.isspace() for ch in target):
        raise ValueError("Whitespace is not allowed in the target URL.")
    return target


def _check_headers(headers: requests.structures.CaseInsensitiveDict) -> list[dict[str, str]]:
    results = []
    for name, guidance in SECURITY_HEADERS.items():
        value = headers.get(name)
        if value:
            results.append({
                "name": name,
                "status": "PASS",
                "value": value,
                "description": guidance["description"],
                "recommendation": "No action suggested by this basic presence check; review the value and policy quality manually.",
            })
        else:
            results.append({
                "name": name,
                "status": "WARN",
                "value": "",
                "description": guidance["description"],
                "recommendation": guidance["recommendation"],
            })
    return results


def _check_cookies(response: requests.Response) -> list[dict[str, str]]:
    """Review cookie flags without recording cookie values."""
    results = []
    for cookie in response.cookies:
        rest = {str(k).lower(): v for k, v in cookie._rest.items()}
        checks = {
            "Secure": bool(cookie.secure),
            "HttpOnly": "httponly" in rest,
            "SameSite": "samesite" in rest,
        }
        results.append({
            "name": cookie.name,
            "flags": {
                key: ("PRESENT" if value else "MISSING")
                for key, value in checks.items()
            },
            "status": "PASS" if all(checks.values()) else "WARN",
            "recommendation": (
                "Review whether Secure, HttpOnly, and an appropriate SameSite value are required for this cookie."
            ),
        })
    return results


def inspect_certificate(hostname: str, port: int = 443, timeout: float = 5.0) -> dict[str, Any]:
    """Connect with normal certificate validation and return non-sensitive certificate metadata."""
    context = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as raw_socket:
        with context.wrap_socket(raw_socket, server_hostname=hostname) as tls_socket:
            cert = tls_socket.getpeercert()
            return {
                "verified": True,
                "protocol": tls_socket.version(),
                "subject": cert.get("subject", []),
                "issuer": cert.get("issuer", []),
                "not_before": cert.get("notBefore"),
                "not_after": cert.get("notAfter"),
                "subject_alt_names": cert.get("subjectAltName", []),
            }


def scan(target: str, timeout: float = 10.0) -> dict[str, Any]:
    """Perform one bounded GET request and analyze its response."""
    target = validate_target(target)
    parsed = urlparse(target)
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        response = session.get(
            target,
            timeout=timeout,
            allow_redirects=True,
            verify=True,
            stream=False,
        )
    except RequestException as exc:
        raise RuntimeError(f"Request failed: {exc}") from exc
    finally:
        session.close()

    final_url = response.url
    final_parsed = urlparse(final_url)
    headers = response.headers
    result: dict[str, Any] = {
        "scanner": "Web Security Misconfiguration Scanner",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "requested_url": target,
        "final_url": final_url,
        "http_status": response.status_code,
        "https": final_parsed.scheme == "https",
        "redirect_count": len(response.history),
        "security_headers": _check_headers(headers),
        "cookies": _check_cookies(response),
        "certificate": None,
        "notes": [
            "Presence checks are heuristic and do not establish that a configuration is secure.",
            "Only the initial response cookies are reviewed.",
            "No crawling or exploit testing is performed.",
        ],
    }

    if final_parsed.scheme == "https" and final_parsed.hostname:
        port = final_parsed.port or 443
        try:
            result["certificate"] = inspect_certificate(final_parsed.hostname, port, timeout)
        except (OSError, ssl.SSLError, socket.timeout) as exc:
            result["certificate"] = {
                "verified": False,
                "error": str(exc),
            }

    response.close()
    return result


def render_html(report: dict[str, Any]) -> str:
    """Render a self-contained HTML report with escaped target-controlled values."""
    esc = lambda value: html.escape(str(value))
    rows = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            esc(item["name"]), esc(item["status"]), esc(item["value"]),
            esc(item["recommendation"])
        )
        for item in report["security_headers"]
    )
    cookie_rows = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            esc(cookie["name"]),
            esc(cookie["flags"]["Secure"]),
            esc(cookie["flags"]["HttpOnly"]),
            esc(cookie["flags"]["SameSite"]),
        )
        for cookie in report["cookies"]
    ) or "<tr><td colspan='4'>No cookies observed in the initial response.</td></tr>"
    cert = report.get("certificate")
    cert_text = esc(json.dumps(cert, indent=2)) if cert else "Not applicable (target did not finish on HTTPS)."
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Web Security Scan Report</title>
<style>
body{{font:15px/1.5 system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#18212f}}
h1,h2{{line-height:1.2}}code,pre{{background:#f3f5f7;padding:.7rem;border-radius:6px;overflow-wrap:anywhere}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}th,td{{border:1px solid #d7dce2;padding:.55rem;text-align:left;vertical-align:top}}
th{{background:#eef2f6}} .muted{{color:#536273}}
</style></head><body>
<h1>Web Security Misconfiguration Scan</h1>
<p class="muted">Generated: {generated}</p>
<p><strong>Requested URL:</strong> {requested}</p>
<p><strong>Final URL:</strong> {final}</p>
<p><strong>HTTP status:</strong> {status} | <strong>HTTPS:</strong> {https} | <strong>Redirects:</strong> {redirects}</p>
<h2>Security headers</h2><table><thead><tr><th>Header</th><th>Status</th><th>Observed value</th><th>Recommendation</th></tr></thead><tbody>{rows}</tbody></table>
<h2>Cookies (values intentionally omitted)</h2><table><thead><tr><th>Name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th></tr></thead><tbody>{cookie_rows}</tbody></table>
<h2>TLS certificate</h2><pre>{certificate}</pre>
<h2>Notes</h2><ul>{notes}</ul>
<p class="muted">For authorized defensive assessment only. Findings require manual validation.</p>
</body></html>""".format(
        generated=esc(report["generated_at"]),
        requested=esc(report["requested_url"]),
        final=esc(report["final_url"]),
        status=esc(report["http_status"]),
        https=esc(report["https"]),
        redirects=esc(report["redirect_count"]),
        rows=rows,
        cookie_rows=cookie_rows,
        certificate=cert_text,
        notes="".join(f"<li>{esc(note)}</li>" for note in report["notes"]),
    )


def write_reports(report: dict[str, Any], output_dir: Path) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = output_dir / f"scan-{stamp}.json"
    html_path = output_dir / f"scan-{stamp}.html"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    html_path.write_text(render_html(report), encoding="utf-8")
    return json_path, html_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Low-impact HTTP security configuration checks for authorized targets."
    )
    parser.add_argument("url", help="Absolute HTTP(S) URL you own or are authorized to assess")
    parser.add_argument("--timeout", type=float, default=10.0, help="Request timeout in seconds (default: 10)")
    parser.add_argument("--output-dir", type=Path, default=Path("reports"), help="Report output directory")
    args = parser.parse_args()

    if not 1 <= args.timeout <= 60:
        parser.error("--timeout must be between 1 and 60 seconds")

    try:
        report = scan(args.url, args.timeout)
        print(f"Target: {report['final_url']}")
        print(f"HTTP status: {report['http_status']}")
        print(f"HTTPS: {'Yes' if report['https'] else 'No'}")
        for item in report["security_headers"]:
            print(f"[{item['status']}] {item['name']}: {item['value'] or 'not present'}")
        json_path, html_path = write_reports(report, args.output_dir)
        print(f"JSON report: {json_path}")
        print(f"HTML report: {html_path}")
        return 0
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
