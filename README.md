# Web Security Misconfiguration Scanner

**Current release: Version 4.4**

A Python-based, low-impact web security assessment tool for reviewing common web security configurations on **websites you own or are explicitly authorized to assess**.

## Version 4.1 features\n\n- Adds an executive interpretation of the finding distribution.\n- Keeps the TLS certificate heading and details together in the PDF.\n\n## Version 4.4 features

- Compact two-page PDF layout with reduced table padding and margins.
- Wider finding-title and recommendation columns to reduce awkward wrapping.
- Condensed notes and technical sections to avoid a mostly empty final page.

## Version 4.3 features

- Refined cover page with clearer visual hierarchy and scan metadata.
- More readable risk summary and severity styling.
- Redesigned TLS certificate panel with wrapped values to prevent overlap.

## Version 4.2 features

- Dedicated cover page and visual risk summary.
- Color-coded severity indicators in PDF findings.
- TLS certificate status panel with protocol and expiry information.

## Version 4 features

- Professional PDF title and scan metadata (unique scan ID and duration).
- Color-coded severity badges in HTML findings.
- PDF footers with page numbers.

## Version 3 features

- Exports a PDF report alongside JSON and HTML.
- Maintains an append-only `reports/history.jsonl` scan history.
- Uses unique timestamped filenames to avoid overwriting earlier reports.

## Version 2 features

- Severity-ranked findings with remediation guidance.
- Basic CSP checks for unsafe-inline, unsafe-eval, and wildcard sources.
- HSTS max-age validation and checks for selected header values.
- Cookie Secure, HttpOnly, and SameSite attribute review.
- TLS certificate expiry warnings (when certificate inspection succeeds).

## Features

- Checks common HTTP security headers:
  - Content-Security-Policy
  - Strict-Transport-Security
  - X-Content-Type-Options
  - X-Frame-Options
  - Referrer-Policy
  - Permissions-Policy
- Reviews cookie attributes: Secure, HttpOnly, and SameSite.
- Inspects HTTPS certificate subject, issuer, validity dates, and hostname verification.
- Reports whether the target uses HTTPS and follows redirects (with a bounded redirect count).
- Exports JSON, standalone HTML, and PDF reports.
- Includes remediation guidance for missing or weak controls.
- Uses a single ordinary GET request; no crawling, fuzzing, exploitation, or brute force.

## Requirements

- Python 3.10+
- Dependencies listed in `requirements.txt` (Requests and ReportLab)

## Installation

```bash
git clone https://github.com/Hritik200399100/web-security-misconfiguration-scanner.git
cd web-security-misconfiguration-scanner
python -m venv .venv
```

Activate the environment:

**Linux / macOS**
```bash
source .venv/bin/activate
```

**Windows PowerShell**
```powershell
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Scan one authorized URL:

```bash
python scanner.py https://example.com
```

Choose output directory:

```bash
python scanner.py https://example.com --output-dir reports
```

Set a request timeout:

```bash
python scanner.py https://example.com --timeout 15
```

The tool writes timestamped JSON, HTML, and PDF reports and appends a summary record to `history.jsonl`.

## Example output

```text
Target: https://example.com
HTTP status: 200
HTTPS: Yes

[PASS] X-Content-Type-Options: nosniff
[WARN] Content-Security-Policy: Header not present
[PASS] Strict-Transport-Security: max-age=...
[INFO] Report written to reports/
```

Results depend on the target's responses and are not a substitute for a full security assessment.

## Safety and scope

Only scan systems you own or have clear, prior authorization to test. This tool is intentionally designed for non-invasive configuration review. It does not attempt exploitation, authentication bypass, directory discovery, high-volume requests, or denial-of-service testing. Respect the target's rules of engagement and applicable law.

## Limitations

- A missing header is a potential hardening gap, not proof of an exploitable vulnerability.
- Some headers may be appropriate only on particular routes or content types.
- Cookie flags are assessed from cookies set in the initial response.
- Certificate checks are performed by the normal TLS verification performed by the HTTP client; certificate metadata is collected only when an HTTPS connection succeeds.
- The scanner does not crawl the site or test application-specific authorization and input validation.

## Project structure

```text
web-security-misconfiguration-scanner/
├── scanner.py
├── requirements.txt
├── tests/
│   └── test_scanner.py
├── .gitignore
└── README.md
```

## Disclaimer

This project is for educational and defensive security purposes. The user is responsible for obtaining authorization and complying with all applicable laws and program policies.
