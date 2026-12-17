# Web Security Misconfiguration Scanner

[![Python CI](https://github.com/Hritik200399100/web-security-misconfiguration-scanner/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Hritik200399100/web-security-misconfiguration-scanner/actions/workflows/tests.yml)

**Version 4.4** · Python · Defensive web security · JSON / HTML / PDF reporting

A lightweight Python tool for reviewing common HTTP security configuration issues on websites you own or have explicit permission to assess. It checks selected security headers, cookie attributes, and HTTPS certificate metadata, then produces timestamped reports with remediation guidance.

> **Use only on systems you own or have written authorization to assess.** This tool is designed for low-impact configuration review, not exploitation or penetration testing.

## Project highlights

- **HTTP security headers:** checks Content-Security-Policy (CSP), Strict-Transport-Security (HSTS), X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy.
- **Cookie configuration:** reviews Secure, HttpOnly, and SameSite attributes without storing cookie values in reports.
- **TLS certificate metadata:** collects certificate subject, issuer, validity dates, and hostname-verification information when a verified HTTPS connection succeeds.
- **Risk-ranked findings:** assigns severity levels and includes evidence and remediation recommendations.
- **Multiple report formats:** generates timestamped JSON, standalone HTML, and PDF reports.
- **Scan history:** appends a summary record to `history.jsonl` in the output directory.
- **Low-impact behavior:** makes one ordinary GET request; it does not crawl, fuzz, exploit, brute-force, or perform high-volume requests.

## Version 4.4 report improvements

- Refined PDF cover page and scan metadata.
- Color-coded severity overview and findings.
- Dedicated TLS certificate status panel with wrapped values.
- More compact two-page PDF layout and improved technical-table readability.

## Example report

The scanner prints the target, HTTP status, HTTPS status, finding counts, and generated report paths.

```text
Target: https://example.com/ | HTTP: 200 | HTTPS: True
Critical: 0
High: 1
Medium: 2
Low: 3
Info: 0
[High] Missing Content-Security-Policy: Header missing.
JSON report: reports/scan-<timestamp>.json
HTML report: reports/scan-<timestamp>.html
PDF report: reports/scan-<timestamp>.pdf
Scan history: reports/history.jsonl
```

The counts above are an illustrative example, not a guaranteed result. Findings depend on the target's actual response.

## Requirements

- Python 3.10 or newer
- Dependencies in `requirements.txt` (Requests and ReportLab)

## Installation

```bash
git clone https://github.com/Hritik200399100/web-security-misconfiguration-scanner.git
cd web-security-misconfiguration-scanner

python -m venv .venv
```

Activate the virtual environment:

**Kali Linux / Linux / macOS**
```bash
source .venv/bin/activate
```

**Windows PowerShell**
```powershell
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Usage

Scan a single authorized HTTP or HTTPS URL:

```bash
python scanner.py https://example.com
```

Choose an output directory:

```bash
python scanner.py https://example.com --output-dir reports
```

Set the request timeout (allowed range: 1–60 seconds; default: 10):

```bash
python scanner.py https://example.com --timeout 15
```

Generated files are saved in the selected output directory. Each scan uses timestamped filenames so earlier reports are not overwritten.

## Run the tests

Run the automated unit-test suite:

```bash
python -m unittest discover -s tests -v
```

**Local validation:** Version 4.4 was tested in Kali Linux; 16 unit tests passed, a scan of `https://example.com` generated JSON, HTML, and PDF reports, and `pdfinfo` reported a two-page PDF. Results can vary with code changes and environment, so rerun the tests after updates.

## Evidence gallery

The screenshots below document the Version 4.4 local authorized scan, automated test run, and generated PDF report.

### Unit tests and scan output

![Kali Linux terminal showing 16 passing unit tests, an HTTPS scan, and JSON, HTML, and PDF report generation](docs/screenshots/unit-tests-and-scan.jpg)

The captured run shows **16 unit tests passing**, an HTTP 200 response from the example target, and generated JSON, HTML, and PDF report paths. The terminal also shows the PDF page-count check returning **2 pages**.

### PDF report — cover and risk overview

![Version 4.4 PDF report cover with scan metadata and severity overview](docs/screenshots/pdf-cover.jpg)

### PDF report — technical assessment details

![Version 4.4 PDF report showing findings, remediation guidance, security-header results, and TLS certificate details](docs/screenshots/pdf-technical-report.jpg)

The two report images show the generated two-page Version 4.4 PDF: page 1 contains scan metadata and the severity summary; page 2 contains findings, remediation recommendations, security-header checks, and TLS certificate information.

## Architecture

The scanner validates an authorized HTTP(S) target, performs a low-impact request, reviews response headers and cookie attributes, optionally inspects TLS certificate metadata for HTTPS, then generates JSON, HTML, and PDF reports plus scan history.

See [docs/architecture.md](docs/architecture.md) for the architecture diagram, processing stages, and scope boundaries.

```mermaid
flowchart TD
    A["CLI input"] --> B["Validate URL"]
    B --> C["One GET request"]
    C --> D["Final response"]
    D --> E["Header checks"]
    D --> F["Cookie checks"]
    D --> G["TLS inspection (HTTPS)"]
    E --> H["Findings and severity summary"]
    F --> H
    G --> H
    H --> I["JSON / HTML / PDF reports"]
    H --> J["history.jsonl"]
```

## What the checks mean

| Area | What is reviewed |
|---|---|
| CSP | Presence and selected potentially weak source directives |
| HSTS | Presence and minimum `max-age` guidance for HTTPS |
| Other headers | Presence of selected browser security headers |
| Cookies | Secure, HttpOnly, and SameSite attributes |
| TLS | Certificate metadata and verified HTTPS connection |
| Reporting | Severity, evidence, remediation, and scan metadata |

A missing or weak header is a hardening observation, not proof that an application is exploitable. Review each result in the context of the application's routes, architecture, and threat model.

## Limitations

- The scanner checks the initial response only; it does not crawl the site.
- Cookie analysis is limited to cookies set in the initial response.
- Header suitability can depend on the application and route.
- TLS metadata is collected only when the HTTPS connection succeeds with normal certificate verification.
- It does not test authentication, authorization, business logic, input validation, or application-specific vulnerabilities.
- A successful scan does not certify that a website is secure.

## Project structure

```text
web-security-misconfiguration-scanner/
├── scanner.py
├── requirements.txt
├── tests/
│   └── test_scanner.py
├── reports/                 # generated locally; not committed
├── .gitignore
├── LICENSE
└── README.md
```

## Safe-use policy

Only assess systems you own or have clear, prior authorization to test. Follow the applicable scope and rules of engagement. Do not use this tool against third-party systems without permission.

## Disclaimer

This project is provided for educational and defensive security purposes. The user is responsible for obtaining authorization and complying with applicable laws and program policies.
