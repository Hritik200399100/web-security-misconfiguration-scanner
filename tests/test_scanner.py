import unittest
import json
import tempfile
from pathlib import Path
from unittest.mock import Mock

import requests

from scanner import _check_headers, _check_cookies, render_html, validate_target, write_reports, risk_interpretation


class ScannerTests(unittest.TestCase):
    def test_validate_target_accepts_http_and_https(self):
        self.assertEqual(validate_target("https://example.com"), "https://example.com")
        self.assertEqual(validate_target("http://localhost:8000/path"), "http://localhost:8000/path")

    def test_validate_target_rejects_invalid_scheme(self):
        with self.assertRaises(ValueError):
            validate_target("file:///etc/passwd")

    def test_validate_target_rejects_credentials(self):
        with self.assertRaises(ValueError):
            validate_target("https://user:pass@example.com")

    def test_missing_headers_are_reported(self):
        results, findings = _check_headers(requests.structures.CaseInsensitiveDict())
        self.assertTrue(all(item["status"] == "WARN" for item in results))
        self.assertGreaterEqual(len(findings), 5)

    def test_present_header_is_detected_case_insensitively(self):
        headers = requests.structures.CaseInsensitiveDict({"x-content-type-options": "nosniff"})
        results, findings = _check_headers(headers)
        item = next(x for x in results if x["name"] == "X-Content-Type-Options")
        self.assertEqual(item["status"], "PASS")
        self.assertEqual(item["value"], "nosniff")

    def test_weak_csp_is_flagged(self):
        headers = requests.structures.CaseInsensitiveDict({
            "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'"
        })
        results, findings = _check_headers(headers)
        self.assertTrue(any("Content-Security-Policy" in x["title"] for x in findings))

    def test_short_hsts_max_age_is_flagged(self):
        headers = requests.structures.CaseInsensitiveDict({"Strict-Transport-Security": "max-age=100"})
        results, findings = _check_headers(headers, True)
        self.assertTrue(any("HSTS" in x["title"] for x in findings))

    def test_cookie_flags_are_reported_without_values(self):
        response = Mock()
        cookie = Mock()
        cookie.name = "sessionid"
        cookie.secure = True
        cookie._rest = {"HttpOnly": True, "SameSite": "Lax"}
        response.cookies = [cookie]
        results, findings = _check_cookies(response, True)
        self.assertEqual(results[0]["status"], "PASS")
        self.assertNotIn("value", results[0])

    def test_cookie_missing_attributes_creates_finding(self):
        response = Mock()
        cookie = Mock()
        cookie.name = "session"
        cookie.secure = False
        cookie._rest = {}
        response.cookies = [cookie]
        results, findings = _check_cookies(response, True)
        self.assertEqual(results[0]["status"], "WARN")
        self.assertTrue(findings)


    def test_write_reports_creates_pdf_and_history(self):
        report = {
            "version": "3.0", "generated_at": "2026-01-01T00:00:00+00:00",
            "requested_url": "https://example.com", "final_url": "https://example.com/",
            "http_status": 200, "https": True, "redirect_count": 0,
            "security_headers": [], "cookies": [], "certificate": None, "findings": [],
            "summary": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0},
            "notes": ["Test report"],
        }
        with tempfile.TemporaryDirectory() as directory:
            json_path, html_path, pdf_path = write_reports(report, Path(directory))
            self.assertTrue(json_path.exists())
            self.assertTrue(html_path.exists())
            self.assertTrue(pdf_path.exists())
            history_path = Path(directory) / "history.jsonl"
            self.assertTrue(history_path.exists())
            record = json.loads(history_path.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(record["requested_url"], "https://example.com")



    def test_v42_pdf_report_creates_nonempty_pdf(self):
        report = {
            "version": "4.2", "scan_id": "PDFTEST123", "duration_seconds": 0.5,
            "generated_at": "2026-01-01T00:00:00+00:00",
            "requested_url": "https://example.com", "final_url": "https://example.com/",
            "http_status": 200, "https": True, "redirect_count": 0,
            "security_headers": [], "cookies": [],
            "certificate": {"verified": True, "protocol": "TLSv1.3",
                            "not_after": "Feb 22 23:53:08 2027 GMT", "days_until_expiry": 68},
            "findings": [], "summary": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0},
            "notes": ["Test report"],
        }
        with tempfile.TemporaryDirectory() as directory:
            json_path, html_path, pdf_path = write_reports(report, Path(directory))
            self.assertTrue(pdf_path.read_bytes().startswith(b"%PDF"))
            self.assertGreater(pdf_path.stat().st_size, 1000)

    def test_v43_pdf_report_generates_valid_pdf(self):
        report = {
            "version": "4.4", "scan_id": "PDFV44TEST", "duration_seconds": 0.42,
            "generated_at": "2026-01-01T00:00:00+00:00",
            "requested_url": "https://example.com", "final_url": "https://example.com/",
            "http_status": 200, "https": True, "redirect_count": 0,
            "security_headers": [], "cookies": [],
            "certificate": {"verified": True, "protocol": "TLSv1.3",
                            "not_after": "Feb 22 23:53:08 2027 GMT", "days_until_expiry": 68},
            "findings": [], "summary": {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 0},
            "notes": ["Test report"],
        }
        with tempfile.TemporaryDirectory() as directory:
            _, _, pdf_path = write_reports(report, Path(directory))
            self.assertTrue(pdf_path.read_bytes().startswith(b"%PDF"))
            self.assertGreater(pdf_path.stat().st_size, 1000)

    def test_risk_interpretation_prioritizes_high_findings(self):
        report = {"summary": {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 0}}
        text = risk_interpretation(report)
        self.assertIn("High-severity", text)
        self.assertIn("6 potential configuration finding(s)", text)

    def test_risk_interpretation_handles_no_findings(self):
        report = {"summary": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}}
        self.assertIn("does not establish", risk_interpretation(report))

    def test_html_report_escapes_untrusted_values(self):
        report = {
            "version": "2.0", "generated_at": "2026-01-01T00:00:00+00:00",
            "requested_url": "https://example.com/?q=<script>", "final_url": "https://example.com/",
            "http_status": 200, "https": True, "redirect_count": 0,
            "security_headers": [{"name": "Test", "status": "WARN", "value": "<script>alert(1)</script>",
                                  "recommendation": "Review <this>"}],
            "cookies": [], "certificate": None, "findings": [],
            "summary": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0},
            "notes": ["Sample note"],
        }
        output = render_html(report)
        self.assertNotIn("<script>alert(1)</script>", output)
        self.assertIn("&lt;script&gt;", output)

    def test_html_report_includes_scan_metadata_and_severity_badge(self):
        report = {
            "version": "4.0", "scan_id": "ABC123", "duration_seconds": 1.25,
            "generated_at": "2026-01-01T00:00:00+00:00",
            "requested_url": "https://example.com", "final_url": "https://example.com/",
            "http_status": 200, "https": True, "redirect_count": 0,
            "security_headers": [], "cookies": [], "certificate": None,
            "findings": [{"severity": "High", "title": "Example finding", "evidence": "Missing", "recommendation": "Fix it"}],
            "summary": {"Critical": 0, "High": 1, "Medium": 0, "Low": 0, "Info": 0}, "notes": [],
        }
        output = render_html(report)
        self.assertIn("ABC123", output)
        self.assertIn("1.25", output)
        self.assertIn("badge High", output)
        self.assertIn("Executive interpretation:", output)


if __name__ == "__main__":
    unittest.main()
