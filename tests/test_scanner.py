import unittest
from unittest.mock import Mock

import requests

from scanner import _check_headers, _check_cookies, render_html, validate_target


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
        results = _check_headers(requests.structures.CaseInsensitiveDict())
        self.assertTrue(all(item["status"] == "WARN" for item in results))
        self.assertGreaterEqual(len(results), 6)

    def test_present_header_is_detected_case_insensitively(self):
        headers = requests.structures.CaseInsensitiveDict({
            "x-content-type-options": "nosniff"
        })
        results = _check_headers(headers)
        item = next(x for x in results if x["name"] == "X-Content-Type-Options")
        self.assertEqual(item["status"], "PASS")
        self.assertEqual(item["value"], "nosniff")

    def test_cookie_flags_are_reported_without_values(self):
        response = Mock()
        cookie = Mock()
        cookie.name = "sessionid"
        cookie.secure = True
        cookie._rest = {"HttpOnly": True, "SameSite": "Lax"}
        response.cookies = [cookie]
        result = _check_cookies(response)
        self.assertEqual(result[0]["status"], "PASS")
        self.assertNotIn("value", result[0])

    def test_html_report_escapes_untrusted_values(self):
        report = {
            "generated_at": "2026-01-01T00:00:00+00:00",
            "requested_url": "https://example.com/?q=<script>",
            "final_url": "https://example.com/",
            "http_status": 200,
            "https": True,
            "redirect_count": 0,
            "security_headers": [{
                "name": "Test", "status": "WARN",
                "value": "<script>alert(1)</script>",
                "recommendation": "Review <this>"
            }],
            "cookies": [],
            "certificate": None,
            "notes": ["Sample note"],
        }
        output = render_html(report)
        self.assertNotIn("<script>alert(1)</script>", output)
        self.assertIn("&lt;script&gt;", output)


if __name__ == "__main__":
    unittest.main()
