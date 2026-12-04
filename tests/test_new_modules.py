import unittest

from modules.headers_audit import evaluate_headers
from modules.email_dns_sec import evaluate_dns_records, audit_email_dns_security
from modules.sarif_export import build_json_report, build_sarif_report


class TestNewModules(unittest.TestCase):
    def test_evaluate_headers_grade_a_and_f(self):
        full_headers = {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
        }
        res_a = evaluate_headers(full_headers, ["session=abc; HttpOnly; Secure; SameSite=Strict"])
        self.assertEqual(res_a["grade"], "A")
        self.assertEqual(res_a["score"], 100)
        self.assertEqual(res_a["cookie_issues"], [])

        res_f = evaluate_headers({}, ["session=abc"])
        self.assertEqual(res_f["grade"], "F")
        self.assertEqual(res_f["score"], 0)
        self.assertEqual(len(res_f["cookie_issues"]), 1)

    def test_evaluate_dns_records(self):
        findings_bad = evaluate_dns_records([], [], [])
        levels_bad = [lvl for lvl, _ in findings_bad]
        self.assertIn("WARN", levels_bad)

        findings_good = evaluate_dns_records(
            ["v=spf1 include:_spf.example.com -all"],
            ["v=DMARC1; p=reject;"],
            ['0 issue "letsencrypt.org"'],
        )
        levels_good = [lvl for lvl, _ in findings_good]
        self.assertEqual(levels_good, ["PASS", "PASS", "PASS"])

    def test_email_dns_skips_ip_target(self):
        out = audit_email_dns_security("127.0.0.1")
        self.assertIn("Skipped", out)

    def test_json_and_sarif_export(self):
        sample = (
            "[★] RISK SCORE: 42/100 (MEDIUM)\n"
            "[*] HEADERS:\n"
            "   [!] Missing Content-Security-Policy\n"
            "   [-] Weak SSL Cipher\n"
        )
        j = build_json_report("example.com", sample, mode="medium")
        self.assertEqual(j["risk_score"], 42)
        self.assertEqual(j["findings_count"], 2)

        sarif = build_sarif_report("example.com", sample, mode="medium")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 2)
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "warning")
        self.assertEqual(sarif["runs"][0]["results"][1]["level"], "error")


if __name__ == "__main__":
    unittest.main()
