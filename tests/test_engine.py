"""Tests for the email threat platform engine. No network, no deps.

Run from the project root:  python3 -m unittest discover -s tests -v
"""
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from engine.email_parser import parse_email, extract_iocs
from engine.threat_engine import analyze_threat
from engine.geolocation import GeoLocator
from engine.forensic import build_forensic_report, report_to_markdown

ROOT = Path(__file__).resolve().parent.parent


def read_sample(name):
    return (ROOT / "samples" / f"{name}.eml").read_text()


class TestParser(unittest.TestCase):
    def test_phishing_sample_parses(self):
        p = parse_email(read_sample("phishing"))
        self.assertEqual(p["from_domain"], "paypa1.example")
        self.assertEqual(p["reply_to_domain"], "evil.example")
        self.assertEqual(p["auth"]["spf"], "fail")
        self.assertEqual(len(p["received_hops"]), 2)
        # Chronological: origin hop first.
        self.assertEqual(p["received_hops"][0]["ip"], "45.148.10.12")
        self.assertTrue(any("evil.example" in l["href"] for l in p["links"]))

    def test_legit_sample_parses(self):
        p = parse_email(read_sample("legit"))
        self.assertEqual(p["from_domain"], "paypal.com")
        self.assertEqual(p["auth"]["spf"], "pass")
        self.assertEqual(p["auth"]["dmarc"], "pass")


class TestThreat(unittest.TestCase):
    def test_phishing_is_high(self):
        t = analyze_threat(parse_email(read_sample("phishing")))
        self.assertEqual(t["verdict"], "HIGH")
        self.assertTrue(t["do_not_open"])
        self.assertGreaterEqual(t["score"], 60)
        feats = set(t["features"])
        # paypa1.example is a lookalike of paypal, so it flags as lookalike
        # (the stronger, more specific signal) rather than plain mismatch.
        self.assertIn("sender_lookalike", feats)
        self.assertIn("reply_to_mismatch", feats)
        self.assertIn("link_mismatch", feats)
        self.assertIn("auth_fail", feats)

    def test_legit_is_safe(self):
        t = analyze_threat(parse_email(read_sample("legit")))
        self.assertEqual(t["verdict"], "SAFE")
        self.assertLess(t["score"], 30)
        self.assertEqual(t["reasons"], [])

    def test_lookalike_alone_is_suspicious(self):
        raw = ("From: PayPal <service@paypa1.com>\nSubject: Receipt\n\nThanks.\n")
        t = analyze_threat(parse_email(raw))
        self.assertEqual(t["verdict"], "SUSPICIOUS")

    def test_link_mismatch_is_suspicious(self):
        raw = ("From: a@b.com\nSubject: Hi\nContent-Type: multipart/alternative; boundary=X\n\n"
               "--X\nContent-Type: text/plain\n\nSee this\n--X\nContent-Type: text/html\n\n"
               '<a href="https://evil.example/login">google.com</a>\n--X--\n')
        t = analyze_threat(parse_email(raw))
        self.assertIn("link_mismatch", t["features"])


class TestGeo(unittest.TestCase):
    def setUp(self):
        self.geo = GeoLocator(allow_online=False)

    def test_private_ip_not_located(self):
        r = self.geo.lookup("10.0.0.2")
        self.assertIsNone(r["country"])
        self.assertIn("Private", r["note"])

    def test_offline_known_ip(self):
        r = self.geo.lookup("8.8.8.8")
        self.assertEqual(r["country"], "United States")
        self.assertEqual(r["city"], "Mountain View")

    def test_unknown_public_offline(self):
        r = self.geo.lookup("45.148.10.12")
        self.assertIsNone(r["country"])
        self.assertEqual(r["source"], "offline-unknown")


class TestForensic(unittest.TestCase):
    def test_report_is_deterministic_and_chained(self):
        raw = read_sample("phishing")
        parsed = parse_email(raw)
        report = build_forensic_report(parsed, analyze_threat(parsed),
                                       GeoLocator(False).locate_hops(parsed["received_hops"]),
                                       extract_iocs(parsed))
        self.assertEqual(report["case_id"], "CASE-" + parsed["raw_sha256"][:12].upper())
        self.assertEqual(report["origin_ip"], "45.148.10.12")
        self.assertTrue(any(i["value"] == "45.148.10.12" for i in report["iocs"]))
        chain = report["evidence_chain"]
        self.assertEqual(chain[0]["previous_chain_sha256"], "0" * 64)
        self.assertEqual(chain[0]["chain_sha256"],
                         hashlib.sha256((chain[0]["previous_chain_sha256"] + parsed["raw_sha256"]).encode()).hexdigest())
        md = report_to_markdown(report)
        self.assertIn(report["case_id"], md)
        self.assertIn("HIGH", md)


if __name__ == "__main__":
    unittest.main()
