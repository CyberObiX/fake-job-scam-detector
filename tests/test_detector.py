"""Tests for the Fake Job Scam Detector."""

import json
import unittest
from pathlib import Path

from detector import analyse

EXAMPLE = json.loads(
    (Path(__file__).parent.parent / "examples" / "example_posting.json")
    .read_text(encoding="utf-8")
)


class TestScamExample(unittest.TestCase):
    def test_fictionalised_example_scores_very_high(self):
        report = analyse(EXAMPLE)
        self.assertEqual(report.verdict, "VERY HIGH")
        self.assertGreaterEqual(report.score, 60)
        checks = {f.check for f in report.findings}
        self.assertIn("unrealistic_pay", checks)
        self.assertIn("whatsapp_only_contact", checks)
        self.assertIn("no_company_footprint", checks)
        self.assertIn("new_domain", checks)
        self.assertIn("urgency_pressure", checks)

    def test_fee_request_is_the_heaviest_single_flag(self):
        posting = {
            "title": "Data Entry Clerk",
            "company": "Acme Ltd",
            "description": "Pay a small registration fee of ₦5,000 to begin.",
            "contact": "hr@acme.example",
            "has_website": True,
            "has_linkedin": True,
            "has_address": True,
            "domain_age_days": 900,
        }
        report = analyse(posting)
        self.assertIn("fee_requested", {f.check for f in report.findings})
        self.assertGreaterEqual(report.score, 30)


class TestLegitimatePosting(unittest.TestCase):
    def test_well_documented_posting_scores_low(self):
        posting = {
            "title": "IT Support Officer",
            "company": "Example Bank Plc",
            "description": (
                "We are hiring an IT Support Officer for our Abuja office. "
                "You will provide first-line support to 200 staff, manage "
                "tickets, and maintain Windows endpoints. Requirements: "
                "B.Sc. Computer Science or equivalent, 1-2 years experience, "
                "good knowledge of Microsoft 365 and basic networking."
            ),
            "contact": "careers@examplebank.example",
            "pay_min": 250000,
            "pay_max": 300000,
            "pay_currency": "NGN",
            "pay_period": "month",
            "domain_age_days": 4000,
            "has_website": True,
            "has_linkedin": True,
            "has_address": True,
        }
        report = analyse(posting)
        self.assertEqual(report.verdict, "LOW")
        self.assertLess(report.score, 20)

    def test_unknown_domain_age_is_informational_only(self):
        posting = {
            "title": "Cleaner",
            "company": "CleanCo",
            "description": "Full-time cleaner needed for an office in Keffi. "
            "Apply in person with your CV.",
            "contact": "0800 000 0000",
            "has_website": False,
            "has_linkedin": False,
            "has_address": True,
        }
        report = analyse(posting)
        checks = {f.check: f.points for f in report.findings}
        self.assertEqual(checks.get("domain_age_unknown"), 0)


class TestEdgeCases(unittest.TestCase):
    def test_empty_posting_does_not_crash(self):
        report = analyse({})
        self.assertIsInstance(report.score, int)
        self.assertIn(report.verdict, ("LOW", "MEDIUM", "HIGH", "VERY HIGH"))

    def test_score_is_capped_at_100(self):
        posting = dict(EXAMPLE)
        posting["description"] += " Pay an application fee of ₦10,000."
        report = analyse(posting)
        self.assertLessEqual(report.score, 100)


if __name__ == "__main__":
    unittest.main()
