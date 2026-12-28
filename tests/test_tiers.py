"""Tests for the freemium tiers (tiers.py)."""

import os
import tempfile
import unittest
from pathlib import Path

import tiers
from tiers import DailyUsage, daily_limit, tier_for_key


class TestTierForKey(unittest.TestCase):
    def setUp(self):
        self._env = dict(os.environ)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)

    def test_unknown_or_missing_key(self):
        os.environ.pop("SCAMDETECTOR_PRO_KEYS", None)
        os.environ.pop("SCAMDETECTOR_BUSINESS_KEYS", None)
        self.assertIsNone(tier_for_key(None))
        self.assertIsNone(tier_for_key(""))
        self.assertIsNone(tier_for_key("nope"))

    def test_pro_and_business_keys(self):
        os.environ["SCAMDETECTOR_PRO_KEYS"] = "pro-1, pro-2"
        os.environ["SCAMDETECTOR_BUSINESS_KEYS"] = "biz-1"
        self.assertEqual(tier_for_key("pro-1"), "pro")
        self.assertEqual(tier_for_key("pro-2"), "pro")
        self.assertEqual(tier_for_key("biz-1"), "business")
        self.assertIsNone(tier_for_key("pro-3"))

    def test_business_wins_when_key_in_both(self):
        os.environ["SCAMDETECTOR_PRO_KEYS"] = "shared"
        os.environ["SCAMDETECTOR_BUSINESS_KEYS"] = "shared"
        self.assertEqual(tier_for_key("shared"), "business")


class TestDailyLimits(unittest.TestCase):
    def test_limits(self):
        self.assertEqual(daily_limit("free"), 10)
        self.assertEqual(daily_limit("pro"), 1_000)
        self.assertEqual(daily_limit("business"), 10_000)
        self.assertEqual(daily_limit("nonsense"), 10)  # unknown -> free


class TestDailyUsage(unittest.TestCase):
    def test_free_limit_enforced(self):
        usage = DailyUsage()
        for _ in range(10):
            self.assertTrue(usage.allowed("1.2.3.4", "free"))
            usage.record("1.2.3.4")
        self.assertFalse(usage.allowed("1.2.3.4", "free"))
        self.assertEqual(usage.remaining("1.2.3.4", "free"), 0)

    def test_scopes_are_independent(self):
        usage = DailyUsage()
        for _ in range(10):
            usage.record("1.1.1.1")
        self.assertFalse(usage.allowed("1.1.1.1", "free"))
        self.assertTrue(usage.allowed("2.2.2.2", "free"))

    def test_pro_limit_is_higher(self):
        usage = DailyUsage()
        for _ in range(10):
            usage.record("key-1")
        self.assertFalse(usage.allowed("key-1", "free"))
        self.assertTrue(usage.allowed("key-1", "pro"))

    def test_persistence_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "usage.json"
            usage = DailyUsage(path)
            usage.record("9.9.9.9")
            usage.record("9.9.9.9")
            self.assertTrue(path.exists())
            reloaded = DailyUsage(path)
            self.assertEqual(reloaded.used("9.9.9.9"), 2)
            self.assertEqual(reloaded.remaining("9.9.9.9", "free"), 8)


if __name__ == "__main__":
    unittest.main()
