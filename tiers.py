"""Freemium tiers for the Fake Job Scam Detector.

Tiers
-----
Free     — 10 web checks per day, personal use, no key needed.
Pro      — $5/month: 1,000 checks/day plus JSON API access.
Business — $29/month: 10,000 checks/day plus JSON API and bulk checks.

API keys are issued after payment (see README, "Pricing"). The server
reads them from environment variables — no keys are stored in the code:

    SCAMDETECTOR_PRO_KEYS="key1,key2"
    SCAMDETECTOR_BUSINESS_KEYS="key3"

Usage is counted per day, per key (or per client IP for free web
checks), and resets at midnight. Counts are kept in a small JSON file
so a server restart does not reset anyone's limit. This is deliberately
simple: it is a starting point for a hosted service, not a billing
system. Payments themselves are handled by Paystack (see README);
this module only enforces the limits once a key exists.
"""

from __future__ import annotations

import json
import os
from datetime import date
from pathlib import Path

# Checks allowed per day, per tier.
DAILY_LIMITS = {
    "free": 10,
    "pro": 1_000,
    "business": 10_000,
}

TIER_PRICES_USD = {
    "free": 0,
    "pro": 5,
    "business": 29,
}


def tier_for_key(key: str | None) -> str | None:
    """Return the tier a key belongs to, or None if the key is unknown."""
    if not key:
        return None
    pro_keys = {
        k.strip()
        for k in os.environ.get("SCAMDETECTOR_PRO_KEYS", "").split(",")
        if k.strip()
    }
    business_keys = {
        k.strip()
        for k in os.environ.get("SCAMDETECTOR_BUSINESS_KEYS", "").split(",")
        if k.strip()
    }
    if key in business_keys:
        return "business"
    if key in pro_keys:
        return "pro"
    return None


def daily_limit(tier: str) -> int:
    """Checks allowed per day for a tier (unknown tiers get the free limit)."""
    return DAILY_LIMITS.get(tier, DAILY_LIMITS["free"])


class DailyUsage:
    """Per-day usage counts, optionally persisted to a JSON file.

    Counts are stored as {"YYYY-MM-DD": {"scope": count}} where scope is
    an API key or a client IP address. Only today's counts are kept.
    """

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self.counts: dict[str, int] = {}
        self._day = str(date.today())
        if self.path and self.path.exists():
            self._load()

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.counts = data.get(str(date.today()), {})
        except (OSError, ValueError):
            self.counts = {}

    def _save(self) -> None:
        if not self.path:
            return
        try:
            self.path.write_text(
                json.dumps({str(date.today()): self.counts}),
                encoding="utf-8",
            )
        except OSError:
            pass  # Usage tracking must never break a check.

    def _rollover(self) -> None:
        today = str(date.today())
        if today != self._day:
            self._day = today
            self.counts = {}

    def used(self, scope: str) -> int:
        """Checks already used today by this scope."""
        self._rollover()
        return self.counts.get(scope, 0)

    def remaining(self, scope: str, tier: str) -> int:
        """Checks left today for this scope under this tier."""
        return max(0, daily_limit(tier) - self.used(scope))

    def record(self, scope: str) -> int:
        """Record one check and return the new used count."""
        self._rollover()
        self.counts[scope] = self.counts.get(scope, 0) + 1
        self._save()
        return self.counts[scope]

    def allowed(self, scope: str, tier: str) -> bool:
        """True if this scope may run one more check today."""
        return self.used(scope) < daily_limit(tier)
