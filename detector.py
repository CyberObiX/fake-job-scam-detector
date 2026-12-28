"""Fake Job Scam Detector — core analysis engine.

Scores a job posting for the red flags commonly seen in scam listings:
fees to apply, unrealistic pay, WhatsApp-only contact, no verifiable
company footprint, newly registered domains, vague employer names and
urgency pressure.

The checks are heuristics, not proof. A high score means "verify this
employer through an independent channel before you share personal
documents or pay anything", never "this employer is definitely a scam".
No personal data is sent anywhere; all analysis runs locally.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    """One red flag (or informational note) found in a posting."""

    check: str
    points: int
    detail: str


@dataclass
class Report:
    """The full result of analysing one posting."""

    score: int  # 0-100, higher = riskier
    verdict: str  # LOW / MEDIUM / HIGH / VERY HIGH
    findings: list[Finding] = field(default_factory=list)
    advice: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Signal lists
# ---------------------------------------------------------------------------

# Words/phrases that suggest the applicant is asked to pay something.
FEE_PATTERNS = [
    r"application fee",
    r"registration fee",
    r"training fee",
    r"processing fee",
    r"placement fee",
    r"pay (?:to|for) (?:apply|register|start)",
    r"refundable (?:fee|deposit|payment)",
    r"pay ₦ ?\d",
    r"pay \$ ?\d",
    r"deposit (?:of|before)",
    r"send (?:money|payment|₦|\$)",
]

# Pressure language used to stop the reader thinking.
URGENCY_PATTERNS = [
    r"apply immediately",
    r"limited slots?",
    r"first (?:\d+|hundred) (?:applicants?|people)",
    r"urgent(ly)?",
    r"today only",
    r"act (?:fast|now)",
    r"hurry",
    r"closing (?:today|tonight|in \d+ hours?)",
    r"only \d+ (?:slots?|positions?) (?:left|remaining)",
]

# Company names that say nothing about who the employer actually is.
VAGUE_EMPLOYERS = {
    "",
    "a reputable organisation",
    "a reputable organization",
    "a reputable company",
    "a company",
    "a firm",
    "confidential",
    "undisclosed",
    "private company",
    "a leading company",
    "a well-known company",
}

# Free-mail providers. Fine for a person, odd for a hiring company.
FREE_MAIL_DOMAINS = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com"}

# Entry-level roles where a very high advertised salary is a warning sign.
ENTRY_LEVEL_ROLES = (
    "virtual assistant",
    "data entry",
    "customer service",
    "chat support",
    "typing",
    "copywriter",
    "social media",
    "administrative assistant",
    "personal assistant",
)

# Monthly pay (USD) above which an entry-level remote role deserves a
# second look. Based on advertised Nigerian remote listings, 2025-2026.
ENTRY_LEVEL_PAY_CEILING_USD = 800
ENTRY_LEVEL_PAY_CEILING_NGN = 1_000_000


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------


def analyse(posting: dict) -> Report:
    """Analyse one posting and return a scored Report.

    Expected keys (all optional except ``description``):
        title, company, description, contact, apply_url,
        pay_min, pay_max (numbers), pay_currency ("USD" or "NGN"),
        pay_period ("month" or "week" or "day"),
        domain_age_days (int, or None if unknown),
        has_website, has_linkedin, has_address (bools).
    """
    title = str(posting.get("title") or "")
    company = str(posting.get("company") or "").strip()
    description = str(posting.get("description") or "")
    contact = str(posting.get("contact") or "")
    apply_url = str(posting.get("apply_url") or "")
    full_text = f"{title}\n{company}\n{description}\n{contact}".lower()

    findings: list[Finding] = []

    # 1. A fee to apply. Legitimate employers do not charge applicants.
    for pattern in FEE_PATTERNS:
        if re.search(pattern, full_text):
            findings.append(
                Finding(
                    "fee_requested",
                    30,
                    "The posting asks the applicant to pay a fee or deposit. "
                    "Legitimate employers do not charge to apply.",
                )
            )
            break

    # 2. Pay far above the market for the role.
    pay_max = _to_float(posting.get("pay_max"))
    currency = str(posting.get("pay_currency") or "NGN").upper()
    period = str(posting.get("pay_period") or "month").lower()
    if pay_max is not None:
        monthly = _to_monthly(pay_max, currency, period)
        role = title.lower()
        if any(key in role for key in ENTRY_LEVEL_ROLES):
            ceiling = (
                ENTRY_LEVEL_PAY_CEILING_USD
                if currency == "USD"
                else ENTRY_LEVEL_PAY_CEILING_NGN
            )
            if monthly is not None and monthly >= ceiling:
                findings.append(
                    Finding(
                        "unrealistic_pay",
                        20,
                        f"Advertised pay ({pay_max:,.0f} {currency}/{period}) is "
                        "far above the market for an entry-level "
                        f"'{title}' role. High pay is the most common "
                        "bait in fake listings.",
                    )
                )

    # 3. WhatsApp-only contact: no email, no website, just a chat link.
    contact_lower = contact.lower()
    has_whatsapp = "whatsapp" in contact_lower or "wa.me" in contact_lower
    has_email = "@" in contact
    has_website = bool(posting.get("has_website"))
    if has_whatsapp and not has_email and not has_website:
        findings.append(
            Finding(
                "whatsapp_only_contact",
                15,
                "The only way to apply is WhatsApp. Real employers give an "
                "email address or an application portal as well.",
            )
        )

    # 4. No verifiable company footprint at all.
    has_linkedin = bool(posting.get("has_linkedin"))
    has_address = bool(posting.get("has_address"))
    if not has_website and not has_linkedin and not has_address:
        findings.append(
            Finding(
                "no_company_footprint",
                15,
                "No website, LinkedIn page or physical address could be "
                "found for the employer. A real company leaves a trace.",
            )
        )

    # 5. Newly registered domain (when the age is known).
    domain_age = posting.get("domain_age_days")
    if domain_age is not None:
        try:
            age = int(domain_age)
            if age < 30:
                findings.append(
                    Finding(
                        "new_domain",
                        25,
                        f"The employer's domain was registered only {age} "
                        "days ago. Scam sites are usually very new.",
                    )
                )
            elif age < 90:
                findings.append(
                    Finding(
                        "new_domain",
                        15,
                        f"The employer's domain was registered only {age} "
                        "days ago. Treat a young domain with caution.",
                    )
                )
        except (TypeError, ValueError):
            pass
    else:
        findings.append(
            Finding(
                "domain_age_unknown",
                0,
                "Domain age was not supplied, so it could not be checked. "
                "Look the domain up on a WHOIS lookup before applying.",
            )
        )

    # 6. The employer will not say who it is.
    if company.lower() in VAGUE_EMPLOYERS:
        findings.append(
            Finding(
                "vague_employer",
                10,
                f"The employer is named only as '{company or '(unnamed)'}'. "
                "A genuine vacancy names the hiring organisation.",
            )
        )

    # 7. Urgency pressure.
    for pattern in URGENCY_PATTERNS:
        if re.search(pattern, full_text):
            findings.append(
                Finding(
                    "urgency_pressure",
                    10,
                    "The posting pressures you to act at once ('limited "
                    "slots', 'apply immediately'). Pressure is a classic "
                    "scam tactic.",
                )
            )
            break

    # 8. Contact is a free personal email for a supposedly real company.
    email_match = re.search(r"@([\w.-]+)", contact)
    if email_match and email_match.group(1).lower() in FREE_MAIL_DOMAINS:
        findings.append(
            Finding(
                "free_email_contact",
                5,
                "Applications go to a free personal email address rather "
                "than a company domain.",
            )
        )

    # 9. Very thin job description.
    if len(description.strip()) < 200:
        findings.append(
            Finding(
                "thin_description",
                5,
                "The job description is very short and gives almost no "
                "detail about the work, the team or the requirements.",
            )
        )

    score = min(100, sum(f.points for f in findings))
    verdict = _verdict(score)
    return Report(score=score, verdict=verdict, findings=findings,
                  advice=_advice(verdict))


def _verdict(score: int) -> str:
    if score >= 60:
        return "VERY HIGH"
    if score >= 40:
        return "HIGH"
    if score >= 20:
        return "MEDIUM"
    return "LOW"


def _advice(verdict: str) -> list[str]:
    base = [
        "Never pay a fee to apply for a job.",
        "Verify the employer through an independent channel — its own "
        "website, LinkedIn page or a phone number you find yourself.",
    ]
    if verdict in ("HIGH", "VERY HIGH"):
        return [
            "Do not send personal documents (ID, passport, bank details) "
            "to this employer.",
            "Do not click any link that asks you to log in or pay.",
        ] + base
    if verdict == "MEDIUM":
        return [
            "Ask the employer for a company website, a work email address "
            "and a verifiable office address before you apply.",
        ] + base
    return [
        "This posting shows few warning signs, but stay alert: confirm the "
        "employer and never pay to apply.",
    ]


def _to_float(value) -> float | None:
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _to_monthly(amount: float, currency: str, period: str) -> float | None:
    """Convert an advertised pay figure to a monthly equivalent."""
    if period == "month":
        return amount
    if period == "week":
        return amount * 4.33
    if period == "day":
        return amount * 22
    if period == "year":
        return amount / 12
    return None
