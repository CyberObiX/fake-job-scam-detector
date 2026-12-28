"""Command-line interface for the Fake Job Scam Detector.

Usage:
    python cli.py --example
    python cli.py --file examples/example_posting.json
    python cli.py --title "Virtual Assistant" --company "Acme Ltd" \\
        --description "..." --contact "hr@acme.example" \\
        --pay-max 2000 --pay-currency USD --domain-age-days 49
    python cli.py --interactive

Run without arguments to be prompted for the posting interactively.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from detector import analyse

EXAMPLE_FILE = Path(__file__).parent / "examples" / "example_posting.json"


def _print_report(report) -> None:
    print(f"\nRisk score: {report.score}/100 — {report.verdict} risk")
    print("=" * 52)
    for finding in report.findings:
        print(f"[{finding.points:>2} pts] {finding.check}")
        print(f"         {finding.detail}")
    print("\nWhat to do:")
    for tip in report.advice:
        print(f"  - {tip}")


def _ask(prompt: str) -> str:
    return input(prompt).strip()


def _interactive() -> dict:
    print("Paste the job posting details. Leave a field blank if unknown.\n")
    posting: dict = {
        "title": _ask("Job title: "),
        "company": _ask("Employer name: "),
        "description": _ask("Job description: "),
        "contact": _ask("Contact (email / WhatsApp / link): "),
        "apply_url": _ask("Apply link: "),
    }
    pay_max = _ask("Highest pay offered (number only): ")
    if pay_max:
        posting["pay_max"] = float(pay_max)
        posting["pay_currency"] = _ask("Pay currency (USD/NGN): ") or "NGN"
        posting["pay_period"] = _ask("Pay period (month/week/day/year): ") or "month"
    age = _ask("Domain age in days (if known): ")
    if age:
        posting["domain_age_days"] = int(age)
    for key, label in (
        ("has_website", "Does the employer have a website?"),
        ("has_linkedin", "Does the employer have a LinkedIn page?"),
        ("has_address", "Does the posting give a physical address?"),
    ):
        answer = _ask(f"{label} (y/n): ").lower()
        posting[key] = answer.startswith("y")
    return posting


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Score a job posting for scam red flags."
    )
    parser.add_argument("--file", help="JSON file with the posting details")
    parser.add_argument("--example", action="store_true",
                        help="Analyse the built-in example posting")
    parser.add_argument("--interactive", action="store_true",
                        help="Enter the posting interactively")
    parser.add_argument("--title")
    parser.add_argument("--company")
    parser.add_argument("--description")
    parser.add_argument("--contact")
    parser.add_argument("--apply-url")
    parser.add_argument("--pay-min", type=float)
    parser.add_argument("--pay-max", type=float)
    parser.add_argument("--pay-currency", default="NGN")
    parser.add_argument("--pay-period", default="month")
    parser.add_argument("--domain-age-days", type=int)
    parser.add_argument("--json", action="store_true",
                        help="Print the report as JSON")
    args = parser.parse_args(argv)

    if args.example:
        posting = json.loads(EXAMPLE_FILE.read_text(encoding="utf-8"))
    elif args.file:
        posting = json.loads(Path(args.file).read_text(encoding="utf-8"))
    elif args.interactive or len(sys.argv) == 1:
        posting = _interactive()
    else:
        posting = {
            "title": args.title or "",
            "company": args.company or "",
            "description": args.description or "",
            "contact": args.contact or "",
            "apply_url": args.apply_url or "",
            "pay_min": args.pay_min,
            "pay_max": args.pay_max,
            "pay_currency": args.pay_currency,
            "pay_period": args.pay_period,
            "domain_age_days": args.domain_age_days,
        }

    report = analyse(posting)

    if args.json:
        print(json.dumps(
            {
                "score": report.score,
                "verdict": report.verdict,
                "findings": [
                    {"check": f.check, "points": f.points,
                     "detail": f.detail} for f in report.findings
                ],
                "advice": report.advice,
            },
            indent=2,
        ))
    else:
        _print_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
