"""Web UI for the Fake Job Scam Detector (standard library only).

Run:
    python app.py            # serves on http://127.0.0.1:8000
    python app.py --port 8080

Everything runs locally; nothing you paste is sent anywhere.
"""

from __future__ import annotations

import argparse
import html
import json
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from detector import analyse
from tiers import DAILY_LIMITS, DailyUsage, tier_for_key

# Usage counts persist in usage.json so a restart does not reset limits.
USAGE = DailyUsage(Path(__file__).parent / "usage.json")

FORM_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Fake Job Scam Detector</title>
<style>
body {{ font-family: sans-serif; max-width: 720px; margin: 2em auto; padding: 0 1em; }}
label {{ display: block; margin-top: 1em; font-weight: bold; }}
input, textarea, select {{ width: 100%; padding: 0.5em; margin-top: 0.25em; }}
button {{ margin-top: 1em; padding: 0.6em 1.2em; font-size: 1em; }}
.score {{ font-size: 1.4em; font-weight: bold; }}
li {{ margin-bottom: 0.5em; }}
</style></head>
<body>
<h1>Fake Job Scam Detector</h1>
<p>Paste a job posting and get a risk score for common scam red flags.
Nothing leaves this computer.</p>
<p>Free checks left today: <b>{remaining}</b> — <a href="/pricing">Pricing</a>:
free for personal use, Pro and Business plans with API access for
job boards and recruiters.</p>
<form method="post" action="/">
  <label>Job title <input name="title" value="{title}"></label>
  <label>Employer name <input name="company" value="{company}"></label>
  <label>Job description <textarea name="description" rows="6">{description}</textarea></label>
  <label>Contact (email / WhatsApp / link) <input name="contact" value="{contact}"></label>
  <label>Highest pay offered <input name="pay_max" value="{pay_max}"></label>
  <label>Pay currency
    <select name="pay_currency">
      <option {ngn_sel}>NGN</option><option {usd_sel}>USD</option>
    </select></label>
  <label>Pay period
    <select name="pay_period">
      <option {month_sel}>month</option><option {week_sel}>week</option>
      <option {day_sel}>day</option><option {year_sel}>year</option>
    </select></label>
  <label>Employer domain age in days (if known) <input name="domain_age_days" value="{domain_age_days}"></label>
  <label><input type="checkbox" name="has_website" {website_checked}> Employer has a website</label>
  <label><input type="checkbox" name="has_linkedin" {linkedin_checked}> Employer has a LinkedIn page</label>
  <label><input type="checkbox" name="has_address" {address_checked}> Posting gives a physical address</label>
  <button type="submit">Check this posting</button>
</form>
{result}
</body></html>
"""

RESULT_HTML = """<hr>
<p class="score">Risk score: {score}/100 — {verdict} risk</p>
<ul>{findings}</ul>
<h2>What to do</h2>
<ul>{advice}</ul>
"""

PRICING_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Pricing — Fake Job Scam Detector</title>
<style>
body {{ font-family: sans-serif; max-width: 720px; margin: 2em auto; padding: 0 1em; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #ccc; padding: 0.5em; text-align: left; }}
</style></head>
<body>
<h1>Pricing</h1>
<p>The checker is free for personal use. Job boards, recruiters and
anyone screening postings in bulk pay for the API.</p>
<table>
<tr><th>Plan</th><th>Price</th><th>What you get</th></tr>
<tr><td><b>Free</b></td><td>$0</td><td>10 web checks a day, personal use</td></tr>
<tr><td><b>Pro</b></td><td>$5/month</td><td>1,000 checks a day, JSON API access</td></tr>
<tr><td><b>Business</b></td><td>$29/month</td><td>10,000 checks a day, JSON API, bulk checks</td></tr>
</table>
<h2>How a paid plan works</h2>
<p>After payment you receive an API key. Send it as the
<code>X-API-Key</code> header to <code>POST /api/check</code> with the
posting as JSON, and you get the score, verdict, findings and advice
back as JSON.</p>
<p>Payments are taken by card or bank transfer (Paystack for Naira
payments). To start a paid plan, email
<a href="mailto:obic914@gmail.com">obic914@gmail.com</a> and a key
will be issued after payment. The command-line tool stays free for
personal use and never needs a key.</p>
<p><a href="/">Back to the checker</a></p>
</body></html>
"""

LIMIT_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Daily limit reached</title>
<style>body {{ font-family: sans-serif; max-width: 720px; margin: 2em auto; padding: 0 1em; }}</style></head>
<body>
<h1>Daily free limit reached</h1>
<p>You have used all {limit} free checks for today. The limit resets
at midnight. For unlimited checks and API access, see
<a href="/pricing">Pricing</a>.</p>
<p><a href="/">Back to the checker</a></p>
</body></html>
"""


def _render_result(report) -> str:
    findings = "".join(
        f"<li><b>[{f.points} pts] {html.escape(f.check)}</b> — "
        f"{html.escape(f.detail)}</li>"
        for f in report.findings
    )
    advice = "".join(f"<li>{html.escape(a)}</li>" for a in report.advice)
    return RESULT_HTML.format(
        score=report.score,
        verdict=html.escape(report.verdict),
        findings=findings,
        advice=advice,
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep the console quiet
        pass

    def _send(self, body: str, status: int = 200,
              content_type: str = "text/html; charset=utf-8") -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, payload: dict, status: int = 200) -> None:
        self._send(json.dumps(payload, indent=2), status=status,
                   content_type="application/json")

    def _form(self, result: str = "", **values) -> str:
        defaults = {
            "title": "", "company": "", "description": "", "contact": "",
            "pay_max": "", "domain_age_days": "",
            "ngn_sel": "selected", "usd_sel": "", "month_sel": "selected",
            "week_sel": "", "day_sel": "", "year_sel": "",
            "website_checked": "", "linkedin_checked": "",
            "address_checked": "",
        }
        defaults.update(values)
        return FORM_HTML.format(result=result, **defaults)

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        if urllib.parse.urlparse(self.path).path == "/pricing":
            self._send(PRICING_HTML)
            return
        remaining = USAGE.remaining(self.client_address[0], "free")
        self._send(self._form(remaining=remaining))

    def _api_check(self) -> None:
        """POST /api/check — JSON API for Pro and Business keys."""
        length = int(self.headers.get("Content-Length", 0))
        try:
            posting = json.loads(
                self.rfile.read(length).decode("utf-8", "replace"))
            if not isinstance(posting, dict):
                raise ValueError("body must be a JSON object")
        except (ValueError, UnicodeDecodeError):
            self._send_json({"error": "request body must be a JSON object"},
                            status=400)
            return
        tier = tier_for_key(self.headers.get("X-API-Key"))
        if tier is None:
            self._send_json(
                {"error": "a valid Pro or Business API key is required "
                          "(X-API-Key header). See /pricing."},
                status=401)
            return
        key = self.headers.get("X-API-Key")
        if not USAGE.allowed(key, tier):
            self._send_json(
                {"error": "daily limit reached",
                 "tier": tier,
                 "limit": DAILY_LIMITS[tier],
                 "used": USAGE.used(key)},
                status=429)
            return
        USAGE.record(key)
        report = analyse(posting)
        self._send_json({
            "score": report.score,
            "verdict": report.verdict,
            "findings": [{"check": f.check, "points": f.points,
                          "detail": f.detail} for f in report.findings],
            "advice": report.advice,
            "tier": tier,
            "remaining": USAGE.remaining(key, tier),
        })

    def do_POST(self) -> None:  # noqa: N802 - http.server naming
        if urllib.parse.urlparse(self.path).path == "/api/check":
            self._api_check()
            return
        client = self.client_address[0]
        if not USAGE.allowed(client, "free"):
            self._send(LIMIT_HTML.format(limit=DAILY_LIMITS["free"]))
            return
        USAGE.record(client)
        length = int(self.headers.get("Content-Length", 0))
        fields = urllib.parse.parse_qs(
            self.rfile.read(length).decode("utf-8", "replace"))

        def get(name: str) -> str:
            return fields.get(name, [""])[0].strip()

        def num(name: str):
            try:
                return float(get(name)) if get(name) else None
            except ValueError:
                return None

        posting = {
            "title": get("title"),
            "company": get("company"),
            "description": get("description"),
            "contact": get("contact"),
            "pay_max": num("pay_max"),
            "pay_currency": get("pay_currency") or "NGN",
            "pay_period": get("pay_period") or "month",
            "domain_age_days": num("domain_age_days"),
            "has_website": "has_website" in fields,
            "has_linkedin": "has_linkedin" in fields,
            "has_address": "has_address" in fields,
        }
        report = analyse(posting)
        self._send(self._form(
            result=_render_result(report),
            remaining=USAGE.remaining(client, "free"),
            title=html.escape(get("title")),
            company=html.escape(get("company")),
            description=html.escape(get("description")),
            contact=html.escape(get("contact")),
            pay_max=html.escape(get("pay_max")),
            domain_age_days=html.escape(get("domain_age_days")),
            ngn_sel="selected" if get("pay_currency") != "USD" else "",
            usd_sel="selected" if get("pay_currency") == "USD" else "",
            month_sel="selected" if get("pay_period") == "month" else "",
            week_sel="selected" if get("pay_period") == "week" else "",
            day_sel="selected" if get("pay_period") == "day" else "",
            year_sel="selected" if get("pay_period") == "year" else "",
            website_checked="checked" if posting["has_website"] else "",
            linkedin_checked="checked" if posting["has_linkedin"] else "",
            address_checked="checked" if posting["has_address"] else "",
        ))


def main() -> None:
    parser = argparse.ArgumentParser(description="Fake Job Scam Detector web UI")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Serving on http://{args.host}:{args.port} — press Ctrl+C to stop")
    server.serve_forever()


if __name__ == "__main__":
    main()
