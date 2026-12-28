"""Web UI for the Fake Job Scam Detector (standard library only).

Run:
    python app.py            # serves on http://127.0.0.1:8000
    python app.py --port 8080

Everything runs locally; nothing you paste is sent anywhere.
"""

from __future__ import annotations

import argparse
import html
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from detector import analyse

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

    def _send(self, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        self._send(FORM_HTML.format(
            title="", company="", description="", contact="",
            pay_max="", domain_age_days="",
            ngn_sel="selected", usd_sel="", month_sel="selected",
            week_sel="", day_sel="", year_sel="",
            website_checked="", linkedin_checked="", address_checked="",
            result="",
        ))

    def do_POST(self) -> None:  # noqa: N802 - http.server naming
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
        self._send(FORM_HTML.format(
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
            result=_render_result(report),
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
