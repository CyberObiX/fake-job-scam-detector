# Fake Job Scam Detector

A small tool that scores a job posting for the red flags seen in scam
listings — before you send your CV, your ID, or any money.

## The problem

Fake job posts are one of the most common scams job seekers face. A
listing promises unusually high pay for simple remote work, the
"employer" has no website, LinkedIn page or address, and the only way
to apply is WhatsApp. Some ask for a "registration fee" before you can
start. By the time the victim realises, they have lost money or shared
identity documents.

This tool checks a posting against the warning signs a careful reader
would look for, and explains each one it finds.

## What it checks

| Check | Why it matters |
| --- | --- |
| Fee requested | Legitimate employers never charge to apply |
| Unrealistic pay | High pay for entry-level work is the most common bait |
| WhatsApp-only contact | Real employers also give an email or a portal |
| No company footprint | No website, LinkedIn page or address |
| Newly registered domain | Scam sites are usually very young |
| Vague employer name | "A reputable organisation" names nobody |
| Urgency pressure | "Limited slots", "apply immediately" |
| Free personal email | A company hiring from a Gmail address |
| Thin description | Almost no detail about the work |

Scores run 0–100: **LOW** (0–19), **MEDIUM** (20–39), **HIGH** (40–59),
**VERY HIGH** (60+). A high score is a warning to verify the employer
through an independent channel — it is not proof of a scam, and a low
score is not a guarantee a listing is safe.

## Install

No dependencies — Python 3.10+ standard library only.

```bash
git clone https://github.com/CyberObiX/fake-job-scam-detector.git
cd fake-job-scam-detector
```

## Run

**Command line — the built-in example:**

```bash
python cli.py --example
```

**Command line — your own posting as JSON:**

```bash
python cli.py --file examples/example_posting.json
```

**Command line — interactive:**

```bash
python cli.py
```

**Web UI:**

```bash
python app.py
# open http://127.0.0.1:8000
```

## Example

```bash
$ python cli.py --example

Risk score: 75/100 — VERY HIGH risk
====================================================
[20 pts] unrealistic_pay
         Advertised pay (2,000 USD/month) is far above the market for an
         entry-level 'Virtual Assistant (Remote)' role. High pay is the
         most common bait in fake listings.
[15 pts] whatsapp_only_contact
         The only way to apply is WhatsApp. Real employers give an email
         address or an application portal as well.
[15 pts] no_company_footprint
         No website, LinkedIn page or physical address could be found for
         the employer. A real company leaves a trace.
[15 pts] new_domain
         The employer's domain was registered only 49 days ago. Treat a
         young domain with caution.
[10 pts] urgency_pressure
         The posting pressures you to act at once ('limited slots', 'apply
         immediately'). Pressure is a classic scam tactic.
```

The example posting is a fictionalised composite modelled on the pattern
of real scam listings. No real company is named.

## Project structure

```
fake-job-scam-detector/
├── detector.py            # scoring engine (all checks live here)
├── cli.py                 # command-line interface
├── app.py                 # web UI (stdlib http.server)
├── examples/
│   └── example_posting.json
└── tests/
    └── test_detector.py
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Screenshots

<!-- Add screenshots of the web UI here. -->

## Notes and limits

- Domain age must be supplied by the user (look it up on any WHOIS
  lookup site); the tool does not query WHOIS itself.
- Pay ceilings are rough market guides for entry-level remote roles, not
  exact figures. A genuine employer can pay above them — the flag means
  "check this", not "reject this".
- Everything runs locally. Nothing you paste is sent anywhere.

## License

MIT — see [LICENSE](LICENSE).
