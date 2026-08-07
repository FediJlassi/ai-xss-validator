# XSS Validator

## Project Overview

XSS Validator is a Python-based AI-assisted vulnerability validation tool built on top of **OWASP ZAP**. It automates a full detect-then-verify-then-classify workflow for Reflected Cross-Site Scripting (XSS):

1. OWASP ZAP scans the target (via its REST API, fully automated).
2. The tool parses ZAP's findings down to **confirmed Reflected XSS only** (CWE-79, ZAP plugin `40012`) — ZAP's other findings (informational heuristics, stored/DOM XSS variants, unrelated vulnerability classes) are deliberately excluded; see *Scope* below.
3. Each confirmed alert is **independently re-validated** with a curated set of 23 advanced XSS payloads, replayed directly against the vulnerable endpoint (not through ZAP) and checked for reflection.
4. For GET-based instances, every payload that reflected is escalated to a **real headless-browser execution check** (Playwright) — distinguishing "the payload text appears in the HTML" from "the payload actually ran as JavaScript."
5. Validation evidence is reduced to a flat **feature vector**, scored by a transparent **rule-based classifier** (0–100 confidence score, three-tier label: True Positive / Needs Review / Likely False Positive), and turned into a **human-readable explanation** listing exactly which evidence drove the verdict.
6. Results are exported as JSON, CSV, and HTML, plus a consolidated report and a Rich console summary (alert table, top-3 highest-risk, confidence distribution).

For testing purposes, the scanner targets **Damn Vulnerable Web Application (DVWA)** running in Docker.

---

## Scope

This project targets **Reflected XSS only**. Stored XSS, DOM-based XSS, and Blind/OOB XSS are intentionally out of scope — each requires a materially different validation flow (multi-step replay, JS execution monitoring, or an out-of-band callback server) that isn't part of this tool. The parser filters strictly on `cweid == "79"` **and** `pluginid == "40012"` to guarantee only confirmed, active-scan-verified reflected XSS makes it downstream.

Execution confirmation is similarly scoped to **GET-based instances only**. POST-based execution confirmation is a deliberate, documented cut — POST alerts still get full reflection validation and classification, just no browser-execution layer on top. To keep this honest, the classifier does **not** penalize a POST alert for lacking execution confirmation (it's not a real negative signal when the check is structurally impossible), but it also caps POST-based alerts below the "True Positive" threshold — an unescaped, high-reflection POST finding lands as "Needs Review" rather than an unverifiable "True Positive," pushing it to a human rather than over-claiming.

---

## Features

- Fully automated ZAP scan via the REST API (no manual export step)
- Automated DVWA login, database initialization, and security-level configuration
- Authenticated scanning using ZAP's HTTP Session mechanism
- Custom BeautifulSoup-based endpoint/parameter crawler
- Active XSS scanning with a passive-scan-queue drain before report generation
- Strict parsing to confirmed Reflected XSS only (CWE-79 + plugin 40012)
- Independent re-validation with 23 advanced payloads across 7 injection contexts
- Reflection/escape/context/exploitability analysis per payload
- Headless-browser execution confirmation (Playwright) for GET instances
- **Feature extraction** (`feature_extractor.py`) — reduces raw validation evidence into a flat, method-agnostic feature vector (reflection ratio, escape status, injection context, payload sophistication, etc.)
- **Rule-based classifier** (`classifier_rules.py`) — weighted, explainable scoring (0–100), three-tier verdict, POST-aware rules
- **Structured explanation generation** (`explanation.py`) — turns triggered rules into a readable summary, evidence list, counter-evidence list, and recommendation
- **Consolidated reporting** (`report_writer.py`) — JSON report plus a Rich console summary: alert table, top-3 highest-risk alerts, confidence distribution panel
- JSON, CSV, and HTML report export, plus raw per-payload validation evidence
- Configuration via YAML
- Unit tests (mocked, no live network required) for login, parsing, and crawling
- Ground-truth integration test against a self-hosted vulnerable/safe Flask app (see below)

---

## Ground-Truth Validation

To confirm the validator's verdicts are correct — not just plausible — a minimal
Flask app (`tests/fixtures/vuln_app/app.py`) provides two known-answer routes:

- `/vuln` — reflects input unescaped (expected: `reflection_detected = True`, `escaped = False`)
- `/safe` — HTML-escapes input via `markupsafe` (expected: `escaped = True`)

`tests/test_ground_truth.py` asserts both outcomes automatically against a live
instance of the app, giving a real pass/fail signal for the reflection +
execution merge logic in `validator.py`, independent of any single real-world
target's quirks.

---

## Not Yet Implemented / Known Gaps

- POST-based execution confirmation (deliberate scope cut — see *Scope*)
- No dedicated unit tests yet for `injector.py`, `reflection_validator.py`, `execution_validator.py`, `classifier_rules.py`, `feature_extractor.py`, `explanation.py`, or `report_writer.py` — coverage so far comes from `test_ground_truth.py` (integration-level) plus manual verification against real DVWA runs
- The classifier's rules and thresholds have only been validated against two known cases (one real DVWA alert, one controlled Flask ground-truth pair) — not yet stress-tested against a GET-based alert, a script/event-handler-context alert, or a larger labeled dataset
- Juice Shop scanning — see *Current Limitations* below

---

## Project Structure

xss-validator/
│
├── config.yaml
├── README.md
├── requirements.txt
│
├── data/
│ ├── dvwa_scan.json
│ ├── validation_results.json
│ ├── endpoints.json
│ └── debug_login_failure.html
│
├── reports/
│ ├── {date}.json
│ ├── {date}.csv
│ ├── {date}.html
│ └── report.json # consolidated report from report_writer.py
│
├── tests/
│ ├── test_login.py
│ ├── test_parser.py
│ ├── test_crawler.py
│ ├── test_ground_truth.py # integration test against the Flask ground-truth app
│ ├── playwright_test.py
│ └── fixtures/
│ └── vuln_app/
│ └── app.py # /vuln (unescaped) and /safe (escaped) routes
│
├── test_execution.py
│
└── src/
├── main.py
├── zap_orchestrator.py
├── crawler.py
├── parser.py
├── injector.py
├── reflection_validator.py
├── execution_validator.py
├── payloads.py
├── validator.py
├── feature_extractor.py # raw evidence -> flat feature vector
├── classifier_rules.py # feature vector -> score + label
├── explanation.py # score + rules -> human-readable explanation
├── report_writer.py # consolidated JSON report + Rich console summary
└── report.py


---

## Technologies Used

- Python 3.11+
- OWASP ZAP (REST API, via the `zapv2` client)
- Docker / Docker Desktop
- Requests, BeautifulSoup4
- Playwright (Chromium, headless)
- Rich (console reporting)
- PyYAML

---

## Prerequisites

- Python 3.11 or later
- Docker Desktop
- OWASP ZAP Docker image
- DVWA Docker image

---

## Installation

```bash
git clone https://github.com/FediJlassi/xss-validator.git
cd xss-validator

python -m venv .venv
```

Activate it — Windows: `.venv\Scripts\activate` — Linux/macOS: `source .venv/bin/activate`

```bash
pip install -r requirements.txt
playwright install chromium
```

---

## Running OWASP ZAP

```bash
docker run -d ^
--name zap ^
-p 8080:8080 ^
ghcr.io/zaproxy/zaproxy:stable ^
zap.sh -daemon -host 0.0.0.0 -port 8080 ^
-config api.disablekey=true ^
-config api.addrs.addr.name=.* ^
-config api.addrs.addr.regex=true
```

## Running DVWA

```bash
docker run --rm -it -p 4280:80 vulnerables/web-dvwa
```

---

## Configuration

`config.yaml`:

```yaml
target:
  url: http://127.0.0.1:4280
  zap_url: http://host.docker.internal:4280

zap:
  proxy: http://127.0.0.1:8080

credentials:
  username: admin
  password: password

scan:
  spider: true
  ajax: false
  active: true
```

---

## Running the Full Pipeline

```bash
python -m src.main
```

This runs the full chain: ZAP scan → parse → validate (reflection + execution) →
extract features → classify → generate explanation → export JSON/CSV/HTML →
print the consolidated Rich console summary.

---

## Output

- `reports/{date}.json` / `.csv` / `.html` — ZAP-confirmed findings summary
- `reports/report.json` — consolidated report: scan metadata, per-alert classification, features, and explanation
- `data/validation_results.json` — raw per-payload validation evidence

---

## Current Limitations

- Reflected XSS only
- Execution confirmation is GET-only; POST alerts are capped below "True Positive" by design (see *Scope*)
- The active scanner does not reliably flag every known-vulnerable DVWA page on every run (e.g. `xss_r`)
- 23-payload set is a curated sample, not exhaustive
- Classifier rules/thresholds validated on a small number of known cases so far — see *Not Yet Implemented / Known Gaps*
- **Juice Shop scanning returns 0 reflected-XSS findings.** Most likely explained by Juice Shop's XSS challenges being predominantly DOM-based/client-side (Angular-rendered) — out of scope for this tool by design, since it targets `cweid == 79` (server-side reflected) only. However, the current authentication-detection logic also has no case matching Juice Shop's target (only DVWA is recognized), so the scanner never logs in when targeting Juice Shop — meaning any auth-gated content is also unscanned. Both explanations are plausible; this has not yet been root-caused with certainty and is deferred, not fixed.

---

## Authors

Developed as part of an internship project on AI-assisted vulnerability validation using OWASP ZAP and Python.