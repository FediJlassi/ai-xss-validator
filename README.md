# XSS Validator

## Project Overview

XSS Validator is a Python-based AI-assisted vulnerability validation tool built on top of **OWASP ZAP**. It automates a full detect-then-verify workflow for Reflected Cross-Site Scripting (XSS):

1. OWASP ZAP scans the target (via its REST API, fully automated).
2. The tool parses ZAP's findings down to **confirmed Reflected XSS only** (CWE-79, ZAP plugin `40012`) — ZAP's other findings (informational heuristics, stored/DOM XSS variants, unrelated vulnerability classes) are deliberately excluded; see *Scope* below.
3. Each confirmed alert is **independently re-validated** with a curated set of 23 advanced XSS payloads, replayed directly against the vulnerable endpoint (not through ZAP) and checked for reflection.
4. For GET-based instances, every payload that reflected is escalated to a **real headless-browser execution check** (Playwright) — distinguishing "the payload text appears in the HTML" from "the payload actually ran as JavaScript."
5. Results are exported as JSON, CSV, and HTML, plus raw per-payload validation evidence for future analysis.

For testing purposes, the scanner targets **Damn Vulnerable Web Application (DVWA)** running in Docker.

---

## Scope

This project targets **Reflected XSS only**. Stored XSS, DOM-based XSS, and Blind/OOB XSS are intentionally out of scope — each requires a materially different validation flow (multi-step replay, JS execution monitoring, or an out-of-band callback server) that isn't part of this tool. The parser filters strictly on `cweid == "79"` **and** `pluginid == "40012"` to guarantee only confirmed, active-scan-verified reflected XSS makes it downstream.

Execution confirmation is similarly scoped to **GET-based instances only**. POST-based execution confirmation is a deliberate, documented cut — POST alerts still get full reflection validation, just no browser-execution layer on top.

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
- JSON, CSV, and HTML report export, plus raw validation evidence
- Configuration via YAML
- Unit tests (mocked, no live network required)

---

## Not Yet Implemented (upcoming)

- POST-based execution confirmation
- Feature extraction + classifier (rule-based confidence scoring + explanation)
- No unit tests yet for `injector.py`, `reflection_validator.py`, `validator.py`, or `execution_validator.py`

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
│ └── {date}.html
│
├── tests/
│ ├── test_login.py
│ ├── test_parser.py
│ ├── test_crawler.py
│ └── playwright_test.py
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
└── report.py


---

## Technologies Used

- Python 3.11+
- OWASP ZAP (REST API, via the `zapv2` client)
- Docker / Docker Desktop
- Requests, BeautifulSoup4
- Playwright (Chromium, headless)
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
git clone https://github.com/<your-username>/xss-validator.git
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

---

## Output

- `reports/{date}.json` / `.csv` / `.html` — ZAP-confirmed findings summary
- `data/validation_results.json` — raw per-payload validation evidence

---

## Current Limitations

- Reflected XSS only
- Execution confirmation is GET-only
- The active scanner does not reliably flag every known-vulnerable DVWA page on every run (e.g. `xss_r`)
- 23-payload set is a curated sample, not exhaustive
- No automated verdict/confidence scoring yet

---

## Authors

Developed as part of an internship project on AI-assisted vulnerability validation using OWASP ZAP and Python.