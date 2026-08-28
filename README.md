# AI-Assisted XSS Validation Framework

A target-agnostic, AI-assisted DAST pipeline built on OWASP ZAP that **detects → validates → classifies → explains** Reflected Cross-Site Scripting (XSS) findings, with a machine-learning layer trained to reduce false positives.

Instead of trusting ZAP's raw alerts, the framework replays 23 curated payloads directly against each flagged endpoint, confirms JavaScript execution in a headless browser (Playwright), reduces the evidence to a flat feature vector, and classifies it as **True Positive / Needs Review / Likely False Positive** — with a human-readable explanation of exactly which evidence drove the verdict.

## Pipeline

```text
configs/<target>.yaml  (or Streamlit UI inputs)
        │
        ▼
   main.py / ui.py  (--config … --classifier rules|ml)
        │
        ▼
 orchestrator.py ──► targets/<adapter>.py     (login / CSRF / cookies / seeding)
        │
        ▼
 ZAP: spider → active scan → JSON report
        │
        ▼
 parser.py        (CWE-79 / plugin 40012 filter, flatten per endpoint)
        │
        ▼
 validator.py     (payload replay + reflection + Playwright execution)
        │
        ▼
 feature.py → classifier_rules.py / classifier_ml.py
        │
        ▼
 explanation.py → reporting.py + dataset.py
```

## Key Features

- **Target-agnostic architecture** — the orchestrator contains zero target-specific logic. DVWA, Juice Shop, Mutillidae, a local Flask app, or any public HTTPS site (Google XSS Game, Firing Range, Acunetix test sites) are described purely in YAML; per-app quirks (login, CSRF tokens, cookies, JWT headers) live in `src/targets/` adapters.
- **Browser-confirmed validation** — reflection alone is never enough; GET findings are escalated to real headless-browser execution checks.
- **Two independent classifiers** — a transparent weighted rule engine (default) and a Random Forest trained on 80 labeled telemetry samples (**94% F1** on a held-out split, with the rule-engine score explicitly excluded from the feature vector to prevent leakage).
- **Interactive demonstration dashboard** — a professional Streamlit web UI (`src/ui.py`) that wraps the entire pipeline: load target presets or enter a custom URL + credentials, run scans live, and inspect per-alert telemetry, AI explanations, and ML feature importance without touching the CLI.
- **Optional LLM polish layer** — a local LLM (Ollama) can rewrite the structured verdict into a 2-sentence executive summary, with strict grounding guardrails and a deterministic rule-based fallback if the model hallucinates, is offline, or refuses.
- **Safe dataset management** — single canonical CSV schema, UTF-8 enforcement, and deduplication on `(target, security_level, path, method, parameter)`.
- **Explainability** — every verdict lists the exact evidence and counter-evidence rules that fired.

## Project Structure

```text
projet/
├── configs/            # one YAML per evaluation target
│   ├── dvwa.yaml  flask.yaml  generic.yaml  juiceshop.yaml
│   ├── tunnel.yaml  vulnweb.yaml  xssgame.yaml  firingrange.yaml
│   ├── mutillidae.yaml  testaspnet.yaml
├── data/               # runtime artifacts + datasets (labeled_dataset_v1.csv frozen)
├── docs/               # results.md, future_work.md
├── models/             # xss_rf_v1.joblib, feature_names.json
├── reports/            # exports + evaluation artifacts (plots, metrics)
├── scripts/            # offline tooling
│   ├── train_classifier.py   compare_classifiers.py
│   ├── generate_evaluation.py  extract_seeds_from_report.py
│   ├── generate_ground_truth.py  prepare_dataset.py  audit_dataset.py
├── src/
│   ├── targets/        # base.py, generic.py, dvwa.py, juiceshop.py
│   ├── main.py             # CLI entry point
│   ├── ui.py               # Streamlit demonstration dashboard
│   ├── orchestrator.py     # target-agnostic ZAP pipeline
│   ├── config_loader.py    # YAML load/clean/validate
│   ├── parser.py           # ZAP JSON → Alert model + flattening
│   ├── validator.py        # replay + reflection + execution
│   ├── feature.py          # evidence → flat feature vector
│   ├── classifier_rules.py # weighted explainable scoring
│   ├── classifier_ml.py    # Random Forest inference
│   ├── explanation.py      # rule/LLM explanations
│   ├── reporting.py        # CSV/HTML/JSON + Rich console
│   ├── dataset.py          # safe deduplicated CSV writer
│   ├── crawler.py          # BeautifulSoup endpoint discovery
│   └── utils.py
└── tests/              # parser / crawler / classifier / ground-truth
```

## Prerequisites

- Python 3.11+
- Docker Desktop (ZAP + target apps)
- `playwright install chromium`
- Streamlit (for the dashboard) — included in `requirements.txt`

## Installation

```bash
git clone https://github.com/FediJlassi/xss-validator.git && cd xss-validator
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install -r requirements.txt
playwright install chromium
```

## Running the infrastructure

```bash
# ZAP (required for every scan)
docker run -d --name zap -p 8080:8080 ghcr.io/zaproxy/zaproxy:stable ^
  zap.sh -daemon -host 0.0.0.0 -port 8080 ^
  -config api.disablekey=true ^
  -config api.addrs.addr.name=.* -config api.addrs.addr.regex=true

# Targets (pick one)
docker run --rm -it -p 4280:80 vulnerables/web-dvwa                 # DVWA
docker run --rm -p 3000:3000 bkimminich/juice-shop                  # Juice Shop
docker run -d --name mutillidae -p 8081:80 psychoticmeow/owaspmutillidae  # Mutillidae
python app.py                                                       # Flask ground-truth app

# Optional: expose the Flask app to the public internet (HTTPS demo)
cloudflared tunnel --url http://localhost:5000
```

## Usage

### 1. Interactive dashboard (recommended for demos)

```bash
streamlit run src/ui.py
```

Select a preset (DVWA, XSS Game, Firing Range, Mutillidae…) or choose **Custom (manual URL)** to type any authorized target and optional credentials directly. The dashboard shows live scan status, the summary cards (ZAP alerts / TP / FP / Needs Review), the alert table, per-alert telemetry features, the AI explanation, and ML feature importance.

### 2. Command line

```bash
# Rule-based classifier (default)
python src/main.py --config configs/dvwa.yaml --classifier rules

# ML classifier
python src/main.py --config configs/dvwa.yaml --classifier ml

# Any other target = just another YAML
python src/main.py --config configs/xssgame.yaml
python src/main.py --config configs/firingrange.yaml --classifier ml
```

### Configuration reference

```yaml
target:
  type: dvwa              # dvwa | juiceshop | generic
  url: "http://127.0.0.1:4280"
  zap_url: "http://host.docker.internal:4280"  # URL reachable from ZAP
  security_level: low     # dvwa only
  use_crawler: false      # BeautifulSoup discovery
  seed_endpoints: []      # explicit endpoints to seed
  exclusions: []          # regex scan exclusions
zap:    { proxy: "http://127.0.0.1:8080" }
credentials: { username: "", password: "" }   # absent → auth skipped
scan:
  spider: true
  ajax: false
  active: true
  alert_threshold: LOW
  attack_strength: MEDIUM
  plugins: [40012, 40014, 40016]
  max_scan_minutes: 15    # hard safety net
dataset: { enabled: true }
```

## Offline tooling (scripts/)

```bash
python scripts/train_classifier.py      # train models/xss_rf_v1.joblib
python scripts/compare_classifiers.py   # rules vs ML on the frozen dataset
python scripts/generate_evaluation.py   # confusion matrices + FP-reduction metric
python scripts/generate_ground_truth.py --suite flask|extra|juiceshop
python scripts/prepare_dataset.py       # freeze data/labeled_dataset_v1.csv
```

## Results (summary)

| Method | Precision | Recall | F1 |
|---|---:|---:|---:|
| Rule engine | 0.67 | 0.79 | 0.72 |
| Random Forest | 0.94 | 0.94 | 0.94 |

Headline metric: on the frozen 80-sample dataset the pipeline auto-clears **24/80 (30%)** of ZAP alerts as confirmed false positives and routes **15/80 (19%)** to manual review, leaving only confirmed findings for triage. Full public-benchmark validation (Google Firing Range, 2026-08-26): **65 ZAP alerts → 18 TP / 23 FP / 24 Needs Review**. See `docs/results.md` and `reports/*.png`.

## Scope & Limitations

Reflected XSS only (CWE-79, plugin 40012). Stored/DOM/Blind XSS, POST execution confirmation, and large-scale imbalanced training data are documented intentional cuts — see [`docs/future_work.md`](docs/future_work.md).

## Authors

Developed as part of a master's internship project on AI-assisted vulnerability validation using OWASP ZAP and Python.