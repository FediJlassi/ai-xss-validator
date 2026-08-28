import streamlit as st
import os
import sys
import json
import glob
import pandas as pd
from urllib.parse import urlparse
from contextlib import redirect_stdout
import io

SRC_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SRC_DIR)
sys.path.insert(0, SRC_DIR)

from orchestrator import ScanOrchestrator
from parser import parse_zap_report, flatten_alerts, Alert
from validator import validate_alert
from classifier_rules import classify as classify_rules
from explanation import generate_explanation
from reporting import save_raw_report
from config_loader import load_config

st.set_page_config(page_title="XSS Validation Pipeline", layout="wide", page_icon="🛡️")
st.markdown("""
<style>
    [data-testid="stStatusWidget"] { visibility: hidden; }
    footer { visibility: hidden; }
    .stApp { background-color: #0e1117; color: #fafafa; }
    .stMetric { background-color: #1e222a; padding: 15px; border-radius: 8px; border: 1px solid #262730; }
</style>
""", unsafe_allow_html=True)

st.title("🛡️ AI-Assisted XSS Vulnerability Validation and False Positive Reduction")
st.warning("⚠️ **Security Warning:** Only scan systems you are explicitly authorized to test.")

# ---------------- A. TARGET CONFIGURATION ----------------
st.sidebar.header("Target Configuration")

config_files = sorted(glob.glob(os.path.join(PROJECT_ROOT, "configs", "*.yaml")))
preset_names = ["Custom (manual URL)"] + [os.path.splitext(os.path.basename(f))[0] for f in config_files]
preset = st.sidebar.selectbox("Load preset config", preset_names, index=0)

loaded_config = None
if preset != "Custom (manual URL)":
    loaded_config = load_config(config_files[preset_names.index(preset) - 1])
    st.sidebar.success(f"Preset loaded: **{preset}**\n\nTarget: {loaded_config['target']['url']}")
    target_url = loaded_config["target"]["url"]
    username = password = ""
else:
    target_url = st.sidebar.text_input("Target URL", "https://xss-game.appspot.com")
    username = st.sidebar.text_input("Username (Optional)", "")
    password = st.sidebar.text_input("Password (Optional)", "", type="password")

classifier_type = st.sidebar.radio("Classifier Engine", ["Rules", "ML"], index=0)

# ---------------- B. SCAN EXECUTION ----------------
if st.sidebar.button("Run Scan"):
    if loaded_config is not None:
        config = loaded_config
        config["dataset"] = {"enabled": False}  # protect the frozen dataset during the demo
    else:
        parsed = urlparse(target_url)
        target_type = "generic"
        if "dvwa" in target_url.lower() or str(parsed.port) == "4280":
            target_type = "dvwa"
        elif "juice" in target_url.lower() or str(parsed.port) == "3000":
            target_type = "juiceshop"
        zap_url = target_url.replace("127.0.0.1", "host.docker.internal").replace("localhost", "host.docker.internal")
        config = {
            "target": {"type": target_type, "url": target_url, "zap_url": zap_url,
                       "use_crawler": target_type == "dvwa", "seed_endpoints": []},
            "zap": {"proxy": "http://127.0.0.1:8080"},
            "credentials": {"username": username, "password": password},
            "scan": {"spider": True, "ajax": False, "active": True, "recurse": True,
                     "alert_threshold": "LOW", "attack_strength": "MEDIUM",
                     "plugins": ["40012", "40014", "40016"], "max_scan_minutes": 5},
            "dataset": {"enabled": False},
        }

    raw_report_path = os.path.join(PROJECT_ROOT, "data", "scan.json")

    with st.status("Executing Pipeline...", expanded=True) as status:
        st.write("🔧 Initializing ZAP Orchestrator...")
        orchestrator = ScanOrchestrator(config)

        st.write("🕷️ Running ZAP Scan (Spider + Active Scan)...")
        buf = io.StringIO()
        with redirect_stdout(buf):
            raw_json_data = orchestrator.run(raw_report_path)
        st.write("✅ ZAP Scan Completed.")

        st.write("📄 Parsing ZAP Report...")
        save_raw_report(raw_json_data, raw_report_path)
        findings = flatten_alerts(parse_zap_report(raw_json_data))
        st.write(f"🔍 Found {len(findings)} unique XSS endpoint(s) to validate.")

        if not findings:
            status.update(label="Scan Complete (No XSS findings)", state="complete", expanded=False)
            st.info("No XSS alerts were found by ZAP.")
            st.stop()

        st.write("🧪 Validating Alerts (Reflection + Browser Execution)...")
        direct_url = orchestrator.target.direct_url
        zap_host = urlparse(orchestrator.target.zap_url).netloc
        direct_host = urlparse(direct_url).netloc
        validation_session = orchestrator.target.build_validation_session(orchestrator.auth)

        classify_fn = classify_rules
        if classifier_type == "ML":
            import classifier_ml as ml
            classify_fn = ml.classify

        results = []
        progress_bar = st.progress(0)
        for i, finding in enumerate(findings):
            alert = finding["alert"]
            single_alert = Alert(name=alert.name, risk=alert.risk, confidence=alert.confidence,
                                 cweid=alert.cweid, instances=[finding["instances"][0]])
            try:
                validation_data = validate_alert(session=validation_session, alert=single_alert,
                                                 zap_host=zap_host, direct_host=direct_host,
                                                 auth_cookies=orchestrator.auth)
                features = validation_data.get("features", {})
                classification = classify_fn(features)
                explanation = generate_explanation(single_alert, features, classification)
                results.append({
                    "Alert": alert.name, "URL": finding["sample_uri"],
                    "Parameter": features.get("parameter", ""), "Risk": alert.risk,
                    "ZAP Conf": alert.confidence,
                    "Reflection": "YES" if features.get("reflection_ratio", 0) > 0 else "NO",
                    "Execution": "YES" if features.get("execution_confirmed") else "NO",
                    "Score": classification.get("score", 0),
                    "Classification": classification.get("label", "Unknown"),
                    "features": features, "explanation": explanation,
                })
            except Exception as e:
                results.append({"Alert": alert.name, "URL": finding["sample_uri"], "Error": str(e)})
            progress_bar.progress((i + 1) / len(findings))

        status.update(label="Pipeline Complete!", state="complete", expanded=False)
        st.session_state["results"] = results
        st.session_state["classifier_type"] = classifier_type

# ---------------- C–H. DASHBOARD / TABLE / DETAILS / ML / LLM / REPORTS ----------------
if st.session_state.get("results"):
    results = st.session_state["results"]
    classifier_type = st.session_state.get("classifier_type", "Rules")
    df = pd.DataFrame(results)

    st.header("📊 Summary Dashboard")
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("ZAP Alerts", len(results))
    valid = [r for r in results if "Error" not in r]
    tp = len([r for r in valid if "True Positive" in str(r.get("Classification")) or r.get("Classification") == "TP"])
    fp = len([r for r in valid if "False Positive" in str(r.get("Classification")) or r.get("Classification") == "FP"])
    nr = len([r for r in valid if "Needs Review" in str(r.get("Classification"))])
    c2.metric("True Positives", tp)
    c3.metric("False Positives", fp)
    c4.metric("Needs Review", nr)

    st.header("📋 Alert Table")
    cols = ["Alert", "URL", "Parameter", "Risk", "Reflection", "Execution", "Score", "Classification"]
    st.dataframe(df[cols], width="stretch", hide_index=True)

    st.header("🔍 Alert Details & Explanation")
    options = [f"{r['Alert']} - {r.get('Parameter', 'N/A')} ({r.get('Classification', 'Error')})" for r in results]
    idx = st.selectbox("Select an alert to inspect:", range(len(options)), format_func=lambda x: options[x])
    sel = results[idx]
    if "Error" in sel:
        st.error(f"Validation failed: {sel['Error']}")
    else:
        left, right = st.columns(2)
        with left:
            st.subheader("Telemetry Features")
            st.dataframe(
                pd.DataFrame([[k, str(v)] for k, v in sel["features"].items()],
                             columns=["Feature", "Value"]),
                width="stretch", hide_index=True,
            )
        with right:
            st.subheader("🤖 Explanation")
            sec = sel["explanation"].get("sections", {})
            st.markdown(f"**Classification:** `{sec.get('classification')}` (Score: {sec.get('score')})")
            st.info(f"**Summary:** {sec.get('summary')}")
            if sec.get("evidence"):
                st.success("**Evidence:**\n- " + "\n- ".join(sec["evidence"]))
            if sec.get("weak_evidence"):
                st.warning("**Counter-Evidence:**\n- " + "\n- ".join(sec["weak_evidence"]))
            st.markdown(f"**Recommendation:** {sec.get('recommendation')}")

        if classifier_type == "ML":
            st.subheader("📈 ML Feature Importance (Global)")
            fi = os.path.join(PROJECT_ROOT, "reports", "feature_importance.csv")
            if os.path.exists(fi):
                st.bar_chart(pd.read_csv(fi, index_col=0))
            else:
                st.info("Run `scripts/train_classifier.py` to generate the feature importance chart.")

    st.header("📥 Export Results")
    e1, e2 = st.columns(2)
    e1.download_button("Download JSON", json.dumps(results, default=str, indent=2), "ui_results.json")
    e2.download_button("Download CSV", df.to_csv(index=False), "ui_results.csv")