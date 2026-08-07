from datetime import datetime
from urllib.parse import urlparse
import json
import os
import sys
import yaml
import requests
import time

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from parser import parse_zap_report
from report import save_raw_report, export_csv, export_html
from zap_orchestrator import run_scan, login_and_get_session
from validator import validate_alert
from classifier_rules import classify
from explanation import generate_explanation, format_explanation
from report_writer import generate_full_report


def main():
    start_time = time.time()
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    # 1. Load Configuration
    config_path = os.path.join(project_root, "config.yaml")
    if not os.path.exists(config_path):
        print(f"[ERROR] Config file not found at {config_path}")
        sys.exit(1)

    with open(config_path, "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    # 2. Path Configurations
    raw_report_path = os.path.join(project_root, "data", "scan.json")
    validation_output_path = os.path.join(project_root, "data", "validation_results.json")
    date_str = datetime.now().strftime("%Y-%m-%d")
    csv_report_path = os.path.join(project_root, "reports", f"{date_str}.csv")
    html_report_path = os.path.join(project_root, "reports", f"{date_str}.html")

    # 3. Run ZAP Scan
    raw_json_data = run_scan(config=config, report_output_path=raw_report_path)
    if not raw_json_data:
        print("[ERROR] ZAP scan yielded no data or failed to run.")
        return

    save_raw_report(raw_json_data, raw_report_path)

    # 4. Parse ZAP findings
    print("\n[INFO] Parsing report...")
    parsed_results = parse_zap_report(raw_json_data)
    print(f"[OK] {len(parsed_results)} XSS alert(s) found by ZAP")

    if not parsed_results:
        print("[INFO] No XSS findings to validate. Exiting cleanly.")
        return

    # 5. Dynamic Target & Session Setup
    direct_url = config["target"]["url"]
    zap_url = config["target"].get("zap_url", direct_url)
    username = config.get("credentials", {}).get("username")
    password = config.get("credentials", {}).get("password")
    target_type = str(config.get("target", {}).get("type", "")).lower()
    dvwa_security = config.get("target", {}).get("security_level", "low")

    zap_host = urlparse(zap_url).netloc
    direct_host = urlparse(direct_url).netloc

    validation_session = requests.Session()

    # Dynamic Authentication check (replaced fragile port check)
    is_dvwa = "dvwa" in target_type or "4280" in direct_url or "vulnerabilities" in direct_url
    if is_dvwa and username and password:
        try:
            print("[INFO] Authenticating against target...")
            phpsessid = login_and_get_session(direct_url, username, password)
            validation_session.cookies.set("PHPSESSID", phpsessid)
            validation_session.cookies.set("security", dvwa_security)
            print(f"[OK] Authenticated (DVWA Security: {dvwa_security})")
        except Exception as e:
            print(f"[WARNING] Authentication failed: {e}. Proceeding unauthenticated.")

    # 6. Re-validate findings safely
    print(f"\n[INFO] Running custom validator ({len(parsed_results)} alert(s))")
    validation_export = []

    for alert in parsed_results:
        print(f"\n[VALIDATING] {getattr(alert, 'name', 'Alert')}")
        try:
            validation_data = validate_alert(
                session=validation_session, 
                alert=alert, 
                zap_host=zap_host, 
                direct_host=direct_host
            )
            
            extracted_features = validation_data.get("features", {})
            instance_validations = validation_data.get("raw_results", [])

            classification = classify(extracted_features)

            print("[INFO] Extracted AI Features:")
            print(json.dumps(extracted_features, indent=2))
            
            print(f"\n[CLASSIFICATION] {classification.get('label', 'Unknown')} (Score: {classification.get('score', 0)})")
            for rule in classification.get('triggered_rules', []):
                print(f"   * {rule}")
            print("-" * 40)

            explanation = generate_explanation(
                alert=alert,
                features=extracted_features,
                classification=classification,
            )
            print(format_explanation(explanation))

            alert_export = {
                "name": getattr(alert, "name", "Reflected XSS"),
                "risk": getattr(alert, "risk", "High"),
                "confidence": getattr(alert, "confidence", "Medium"),
                "cweid": getattr(alert, "cweid", "79"),
                "classification": classification,  
                "explanation": explanation,
                "features": extracted_features,
                "feature_vector": extracted_features,
                "instances": [],
            }

            # 1. Print a clean summary to the console
            if instance_validations:
                sample_url = getattr(instance_validations[0], 'url', 'Unknown')
                sample_param = getattr(instance_validations[0], 'parameter', 'Unknown')
                total_tested = len(instance_validations)
                total_reflected = sum(1 for r in instance_validations if getattr(r, 'reflection_detected', False))
                total_executed = sum(1 for r in instance_validations if getattr(r, 'executed', False))
                total_confirmed = sum(1 for r in instance_validations if getattr(r, 'confirmed_xss', False))
                
                print(f"   -> Validated instance")
                print(f"      URL: {sample_url}")
                print(f"      Parameter: {sample_param}")
                print(f"      Payloads tested: {total_tested}")
                print(f"      Reflected: {total_reflected}")
                print(f"      Executed : {total_executed}")
                print(f"      Confirmed: {total_confirmed}\n")

            # 2. Silently append all raw data for the JSON/CSV/HTML reports
            for result in instance_validations:
                alert_export["instances"].append({
                    "url": getattr(result, "url", ""),
                    "parameter": getattr(result, "parameter", ""),
                    "payload": getattr(result, "payload", ""),
                    "reflection_detected": getattr(result, "reflection_detected", False),
                    "reflection_context": getattr(result, "reflection_context", ""),
                    "executed": getattr(result, "executed", False),
                    "confirmed_xss": getattr(result, "confirmed_xss", False),
                    "notes": getattr(result, "notes", ""),
                })

            validation_export.append(alert_export)

        except Exception as e:
            print(f"[ERROR] Skipping alert '{getattr(alert, 'name', 'Unknown')}' due to validation failure: {e}")
            continue

    # Save validation results JSON
    os.makedirs(os.path.dirname(validation_output_path), exist_ok=True)
    with open(validation_output_path, "w", encoding="utf-8") as f:
        json.dump(validation_export, f, indent=4)
    print(f"\n[OK] Validation results saved to {validation_output_path}")

    # 7. Additional Report Generation (CSV & HTML)
    try:
        export_csv(validation_export, csv_report_path)
        export_html(validation_export, html_report_path)
        print(f"[OK] Additional reports written to {csv_report_path} and {html_report_path}")
    except Exception as e:
        print(f"[WARNING] Secondary exports failed: {e}")

    # 8. Safe Version Retrieval & Execution Time
    end_time = time.time()
    execution_time = f"{round(end_time - start_time, 2)} seconds"

    zap_version = "2.17.0"
    try:
        zap_api_url = config.get("zap", {}).get("proxy", "http://127.0.0.1:8080")
        resp = requests.get(f"{zap_api_url}/JSON/core/view/version/", timeout=2)
        if resp.status_code == 200 and resp.headers.get("content-type", "").startswith("application/json"):
            zap_version = resp.json().get("version", zap_version)
    except Exception:
        pass

    # 9. Generate final consolidated report
    print("\n[INFO] Generating final consolidated report...")
    report_path = generate_full_report(
        target_url=direct_url,
        total_zap_alerts=len(parsed_results),
        alerts=validation_export,
        scan_date=date_str,
        execution_time=execution_time,
        zap_version=zap_version,
        output_dir=os.path.join(project_root, "reports")
    )
    print(f"[OK] Final report written to {report_path}")


if __name__ == "__main__":
    main()