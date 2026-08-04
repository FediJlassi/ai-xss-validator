from datetime import datetime
from dataclasses import asdict
from urllib.parse import urlparse
import json
import os
import sys
import yaml
import requests

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from parser import parse_zap_report
from report import print_terminal_summary, save_raw_report, save_summary_report, export_csv, export_html
from zap_orchestrator import run_scan, login_and_get_session
from validator import validate_alert


def main():
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    # 1. Load Configuration
    config_path = os.path.join(project_root, "config.yaml")
    with open(config_path, "r") as f:
        config = yaml.safe_load(f)

    # 2. Path Configurations
    raw_report_path = os.path.join(project_root, "data", "scan.json")
    validation_output_path = os.path.join(project_root, "data", "validation_results.json")
    date_str = datetime.now().strftime("%Y-%m-%d")
    json_report_path = os.path.join(project_root, "reports", f"{date_str}.json")
    csv_report_path = os.path.join(project_root, "reports", f"{date_str}.csv")
    html_report_path = os.path.join(project_root, "reports", f"{date_str}.html")

    # 3. Run ZAP Scan (spider + active scan + JSON report)
    raw_json_data = run_scan(config=config, report_output_path=raw_report_path)
    save_raw_report(raw_json_data, raw_report_path)

    # 4. Parse ZAP's findings down to confirmed Reflected XSS (CWE-79, plugin 40012)
    print("\n[INFO] Parsing report")
    parsed_results = parse_zap_report(raw_json_data)
    print(f"[OK] {len(parsed_results)} XSS alert(s) found by ZAP")

    # 5. Independently re-validate each finding with our own advanced payload set.
    #    This is the actual "AI module" input: ZAP's single payload replaced
    #    with a full curated set, replayed directly (no ZAP proxy involved).
    print(f"\n[INFO] Running custom validator ({len(parsed_results)} alert(s))")
    direct_url = config["target"]["url"]
    zap_url = config["target"].get("zap_url", direct_url)
    username = config["credentials"]["username"]
    password = config["credentials"]["password"]

    zap_host = urlparse(zap_url).netloc
    direct_host = urlparse(direct_url).netloc

    validation_session = requests.Session()

    if "4280" in direct_url:
        phpsessid = login_and_get_session(direct_url, username, password)
        validation_session.cookies.set("PHPSESSID", phpsessid)
        validation_session.cookies.set("security", "low")
    validation_export = []
    for alert in parsed_results:
        print(f"\n[VALIDATING] {alert.name}")
        instance_validations = validate_alert(validation_session, alert)
        alert_export = {
            "name": alert.name,
            "risk": alert.risk,
            "confidence": alert.confidence,
            "cweid": alert.cweid,
            "instances": [],
        }

        for result in instance_validations:

            print(f"  -> {result.url}")
            print(f"     parameter: {result.parameter}")
            print(f"     reflected: {result.reflection_detected}")
            print(f"     executed : {result.executed}")
            print(f"     confirmed: {result.confirmed_xss}")

            alert_export["instances"].append({
                "url": result.url,
                "parameter": result.parameter,
                "payload": result.payload,
                "reflection_detected": result.reflection_detected,
                "reflection_context": result.reflection_context,
                "executed": result.executed,
                "confirmed_xss": result.confirmed_xss,
                "notes": result.notes,
            })

        validation_export.append(alert_export)

    os.makedirs(os.path.dirname(validation_output_path), exist_ok=True)
    with open(validation_output_path, "w", encoding="utf-8") as f:
        json.dump(validation_export, f, indent=4)
    print(f"\n[OK] Validation results saved to {validation_output_path}")

    # 6. Export ZAP-level summary reports (unchanged from before)
    save_summary_report(parsed_results, json_report_path)
    export_csv(parsed_results, csv_report_path)
    export_html(parsed_results, html_report_path)

    print_terminal_summary(parsed_results)


if __name__ == "__main__":
    main()
