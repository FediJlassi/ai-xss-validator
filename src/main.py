import argparse
import json
import os, sys
import time
import uuid
from urllib.parse import urlparse

from config_loader import load_config
from orchestrator import ScanOrchestrator
from parser import parse_zap_report, flatten_alerts, Alert
from validator import validate_alert
from classifier_rules import classify as classify_rules
from explanation import generate_explanation, format_explanation
from reporting import (save_raw_report, export_csv, export_html,
                       generate_full_report)    
from dataset import append_rows


def main():
    ap = argparse.ArgumentParser(description="AI-assisted XSS Validation Framework")
    ap.add_argument("--config", default="configs/generic.yaml")
    ap.add_argument("--classifier", choices=["rules", "ml"], default="rules")
    args = ap.parse_args()

    start_time = time.time()
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    config = load_config(args.config)

    raw_report_path = os.path.join(project_root, "data", "scan.json")
    validation_output_path = os.path.join(project_root, "data", "validation_results.json")
    date_str = time.strftime("%Y-%m-%d")
    scan_id = uuid.uuid4().hex[:8]

    # 1. Scan (target-agnostic)
    orchestrator = ScanOrchestrator(config)
    raw_json_data = orchestrator.run(raw_report_path)
    save_raw_report(raw_json_data, raw_report_path)

    # 2. Parse + flatten
    print("\n[INFO] Parsing report...")
    findings = flatten_alerts(parse_zap_report(raw_json_data))
    print(f"[OK] {len(findings)} unique endpoint(s) to validate.")
    if not findings:
        print("[INFO] No XSS findings to validate. Exiting cleanly.")
        return

    # 3. Validation session from the adapter
    direct_url = orchestrator.target.direct_url
    zap_host = urlparse(orchestrator.target.zap_url).netloc
    direct_host = urlparse(direct_url).netloc
    validation_session = orchestrator.target.build_validation_session(orchestrator.auth)
    security_level = str(config.get("target", {}).get("security_level", "none"))

    # 4. Validate → classify → explain → export
    if args.classifier == "ml":
        import classifier_ml as ml
        classify_fn = ml.classify
    else:
        classify_fn = classify_rules

    validation_export = []
    for finding in findings:
        # FIX: Reassign to `alert` so the rest of the loop (explanations, exports) works perfectly
        alert = Alert(
            name=finding["alert"].name,
            risk=finding["alert"].risk,
            confidence=finding["alert"].confidence,
            cweid=finding["alert"].cweid,
            instances=[finding["instances"][0]] # <--- ONLY pass the one instance for this path
        )
        
        print(f"\n[VALIDATING] {alert.name} @ {finding['sample_uri']}")
        try:
            validation_data = validate_alert(
                session=validation_session,
                alert=alert,
                zap_host=zap_host,
                direct_host=direct_host,
                auth_cookies=orchestrator.auth,  # <--- ADD THIS LINE
            )
            features = validation_data.get("features", {})
            instance_validations = validation_data.get("raw_results", [])
            classification = classify_fn(features)
            
            # ... KEEP THE REST OF YOUR LOOP EXACTLY AS IT WAS ...

            print("[INFO] Extracted AI Features:")
            print(json.dumps(features, indent=2))
            print(f"\n[CLASSIFICATION] {classification.get('label')} "
                  f"(Score: {classification.get('score', 0)})")
            print(format_explanation(generate_explanation(
                alert=alert, features=features, classification=classification)))

            # Dataset row (deduplicated + schema-safe)
            if config.get("dataset", {}).get("enabled", True) and instance_validations:
                row = {
                    "scan_id": scan_id,
                    "target": direct_url,
                    "security_level": security_level,
                    "path": finding["path"],
                    "method": finding["method"],
                    "parameter": finding["param"],
                    "score": classification.get("score"),
                    "predicted_label": classification.get("label"),
                    "ground_truth": "UNLABELED",
                }
                row.update(features)
                print("[INFO] Appending to labeled dataset...")
                append_rows([row])

            validation_export.append({
                "name": alert.name, "risk": alert.risk,
                "confidence": alert.confidence, "cweid": alert.cweid,
                "classification": classification, "features": features,
                "instances": [
                    {"url": getattr(r, "url", ""), "parameter": getattr(r, "parameter", ""),
                     "payload": getattr(r, "payload", ""),
                     "reflection_detected": getattr(r, "reflection_detected", False),
                     "executed": getattr(r, "executed", False),
                     "confirmed_xss": getattr(r, "confirmed_xss", False)}
                    for r in instance_validations
                ],
            })
        except Exception as e:
            print(f"[ERROR] Skipping alert: {e}")
            continue

    # 5. Reports
    os.makedirs(os.path.dirname(validation_output_path), exist_ok=True)
    with open(validation_output_path, "w", encoding="utf-8") as f:
        json.dump(validation_export, f, indent=4)

    export_csv(validation_export, os.path.join(project_root, "reports", f"{date_str}.csv"))
    export_html(validation_export, os.path.join(project_root, "reports", f"{date_str}.html"))

    generate_full_report(
        target_url=direct_url,
        total_zap_alerts=len(findings),
        alerts=validation_export,
        scan_date=date_str,
        execution_time=f"{round(time.time() - start_time, 2)} seconds",
        zap_version="2.17.0",
        output_dir=os.path.join(project_root, "reports"),
    )


if __name__ == "__main__":
    main()