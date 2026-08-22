"""All report generation: raw reports, CSV/HTML exports, console summary, JSON."""
import json
import os
from typing import Any, Dict, List

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()


# --------------------------------------------------------------------------- #
# Raw ZAP report
# --------------------------------------------------------------------------- #
def save_raw_report(raw_json_data: Dict[str, Any], path: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(raw_json_data, f, indent=2)


# --------------------------------------------------------------------------- #
# CSV / HTML exports of validation results
# --------------------------------------------------------------------------- #
def export_csv(validation_export: List[Dict[str, Any]], path: str) -> None:
    import csv
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["name", "risk", "confidence", "cweid", "label", "score",
                         "instances", "confirmed", "reflected"])
        for a in validation_export:
            inst = a.get("instances", [])
            writer.writerow([
                a.get("name"), a.get("risk"), a.get("confidence"), a.get("cweid"),
                a.get("classification", {}).get("label"),
                a.get("classification", {}).get("score"),
                len(inst),
                sum(1 for i in inst if i.get("confirmed_xss")),
                sum(1 for i in inst if i.get("reflection_detected")),
            ])


def export_html(validation_export: List[Dict[str, Any]], path: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    rows = ""
    for a in validation_export:
        c = a.get("classification", {})
        rows += (f"<tr><td>{a.get('name')}</td><td>{c.get('label')}</td>"
                 f"<td>{c.get('score')}</td><td>{len(a.get('instances', []))}</td></tr>\n")

    html = f"""<html><head><title>XSS Validation Report</title></head><body>
<h1>XSS Validation Report</h1>
<table border="1"><tr><th>Alert</th><th>Label</th><th>Score</th><th>Instances</th></tr>
{rows}</table></body></html>"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(html)


# --------------------------------------------------------------------------- #
# Legacy wrapper (kept so old main.py keeps working)
# --------------------------------------------------------------------------- #
def append_to_labeled_dataset(dataset_path, scan_id, target_url, security_level,
                              alert, features, classification,
                              instance_url, instance_param) -> None:
    from dataset import append_rows
    from urllib.parse import urlparse

    row = {
        "scan_id": scan_id,
        "target": target_url,
        "security_level": security_level,
        "path": urlparse(instance_url).path,
        "method": features.get("method", "GET"),
        "parameter": instance_param,
        "score": classification.get("score"),
        "predicted_label": classification.get("label"),
        "ground_truth": "UNLABELED",
    }
    row.update(features)
    append_rows([row], dataset_path)


# --------------------------------------------------------------------------- #
# Final consolidated console + JSON report (formerly report_writer.py)
# --------------------------------------------------------------------------- #
def generate_full_report(target_url: str, total_zap_alerts: int,
                         alerts: List[Dict[str, Any]], scan_date: str,
                         execution_time: str, zap_version: str,
                         output_dir: str) -> str:
    os.makedirs(output_dir, exist_ok=True)

    # --- Alert summary table ---
    table = Table(title="XSS Validator - Alert Summary")
    table.add_column("Alert")
    table.add_column("Score", justify="right")
    table.add_column("Label")
    table.add_column("Executed", justify="center")
    table.add_column("Reflected", justify="center")

    for a in alerts:
        inst = a.get("instances", [])
        table.add_row(
            a.get("name", ""),
            str(a.get("classification", {}).get("score", 0)),
            a.get("classification", {}).get("label", ""),
            "YES" if any(i.get("confirmed_xss") for i in inst) else "NO",
            "YES" if any(i.get("reflection_detected") for i in inst) else "NO",
        )
    console.print(table)

    # --- Top 3 highest risk ---
    top = Table(title="Top 3 Highest-Risk Alerts")
    top.add_column("Rank")
    top.add_column("Alert Name")
    top.add_column("Score", justify="right")
    top.add_column("Label")
    for rank, a in enumerate(
            sorted(alerts, key=lambda x: x.get("classification", {}).get("score", 0),
                   reverse=True)[:3], 1):
        top.add_row(f"#{rank}", a.get("name", ""),
                    str(a.get("classification", {}).get("score", 0)),
                    a.get("classification", {}).get("label", ""))
    console.print(top)

    # --- Analytics summary panel ---
    scores = [a.get("classification", {}).get("score", 0) for a in alerts]
    high = sum(1 for s in scores if 70 <= s <= 100)
    medium = sum(1 for s in scores if 40 <= s <= 69)
    low = sum(1 for s in scores if s < 40)
    avg = round(sum(scores) / len(scores), 2) if scores else 0.0

    console.print(Panel(
        f"Target URL: {target_url}\nScan Date: {scan_date}\n"
        f"Execution Time: {execution_time}\nZAP Version: {zap_version}\n"
        f"ZAP Alerts Scanned: {total_zap_alerts}\n\n"
        f"Total Alerts Validated: {len(alerts)}\nAverage Score: {avg}\n\n"
        f"Confidence Distribution\n"
        f"  High Confidence (70-100): {high} alerts\n"
        f"  Medium Confidence (40-69): {medium} alerts\n"
        f"  Low Confidence (0-39): {low} alerts",
        title="Scan & Analytics Summary"))

    report_path = os.path.join(output_dir, "report.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump({
            "target_url": target_url,
            "scan_date": scan_date,
            "execution_time": execution_time,
            "zap_version": zap_version,
            "total_zap_alerts": total_zap_alerts,
            "alerts": alerts,
        }, f, indent=2)

    return report_path