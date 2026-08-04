import json
import os
import csv
from typing import Any, List, Dict


def save_raw_report(data: dict, output_path: str) -> None:
    """Saves the raw JSON report directly received from ZAP API."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)


def save_summary_report(parsed_results: List[Any], output_path: str) -> None:
    """Saves a structured JSON file containing only parsed XSS findings."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    summary_data = []
    for alert in parsed_results:
        alert_dict = {
            "name": alert.name,
            "risk": alert.risk,
            "confidence": alert.confidence,
            "cweid": alert.cweid,
            "instances": [],
        }
        for inst in alert.instances:
            alert_dict["instances"].append({
                "method": inst.method,
                "uri": inst.uri,
                "param": inst.param,
                "evidence": inst.evidence
            })
        summary_data.append(alert_dict)

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(summary_data, f, indent=4)


def export_csv(parsed_results: List[Any], output_path: str) -> None:
    """Exports the parsed findings to a CSV file."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Vulnerability", "Risk", "Confidence", "Method", "URL", "Parameter", "Evidence", "CWE"])
        
        for alert in parsed_results:
            for inst in alert.instances:
                writer.writerow([
                    alert.name, alert.risk, alert.confidence, 
                    inst.method, inst.uri, inst.param, inst.evidence, alert.cweid
                ])


def export_html(parsed_results: List[Any], output_path: str) -> None:
    """Exports the parsed findings to an HTML table."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    
    html = """
    <html>
    <head>
        <title>ZAP Scan Report</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 20px; }
            table { border-collapse: collapse; width: 100%; }
            th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
            th { background-color: #f2f2f2; }
        </style>
    </head>
    <body>
        <h2>Scan Results</h2>
        <table>
            <tr>
                <th>Vulnerability</th><th>Risk</th><th>Confidence</th>
                <th>Method</th><th>URL</th><th>Parameter</th>
                <th>Evidence</th><th>CWE</th>
            </tr>
    """
    
    for alert in parsed_results:
        for inst in alert.instances:
            html += f"""
            <tr>
                <td>{alert.name}</td><td>{alert.risk}</td><td>{alert.confidence}</td>
                <td>{inst.method}</td><td>{inst.uri}</td><td>{inst.param}</td>
                <td>{inst.evidence}</td><td>{alert.cweid}</td>
            </tr>
            """
            
    html += """
        </table>
    </body>
    </html>
    """
    
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)


def print_terminal_summary(parsed_results: List[Any]) -> None:
    """Prints a formatted summary in the terminal."""
    for alert in parsed_results:
        for inst in alert.instances:
            print(f"\n{alert.name}")
            print(f"\nRisk : {alert.risk}")
            print(f"\nConfidence : {alert.confidence}")
            print(f"\nURL :\n{inst.uri}")
            print(f"\nParameter :\n{inst.param}")
            print(f"\nEvidence :\n{inst.evidence}")
            print(f"\nCWE :\n{alert.cweid}\n")
def print_execution_report(result: Dict[str, Any]) -> None:
    """Prints the structured output matching the project specifications."""
    print(f"Reflection:\n{result['reflection']}\n")
    print(f"Executed:\n{result['executed']}\n")
    print(f"Marker:\n{result['marker']}\n")