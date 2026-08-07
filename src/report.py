import csv
import html
import json
import os
from typing import Any, Dict, List


def save_raw_report(data: dict, output_path: str) -> None:
  """Saves the raw JSON report directly received from ZAP API."""
  os.makedirs(os.path.dirname(output_path), exist_ok=True)
  with open(output_path, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=4)


def export_csv(parsed_results: List[dict], output_path: str) -> None:
  """Exports the parsed and validated findings to a CSV file."""
  os.makedirs(os.path.dirname(output_path), exist_ok=True)

  with open(output_path, "w", newline="", encoding="utf-8") as f:
    writer = csv.writer(f)
    writer.writerow([
        "Alert Name",
        "Risk",
        "Classification",
        "Score",
        "Method",
        "URL",
        "Parameter",
        "Payload",
        "Executed",
    ])

    for alert in parsed_results:
      name = alert.get("name", "Unknown")
      risk = alert.get("risk", "Unknown")

      classification = alert.get("classification", {})
      label = classification.get("label", "Unknown")
      score = classification.get("score", 0)

      instances = alert.get("instances", [])
      for inst in instances:
        # Fallback logic to ensure method is never blank
        method = (
            inst.get("method")
            or alert.get("method")
            or alert.get("features", {}).get("method", "GET")
        )

        writer.writerow([
            name,
            risk,
            label,
            score,
            method,
            inst.get("url", inst.get("uri", "")),
            inst.get("parameter", inst.get("param", "")),
            inst.get("payload", inst.get("evidence", "")),
            inst.get("executed", False),
        ])


def export_html(parsed_results: List[dict], output_path: str) -> None:
  """Exports the parsed and validated findings to an HTML table."""
  os.makedirs(os.path.dirname(output_path), exist_ok=True)

  html_content = """
    <html>
    <head>
        <title>XSS Validator Report</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 20px; }
            table { border-collapse: collapse; width: 100%; }
            th, td { border: 1px solid #ddd; padding: 8px; text-align: left; word-break: break-all; }
            th { background-color: #f2f2f2; }
            code { background-color: #f4f4f4; padding: 2px 5px; border-radius: 3px; font-family: monospace; }
        </style>
    </head>
    <body>
        <h2>Validation Results</h2>
        <table>
            <tr>
                <th>Alert Name</th><th>Risk</th><th>Classification</th><th>Score</th>
                <th>Method</th><th>URL</th><th>Parameter</th><th>Payload</th><th>Executed</th>
            </tr>
    """

  for alert in parsed_results:
    name = alert.get("name", "Unknown")
    risk = alert.get("risk", "Unknown")

    classification = alert.get("classification", {})
    label = classification.get("label", "Unknown")
    score = classification.get("score", 0)

    instances = alert.get("instances", [])
    for inst in instances:
      # Fallback logic to ensure method is never blank
      method = (
          inst.get("method")
          or alert.get("method")
          or alert.get("features", {}).get("method", "GET")
      )

      payload = inst.get("payload", inst.get("evidence", ""))

      # Escape special characters so script tags display as readable text
      safe_url = html.escape(str(inst.get("url", inst.get("uri", ""))))
      safe_param = html.escape(
          str(inst.get("parameter", inst.get("param", "")))
      )
      safe_payload = html.escape(str(payload))

      html_content += f"""
            <tr>
                <td>{name}</td><td>{risk}</td><td>{label}</td><td>{score}</td>
                <td>{method}</td><td>{safe_url}</td>
                <td>{safe_param}</td><td><code>{safe_payload}</code></td><td>{inst.get("executed", False)}</td>
            </tr>
            """

  html_content += """
        </table>
    </body>
    </html>
    """

  with open(output_path, "w", encoding="utf-8") as f:
    f.write(html_content)