"""
Report writer for the XSS Validator pipeline.
Consumes enriched alert objects produced by main.py and produces:
  * a hierarchical JSON report at reports/report.json
  * a styled Rich console summary (table + statistics panel + top 3)
"""
from __future__ import annotations
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

DEFAULT_REPORT_DIR = Path("reports")
DEFAULT_REPORT_FILENAME = "report.json"

_LABEL_STYLES: dict[str, str] = {
    "True Positive": "bold green",
    "Needs Review": "bold yellow",
    "Likely False Positive": "bold red",
}

def write_json_report(
    target_url: str,
    scan_date: str,
    total_zap_alerts: int,
    alerts: Sequence[Mapping[str, Any]],
    execution_time: str = "N/A",
    zap_version: str = "2.15.0",
    output_path: Path | str = DEFAULT_REPORT_DIR / DEFAULT_REPORT_FILENAME,
) -> Path:
    """Write the structured JSON report to disk and return its path."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    report = {
        "scan_information": {
            "target_url": target_url,
            "scan_date": scan_date,
            "execution_time": execution_time,
            "zap_version": zap_version,
            "total_zap_alerts": total_zap_alerts,
        },
        "alerts": [dict(alert) for alert in alerts],
    }

    with path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
        fh.write("\n")

    return path

def print_console_summary(
    target_url: str,
    scan_date: str,
    total_zap_alerts: int,
    alerts: Sequence[Mapping[str, Any]],
    execution_time: str = "N/A",
    zap_version: str = "2.17.0",
    console: Console | None = None,
) -> None:
    """Print the Rich table, Top 3, and statistics panel to the console safely."""
    console = console or Console()

    # 1. Main Alert Table
    table = Table(
        title="XSS Validator - Alert Summary",
        title_style="bold cyan",
        header_style="bold white",
        show_lines=True,
        expand=True,
    )
    table.add_column("Alert", overflow="fold", ratio=3)
    table.add_column("Score", justify="right", ratio=1)
    table.add_column("Label", ratio=2)
    table.add_column("Executed", justify="center", ratio=1)
    table.add_column("Reflected", justify="center", ratio=1)

    for alert in alerts:
        # Fallback support for "feature_vector" or "features"
        features = alert.get("feature_vector") or alert.get("features") or {}
        classification = alert.get("classification", {})
        
        label = classification.get("label", "Unknown")
        score = classification.get("score", 0)
        
        # Safe boolean checks
        executed = features.get("execution_confirmed", alert.get("executed", False))
        num_reflected = features.get("num_payloads_reflected", 0)
        reflected = num_reflected > 0 or alert.get("reflected", False)

        table.add_row(
            Text(alert.get("name", "Unnamed Alert"), style="white"),
            Text(str(score), style="bold cyan"),
            Text(label, style=_LABEL_STYLES.get(label, "bold white")),
            Text("YES" if executed else "NO", style="bold green" if executed else "bold red"),
            Text("YES" if reflected else "NO", style="bold green" if reflected else "bold red"),
        )

    # 2. Analytics & Confidence Distribution
    scores = [alert.get("classification", {}).get("score", 0) for alert in alerts]
    
    low_risk = sum(1 for s in scores if s < 40)
    med_risk = sum(1 for s in scores if 40 <= s < 70)
    high_risk = sum(1 for s in scores if s >= 70)
    
    average_score = round(sum(scores) / len(scores), 2) if scores else 0.0

    stats_lines = [
        f"[bold]Target URL:[/] {target_url}",
        f"[bold]Scan Date:[/] {scan_date}",
        f"[bold]Execution Time:[/] {execution_time}",
        f"[bold]ZAP Version:[/] {zap_version}",
        f"[bold]ZAP Alerts Scanned:[/] {total_zap_alerts}",
        "",
        f"[bold]Total Alerts Validated:[/] [cyan]{len(alerts)}[/]",
        f"[bold]Average Score:[/] [cyan]{average_score}[/]",
        "",
        "[bold underline]Confidence Distribution[/]",
        f"[green]High Confidence (70-100):[/] {high_risk} alerts",
        f"[yellow]Medium Confidence (40-69):[/] {med_risk} alerts",
        f"[red]Low Confidence (0-39):[/] {low_risk} alerts",
    ]

    panel = Panel(
        Group(*[Text.from_markup(line) for line in stats_lines]),
        title="[bold cyan]Scan & Analytics Summary[/]",
        border_style="cyan",
        padding=(1, 2),
    )

    # 3. Top 3 Highest Risk Alerts Table
    top_3_alerts = sorted(
        alerts, 
        key=lambda x: x.get("classification", {}).get("score", 0), 
        reverse=True
    )[:3]
    
    top3_table = Table(
        title="Top 3 Highest-Risk Alerts", 
        title_style="bold red", 
        header_style="bold white",
        show_lines=True, 
        expand=True
    )
    top3_table.add_column("Rank", justify="center", style="bold white")
    top3_table.add_column("Alert Name")
    top3_table.add_column("Score", justify="right", style="bold cyan")
    top3_table.add_column("Label")

    for idx, alert in enumerate(top_3_alerts):
        cls = alert.get("classification", {})
        score = cls.get("score", 0)
        label = cls.get("label", "Unknown")
        top3_table.add_row(
            f"#{idx + 1}",
            alert.get("name", "Unnamed Alert"),
            str(score),
            Text(label, style=_LABEL_STYLES.get(label, "bold white"))
        )

    # Print Everything
    console.print()
    console.print(table)
    console.print()
    if top_3_alerts:
        console.print(top3_table)
        console.print()
    console.print(panel)
    console.print()

def generate_full_report(
    target_url: str,
    total_zap_alerts: int,
    alerts: Sequence[Mapping[str, Any]],
    scan_date: str | None = None,
    execution_time: str = "N/A",
    zap_version: str = "2.15.0",
    output_dir: Path | str = DEFAULT_REPORT_DIR,
    console: Console | None = None,
) -> Path:
    """End-to-end entry point: write the JSON report and print the console summary."""
    scan_date = scan_date or datetime.now(timezone.utc).isoformat()
    output_path = Path(output_dir) / DEFAULT_REPORT_FILENAME

    write_json_report(
        target_url=target_url,
        scan_date=scan_date,
        total_zap_alerts=total_zap_alerts,
        alerts=alerts,
        execution_time=execution_time,
        zap_version=zap_version,
        output_path=output_path,
    )
    
    print_console_summary(
        target_url=target_url,
        scan_date=scan_date,
        total_zap_alerts=total_zap_alerts,
        alerts=alerts,
        execution_time=execution_time,
        zap_version=zap_version,
        console=console,
    )
    
    return output_path