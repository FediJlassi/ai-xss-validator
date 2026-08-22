import json
import os
from dataclasses import dataclass, field
from typing import List, Dict, Any


@dataclass
class AlertInstance:
    uri: str
    method: str
    param: str
    evidence: str


@dataclass
class Alert:
    name: str
    risk: str
    confidence: str  
    cweid: str
    xss_type: str = "Reflected"  # Added field to track XSS type
    instances: List[AlertInstance] = field(default_factory=list)
def flatten_alerts(alerts):
    """One finding per unique (path, method, param)."""
    from urllib.parse import urlparse
    findings = []
    for alert in alerts:
        grouped = {}
        for inst in alert.instances:
            key = (urlparse(inst.uri).path, inst.method, inst.param)
            grouped.setdefault(key, {"alert": alert, "sample_uri": inst.uri,
                                     "path": key[0], "method": key[1],
                                     "param": key[2], "instances": []})
            grouped[key]["instances"].append(inst)
        findings.extend(grouped.values())
    return findings


def parse_zap_report(json_data: Dict[str, Any]) -> List[Alert]:
    xss_alerts: List[Alert] = []

    sites = json_data.get("site", [])
    if isinstance(sites, dict):
        sites = [sites]

    for site in sites:
        for alert_data in site.get("alerts", []):
            name = alert_data.get("name", "")
            cwe_id = str(alert_data.get("cweid", ""))
            plugin_id = str(alert_data.get("pluginid", ""))
            
            # Map ZAP plugin IDs to XSS types
            xss_type_map = {
                "40012": "Reflected",
                "40014": "Stored",
                "40016": "Stored",
                "40026": "DOM"
            }
            
            # Check if it's CWE-79 and matches one of our target XSS plugins
            if cwe_id == "79" and plugin_id in xss_type_map:
                detected_type = xss_type_map[plugin_id]
                
                # --- DEDUPLICATION LOGIC ---
                instances_list = []
                seen_instances = set()

                for inst in alert_data.get("instances", []):
                    uri = inst.get("uri", "")
                    method = inst.get("method", "")
                    param = inst.get("param", "")

                    # Uniqueness signature: URI + Method + Parameter
                    instance_key = (uri, method, param)

                    if instance_key not in seen_instances:
                        seen_instances.add(instance_key)
                        instances_list.append(
                            AlertInstance(
                                uri=uri,
                                method=method,
                                param=param,
                                evidence=inst.get("evidence", ""),
                            )
                        )
                # --------------------------------------------------------
                
                # Risk often comes back as "High (Medium)", we just want "High"
                raw_risk = alert_data.get("riskdesc", alert_data.get("risk", ""))
                clean_risk = raw_risk.split(" ")[0] if raw_risk else "High"
                
                xss_alerts.append(Alert(
                    name=name,
                    risk=clean_risk,
                    confidence=alert_data.get("confidence", "Medium"),
                    cweid=cwe_id,
                    xss_type=detected_type,  # Inject the tagged type
                    instances=instances_list,
                ))

    return xss_alerts


if __name__ == "__main__":
    report_path = os.path.join(os.getcwd(), "data", "dvwa_scan.json")

    if os.path.exists(report_path):
        with open(report_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        results = parse_zap_report(data)

        for alert in results:
            for inst in alert.instances:
                print(f"\n{alert.name}")
                print(f"\nType : {alert.xss_type}")
                print(f"\nRisk : {alert.risk}")
                print(f"\nConfidence : {alert.confidence}")
                print(f"\nURL :\n{inst.uri}")
                print(f"\nParameter :\n{inst.param}")
                print(f"\nEvidence :\n{inst.evidence}")
                print(f"\nCWE :\n{alert.cweid}\n")
    else:
        print(f"[ERROR] Report file not found at {report_path}")