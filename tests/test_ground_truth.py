import sys
from pathlib import Path
import requests

# Resolve path to 'src'
src_dir = str(Path(__file__).parent.parent / "src")
if src_dir not in sys.path:
    sys.path.insert(0, src_dir)

from parser import Alert, AlertInstance
from validator import validate_alert

def run_ground_truth_test():
    session = requests.Session()
    payload = "<script>alert(1)</script>"

    print("\n================ GROUND TRUTH TEST ================")

    # 1. Test True Positive (/vuln)
    vuln_url = f"http://127.0.0.1:5000/vuln?name={payload}"
    alert_vuln = Alert(
        name="Cross-Site Scripting (Reflected)",
        risk="High",
        confidence="Medium",
        cweid="79",
        instances=[
            AlertInstance(
                uri=vuln_url,
                method="GET",
                param="name",
                evidence=payload
            )
        ]
    )
    res_vuln = validate_alert(session, alert_vuln)
    print(f"[+] /vuln (Expected: Executed=True)  -> Result: {res_vuln}")

    # 2. Test False Positive (/safe)
    safe_url = f"http://127.0.0.1:5000/safe?name={payload}"
    alert_safe = Alert(
        name="Cross-Site Scripting (Reflected)",
        risk="High",
        confidence="Medium",
        cweid="79",
        instances=[
            AlertInstance(
                uri=safe_url,
                method="GET",
                param="name",
                evidence=payload
            )
        ]
    )
    res_safe = validate_alert(session, alert_safe)
    print(f"[+] /safe (Expected: Executed=False) -> Result: {res_safe}")
    print("===================================================\n")

if __name__ == "__main__":
    run_ground_truth_test()