import sys
import os
from pathlib import Path
import requests

# Ensure 'src' is in Python path
src_dir = str(Path(__file__).parent / "src")
if src_dir not in sys.path:
    sys.path.insert(0, src_dir)

from parser import Alert, AlertInstance
from validator import validate_alert
from zap_orchestrator import login_and_get_session

def run_verification():
    target_url = "http://localhost:4280"
    
    # 1. Authenticate with DVWA to obtain session cookie
    print("[*] Logging in to DVWA...")
    session = requests.Session()
    try:
        phpsessid = login_and_get_session(target_url, "admin", "password")
        session.cookies.set("PHPSESSID", phpsessid)
        session.cookies.set("security", "low")
    except Exception as e:
        print(f"[!] Authentication warning: {e}")

    # 2. Construct valid Alert object for xss_r GET test
    test_alert = Alert(
        name="Reflected Cross-Site Scripting (XSS)",
        risk="High",
        confidence="High",
        cweid="79",
        instances=[
            AlertInstance(
                uri="http://localhost:4280/vulnerabilities/xss_r/",
                method="GET",
                param="name",
                evidence="<script>alert(1)</script>"
            )
        ]
    )

    print(f"[*] Testing validate_alert() against: {test_alert.instances[0].uri}")
    
    # 3. Execute validate_alert with both required parameters
    results = validate_alert(session, test_alert)

    # 4. Print results
    for iv in results:
        inst = iv["instance"]
        res_list = iv["results"]
        reflected_count = sum(1 for r in res_list if r.reflected)
        executed_count = iv.get("executed_count", 0)
        executed_status = iv.get("executed", "NO")

        print("\n--- Pipeline Verification Output ---")
        print(f"URL: {inst.uri}")
        print(f"Method: {inst.method}")
        print(f"Reflected Count: {reflected_count}/{len(res_list)}")
        print(f"Executed Status: {executed_status}")
        print(f"Executed Count:  {executed_count}")

        if reflected_count > 0 and executed_count > 0:
            print("\n[+] SUCCESS! Reflection and Playwright GET Execution confirmed through validate_alert().")
            print("[+] Day 4 task is officially complete!")
        else:
            print("\n[-] Verification failed. Ensure DVWA container is running on port 4280.")

if __name__ == "__main__":
    run_verification()