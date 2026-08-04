import urllib.parse
from typing import Dict, Any, Optional
from playwright.sync_api import sync_playwright

BASE_URL = "http://localhost:4280"

def _login_dvwa(page, base_url: str = BASE_URL) -> None:
    """
    Authenticates with DVWA and sets the security context to 'low'.
    """
    try:
        page.goto(f"{base_url}/login.php", wait_until="domcontentloaded", timeout=5000)
        
        # Fill login form if prompted
        if page.locator("input[name='username']").count() > 0:
            page.fill("input[name='username']", "admin")
            page.fill("input[name='password']", "password")
            page.click("input[name='Login']")
            
        # Set security level cookie
        page.context.add_cookies([
            {"name": "security", "value": "low", "url": base_url}
        ])
    except Exception as e:
        print(f"[!] DVWA authentication error: {e}")

def validate_execution(alert: Dict[str, Any], payload: Optional[str] = None) -> Dict[str, Any]:
    """
    Validates dynamic execution of an XSS payload using Playwright.
    
    :param alert: Dictionary containing alert details (url, method, parameter, reflection state, etc.)
    :param payload: Optional payload string override
    :return: Dictionary containing reflection, execution status, and marker.
    """
    method = alert.get("method", "GET").upper()
    target_url = alert.get("url", "")
    active_payload = payload or alert.get("payload", "")
    marker = alert.get("marker", "XSS_MARKER")
    
    # Check if reflection was previously detected
    reflection_status = alert.get("reflection", True)

    # -------------------------------------------------------------
    # 1. POST Request Handling (Unsupported in this phase)
    # -------------------------------------------------------------
    if method == "POST":
        # Documented fallback as specified in the roadmap
        return {
            "reflection": "YES" if reflection_status else "NO",
            "executed": "UNSUPPORTED (Reflection Handled)",
            "marker": marker,
            "note": "POST execution confirmation currently unsupported"
        }

    # -------------------------------------------------------------
    # 2. GET Request Handling (Playwright Browser Verification)
    # -------------------------------------------------------------
    executed = False

    # Ensure payload is embedded in target URL if not already present
    if active_payload and active_payload not in target_url:
        param = alert.get("parameter", "name")
        encoded_payload = urllib.parse.quote(active_payload)
        delimiter = "&" if "?" in target_url else "?"
        target_url = f"{target_url}{delimiter}{param}={encoded_payload}"

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context()
        page = context.new_page()

        # Listen for JavaScript dialogs (Alerts / Prompts / Confirms)
        def handle_dialog(dialog):
            nonlocal executed
            executed = True
            dialog.accept()

        page.on("dialog", handle_dialog)

        try:
            # Step A: Login & session setup (Only attempt if targeting DVWA)
            if "4280" in target_url or "dvwa" in target_url.lower():
                _login_dvwa(page, BASE_URL)

            # Step B: Open target URL with injected payload
            page.goto(target_url, wait_until="domcontentloaded", timeout=5000)
            page.wait_for_timeout(1000)

        except Exception as e:
            print(f"[!] Playwright execution check error: {e}")
        finally:
            browser.close()

    return {
        "reflection": "YES" if reflection_status else "NO",
        "executed": "YES" if executed else "NO",
        "marker": marker
    }