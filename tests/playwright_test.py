from playwright.sync_api import sync_playwright

BASE_URL = "http://localhost:4280"

def login_dvwa(page, base_url: str = BASE_URL):
    """
    Automates logging into DVWA and sets the security cookie to 'low'.
    """
    # 1. Navigate to login page
    page.goto(f"{base_url}/login.php")
    
    # 2. Fill login form (DVWA defaults)
    page.fill("input[name='username']", "admin")
    page.fill("input[name='password']", "password")
    page.click("input[name='Login']")
    
    # 3. Set DVWA security cookie to 'low'
    page.context.add_cookies([
        {"name": "security", "value": "low", "url": base_url}
    ])

def confirm_execution(url: str, timeout: int = 5000) -> bool:
    """
    Navigates to the specified URL using Playwright and checks if a browser dialog
    (such as an alert) is triggered.
    """
    dialog_detected = False

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context()
        page = context.new_page()

        # Set up dialog listener before navigation
        def handle_dialog(dialog):
            nonlocal dialog_detected
            dialog_detected = True
            dialog.accept()  # Close the alert so browser doesn't block

        page.on("dialog", handle_dialog)

        try:
            # Step 1: Authenticate and set security context
            login_dvwa(page, BASE_URL)

            # Step 2: Test the targeted URL
            page.goto(url, wait_until="domcontentloaded", timeout=timeout)
            
            # Allow time for scripts to execute on the page
            page.wait_for_timeout(1000)

        except Exception as e:
            print(f"[!] Navigation error or timeout: {e}")

        finally:
            browser.close()

    return dialog_detected


# --- Test / Verification Block ---
if __name__ == "__main__":
    # 1. Test a safe parameter (Should return False)
    safe_url = f"{BASE_URL}/vulnerabilities/xss_r/?name=User#"
    print(f"Testing safe URL... Result: {confirm_execution(safe_url)}")

    # 2. Test an injected parameter (Should return True)
    injected_url = f"{BASE_URL}/vulnerabilities/xss_r/?name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E#"
    print(f"Testing injected URL... Result: {confirm_execution(injected_url)}")