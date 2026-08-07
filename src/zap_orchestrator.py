import os
import time
import json
import requests
from bs4 import BeautifulSoup
from zapv2 import ZAPv2

try:
    from crawler import discover_dvwa_parameters
except ImportError:
    from src.crawler import discover_dvwa_parameters


def login_and_get_session(target_url: str, username: str, password: str) -> str:
    """Logs into DVWA directly from local host (no proxy)."""
    print("[INFO] Logging into DVWA...")
    session = requests.Session()

    login_url = f"{target_url}/login.php"
    setup_url = f"{target_url}/setup.php"

    try:
        setup_res = session.get(setup_url)
        soup = BeautifulSoup(setup_res.text, "html.parser")
        token_elem = soup.find("input", {"name": "user_token"})
        token = token_elem["value"] if token_elem else ""
        session.post(setup_url, data={"create_db": "Create / Reset Database", "user_token": token})
    except Exception:
        pass

    res = session.get(login_url)
    soup = BeautifulSoup(res.text, "html.parser")
    token_elem = soup.find("input", {"name": "user_token"})
    token = token_elem["value"] if token_elem else ""

    session.post(
        login_url,
        data={"username": username, "password": password, "Login": "Login", "user_token": token},
    )

    index_res = session.get(f"{target_url}/index.php")
    if "Logout" not in index_res.text:
        raise Exception("Login failed (direct, no proxy)")

    sec_url = f"{target_url}/security.php"
    sec_res = session.get(sec_url)
    soup = BeautifulSoup(sec_res.text, "html.parser")
    sec_token_elem = soup.find("input", {"name": "user_token"})
    sec_token = sec_token_elem["value"] if sec_token_elem else ""
    session.post(
        sec_url,
        data={"security": "low", "seclev_submit": "Submit", "user_token": sec_token},
    )

    phpsessid = session.cookies.get("PHPSESSID")
    print("[OK] Login successful")
    return phpsessid


def force_session_via_httpsessions(zap: ZAPv2, target_url: str, phpsessid: str) -> str:
    site = target_url
    session_name = "dvwa_auth_session"
    try:
        existing = zap.httpsessions.sessions(site)
        if isinstance(existing, list):
            for s in existing:
                zap.httpsessions.remove_session(site, s.get("name"))
    except Exception:
        pass

    zap.httpsessions.create_empty_session(site, session_name)
    zap.httpsessions.add_session_token(site, "PHPSESSID")
    zap.httpsessions.set_session_token_value(site, session_name, "PHPSESSID", phpsessid)
    zap.httpsessions.add_session_token(site, "security")
    zap.httpsessions.set_session_token_value(site, session_name, "security", "low")
    zap.httpsessions.set_active_session(site, session_name)
    return session_name


def verify_session_works(target_url: str, proxy: str) -> bool:
    fresh_session = requests.Session()
    fresh_session.proxies = {"http": proxy, "https": proxy}
    res = fresh_session.get(f"{target_url}/security.php")
    if "Logout" in res.text or "Security Level" in res.text:
        return True
    return False


def run_scan(config: dict, report_output_path: str) -> dict:
    direct_url = config["target"]["url"]
    is_dvwa = "4280" in direct_url or "dvwa" in direct_url.lower()
    
    # Read zap_url from config, or fallback to host.docker.internal replacement if missing
    zap_url = config["target"].get(
        "zap_url", 
        direct_url.replace("127.0.0.1", "host.docker.internal").replace("localhost", "host.docker.internal")
    )
    
    zap_proxy = config["zap"]["proxy"]
    username = config["credentials"]["username"]
    password = config["credentials"]["password"]

    zap = ZAPv2(proxies={"http": zap_proxy, "https": zap_proxy})
    zap.core.new_session(name="scan_session", overwrite=True)
    discovered_eps = []
    # 1. Authenticate directly from host
    if is_dvwa:
        print("[INFO] DVWA detected")
        phpsessid = login_and_get_session(direct_url, username, password)

        auth_session = requests.Session()
        auth_session.cookies.set("PHPSESSID", phpsessid)
        auth_session.cookies.set("security", "low")

        discovered_eps = discover_dvwa_parameters(auth_session, direct_url)

    else:
        print(f"[INFO] Non-DVWA target detected - skipping authentication")
        auth_session = requests.Session()
    # Inject YAML seeds dynamically (Target Agnostic)
    yaml_seeds = config["target"].get("seed_endpoints", [])
    if yaml_seeds:
        print(f"[INFO] Injecting {len(yaml_seeds)} seed endpoint(s) from config")
        discovered_eps.extend(yaml_seeds)

    # 2. Register site in ZAP using Docker URL
    zap.core.access_url(zap_url, followredirects=True)
    time.sleep(1)
    if is_dvwa:
        force_session_via_httpsessions(zap, zap_url, phpsessid)

    if is_dvwa:
        zap.spider.exclude_from_scan(".*logout.php.*")
        zap.spider.exclude_from_scan(".*setup.php.*")
        zap.ascan.exclude_from_scan(".*logout.php.*")
        zap.ascan.exclude_from_scan(".*setup.php.*")

    if is_dvwa:
        if not verify_session_works(zap_url, zap_proxy):
            raise Exception("Authentication verification failed.")
    
    context_name = "Scan_Context"
    context_id = zap.context.new_context(context_name)
    zap.context.include_in_context(context_name, f"{zap_url}.*")
    if is_dvwa:
        zap.context.exclude_from_context(context_name, ".*logout.php.*")
        zap.context.exclude_from_context(context_name, ".*setup.php.*")
    
    # 3. Spidering Phase based on config toggles
    if config["scan"]["spider"]:
        print("[INFO] Spider started")
        spider_id = zap.spider.scan(zap_url, contextname=context_name)
        while int(zap.spider.status(spider_id)) < 100:
            time.sleep(2)
        print(f"[OK] {len(zap.spider.results(spider_id))} URLs found")

    if config["scan"]["ajax"]:
        print("[INFO] AJAX Spider")
        zap.ajaxSpider.scan(zap_url, inscope=True, contextname=context_name)
        while zap.ajaxSpider.status == 'running':
            time.sleep(2)
        print("[OK] Complete")

    # Prime tree using Docker URL
    proxied_session = requests.Session()
    proxied_session.proxies = {"http": zap_proxy, "https": zap_proxy}
    # Prime tree using Docker URL
    proxied_session = requests.Session()
    proxied_session.proxies = {"http": zap_proxy, "https": zap_proxy}
    
    for ep in discovered_eps:
        try:
            target = f"{zap_url}{ep['url']}"
            params = {p: "zaptest" for p in ep["params"]}
            params["Submit"] = "Submit"
            if ep["method"] == "GET":
                proxied_session.get(target, params=params, timeout=5)
            else:
                proxied_session.post(target, data=params, timeout=5)
        except Exception:
            pass
    time.sleep(2)

    # 4. Active Scan based on config toggle
    if config["scan"]["active"]:
        print("[INFO] Active Scan")
        ascan_id = zap.ascan.scan(zap_url, recurse=True, contextid=context_id)
        while int(zap.ascan.status(ascan_id)) < 100:
            time.sleep(5)
        print("[OK] Complete")
        
        while int(zap.pscan.records_to_scan) > 0:
            time.sleep(2)

    # 5. Save report
    raw_json = zap.core.jsonreport()
    os.makedirs(os.path.dirname(report_output_path), exist_ok=True)
    with open(report_output_path, "w", encoding="utf-8") as f:
        f.write(raw_json)

    return json.loads(raw_json)