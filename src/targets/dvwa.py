"""DVWA adapter. ALL DVWA knowledge lives here (login, CSRF, cookies, crawler)."""
import requests
from bs4 import BeautifulSoup
from .base import TargetAdapter


class DvwaTarget(TargetAdapter):
    name = "dvwa"

    # ---- login moved verbatim from zap_orchestrator.login_and_get_session ----
    def authenticate(self) -> dict:
        security_level = str(self.target_cfg.get("security_level", "low")).lower()
        phpsessid = self._login(security_level)
        return {"phpsessid": phpsessid, "security_level": security_level}

    def _login(self, security_level: str) -> str:
        print(f"[INFO] Logging into DVWA with security level: '{security_level}'...")
        session = requests.Session()
        login_url = f"{self.direct_url}/login.php"
        setup_url = f"{self.direct_url}/setup.php"

        try:
            setup_res = session.get(setup_url)
            token = self._token(setup_res.text)
            session.post(setup_url, data={"create_db": "Create / Reset Database",
                                          "user_token": token})
        except Exception:
            pass

        token = self._token(session.get(login_url).text)
        session.post(login_url, data={"username": self.username,
                                      "password": self.password,
                                      "Login": "Login", "user_token": token})
        if "Logout" not in session.get(f"{self.direct_url}/index.php").text:
            raise Exception("Login failed (direct, no proxy)")

        sec_url = f"{self.direct_url}/security.php"
        sec_token = self._token(session.get(sec_url).text)
        session.post(sec_url, data={"security": security_level,
                                    "seclev_submit": "Submit",
                                    "user_token": sec_token})
        print("[OK] Login successful")
        return session.cookies.get("PHPSESSID")

    @staticmethod
    def _token(html: str) -> str:
        elem = BeautifulSoup(html, "html.parser").find("input", {"name": "user_token"})
        return elem["value"] if elem else ""

    # ---- ZAP-side auth ----
    def install_zap_auth(self, zap, auth: dict) -> None:
        site, session_name = self.zap_url, "dvwa_auth_session"
        try:
            for s in zap.httpsessions.sessions(site) or []:
                zap.httpsessions.remove_session(site, s.get("name"))
        except Exception:
            pass

        zap.httpsessions.create_empty_session(site, session_name)
        zap.httpsessions.add_session_token(site, "PHPSESSID")
        zap.httpsessions.set_session_token_value(
            site, session_name, "PHPSESSID", auth["phpsessid"])
        zap.httpsessions.add_session_token(site, "security")
        zap.httpsessions.set_session_token_value(
            site, session_name, "security", auth["security_level"])
        zap.httpsessions.set_active_session(site, session_name)

        try:
            zap.acsrf.add_option_token("user_token")
            print("[INFO] Registered 'user_token' as Anti-CSRF token in ZAP.")
        except Exception as e:
            print(f"[WARNING] Failed to register anti-CSRF token: {e}")

    # Update the signature and pass auth to the crawler:
    def discover_endpoints(self, auth: dict = None) -> list:
        from crawler import discover_parameters
        
        # Build an authenticated session using the cookies from the login step
        session = self.build_validation_session(auth or {})
        
        # Start with any seeds defined in the YAML config
        endpoints = [dict(ep) for ep in (self.target_cfg.get("seed_endpoints") or [])]
        
        # Crawl DVWA to discover all the /vulnerabilities/... forms
        discovered = discover_parameters(session, self.direct_url)
        endpoints.extend(discovered)
        
        return endpoints

    def _phpsessid_or_none(self):
        return getattr(self, "_auth", {}).get("phpsessid", "")

    def scan_exclusions(self):
        return [".*logout\\.php.*", ".*setup\\.php.*"]

    def verify_auth(self, zap, proxy, auth) -> None:
        session = requests.Session()
        session.proxies = {"http": proxy, "https": proxy}
        session.cookies.set("PHPSESSID", auth["phpsessid"])
        session.cookies.set("security", auth["security_level"])
        res = session.get(f"{self.zap_url}/security.php", timeout=5)
        if "Logout" not in res.text and "Security Level" not in res.text:
            raise Exception("Authentication verification failed.")

    def build_proxied_session(self, auth):
        s = super().build_proxied_session(auth)
        s.cookies.set("PHPSESSID", auth.get("phpsessid", ""))
        s.cookies.set("security", auth.get("security_level", "low"))
        return s

    def build_validation_session(self, auth):
        s = super().build_validation_session(auth)
        
        # Clear any existing cookies to prevent conflicts
        s.cookies.clear()
        
        # Set them in the jar normally
        s.cookies.set("PHPSESSID", auth.get("phpsessid", ""))
        s.cookies.set("security", auth.get("security_level", "low"))
        
        # BULLETPROOF FALLBACK: Force them into the headers directly.
        # This bypasses requests' strict domain-scoping rules and guarantees 
        # the cookies are sent to 127.0.0.1, localhost, or host.docker.internal.
        s.headers.update({
            "Cookie": f"PHPSESSID={auth.get('phpsessid', '')}; security={auth.get('security_level', 'low')}"
        })
        
        return s