"""Contract between the generic pipeline and one specific application."""
from abc import ABC
import requests



class TargetAdapter(ABC):
    """The orchestrator ONLY talks to this interface."""

    name = "base"

    def __init__(self, config: dict):
        self.config = config
        self.target_cfg = config.get("target", {})
        self.direct_url = str(self.target_cfg.get("url", "")).strip().rstrip("/")

        default_zap = (
            self.direct_url
            .replace("127.0.0.1", "host.docker.internal")
            .replace("localhost", "host.docker.internal")
        )
        self.zap_url = str(self.target_cfg.get("zap_url", default_zap)).strip().rstrip("/")

        creds = config.get("credentials", {}) or {}
        self.username = str(creds.get("username", "") or "")
        self.password = str(creds.get("password", "") or "")

    # ---------------- optional lifecycle hooks ----------------
    def authenticate(self) -> dict:
        """Login if needed. Return artifacts (cookies / token). Default: none."""
        return {}

    def install_zap_auth(self, zap, auth: dict) -> None:
        """Replacer rules / HttpSessions / anti-CSRF knowledge. Default: none."""

    def cleanup_zap(self, zap) -> None:
        """Remove temporary ZAP rules after the scan. Default: none."""

    def discover_endpoints(self, auth: dict = None) -> list:
        """Endpoints to seed. Default: config seed_endpoints (+ optional crawler)."""
        endpoints = [dict(ep) for ep in (self.target_cfg.get("seed_endpoints") or [])]
        
        if self.target_cfg.get("use_crawler"):
            from crawler import discover_dvwa_parameters  # Fallback for generic if needed
            # Pass the auth dict (or empty dict) to build a session with cookies
            session = self.build_validation_session(auth or {})
            endpoints += discover_dvwa_parameters(session, self.direct_url)
            
        return endpoints
    def scan_exclusions(self) -> list:
        return []

    def verify_auth(self, zap, proxy: str, auth: dict) -> None:
        """Raise if ZAP-side authentication is broken. Default: do nothing."""

    # ---------------- session factories ----------------
    def build_proxied_session(self, auth: dict) -> requests.Session:
        proxy = self.config.get("zap", {}).get("proxy", "http://127.0.0.1:8080")
        session = requests.Session()
        session.proxies = {"http": proxy, "https": proxy}
        if self.zap_url.startswith("https"):
            import urllib3
            urllib3.disable_warnings()
            session.verify = False
        return session

    def build_validation_session(self, auth: dict) -> requests.Session:
        return requests.Session()