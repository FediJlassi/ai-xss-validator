"""Contract between the generic pipeline and one specific application."""
from abc import ABC
import requests

# Realistic browser User-Agent so public WAFs don't drop our requests
BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)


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
            from crawler import discover_parameters
            session = self.build_validation_session(auth or {})
            endpoints += discover_parameters(session, self.direct_url)
        return endpoints

    def scan_exclusions(self) -> list:
        return []

    def verify_auth(self, zap, proxy: str, auth: dict) -> None:
        """Raise if ZAP-side auth is broken. Default: do nothing."""

    # ---------------- session factories ----------------
    def build_proxied_session(self, auth: dict) -> requests.Session:
        """Session used for seeding THROUGH the ZAP proxy."""
        proxy = self.config.get("zap", {}).get("proxy", "http://127.0.0.1:8080")
        session = requests.Session()
        session.proxies = {"http": proxy, "https": proxy}
        session.headers.update({"User-Agent": BROWSER_UA})

        # HTTPS targets: trust ZAP's MITM certificate for the proxied session only
        if self.zap_url.startswith("https"):
            import urllib3
            urllib3.disable_warnings()
            session.verify = False

        # Inject auth cookies if the adapter provided any
        for name, value in (auth.get("cookies") or {}).items():
            session.cookies.set(name, value)

        return session

    def build_validation_session(self, auth: dict) -> requests.Session:
        """Session used by the validator. Goes DIRECT to the target (no proxy)."""
        session = requests.Session()
        session.headers.update({"User-Agent": BROWSER_UA})

        # Inject auth cookies if the adapter provided any
        for name, value in (auth.get("cookies") or {}).items():
            session.cookies.set(name, value)

        return session