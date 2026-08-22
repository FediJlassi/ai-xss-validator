"""Config-driven adapter: works for ANY app, auth optional."""
from urllib.parse import urljoin
from .base import TargetAdapter


class GenericTarget(TargetAdapter):
    name = "generic"

    def authenticate(self) -> dict:
        login_url = self.target_cfg.get("login_url")
        if not login_url or not self.username:
            return {}                      # <- credentials absent → skip auth

        session = requests.Session()
        fields = {
            self.target_cfg.get("username_field", "username"): self.username,
            self.target_cfg.get("password_field", "password"): self.password,
        }
        fields.update(self.target_cfg.get("extra_login_fields") or {})

        resp = session.post(
            urljoin(self.direct_url + "/", login_url), data=fields, timeout=10
        )
        resp.raise_for_status()
        return {"cookies": session.cookies.get_dict()}

    def install_zap_auth(self, zap, auth: dict) -> None:
        cookies = auth.get("cookies") or {}
        if not cookies:
            return
        site, session_name = self.zap_url, "generic_auth_session"
        zap.httpsessions.create_empty_session(site, session_name)
        for cookie_name, cookie_value in cookies.items():
            zap.httpsessions.add_session_token(site, cookie_name)
            zap.httpsessions.set_session_token_value(
                site, session_name, cookie_name, cookie_value
            )
        zap.httpsessions.set_active_session(site, session_name)

    def build_validation_session(self, auth: dict):
        session = super().build_validation_session(auth)
        for name, value in (auth.get("cookies") or {}).items():
            session.cookies.set(name, value)
        return session