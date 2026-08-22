"""Juice Shop adapter: register + login for a JWT, inject via Replacer."""
import uuid
import requests
from .base import TargetAdapter


class JuiceShopTarget(TargetAdapter):
    name = "juiceshop"
    RULE_NAME = "JuiceShop_Auth_Header"

    def authenticate(self) -> dict:
        print("[INFO] Registering and logging into Juice Shop...")
        session = requests.Session()
        email = f"test_{uuid.uuid4().hex[:8]}@test.com"
        password = "password123"

        try:
            session.post(f"{self.direct_url}/api/Users/", json={
                "email": email, "password": password, "passwordRepeat": password,
                "securityQuestion": {"id": 1}, "securityAnswer": "test"})
        except Exception as e:
            print(f"[WARNING] Registration might have failed: {e}")

        res = session.post(f"{self.direct_url}/rest/user/login",
                           json={"email": email, "password": password})
        if res.status_code == 200:
            token = res.json().get("authentication", {}).get("token")
            if token:
                print("[OK] Juice Shop login successful. JWT token extracted.")
                return {"token": token}
        raise Exception(f"Juice Shop authentication failed. Status: {res.status_code}")

    def install_zap_auth(self, zap, auth) -> None:
        try:
            zap.replacer.remove_rule(self.RULE_NAME)
        except Exception:
            pass
        zap.replacer.add_rule(
            description=self.RULE_NAME, enabled="true", matchtype="REQ_HEADER",
            matchregex="false", matchstring="Authorization",
            replacement=f"Bearer {auth['token']}")
        print("[INFO] JWT token injected into ZAP Replacer rules.")

    def cleanup_zap(self, zap) -> None:
        try:
            zap.replacer.remove_rule(self.RULE_NAME)
        except Exception:
            pass

    def build_proxied_session(self, auth):
        s = super().build_proxied_session(auth)
        if auth.get("token"):
            s.headers.update({"Authorization": f"Bearer {auth['token']}"})
        return s

    def build_validation_session(self, auth):
        s = super().build_validation_session(auth)
        if auth.get("token"):
            s.headers.update({"Authorization": f"Bearer {auth['token']}"})
        return s