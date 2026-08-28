"""Generic ZAP pipeline. Contains ZERO target-specific code."""
import json
import os
import time
import requests
from zapv2 import ZAPv2
from targets import build_target


class ScanOrchestrator:
    def __init__(self, config: dict):
        self.config = config
        self.scan_cfg = config.get("scan", {})
        self.zap_proxy = config.get("zap", {}).get("proxy", "http://127.0.0.1:8080")
        self.zap = ZAPv2(proxies={"http": self.zap_proxy, "https": self.zap_proxy})
        self.target = build_target(config)
        self.auth = {}

    # ------------------------------------------------------------------ #
    # public API
    # ------------------------------------------------------------------ #
    def run(self, raw_report_path: str) -> dict:
        zap = self.zap
        zap.core.new_session(name="scan_session", overwrite=True)

        # 1. Authentication (adapter)
        self.auth = self.target.authenticate()

        # 2. ZAP-side auth (replacer / httpsessions / anti-csrf)
        self.target.install_zap_auth(zap, self.auth)

        # 3. Discovery + seeding
        endpoints = self.target.discover_endpoints(self.auth)
        self._seed(endpoints)

        zap.core.access_url(self.target.zap_url, followredirects=True)
        time.sleep(1)

        # 4. Exclusions + auth verification
        for pattern in self.target.scan_exclusions():
            zap.spider.exclude_from_scan(pattern)
            zap.ascan.exclude_from_scan(pattern)
        self.target.verify_auth(zap, self.zap_proxy, self.auth)

        # 5. Context
        context_name = "Scan_Context"
        context_id = zap.context.new_context(context_name)
        zap.context.include_in_context(context_name, f"{self.target.zap_url}.*")
        for pattern in self.target.scan_exclusions():
            zap.context.exclude_from_context(context_name, pattern)

        # 6. Spiders
        if self.scan_cfg.get("spider"):
            print("[INFO] Spider started")
            spider_id = zap.spider.scan(self.target.zap_url, contextname=context_name)
            while int(zap.spider.status(spider_id)) < 100:
                time.sleep(2)
            print(f"[OK] {len(zap.spider.results(spider_id))} URLs found")

        if self.scan_cfg.get("ajax"):
            print("[INFO] AJAX Spider started")
            zap.ajaxSpider.scan(self.target.zap_url, inscope=True, contextname=context_name)
            while zap.ajaxSpider.status == "running":
                time.sleep(2)
            print("[OK] AJAX Spider complete")

        # 7. Active scan
        if self.scan_cfg.get("active", True):
            self._active_scan(context_name, context_id, endpoints)

        # 8. Cleanup + save
        self.target.cleanup_zap(zap)
        return self._save(raw_report_path)

    # ------------------------------------------------------------------ #
    # private helpers
    # ------------------------------------------------------------------ #
    def _seed(self, endpoints: list) -> None:
        session = self.target.build_proxied_session(self.auth)

        for ep in endpoints:
            ep_url = str(ep.get("url", "")).strip()
            if not ep_url.startswith("/"):
                ep_url = f"/{ep_url}"
            target = f"{self.target.zap_url}{ep_url}"

            params = {str(p).strip(): "zaptest"
                      for p in ep.get("params", []) if str(p).strip()}
            method = str(ep.get("method", "GET")).strip().upper()

            # Public targets need a generous timeout + one automatic retry
            timeout = 30
            for attempt in range(2):
                try:
                    if method == "POST":
                        params["Submit"] = "Submit"
                        resp = session.post(target, data=params, timeout=timeout)
                    else:
                        resp = session.get(target, params=params, timeout=timeout)
                    print(f"[INFO] Seeded {method} {ep_url} -> HTTP {resp.status_code}")
                    break
                except Exception as e:
                    if attempt == 0:
                        print(f"[INFO] Seed {ep_url} timed out, retrying once...")
                        time.sleep(3)
                    else:
                        print(f"[WARNING] Seed {method} {target} failed: {e}")
        time.sleep(2)

    def _active_scan(self, context_name, context_id, endpoints) -> None:
        zap = self.zap
        plugins = [str(p).strip() for p in self.scan_cfg.get("plugins", []) if str(p).strip()]
        threshold = str(self.scan_cfg.get("alert_threshold", "LOW")).upper()
        strength = str(self.scan_cfg.get("attack_strength", "MEDIUM")).upper()

        print("\n[INFO] Tuning Active Scanner for maximum XSS detection...")
        try:
            zap.ascan.disable_all_scanners()
            if plugins:
                zap.ascan.enable_scanners(",".join(plugins))
            for pid in plugins:
                zap.ascan.set_scanner_alert_threshold(pid, threshold)
                zap.ascan.set_scanner_attack_strength(pid, strength)
        except Exception as e:
            print(f"[WARNING] Failed to tune scanners: {e}")

        print("\n===== ENABLED SCANNERS =====")
        for scanner in zap.ascan.scanners():
            if scanner["enabled"] == "true":
                print(scanner["id"], scanner["name"],
                      scanner.get("alertThreshold"), scanner.get("attackStrength"))
        print("============================")

        # Targeted scans for seeded endpoints (fast, focused)
        if endpoints:
            print("[INFO] Queuing targeted Active Scans for seeded endpoints...")
            for ep in endpoints:
                ep_url = str(ep.get("url", "")).strip()
                if not ep_url.startswith("/"):
                    ep_url = f"/{ep_url}"
                try:
                    zap.ascan.scan(url=f"{self.target.zap_url}{ep_url}",
                                   recurse=False, contextid=context_id)
                except Exception as e:
                    print(f"[WARNING] Targeted scan failed: {e}")

        # Full recursive scan with safety timeout
        print(f"[INFO] Active Scan started on {self.target.zap_url} (recurse=True)...")
        ascan_id = zap.ascan.scan(url=self.target.zap_url, recurse=True,
                                  contextid=context_id)

        # Handle ZAP failing to start the scan (e.g. invalid/unreachable URL)
        if not str(ascan_id).isdigit():
            print(f"[WARNING] ZAP failed to start active scan. Response: {ascan_id}")
            print("[INFO] Skipping active scan phase and moving to parsing.")
            return

        last, start = -1, time.time()
        max_seconds = float(self.scan_cfg.get("max_scan_minutes", 15)) * 60

        while int(zap.ascan.status(ascan_id)) < 100:
            current = int(zap.ascan.status(ascan_id))
            if current != last:
                print(f"[INFO] Scan progress: {current}%")
                last = current
            if (time.time() - start) > max_seconds:
                print(f"[WARNING] Scan exceeded {int(max_seconds / 60)} min. Forcing stop.")
                zap.ascan.stop(ascan_id)
                break
            time.sleep(5)
        print("[OK] Complete")

        while int(zap.pscan.records_to_scan) > 0:
            time.sleep(2)

    def _save(self, raw_report_path: str) -> dict:
        raw_json = self.zap.core.jsonreport()
        os.makedirs(os.path.dirname(raw_report_path), exist_ok=True)
        with open(raw_report_path, "w", encoding="utf-8") as f:
            f.write(raw_json)
        return json.loads(raw_json)