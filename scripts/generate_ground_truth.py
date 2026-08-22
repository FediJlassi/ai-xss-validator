"""Unified ground-truth dataset generator.

Usage:
    python scripts/generate_ground_truth.py --suite flask
    python scripts/generate_ground_truth.py --suite extra
    python scripts/generate_ground_truth.py --suite juiceshop
    python scripts/generate_ground_truth.py --suite all
"""
import argparse
import os
import sys
import uuid

sys.path.append(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

import requests

from parser import Alert, AlertInstance
from validator import validate_alert
from classifier_rules import classify
from dataset import append_rows

FLASK_TARGET = "http://127.0.0.1:5000"
JUICE_TARGET = "http://localhost:3000"

# --------------------------------------------------------------------------- #
# Route matrices (trailing spaces stripped!)
# --------------------------------------------------------------------------- #
FLASK_ROUTES = [
    ("/body/get/vuln", "GET", "name", True),
    ("/body/get/safe", "GET", "name", False),
    ("/body/post/vuln", "POST", "name", True),
    ("/body/post/safe", "POST", "name", False),
    ("/attr/get/vuln", "GET", "q", True),
    ("/attr/get/safe", "GET", "q", False),
    ("/script/get/vuln", "GET", "id", True),
    ("/script/get/safe", "GET", "id", False),
    ("/event/get/vuln", "GET", "msg", True),
    ("/filter/get/partial", "GET", "val", True),
]

EXTRA_ROUTES = [(f"/vuln/{i}", "GET", "p", True) for i in range(1, 16)] + \
               [(f"/vuln/{i}", "GET", "p", True) for i in range(16, 31)] + \
               [("/href/get/vuln", "GET", "p", True),
                ("/src/get/vuln", "GET", "p", True),
                ("/style/get/vuln", "GET", "p", True),
                ("/event2/get/vuln", "GET", "p", True),
                ("/script2/get/vuln", "GET", "p", True)] + \
               [(f"/nr/{i}", "GET", "p", "Needs Review") for i in range(1, 6)] + \
               [(f"/safe/{i}", "GET", "p", False) for i in range(1, 6)] + \
               [(f"/safe/{i}", "GET", "p", False) for i in range(6, 16)] + \
               [("/api/users", "GET", "search", False),
                ("/login", "POST", "username", False),
                ("/profile", "GET", "user_id", False),
                ("/settings", "GET", "theme", False),
                ("/dashboard", "GET", "tab", False)]

JUICE_ROUTES = [
    ("/#/search?q=%3Ciframe%20src%3D%22javascript%3Aalert%281%29%22%3E", "GET", "q", True),
    ("/#/search?q=%3Cimg%20src%3Dx%20onerror%3Dalert%281%29%3E", "GET", "q", True),
    ("/#/search?q=%3Cscript%3Ealert%281%29%3C/script%3E", "GET", "q", True),
    ("/#/search?q=%22%3E%3Csvg/onload%3Dalert%281%29%3E", "GET", "q", True),
    ("/#/search?q=%3Csvg%20onload%3Dalert%281%29%3E", "GET", "q", True),
    ("/#/search?q=%3Cbody%20onload%3Dalert%281%29%3E", "GET", "q", True),
    ("/#/search?q=%3Cinput%20onfocus%3Dalert%281%29%20autofocus%3E", "GET", "q", True),
    ("/#/search?q=%3Cmarquee%20onstart%3Dalert%281%29%3E", "GET", "q", True),
    ("/#/search?q=%3Cdetails%20open%20ontoggle%3Dalert%281%29%3E", "GET", "q", True),
    ("/#/search?q=%3Cmath%3E%3Cmtext%3E%3Ctable%3E%3Cmglyph%20src%3Dx%20onerror%3Dalert%281%29%3E", "GET", "q", True),
] + [(f"/#/search?q={w}", "GET", "q", False) for w in
     ["apple", "juice", "owasp", "admin", "test123", "javascript", "alert",
      "script", "iframe", "svg", "img", "onerror", "src", "href", "dom", "xss"]]


def _gt_label(is_vulnerable) -> str:
    if is_vulnerable is True:
        return "TP"
    if is_vulnerable is False:
        return "FP"
    return str(is_vulnerable)


def generate(target: str, routes: list, alert_name: str) -> int:
    session = requests.Session()
    rows = []

    for path, method, param, is_vulnerable in routes:
        alert = Alert(
            name=alert_name,
            risk="High",
            confidence="Medium",
            cweid="79",
            instances=[AlertInstance(
                uri=f"{target}{path}",
                method=method,
                param=param,
                evidence="ground-truth-generated",
            )],
        )
        try:
            result = validate_alert(session, alert)
            features = result.get("features", {})
            classification = classify(features)

            row = {
                "scan_id": uuid.uuid4().hex[:8],
                "target": target,
                "security_level": "none",
                "path": path,
                "method": method,
                "parameter": param,
                "score": classification.get("score"),
                "predicted_label": classification.get("label"),
                "ground_truth": _gt_label(is_vulnerable),
            }
            row.update(features)
            rows.append(row)

            print(f"{path[:40]:40s} predicted={classification.get('label'):20s} "
                  f"score={classification.get('score'):3d} gt={_gt_label(is_vulnerable)}",
                  file=sys.stderr)
        except Exception as e:
            print(f"[WARNING] Failed to validate {path}: {e}", file=sys.stderr)

    return append_rows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", choices=["flask", "extra", "juiceshop", "all"],
                    default="all")
    args = ap.parse_args()

    if args.suite in ("flask", "all"):
        generate(FLASK_TARGET, FLASK_ROUTES, "Cross Site Scripting (Reflected)")
    if args.suite in ("extra", "all"):
        generate(FLASK_TARGET, EXTRA_ROUTES, "Cross Site Scripting (Reflected)")
    if args.suite in ("juiceshop", "all"):
        generate(JUICE_TARGET, JUICE_ROUTES, "Cross Site Scripting (DOM Based)")


if __name__ == "__main__":
    main()