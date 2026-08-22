"""Load, clean, default and validate a target configuration file."""
import os
import yaml
from utils import clean_dict

DEFAULTS = {
    "scan": {
        "spider": True,
        "ajax": False,
        "active": True,
        "recurse": True,
        "alert_threshold": "LOW",
        "attack_strength": "MEDIUM",
        "plugins": ["40012", "40014", "40016"],
        "max_scan_minutes": 15,
    },
    "zap": {"proxy": "http://127.0.0.1:8080"},
    "credentials": {"username": "", "password": ""},
    "dataset": {"enabled": True},
}


def load_config(path: str) -> dict:
    if not os.path.exists(path):
        raise FileNotFoundError(f"[ERROR] Config file not found: {path}")

    with open(path, "r", encoding="utf-8") as f:
        config = clean_dict(yaml.safe_load(f) or {})

    for section, defaults in DEFAULTS.items():
        current = config.setdefault(section, {})
        for key, value in defaults.items():
            current.setdefault(key, value)

    _validate(config)
    return config


def _validate(config: dict) -> None:
    url = config.get("target", {}).get("url", "")
    if not url:
        raise ValueError("[ERROR] Config must define target.url")