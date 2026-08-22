"""Shared pure helpers. No I/O, no project imports."""

def clean_dict(obj):
    """Recursively strip whitespace from dict keys and string values."""
    if isinstance(obj, dict):
        return {str(k).strip(): clean_dict(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [clean_dict(i) for i in obj]
    if isinstance(obj, str):
        return obj.strip()
    return obj

def to_bool(value):
    return str(value).strip().lower() in {"true", "1", "yes"}

def to_float(value):
    try:
        return float(value)
    except Exception:
        return 0.0

def encode_risk(value):
    return {"informational": 0, "info": 0, "low": 1, "medium": 2,
            "high": 3, "critical": 4}.get(str(value).strip().lower(), 2)

def encode_confidence(value):
    s = str(value).strip().lower()
    if s.isdigit():
        return min(max(int(s), 0), 3)
    return {"informational": 0, "info": 0, "low": 1, "medium": 2, "high": 3}.get(s, 2)