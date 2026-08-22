"""
Safe, deduplicating CSV writer for the labeled dataset.
Enforces strict UTF-8 encoding and a fixed schema.
"""
import csv
import os

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASET_PATH = os.path.join(PROJECT_ROOT, "data", "labeled_dataset.csv")

FIELDNAMES = [
    "scan_id", "target", "security_level", "path", "method", "parameter",
    "score", "predicted_label", "ground_truth",
    "execution_confirmed", "execution_count", "execution_ratio",
    "num_payloads_reflected", "reflection_ratio",
    "num_unescaped_reflections", "num_escaped_reflections",
    "original_zap_payload_reflected", "context_diversity",
    "script_context", "event_handler_context", "attribute_context",
    "text_context", "escaped_payloads", "advanced_payloads_reflected",
    "risk", "confidence", "cwe", "total_payloads",
    "likely_exploitable_count", "likely_exploitable_ratio"
]

def get_dedupe_key(row: dict) -> str:
    """Creates a unique fingerprint for each endpoint to prevent duplicates."""
    return "|".join([
        str(row.get("target", "")).strip().lower(),
        str(row.get("security_level", "none")).strip().lower(),
        str(row.get("path", "")).strip().lower(),
        str(row.get("method", "")).strip().upper(),
        str(row.get("parameter", "")).strip().lower(),
    ])

def append_rows(rows: list, dataset_path: str = DATASET_PATH) -> int:
    if not rows:
        return 0

    os.makedirs(os.path.dirname(dataset_path), exist_ok=True)
    file_exists = os.path.isfile(dataset_path) and os.path.getsize(dataset_path) > 0
    
    existing_keys = set()
    if file_exists:
        with open(dataset_path, "r", newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            if reader.fieldnames != FIELDNAMES:
                print("[WARNING] Header mismatch detected. Rebuilding dataset file to fix schema.")
                file_exists = False
            else:
                for r in reader:
                    existing_keys.add(get_dedupe_key(r))
                    
    new_rows = []
    for row in rows:
        clean_row = {k: row.get(k, "") for k in FIELDNAMES}
        key = get_dedupe_key(clean_row)
        
        if key not in existing_keys:
            existing_keys.add(key)
            new_rows.append(clean_row)
            
    if not new_rows:
        print("[INFO] No new rows appended. All rows were duplicates.")
        return 0
        
    mode = "a" if file_exists else "w"
    with open(dataset_path, mode, newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        if not file_exists:
            writer.writeheader()
        writer.writerows(new_rows)
        
    print(f"[OK] Appended {len(new_rows)} new row(s) to {dataset_path}")
    return len(new_rows)

def read_rows(dataset_path: str = DATASET_PATH) -> list:
    if not os.path.exists(dataset_path):
        return []
    with open(dataset_path, "r", newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))