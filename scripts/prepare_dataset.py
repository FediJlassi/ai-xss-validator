import os
import pandas as pd

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

INPUT_PATH = os.path.join(PROJECT_ROOT, "data", "labeled_dataset.csv")
OUTPUT_PATH = os.path.join(PROJECT_ROOT, "data", "labeled_dataset_v1.csv")

AUTO_LABEL_UNLABELED = True


def ascii_only(value):
    return all(ord(ch) < 128 for ch in str(value))


def to_bool(value):
    return str(value).strip().lower() in {"true", "1", "yes"}


def to_float(value):
    try:
        return float(value)
    except Exception:
        return 0.0


def normalize_label(value):
    s = str(value).strip().lower()

    if s in {"tp", "true positive", "true_positive"}:
        return "TP"

    if s in {
        "fp",
        "false positive",
        "false_positive",
        "likely false positive",
        "likely_false_positive",
    }:
        return "FP"

    if s in {"needs review", "needs_review", "need review"}:
        return "Needs Review"

    if s in {"unlabeled", "unknown", ""}:
        return "UNLABELED"

    return str(value).strip()


def auto_label(row):
    label = normalize_label(row.get("ground_truth", ""))

    if label != "UNLABELED":
        return label

    if not AUTO_LABEL_UNLABELED:
        return "UNLABELED"

    execution_confirmed = to_bool(row.get("execution_confirmed", False))
    reflection_ratio = to_float(row.get("reflection_ratio", 0.0))
    execution_ratio = to_float(row.get("execution_ratio", 0.0))
    score = to_float(row.get("score", 0.0))
    predicted = normalize_label(row.get("predicted_label", ""))

    # Strong executor evidence -> TP
    if execution_confirmed and reflection_ratio >= 0.35:
        return "TP"

    # Reflected but not executed -> likely manual review
    if reflection_ratio >= 0.70 or score >= 60:
        return "Needs Review"

    # If the rule classifier thought it was TP but execution failed,
    # keep it as Needs Review instead of automatically FP.
    if predicted == "TP" and reflection_ratio >= 0.50:
        return "Needs Review"

    return "FP"


def main():
    if not os.path.exists(INPUT_PATH):
        print(f"[ERROR] Input dataset not found: {INPUT_PATH}")
        return

    df = pd.read_csv(INPUT_PATH, encoding="utf-8-sig", on_bad_lines="skip")
    print(f"[INFO] Loaded {len(df)} rows from {INPUT_PATH}")

    # Remove rows missing essential fields
    essential = ["target", "path", "parameter"]
    present_essential = [c for c in essential if c in df.columns]

    if present_essential:
        df = df.dropna(subset=present_essential)

    # Remove corrupted/non-ASCII rows in key fields
    bad_mask = pd.Series(False, index=df.index)

    for col in [
        "target",
        "path",
        "parameter",
        "ground_truth",
        "predicted_label",
    ]:
        if col in df.columns:
            bad_mask = bad_mask | df[col].map(lambda v: not ascii_only(v))

    corrupted_count = int(bad_mask.sum())
    df = df[~bad_mask]

    print(f"[INFO] Removed {corrupted_count} corrupted/non-ASCII rows")

    # Ensure security_level exists
    if "security_level" not in df.columns:
        df.insert(2, "security_level", "none")

    df["security_level"] = (
        df["security_level"]
        .fillna("none")
        .astype(str)
        .str.strip()
        .replace("", "none")
    )

    # Normalize or auto-label ground truth
    df["ground_truth"] = df.apply(auto_label, axis=1)

    valid_labels = {"TP", "FP", "Needs Review"}
    before_label_filter = len(df)
    df = df[df["ground_truth"].isin(valid_labels)]
    removed_unlabeled = before_label_filter - len(df)

    print(f"[INFO] Removed {removed_unlabeled} rows that remained UNLABELED")

    # Deduplicate.
    # This keeps different scan_id values, so repeated scans can still add rows.
    # It removes duplicates produced inside the same scan.
    dedupe_cols = [
        c
        for c in [
            "scan_id",
            "target",
            "security_level",
            "path",
            "method",
            "parameter",
        ]
        if c in df.columns
    ]

    if dedupe_cols:
        before_dedupe = len(df)
        df = df.drop_duplicates(subset=dedupe_cols, keep="last")
        print(f"[INFO] Removed {before_dedupe - len(df)} duplicate rows")

    # Remove exact duplicate rows too
    before_exact = len(df)
    df = df.drop_duplicates(keep="last")
    print(f"[INFO] Removed {before_exact - len(df)} exact duplicate rows")

    os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)
    df.to_csv(OUTPUT_PATH, index=False, encoding="utf-8")

    print(f"\n[OK] Saved frozen dataset to {OUTPUT_PATH}")
    print(f"[OK] Final row count: {len(df)}")

    if "ground_truth" in df.columns:
        print("\n[INFO] Final ground_truth distribution:")
        print(df["ground_truth"].value_counts(dropna=False))


if __name__ == "__main__":
    main()