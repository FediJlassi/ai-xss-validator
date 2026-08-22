import os
import pandas as pd

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASET_PATH = os.path.join(PROJECT_ROOT, "data", "labeled_dataset.csv")


def has_non_ascii(value):
    return any(ord(ch) > 127 for ch in str(value))


def main():
    if not os.path.exists(DATASET_PATH):
        print(f"[ERROR] Dataset not found: {DATASET_PATH}")
        return

    df = pd.read_csv(DATASET_PATH, encoding="utf-8-sig", on_bad_lines="skip")

    print(f"[INFO] Dataset: {DATASET_PATH}")
    print(f"[INFO] Rows: {len(df)}")
    print(f"[INFO] Columns: {list(df.columns)}")

    if "ground_truth" in df.columns:
        print("\n[INFO] ground_truth distribution:")
        print(df["ground_truth"].value_counts(dropna=False))

    if "predicted_label" in df.columns:
        print("\n[INFO] predicted_label distribution:")
        print(df["predicted_label"].value_counts(dropna=False))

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
        dup_count = df.duplicated(subset=dedupe_cols, keep="last").sum()
        print(f"\n[INFO] Duplicate rows by {dedupe_cols}: {dup_count}")

    required_cols = [
        "target",
        "path",
        "method",
        "parameter",
        "score",
        "ground_truth",
    ]
    present_required = [c for c in required_cols if c in df.columns]

    if present_required:
        print("\n[INFO] Missing required values:")
        print(df[present_required].isna().sum())

    bad_mask = pd.Series(False, index=df.index)

    for col in [
        "target",
        "path",
        "parameter",
        "ground_truth",
        "predicted_label",
    ]:
        if col in df.columns:
            bad_mask = bad_mask | df[col].map(has_non_ascii)

    print(f"\n[INFO] Suspicious non-ASCII/corrupted rows: {int(bad_mask.sum())}")

    if bad_mask.sum():
        print(df[bad_mask].head(5).to_string())

    numeric_cols = [
        "score",
        "execution_ratio",
        "reflection_ratio",
        "num_payloads_reflected",
        "num_unescaped_reflections",
        "num_escaped_reflections",
        "context_diversity",
        "advanced_payloads_reflected",
        "total_payloads",
        "likely_exploitable_count",
        "likely_exploitable_ratio",
    ]

    present_numeric = [c for c in numeric_cols if c in df.columns]
    bad_numeric = []

    for col in present_numeric:
        bad = pd.to_numeric(df[col], errors="coerce").isna().sum()
        if bad:
            bad_numeric.append(f"{col}: {bad}")

    if bad_numeric:
        print("\n[WARNING] Non-numeric values found:")
        for item in bad_numeric:
            print(f"  {item}")
    else:
        print("\n[OK] Numeric columns look clean.")

    print("\n[OK] Audit complete.")


if __name__ == "__main__":
    main()