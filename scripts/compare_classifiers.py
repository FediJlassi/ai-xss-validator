import os
import sys
import pandas as pd

from sklearn.metrics import classification_report

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

import classifier_rules
import classifier_ml

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_PATH = os.path.join(PROJECT_ROOT, "data", "labeled_dataset_v1.csv")
REPORT_DIR = os.path.join(PROJECT_ROOT, "reports")
OUTPUT_PATH = os.path.join(REPORT_DIR, "classifier_comparison.csv")

BOOL_COLS = [
    "execution_confirmed",
    "script_context",
    "attribute_context",
    "event_handler_context",
    "text_context",
]

FLOAT_COLS = [
    "execution_ratio",
    "reflection_ratio",
    "num_payloads_reflected",
    "num_unescaped_reflections",
    "num_escaped_reflections",
    "advanced_payloads_reflected",
    "likely_exploitable_ratio",
    "score",
]

LABELS = ["TP", "FP", "Needs Review"]


def to_bool(value):
    return str(value).strip().lower() in {"true", "1", "yes"}


def to_float(value):
    try:
        return float(value)
    except Exception:
        return 0.0


def normalize_label(value):
    s = str(value).strip().lower()

    if "true" in s:
        return "TP"

    if "false" in s:
        return "FP"

    if "review" in s:
        return "Needs Review"

    return str(value).strip()


def build_feature_dict(row):
    d = row.to_dict()

    for col in BOOL_COLS:
        if col in d:
            d[col] = to_bool(d.get(col))

    for col in FLOAT_COLS:
        if col in d:
            d[col] = to_float(d.get(col))

    return d


def evaluate(name, y_true, y_pred):
    print(f"\n===== {name} =====")

    report_text = classification_report(
        y_true,
        y_pred,
        labels=LABELS,
        zero_division=0,
    )

    print(report_text)

    report_dict = classification_report(
        y_true,
        y_pred,
        labels=LABELS,
        output_dict=True,
        zero_division=0,
    )

    weighted = report_dict.get("weighted avg", {})

    return {
        "method": name,
        "precision": weighted.get("precision", 0.0),
        "recall": weighted.get("recall", 0.0),
        "f1": weighted.get("f1-score", 0.0),
    }


def main():
    if not os.path.exists(DATA_PATH):
        print(f"[ERROR] Dataset not found: {DATA_PATH}")
        return

    df = pd.read_csv(DATA_PATH, encoding="utf-8-sig", on_bad_lines="skip")
    df = df[df["ground_truth"].isin(LABELS)]

    if len(df) == 0:
        print("[ERROR] No valid labeled rows found.")
        return

    y_true = df["ground_truth"].tolist()

    rule_predictions = []
    ml_predictions = []

    for _, row in df.iterrows():
        features = build_feature_dict(row)

        rule_result = classifier_rules.classify(features)
        rule_label = normalize_label(rule_result.get("label", ""))
        rule_predictions.append(rule_label)

        try:
            ml_result = classifier_ml.classify(features)
            ml_label = normalize_label(ml_result.get("label", ""))
        except Exception as e:
            print(f"[ERROR] ML classification failed: {e}")
            raise

        ml_predictions.append(ml_label)

    rule_metrics = evaluate("Rules", y_true, rule_predictions)
    ml_metrics = evaluate("Random Forest", y_true, ml_predictions)

    os.makedirs(REPORT_DIR, exist_ok=True)

    comparison_df = pd.DataFrame([rule_metrics, ml_metrics])
    comparison_df.to_csv(OUTPUT_PATH, index=False, encoding="utf-8")

    print("\n[OK] Comparison saved to:")
    print(OUTPUT_PATH)

    print("\n===== Summary =====")
    print(comparison_df.to_string(index=False))


if __name__ == "__main__":
    main()