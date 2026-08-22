import os
import json
import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
)

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATA_PATH = os.path.join(PROJECT_ROOT, "data", "labeled_dataset_v1.csv")
MODEL_DIR = os.path.join(PROJECT_ROOT, "models")
REPORT_DIR = os.path.join(PROJECT_ROOT, "reports")

MODEL_PATH = os.path.join(MODEL_DIR, "xss_rf_v1.joblib")
FEATURE_PATH = os.path.join(MODEL_DIR, "feature_names.json")
EVAL_PATH = os.path.join(REPORT_DIR, "ml_evaluation.json")
FEATURE_IMPORTANCE_PATH = os.path.join(REPORT_DIR, "feature_importance.csv")

FEATURES = [
    "execution_confirmed",
    "reflection_ratio",
    "execution_ratio",
    "script_context",
    "attribute_context",
    "event_handler_context",
    "text_context",
    # "score",
    "risk",
    "confidence",
]

VALID_LABELS = {"TP", "FP", "Needs Review"}


def to_bool(value):
    return str(value).strip().lower() in {"true", "1", "yes"}


def to_float(value):
    try:
        return float(value)
    except Exception:
        return 0.0


def encode_risk(value):
    s = str(value).strip().lower()

    mapping = {
        "informational": 0,
        "info": 0,
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
    }

    return mapping.get(s, 2)


def encode_confidence(value):
    s = str(value).strip().lower()

    if s.isdigit():
        return min(max(int(s), 0), 3)

    mapping = {
        "informational": 0,
        "info": 0,
        "low": 1,
        "medium": 2,
        "high": 3,
    }

    return mapping.get(s, 2)


def get_series(df, col, default):
    if col in df.columns:
        return df[col]
    return pd.Series([default] * len(df), index=df.index)


def build_features(df):
    X = pd.DataFrame()

    X["execution_confirmed"] = (
        get_series(df, "execution_confirmed", False)
        .map(to_bool)
        .astype(int)
    )

    X["reflection_ratio"] = (
        get_series(df, "reflection_ratio", 0.0)
        .map(to_float)
    )

    X["execution_ratio"] = (
        get_series(df, "execution_ratio", 0.0)
        .map(to_float)
    )

    X["script_context"] = (
        get_series(df, "script_context", False)
        .map(to_bool)
        .astype(int)
    )

    X["attribute_context"] = (
        get_series(df, "attribute_context", False)
        .map(to_bool)
        .astype(int)
    )

    X["event_handler_context"] = (
        get_series(df, "event_handler_context", False)
        .map(to_bool)
        .astype(int)
    )

    X["text_context"] = (
        get_series(df, "text_context", False)
        .map(to_bool)
        .astype(int)
    )

    X["risk"] = (
        get_series(df, "risk", "Medium")
        .map(encode_risk)
    )

    X["confidence"] = (
        get_series(df, "confidence", "Medium")
        .map(encode_confidence)
    )

    return X[FEATURES]


def main():
    if not os.path.exists(DATA_PATH):
        print(f"[ERROR] Frozen dataset not found: {DATA_PATH}")
        print("[ERROR] Run src/prepare_dataset_v1.py first.")
        return

    df = pd.read_csv(DATA_PATH, encoding="utf-8-sig", on_bad_lines="skip")

    if "ground_truth" not in df.columns:
        print("[ERROR] ground_truth column missing.")
        return

    df = df[df["ground_truth"].isin(VALID_LABELS)]

    if len(df) < 10:
        print("[ERROR] Not enough labeled rows to train.")
        return

    print(f"[INFO] Training rows: {len(df)}")
    print(df["ground_truth"].value_counts())

    X = build_features(df)
    y = df["ground_truth"]

    try:
        X_train, X_test, y_train, y_test = train_test_split(
            X,
            y,
            test_size=0.2,
            random_state=42,
            stratify=y,
        )
    except ValueError:
        X_train, X_test, y_train, y_test = train_test_split(
            X,
            y,
            test_size=0.2,
            random_state=42,
        )

    model = RandomForestClassifier(
        n_estimators=300,
        random_state=42,
        class_weight="balanced",
    )

    model.fit(X_train, y_train)
    y_pred = model.predict(X_test)

    accuracy = accuracy_score(y_test, y_pred)
    report = classification_report(
        y_test,
        y_pred,
        output_dict=True,
        zero_division=0,
    )
    cm = confusion_matrix(
        y_test,
        y_pred,
        labels=model.classes_,
    )

    os.makedirs(MODEL_DIR, exist_ok=True)
    os.makedirs(REPORT_DIR, exist_ok=True)

    joblib.dump(model, MODEL_PATH)

    with open(FEATURE_PATH, "w", encoding="utf-8") as f:
        json.dump(FEATURES, f, indent=2)

    evaluation = {
        "accuracy": float(accuracy),
        "classification_report": report,
        "confusion_matrix": {
            "labels": list(model.classes_),
            "matrix": cm.tolist(),
        },
    }

    with open(EVAL_PATH, "w", encoding="utf-8") as f:
        json.dump(evaluation, f, indent=2)

    importances = sorted(
        zip(FEATURES, model.feature_importances_),
        key=lambda item: item[1],
        reverse=True,
    )

    with open(FEATURE_IMPORTANCE_PATH, "w", encoding="utf-8") as f:
        f.write("feature,importance\n")
        for name, importance in importances:
            f.write(f"{name},{importance}\n")

    print("\n[OK] Model saved to:")
    print(MODEL_PATH)

    print("\n[OK] Evaluation saved to:")
    print(EVAL_PATH)

    print("\n[OK] Feature importance saved to:")
    print(FEATURE_IMPORTANCE_PATH)

    print("\n[INFO] Accuracy:")
    print(accuracy)

    print("\n[INFO] Classification report:")
    print(classification_report(y_test, y_pred, zero_division=0))

    print("\n[INFO] Feature importance:")
    for name, importance in importances:
        print(f"{name:25s} {importance:.4f}")


if __name__ == "__main__":
    main()