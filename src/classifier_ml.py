import os
import json
import joblib
import pandas as pd

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(PROJECT_ROOT, "models", "xss_rf_v1.joblib")
FEATURE_PATH = os.path.join(PROJECT_ROOT, "models", "feature_names.json")

_model = None
_feature_names = None


def _to_bool(value):
    return str(value).strip().lower() in {"true", "1", "yes"}


def _to_float(value):
    try:
        return float(value)
    except Exception:
        return 0.0


def _encode_risk(value):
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


def _encode_confidence(value):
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


def _load_model():
    global _model, _feature_names

    if _model is None:
        if not os.path.exists(MODEL_PATH):
            raise RuntimeError(
                f"ML model not found at {MODEL_PATH}. "
                "Run src/train_classifier.py first."
            )

        _model = joblib.load(MODEL_PATH)

        if os.path.exists(FEATURE_PATH):
            with open(FEATURE_PATH, "r", encoding="utf-8") as f:
                _feature_names = json.load(f)
        else:
            # Fallback must match the no-score training schema
            _feature_names = [
                "execution_confirmed",
                "reflection_ratio",
                "execution_ratio",
                "script_context",
                "attribute_context",
                "event_handler_context",
                "text_context",
                "risk",
                "confidence",
            ]

    return _model


def _build_feature_dict(features):
    """
    Builds the exact feature dictionary used by the model.
    IMPORTANT: 'score' is intentionally excluded to prevent rule-engine leakage.
    """
    return {
        "execution_confirmed": int(_to_bool(features.get("execution_confirmed", False))),
        "reflection_ratio": _to_float(features.get("reflection_ratio", 0.0)),
        "execution_ratio": _to_float(features.get("execution_ratio", 0.0)),
        "script_context": int(_to_bool(features.get("script_context", False))),
        "attribute_context": int(_to_bool(features.get("attribute_context", False))),
        "event_handler_context": int(_to_bool(features.get("event_handler_context", False))),
        "text_context": int(_to_bool(features.get("text_context", False))),
        "risk": _encode_risk(features.get("risk", "Medium")),
        "confidence": _encode_confidence(features.get("confidence", "Medium")),
    }


def _features_to_vector(features):
    """
    Returns a 2D pandas DataFrame with shape (1, number_of_features).
    Do NOT wrap the result of this function in another list.
    """
    _load_model()

    row = _build_feature_dict(features)

    return pd.DataFrame([row], columns=_feature_names)


def classify(features):
    model = _load_model()

    # Correct shape: (1, features)
    x = _features_to_vector(features)

    predicted_label = model.predict(x)[0]
    probabilities = model.predict_proba(x)[0]

    probability_dict = {
        str(cls): float(prob)
        for cls, prob in zip(model.classes_, probabilities)
    }

    confidence_score = int(round(max(probability_dict.values()) * 100))

    return {
        "label": str(predicted_label),
        "score": confidence_score,
        "triggered_rules": [
            f"ML model predicted {predicted_label} with confidence {confidence_score}"
        ],
        "probabilities": probability_dict,
    }