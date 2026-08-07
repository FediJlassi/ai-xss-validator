from __future__ import annotations

from typing import Any, Dict, List, Tuple

from parser import Alert

# Each key is the exact string appended to triggered_rules in classifier_rules.classify.
# positive=True  → rule argues for a real vulnerability.
# positive=False → rule argues for safety / false positive.
RULE_SENTENCES: Dict[str, Dict[str, Any]] = {
    "Execution confirmed (+45)": {
        "text": "JavaScript execution confirmed inside a browser",
        "positive": True,
    },
    "Script context detected (+15)": {
        "text": "Payload reached executable script context",
        "positive": True,
    },
    "Event handler context detected (+12)": {
        "text": "Payload reached event-handler context",
        "positive": True,
    },
    "Reflection ratio > 80% (+10)": {
        "text": "Reflection ratio above 80%",
        "positive": True,
    },
    "Advanced payloads reflected >= 5 (+8)": {
        "text": "Multiple advanced payloads were reflected",
        "positive": True,
    },
    "Original ZAP payload reflected (+10)": {
        "text": "Original ZAP payload was reflected",
        "positive": True,
    },
    "Multiple contexts discovered (+5)": {
        "text": "Multiple injection contexts were discovered",
        "positive": True,
    },
    "Unescaped payload reflection detected (+35)": {
        "text": "Reflection occurred without HTML escaping",
        "positive": True,
    },
    "Unescaped reflection in HTML attribute context (+15)": {
        "text": "Unescaped reflection in HTML attribute context",
        "positive": True,
    },
    "Escaped reflections present (-20)": {
        "text": "Some reflections were safely HTML-escaped",
        "positive": False,
    },
    "Execution failed to confirm in browser (-10)": {
        "text": "No execution detected in browser",
        "positive": False,
    },
    "Only plain HTML text reflection detected (-10)": {
        "text": "Only plain HTML text reflection observed",
        "positive": False,
    },
}

SUMMARIES: Dict[str, str] = {
    "True Positive": (
        "This alert was classified as a confirmed reflected XSS "
        "based on the triggered evidence rules."
    ),
    "Needs Review": (
        "This alert requires manual review. Some indicators suggest "
        "potential exploitability, but the evidence is inconclusive."
    ),
    "Likely False Positive": (
        "This alert was classified as a likely false positive "
        "due to insufficient evidence of exploitability."
    ),
}

RECOMMENDATIONS: Dict[str, str] = {
    "True Positive": "Immediate remediation recommended. Patch this vulnerability now.",
    "Needs Review": "Manual verification recommended before reporting.",
    "Likely False Positive": "Likely false positive. Manual verification recommended before discarding.",
}

def _rule_to_text(rule_str: str) -> Tuple[str, bool]:
    """Return (human_text, is_positive) for a triggered-rule string."""
    entry = RULE_SENTENCES.get(rule_str)
    if entry:
        return entry["text"], entry["positive"]
    # Fallback: rules with "(+n)" are positive, "(-n)" are negative.
    return rule_str, "(+" in rule_str

def generate_explanation(
    alert: Alert,
    features: Dict[str, Any],
    classification: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Build a structured explanation from the classifier's output.

    Parameters
    ----------
    alert
        Parsed Alert dataclass from parser.py.
    features
        Flat feature dict from feature_extractor.extract_features.
    classification
        Dict returned by classifier_rules.classify:
        {"label": str, "score": int, "triggered_rules": [str, ...]}
    """
    label: str = classification.get("label", "Unknown")
    score: int = classification.get("score", 0)
    triggered_rules: List[str] = classification.get("triggered_rules", [])

    evidence: List[str] = []
    weak_evidence: List[str] = []

    for rule_str in triggered_rules:
        text, is_positive = _rule_to_text(rule_str)
        if is_positive:
            evidence.append(text)
        else:
            weak_evidence.append(text)

    return {
        "alert_name": getattr(alert, "name", "Unknown Alert"),
        "sections": {
            "classification": label.upper(),
            "score": f"{score} / 100",
            "summary": SUMMARIES.get(label, "Unable to generate summary."),
            "evidence": evidence,
            "weak_evidence": weak_evidence,
            "recommendation": RECOMMENDATIONS.get(label, "Manual review recommended."),
        },
    }

def format_explanation(explanation: Dict[str, Any]) -> str:
    """Render the explanation dict as a bordered, terminal-friendly text block."""
    sections = explanation.get("sections", {})
    width = 60
    border = "=" * width

    lines: List[str] = [border, ""]

    lines.append(explanation.get("alert_name", "Unknown Alert"))
    lines.append("")

    lines.append(f"Score:          {sections.get('score', 'N/A')}")
    lines.append(f"Classification: {sections.get('classification', 'UNKNOWN')}")
    lines.append("")

    summary = sections.get("summary", "")
    if summary:
        lines.append("Summary:")
        lines.append(summary)
        lines.append("")

    evidence: List[str] = sections.get("evidence", [])
    if evidence:
        lines.append("Evidence:")
        for item in evidence:
            lines.append(f"  ✓ {item}")
        lines.append("")

    weak: List[str] = sections.get("weak_evidence", [])
    if weak:
        lines.append("Counter-evidence:")
        for item in weak:
            lines.append(f"  ✗ {item}")
        lines.append("")

    recommendation = sections.get("recommendation", "")
    if recommendation:
        lines.append("Recommendation:")
        lines.append(recommendation)
        lines.append("")

    lines.append(border)
    return "\n".join(lines)