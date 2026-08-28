from __future__ import annotations
import requests
from typing import Any, Dict, List, Tuple
from parser import Alert
import os
LLM_MODEL = os.environ.get("XSS_LLM_MODEL", "llama3.2:1b")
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
LABEL_ALIASES: Dict[str, str] = {
    "TP": "True Positive",
    "FP": "Likely False Positive",
    "NR": "Needs Review",
}
def _rule_to_text(rule_str: str) -> Tuple[str, bool]:
    """Return (human_text, is_positive) for a triggered-rule string."""
    entry = RULE_SENTENCES.get(rule_str)
    if entry:
        return entry["text"], entry["positive"]
    # Fallback: rules with "(+n)" are positive, "(-n)" are negative.
    return rule_str, "(+" in rule_str


# ==========================================
# NEW: LLM Integration Step
# ==========================================
def _get_llm_summary(label: str, evidence: List[str], weak_evidence: List[str]) -> str | None:
    """Attempts to get a 2-sentence summary from a local LLM. Returns None on any failure."""
    # Kill-switch: default OFF so demos use the deterministic rule-based summary.
    if os.environ.get("XSS_LLM_ENABLED", "0") != "1":
        return None

    try:
        prompt = f"""You are a security analyst writing an alert summary.
Write exactly 2 technical sentences.

Final status: {label}
Evidence list: {', '.join(evidence) if evidence else 'None'}

Rules:
- Sentence 1 may ONLY restate items from the evidence list above.
- Sentence 2 must be exactly: "Final status: {label}."
- NEVER invent IDs, counts, or facts. NEVER mention execution unless the evidence list contains an execution item.
- Do not use the words 'hack', 'exploit', or 'malicious'.
"""
        response = requests.post(
            "http://localhost:11434/api/generate",
            json={"model": LLM_MODEL, "prompt": prompt, "stream": False,
                  "options": {"temperature": 0.1}},
            timeout=15,
        )
        if response.status_code != 200:
            return None
        llm_text = response.json().get("response", "").strip()
        if not llm_text or len(llm_text) > 800:
            return None

        low = llm_text.lower()

        # Refusal guardrail
        if any(p in low for p in ["i can't", "i cannot", "as an ai", "malicious"]):
            return None
        # Grounding 1: we never supply IDs -> any ID is invented
        if "event id" in low:
            return None
        # Grounding 2: no execution evidence -> no execution claims
        has_exec = any("execution" in e.lower() or "executed" in e.lower() for e in evidence)
        if not has_exec and any(w in low for w in ["execution", "executed", "successful"]):
            return None
        # Grounding 3: verdict contradiction
        if label != "True Positive" and any(w in low for w in ["vulnerable", "successful payload execution", "exploited"]):
            return None
        # Grounding 4: every digit must come from the evidence we sent
        import re
        allowed = set(ch for e in evidence for ch in e if ch.isdigit())
        if set(re.findall(r"\d", llm_text)) - allowed:
            return None

        return llm_text
    except Exception:
        return None


def generate_explanation(
    alert: Alert,
    features: Dict[str, Any],
    classification: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Build a structured explanation from the classifier's output.
    """
    label: str = classification.get("label", "Unknown")
    canonical_label: str = LABEL_ALIASES.get(label, label)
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

    # --- NEW BLOCK START: Extract evidence for ML mode ---
    if not evidence and features:
        if features.get("execution_confirmed"):
            evidence.append(f"JavaScript execution confirmed ({features.get('execution_count', 0)} times)")
        if features.get("num_unescaped_reflections", 0) > 0:
            evidence.append(f"{features.get('num_unescaped_reflections')} unescaped payload reflections detected")
        if features.get("event_handler_context"):
            evidence.append("Payload reached event handler context")
        if features.get("script_context"):
            evidence.append("Payload reached executable script context")
    # --- NEW BLOCK END ---

    # 1. Try LLM first
    llm_summary = _get_llm_summary(label, evidence, weak_evidence)
    
    # 2. Fallback to template if LLM fails
    summary = llm_summary if llm_summary else SUMMARIES.get(canonical_label, "Unable to generate summary.")
    
    # Track which engine generated the summary for the UI
    summary_engine = "LLM" if llm_summary else "Rule-Based"

    return {
        "alert_name": getattr(alert, "name", "Unknown Alert"),
        "sections": {
            "classification": label.upper(),
            "score": f"{score} / 100",
            "summary": summary,
            "summary_engine": summary_engine,
            "evidence": evidence,
            "weak_evidence": weak_evidence,
            "recommendation": RECOMMENDATIONS.get(canonical_label, "Manual review recommended."),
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
    engine = sections.get("summary_engine", "Rule-Based")
    
    if summary:
        lines.append(f"Summary ({engine}):")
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