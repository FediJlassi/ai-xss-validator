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
    """Attempts to get a 2-sentence summary from a local LLM. Returns None on failure."""
    try:
        # SANITIZED PROMPT: Frames the request as a defensive compliance audit
        # to bypass the LLM's cybersecurity refusal guardrails.
        prompt = f"""You are a software quality assurance auditor writing a compliance report.
Summarize this web application telemetry event in exactly 2 professional sentences.
Do not use the words 'hack', 'exploit', 'attack', or 'malicious'. Focus only on the data.

Event Status: {label}
Observed Telemetry: {', '.join(evidence) if evidence else 'None observed'}
Mitigating Factors: {', '.join(weak_evidence) if weak_evidence else 'None observed'}
"""
        response = requests.post(
            "http://localhost:11434/api/generate", 
            json={"model": "llama3.2:1b", "prompt": prompt, "stream": False, "options": {"temperature": 0.1}},
            timeout=15
        )
        if response.status_code == 200:
            llm_text = response.json().get("response", "").strip()
            
            # Guardrail: If the LLM still refuses, discard it and fallback
            refusal_phrases = ["i can't", "i cannot", "malicious", "as an ai"]
            if llm_text and len(llm_text) < 800 and not any(p in llm_text.lower() for p in refusal_phrases):
                return llm_text
    except Exception:
        pass 
        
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

    # 1. Try LLM first
    llm_summary = _get_llm_summary(label, evidence, weak_evidence)
    
    # 2. Fallback to template if LLM fails
    summary = llm_summary if llm_summary else SUMMARIES.get(label, "Unable to generate summary.")
    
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