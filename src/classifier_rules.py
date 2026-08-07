# src/classifier_rules.py

from typing import Dict, Any

def classify(features: Dict[str, Any]) -> Dict[str, Any]:
    """
    Evaluates XSS features using a rule-based expert system to generate a confidence score.
    """
    score = 0
    triggered_rules = []

    # --- POSITIVE RULES (Evidence of Exploitability) ---

    # Rule 1: Execution confirmed (+45)
    if features.get("execution_confirmed") is True:
        score += 45
        triggered_rules.append("Execution confirmed (+45)")

    # Rule 2: SCRIPT context (+15)
    if features.get("script_context") is True:
        score += 15
        triggered_rules.append("Script context detected (+15)")

    # Rule 3: EVENT HANDLER context (+12)
    if features.get("event_handler_context") is True:
        score += 12
        triggered_rules.append("Event handler context detected (+12)")

    # Rule 4: Reflection ratio > 80% (+10)
    if features.get("reflection_ratio", 0.0) > 0.80:
        score += 10
        triggered_rules.append("Reflection ratio > 80% (+10)")

    # Rule 5: Advanced payloads reflected >= 5 (+8)
    if features.get("advanced_payloads_reflected", 0) >= 5:
        score += 8
        triggered_rules.append("Advanced payloads reflected >= 5 (+8)")

    # Rule 6: Original ZAP payload reflected (+10)
    if features.get("original_zap_payload_reflected") is True:
        score += 10
        triggered_rules.append("Original ZAP payload reflected (+10)")
        
    # Rule 10: Multiple contexts discovered (+5)
    if features.get("context_diversity", 0) > 1:
        score += 5
        triggered_rules.append("Multiple contexts discovered (+5)")


    # --- NEGATIVE RULES (Evidence of Safety / False Positives) ---

    # Rule 7: Escaped reflection (-20)
    # If a significant number of our payloads were safely escaped, penalize.
    if features.get("escaped_payloads", 0) > 0:
        score -= 20
        triggered_rules.append("Escaped reflections present (-20)")

    # Rule 8: Execution failed (-10)
    # We had reflections, but Playwright couldn't trigger an alert.
    # We had reflections, but execution failed. Only penalize GET requests (skip POST).
    if features.get("num_payloads_reflected", 0) > 0 and not features.get("execution_confirmed"):
        if features.get("method", "GET").upper() != "POST":
            score -= 10
            triggered_rules.append("Execution failed to confirm in browser (-10)")

    # Rule 9: Only HTML text reflection (-10)
    # Reflected plainly in the body without breaking out of tags.
    if features.get("text_context") is True and features.get("context_diversity", 0) == 1:
        score -= 10
        triggered_rules.append("Only plain HTML text reflection detected (-10)")


    # Rule for Unescaped Reflection (+35)
    # If payloads reflect without HTML escaping in an attribute, script, or event handler context
    if features.get("num_unescaped_reflections", 0) > 0:
        score += 35
        triggered_rules.append("Unescaped payload reflection detected (+35)")
        
    if features.get("attribute_context") and features.get("num_unescaped_reflections", 0) > 0:
        score += 15
        triggered_rules.append("Unescaped reflection in HTML attribute context (+15)")


    # --- CLAMP & CLASSIFY ---
    
    # Clamp the score strictly between 0 and 100
    final_score = max(0, min(100, score))

    # Determine the label based on thresholds
    if final_score >= 70:
        label = "True Positive"
    elif 40 <= final_score < 70:
        label = "Needs Review"
    else:
        label = "Likely False Positive"

    return {
        "label": label,
        "score": final_score,
        "triggered_rules": triggered_rules
    }