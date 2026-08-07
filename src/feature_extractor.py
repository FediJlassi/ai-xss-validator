# src/feature_extractor.py

from typing import List, Dict, Any

def extract_features(alert, validation_results: list) -> Dict[str, Any]:
    
    features = {}

    total_payloads = len(validation_results)
    reflected_results = [r for r in validation_results if getattr(r, 'reflection_detected', False)]
    executed_results = [r for r in validation_results if getattr(r, 'executed', False)]
    
    num_reflected = len(reflected_results)

    # --- Group A: Execution Features ---
    features['execution_confirmed'] = len(executed_results) > 0
    features['execution_count'] = len(executed_results)
    features['execution_ratio'] = round(len(executed_results) / num_reflected, 2) if num_reflected > 0 else 0.0

    # --- Group B: Reflection Features ---
    features['num_payloads_reflected'] = num_reflected
    features['reflection_ratio'] = round(num_reflected / total_payloads, 2) if total_payloads > 0 else 0.0
    
    features['num_unescaped_reflections'] = sum(1 for r in reflected_results if not getattr(r, 'escaped', True))
    features['num_escaped_reflections'] = sum(1 for r in reflected_results if getattr(r, 'escaped', False))
    
    # Original ZAP payload check
    original_evidences = [inst.evidence for inst in getattr(alert, 'instances', [])]
    features['original_zap_payload_reflected'] = any(
        getattr(r, 'payload', '') in original_evidences for r in reflected_results
    )

    # --- Group C: Context Features ---
    contexts = set(str(getattr(r, 'reflection_context', '')) for r in reflected_results)
    features['context_diversity'] = len(contexts)
    features['script_context'] = 'SCRIPT' in contexts
    features['event_handler_context'] = 'EVENT HANDLER' in contexts
    features['attribute_context'] = 'ATTRIBUTE' in contexts
    features['text_context'] = 'HTML TEXT' in contexts
    features['escaped_payloads'] = features['num_escaped_reflections']

    # --- Group D: Payload Quality ---
    advanced_payloads = [
        r for r in reflected_results 
        if len(getattr(r, 'payload', '')) > 25 or "&#" in getattr(r, 'payload', '') or "javascript:" in getattr(r, 'payload', '')
    ]
    features['advanced_payloads_reflected'] = len(advanced_payloads)

    # --- Group E: Original Alert Features ---
    features['risk'] = getattr(alert, 'risk', 'Unknown')
    features['confidence'] = getattr(alert, 'confidence', 'Unknown')
    features['cwe'] = getattr(alert, 'cweid', '')
    
    instances = getattr(alert, 'instances', [])
    features['method'] = instances[0].method if instances else "GET"
    features['parameter'] = instances[0].param if instances else ""

    # --- Group F: Overall Summary ---
    features['total_payloads'] = total_payloads
    
    # "Likely exploitable" = genuinely reflected without escaping. Deliberately
    # NOT based on confirmed_xss/executed -- both are structurally False for
    # POST instances (execution confirmation is GET-only), which previously
    # made this read 0 even for confirmed True Positives. Escape status alone
    # is method-agnostic and matches what the classifier itself now rewards.
    likely_exploitable = [r for r in reflected_results if not getattr(r, 'escaped', True)]
    features['likely_exploitable_count'] = len(likely_exploitable)
    features['likely_exploitable_ratio'] = round(len(likely_exploitable) / total_payloads, 2) if total_payloads > 0 else 0.0

    return features