# tests/test_classifier.py

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.classifier_rules import classify

def test_flask_vuln():
    """Simulates a highly exploitable endpoint (Flask /vuln)"""
    mock_features = {
        "execution_confirmed": True,
        "script_context": True,
        "event_handler_context": False,
        "reflection_ratio": 1.0,
        "advanced_payloads_reflected": 10,
        "original_zap_payload_reflected": True,
        "escaped_payloads": 0,
        "num_payloads_reflected": 20,
        "text_context": False,
        "context_diversity": 2
    }
    result = classify(mock_features)
    print("\n--- FLASK /VULN ---")
    print(f"Score: {result['score']} | Label: {result['label']}")
    for rule in result['triggered_rules']:
        print(f"  * {rule}")

def test_flask_safe():
    """Simulates a completely safe, escaped endpoint (Flask /safe)"""
    mock_features = {
        "execution_confirmed": False,
        "script_context": False,
        "event_handler_context": False,
        "reflection_ratio": 1.0,
        "advanced_payloads_reflected": 10,
        "original_zap_payload_reflected": False,
        "escaped_payloads": 20,
        "num_payloads_reflected": 20,
        "text_context": True,
        "context_diversity": 1
    }
    result = classify(mock_features)
    print("\n--- FLASK /SAFE ---")
    print(f"Score: {result['score']} | Label: {result['label']}")
    for rule in result['triggered_rules']:
        print(f"  * {rule}")

def test_dvwa_reflected():
    """Simulates standard DVWA Reflected XSS"""
    mock_features = {
        "execution_confirmed": True,
        "script_context": False,
        "event_handler_context": False,
        "reflection_ratio": 0.9,
        "advanced_payloads_reflected": 6,
        "original_zap_payload_reflected": True,
        "escaped_payloads": 2, # Maybe a couple got escaped
        "num_payloads_reflected": 18,
        "text_context": True,
        "context_diversity": 2
    }
    result = classify(mock_features)
    print("\n--- DVWA REFLECTED XSS ---")
    print(f"Score: {result['score']} | Label: {result['label']}")
    for rule in result['triggered_rules']:
        print(f"  * {rule}")

if __name__ == "__main__":
    test_flask_vuln()
    test_flask_safe()
    test_dvwa_reflected()