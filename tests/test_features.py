import sys
import os

# Add root directory to sys.path so pytest can locate 'src'
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.parser import Alert, AlertInstance
from src.validator import ValidationResult
from src.feature_extractor import extract_features

def test_extract_features():
    mock_alert = Alert(
        name="Cross Site Scripting (Reflected)",
        risk="High",
        confidence="Medium",
        cweid="79",
        instances=[
            AlertInstance(
                uri="http://127.0.0.1:4280/vulnerabilities/xss_r/?name=test",
                method="GET",
                param="name",
                evidence="<script>alert(1)</script>"
            )
        ]
    )

    mock_results = [
        ValidationResult(
            url="http://127.0.0.1:4280/vulnerabilities/xss_r/?name=%3Cscript%3E",
            parameter="name",
            payload="<script>alert(1)</script>",
            reflection_detected=True,
            reflection_context="SCRIPT",
            executed=True,
            confirmed_xss=True,
            notes="CRITICAL"
        ),
        ValidationResult(
            url="http://127.0.0.1:4280/vulnerabilities/xss_r/?name=safe",
            parameter="name",
            payload="\" onmouseover=alert(1)",
            reflection_detected=True,
            reflection_context="ATTRIBUTE",
            executed=False,
            confirmed_xss=False,
            notes="SAFE"
        )
    ]

    features = extract_features(mock_alert, mock_results)

    assert isinstance(features, dict)
    assert features["execution_confirmed"] is True
    assert features["num_payloads_reflected"] == 2
    assert features["total_payloads"] == 2
    assert features["script_context"] is True
    assert features["risk"] == "High"