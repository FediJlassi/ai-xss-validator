import sys
import requests
import pytest
from pathlib import Path

# Fix paths to allow imports
src_dir = str(Path(__file__).parent.parent / "src")
if src_dir not in sys.path:
    sys.path.insert(0, src_dir)

from parser import Alert, AlertInstance
from validator import validate_alert

def _alert(path):
    return Alert(
        name="Cross-Site Scripting (Reflected)",
        risk="High", confidence="Medium", cweid="79",
        instances=[AlertInstance(
            uri=f"http://127.0.0.1:5000{path}?name=test",
            method="GET", param="name", evidence="test",
        )],
    )

def test_vuln_route_is_confirmed():
    """Test that the true positive route successfully reflects unescaped XSS."""
    result = validate_alert(requests.Session(), _alert("/vuln"))
    
    # Extract the actual list of results using the correct key
    raw_results = result.get("raw_results", [])
    if not raw_results:
        pytest.fail(f"No results found! Dictionary dump: {result}")
        
    inst = raw_results[0]
    
    # Check the properties directly on the ValidationResult object
    is_reflected = getattr(inst, "reflection_detected", False)
    is_escaped = getattr(inst, "escaped", True)
    
    assert is_reflected is True, "Expected the payload to be reflected!"
    assert is_escaped is False, "Expected the payload to be completely unescaped (VULNERABLE)!"

def test_safe_route_is_not_confirmed():
    """Test that the true negative (safe) route is caught by the validator."""
    result = validate_alert(requests.Session(), _alert("/safe"))
    
    raw_results = result.get("raw_results", [])
    if not raw_results:
        pytest.fail(f"No results found! Dictionary dump: {result}")
        
    inst = raw_results[0]
    
    is_escaped = getattr(inst, "escaped", False)
    
    assert is_escaped is True, "Safe route should have escaped the payload (SAFE)!"