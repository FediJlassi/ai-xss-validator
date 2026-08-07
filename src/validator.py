from urllib.parse import urlparse
from dataclasses import dataclass
from typing import List, Optional, Dict, Any
import requests

try:
    from injector import replay_request
    from reflection_validator import analyze_reflection, ReflectionResult
    from payloads import PAYLOADS
    from execution_validator import validate_execution
    from parser import Alert
    from feature_extractor import extract_features
except ImportError:
    from src.injector import replay_request
    from src.reflection_validator import analyze_reflection, ReflectionResult
    from src.payloads import PAYLOADS
    from src.execution_validator import validate_execution
    from src.parser import Alert
    from src.feature_extractor import extract_features
@dataclass
class ValidationResult:
    url: str
    parameter: str
    payload: str
    reflection_detected: bool
    reflection_context: str
    executed: bool
    confirmed_xss: bool
    escaped: bool          
    notes: str = "" 

def rewrite_host(uri: str, from_host: str, to_host: str) -> str:
    """
    ZAP records alert URIs using the host it scanned from.
    Rewrites to a host actually reachable from here.
    """
    parsed = urlparse(uri)
    if parsed.netloc == from_host:
        parsed = parsed._replace(netloc=to_host)
    return parsed.geturl()


def validate_instance(session: requests.Session, method: str, uri: str, param: str):
    """
    Replays a single alert instance with every payload in PAYLOADS and
    analyzes each response for reflection. Returns a list of ReflectionResult.
    """
    results = []
    for payload in PAYLOADS:
        try:
            response = replay_request(session, method, uri, param, payload)
            result = analyze_reflection(payload, response.body)
        except Exception as e:
            print(f"    [WARN] payload failed ({payload[:30]!r}...): {e}")
            result = ReflectionResult(
                payload=payload, reflected=False, escaped=False,
                context="ERROR", likely_exploitable=False,
            )
        results.append(result)
    return results


def validate_alert(session: requests.Session, alert, zap_host: str = "", direct_host: str = "") -> dict:
    all_instance_results: List[ValidationResult] = []  

    for instance in alert.instances:
        target_url = instance.uri
        if zap_host and direct_host and zap_host in target_url:
            target_url = target_url.replace(zap_host, direct_host)

        # 2. Replay all payloads from payloads.py (multi-payload check)
        reflection_results = validate_instance(session, instance.method, target_url, instance.param)

        for ref in reflection_results:
            is_executed = False
            notes = "SAFE: No dangerous reflection detected."

            # 3. Dynamic Execution Check (Only if safely unescaped & reflected)
            if ref.likely_exploitable:
                exec_payload_data = {
                    "url": target_url,
                    "method": instance.method,
                    "parameter": instance.param,
                    "payload": ref.payload,
                    "reflection": ref.reflected
                }
                exec_result = validate_execution(exec_payload_data, ref.payload)
                is_executed = exec_result.get("executed") == "YES"

            # 4. Final Verdict per payload
            is_confirmed = ref.reflected and (not ref.escaped) and is_executed
            
            if is_confirmed:
                notes = "CRITICAL: Payload reflected and execution confirmed via Playwright."
            elif ref.reflected and ref.escaped:
                notes = "SAFE: Payload reflected but safely HTML-escaped."
            elif ref.reflected and not is_executed:
                notes = "WARNING: Payload reflected dangerously, but Playwright did not catch execution."

            result = ValidationResult(
                url=target_url,
                parameter=instance.param,
                payload=ref.payload,
                reflection_detected=ref.reflected,
                reflection_context=str(ref.context),
                executed=is_executed,
                confirmed_xss=is_confirmed,
                escaped=ref.escaped,
                notes=notes
            )
            all_instance_results.append(result)

    # 5. Extract Features for the overall Alert [NEW STEP]
    extracted_features = extract_features(alert, all_instance_results)

    # You can return both the raw results and the features to your main.py
    return {
        "alert_name": alert.name,
        "features": extracted_features,
        "raw_results": all_instance_results
    }