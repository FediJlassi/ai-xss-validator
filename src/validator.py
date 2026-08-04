from urllib.parse import urlparse
import requests

from injector import replay_request
from reflection_validator import analyze_reflection, ReflectionResult
from payloads import PAYLOADS
from execution_validator import validate_execution
from dataclasses import dataclass
from typing import List, Optional
from parser import Alert    
from reflection_validator import analyze_reflection

@dataclass
class ValidationResult:
    url: str
    parameter: str
    payload: str
    reflection_detected: bool
    reflection_context: str
    executed: bool
    confirmed_xss: bool
    notes: Optional[str] = None 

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


def validate_alert(session: requests.Session, alert: Alert) -> List[ValidationResult]:
    """
    Orchestrates reflection and execution checks, merging them into unified ValidationResult objects.
    """
    final_results: List[ValidationResult] = []

    for instance in alert.instances:
        # 1. Fetch the HTTP response body
        try:
            url = instance.uri.replace(
                "http://host.docker.internal:4280",
                "http://127.0.0.1:4280"
        )

            response = session.get(url, timeout=10)
            response_body = response.text
        except requests.RequestException as e:
            print(f"[!] Failed to fetch {instance.uri}: {e}")
            continue

        # 2. Run static reflection analysis (2 arguments: payload, response_body)
        ref = analyze_reflection(instance.evidence, response_body)

        # 3. Run dynamic execution check via Playwright
        exec_payload = {
            "url": instance.uri,
            "method": instance.method,
            "parameter": instance.param,
            "payload": instance.evidence,
        }
        exec_result = validate_execution(exec_payload, instance.evidence)
        is_executed = exec_result.get("executed") == "YES"

        # 4. Determine final verdict & generate notes
        is_confirmed = ref.reflected and (not ref.escaped) and is_executed
        
        if is_confirmed:
            notes = "CRITICAL: Payload reflected and execution confirmed via Playwright."
        elif ref.reflected and ref.escaped:
            notes = "SAFE: Payload reflected but safely HTML-escaped."
        elif ref.reflected and not is_executed:
            notes = "WARNING: Payload reflected dangerously, but Playwright did not catch execution."
        else:
            notes = "SAFE: No dangerous reflection detected."

        # 5. Build unified ValidationResult object
        result = ValidationResult(
            url=instance.uri,
            parameter=instance.param,
            payload=ref.payload,
            reflection_detected=ref.reflected,
            reflection_context=str(ref.context),
            executed=is_executed,
            confirmed_xss=is_confirmed,
            notes=notes
        )
        
        final_results.append(result)

    return final_results