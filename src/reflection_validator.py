# src/xss_validator/reflection_validator.py
import html
from dataclasses import dataclass
from typing import Optional

@dataclass
class ReflectionResult:
    payload: str
    reflected: bool
    escaped: bool
    context: str
    likely_exploitable: bool
    executed: Optional[bool] = None  # None = not checked (e.g. POST, or not reflected)

    def display(self):
        """Prints the rich output format required by the specifications."""
        print(f"Payload:\n{self.payload}\n")
        print(f"Reflected:\n{'YES' if self.reflected else 'NO'}\n")
        print(f"Escaped:\n{'YES' if self.escaped else 'NO'}\n")
        print(f"Context:\n{self.context}\n")
        print(f"Likely exploitable:\n{'YES' if self.likely_exploitable else 'NO'}\n")
        exec_str = "NOT CHECKED" if self.executed is None else ("YES" if self.executed else "NO")
        print(f"Executed (browser-confirmed):\n{exec_str}")
        print("-" * 40)


def analyze_reflection(payload: str, response_body: str) -> ReflectionResult:
    """
    Analyzes the HTTP response body to determine if and how the payload was reflected.
    """
    # 1. Generate the safely escaped version of our payload
    # e.g., <script> becomes &lt;script&gt;
    escaped_payload = html.escape(payload)
    
    # 2. Check for exact reflection vs escaped reflection
    is_exactly_reflected = payload in response_body
    is_escaped = escaped_payload in response_body and not is_exactly_reflected
    
    # Defaults
    context = "None"
    likely_exploitable = False
    
    # 3. Determine Context and Exploitability
    if is_exactly_reflected:
        likely_exploitable = True
        
        # Simple heuristic to guess the context based on surrounding characters
        if f'"{payload}"' in response_body or f"'{payload}'" in response_body or f"={payload}" in response_body:
            context = "ATTRIBUTE"
        elif "onclick=" in response_body or "onerror=" in response_body:
            context = "EVENT HANDLER"
        elif "<script>" in payload and payload in response_body:
            context = "SCRIPT"
        else:
            context = "HTML TEXT"
            
    elif is_escaped:
        context = "ESCAPED TEXT"
        likely_exploitable = False

    # Note: A payload is considered "reflected" if it appears on the page at all, 
    # even if it was safely escaped by the server.
    is_reflected_at_all = is_exactly_reflected or is_escaped

    return ReflectionResult(
        payload=payload,
        reflected=is_reflected_at_all,
        escaped=is_escaped,
        context=context,
        likely_exploitable=likely_exploitable
    )