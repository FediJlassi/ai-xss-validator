
from src.execution_validator import validate_execution

if __name__ == "__main__":
    # Test 1: GET Request (Vulnerable XSS)
    get_alert = {
        "url": "http://localhost:4280/vulnerabilities/xss_r/",
        "method": "GET",
        "parameter": "name",
        "payload": "<script>alert('XSS_MARKER')</script>",
        "marker": "XSS_MARKER",
        "reflection": True
    }
    
    print("--- Testing GET Request ---")
    result_get = validate_execution(get_alert)
    print(f"Reflection:\n{result_get['reflection']}\n")
    print(f"Executed:\n{result_get['executed']}\n")
    print(f"Marker:\n{result_get['marker']}\n")

    # Test 2: POST Request (Fallback)
    post_alert = {
        "url": "http://localhost:4280/vulnerabilities/xss_s/",
        "method": "POST",
        "parameter": "txtName",
        "payload": "<script>alert('XSS_MARKER')</script>",
        "marker": "XSS_MARKER",
        "reflection": True
    }

    print("--- Testing POST Request ---")
    result_post = validate_execution(post_alert)
    print(f"Reflection:\n{result_post['reflection']}\n")
    print(f"Executed:\n{result_post['executed']}\n")
    print(f"Marker:\n{result_post['marker']}\n")