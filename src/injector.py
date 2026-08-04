import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from dataclasses import dataclass


@dataclass
class Response:
    """Custom response object as required by the assignment."""
    status_code: int
    headers: dict
    body: str


def replay_request(
    session: requests.Session, 
    method: str, 
    uri: str, 
    param: str, 
    payload: str
) -> Response:
    """
    Replays a request, injects the payload, and returns a sanitized Response object.
    Does NOT evaluate if the injection was successful.
    """
    parsed_url = urlparse(uri)
    
    if method.upper() == "GET":
        query_params = parse_qs(parsed_url.query)
        # Inject custom payload
        query_params[param] = [payload]
        
        new_query = urlencode(query_params, doseq=True)
        final_url = urlunparse((
            parsed_url.scheme, 
            parsed_url.netloc, 
            parsed_url.path, 
            parsed_url.params, 
            new_query, 
            parsed_url.fragment
        ))
        
        # Send request
        r = session.get(final_url)
        
    elif method.upper() == "POST":
        base_url = urlunparse((
            parsed_url.scheme, 
            parsed_url.netloc, 
            parsed_url.path, 
            '', '', ''
        ))
        
        # Inject custom payload into the body
        data = {param: payload}
        
        # Send request
        r = session.post(base_url, data=data)
        
    else:
        raise ValueError(f"Unsupported HTTP method: {method}")

    # Return exactly what the screenshot requires: status_code, headers, and body
    return Response(
        status_code=r.status_code,
        headers=dict(r.headers),
        body=r.text
    )