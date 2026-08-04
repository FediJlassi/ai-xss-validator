import os
import json
import urllib.parse
import requests
from bs4 import BeautifulSoup


def discover_dvwa_parameters(session: requests.Session, base_url: str) -> list:
    """Recursively crawls the target site, extracts form actions, methods, 
    and parameters, saves them to data/endpoints.json, and returns them.
    """
    visited = set()
    to_visit = [f"{base_url}/index.php"]
    endpoints = []

    print("[INFO] Starting Manual BeautifulSoup Crawler...")

    while to_visit:
        current_url = to_visit.pop(0)

        # Skip duplicate visits
        if current_url in visited:
            continue

        visited.add(current_url)

        try:
            res = session.get(current_url, timeout=5)
            soup = BeautifulSoup(res.text, "html.parser")

            # 1. Extract Forms & Parameters
            for form in soup.find_all("form"):
                action = form.get("action")
                method = form.get("method", "GET").upper()

                # Build absolute URL for request, relative path for output
                form_url = (
                    urllib.parse.urljoin(current_url, action)
                    if action
                    else current_url
                )

                params = []
                for input_tag in form.find_all(["input", "textarea", "select"]):
                    name = input_tag.get("name")
                    if name and name not in params:
                        params.append(name)

                # Extract relative path (e.g., /vulnerabilities/xss_r/)
                relative_url = form_url.replace(base_url, "")
                if not relative_url.startswith("/"):
                    relative_url = "/" + relative_url

                endpoint_data = {
                    "url": relative_url,
                    "method": method,
                    "params": params,
                }

                if endpoint_data not in endpoints:
                    endpoints.append(endpoint_data)

            # 2. Extract Links for Crawling
            for a_tag in soup.find_all("a"):
                href = a_tag.get("href")
                if href:
                    full_url = urllib.parse.urljoin(current_url, href)

                    # Stay within domain scope and avoid session destroyers
                    if (
                        full_url.startswith(base_url)
                        and "logout" not in full_url
                        and "setup" not in full_url
                    ):
                        clean_url = full_url.split("#")[0]
                        if (
                            clean_url not in visited
                            and clean_url not in to_visit
                        ):
                            to_visit.append(clean_url)

        except Exception as e:
            print(f"[ERROR] Failed to crawl {current_url}: {e}")

    # 3. Save directly to data/endpoints.json
    output_dir = os.path.join(os.getcwd(), "data")
    os.makedirs(output_dir, exist_ok=True)
    out_file = os.path.join(output_dir, "endpoints.json")

    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(endpoints, f, indent=4)

    print(f"[OK] {len(endpoints)} endpoints discovered")
    return endpoints


def print_discovered_endpoints(endpoints: list) -> None:
    print("-" * 50)
    for ep in endpoints:
        print(
            f"      - [{ep['method']}] {ep['url']} (Params: {', '.join(ep['params'])})"
        )
    print("-" * 50)