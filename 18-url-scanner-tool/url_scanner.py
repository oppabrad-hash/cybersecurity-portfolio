"""
URL Scanner Tool (educational).
Mode 1: Offline URL structure breakdown.
Mode 2: Active redirect-chain and security header inspection (bounded hops).
Only scan localhost or targets you have explicit permission to test.
"""

import ipaddress
import re
import urllib.error
import urllib.parse
import urllib.request

ENCODED_PATTERN = re.compile(r"%[0-9A-Fa-f]{2}")
MAX_REDIRECTS = 5
TIMEOUT = 5

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def parse_url_structure(raw_url):
    """Return a dictionary describing the URL's components."""
    url = raw_url.strip()
    has_scheme = "://" in url
    parsed = urllib.parse.urlparse(url if has_scheme else "http://" + url)

    hostname = parsed.hostname or ""
    port = parsed.port
    scheme = parsed.scheme.lower()
    explicit_port = parsed.port is not None

    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    non_default_port = explicit_port and not default_port

    path_segments = [seg for seg in parsed.path.split("/") if seg]
    query_params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

    encoded_matches = ENCODED_PATTERN.findall(url)
    decoded_preview = urllib.parse.unquote(url)

    userinfo = None
    if "@" in parsed.netloc:
        userinfo = parsed.netloc.rsplit("@", 1)[0]

    if is_ip(hostname):
        tld = "(IP address)"
    else:
        tld = hostname.rsplit(".", 1)[-1].lower() if "." in hostname else "(none)"

    return {
        "original": raw_url,
        "scheme": scheme,
        "explicit_scheme": has_scheme,
        "userinfo": userinfo,
        "hostname": hostname,
        "tld": tld,
        "port": port,
        "non_default_port": non_default_port,
        "path": parsed.path or "/",
        "path_segments": path_segments,
        "query_params": query_params,
        "fragment": parsed.fragment,
        "encoded_tokens": encoded_matches,
        "decoded_preview": decoded_preview,
    }


def print_structure(info):
    print("\n--- URL Structure ---")
    print(f"Original URL        : {info['original']}")
    print(f"Scheme              : {info['scheme']} (explicit: {info['explicit_scheme']})")
    print(f"Userinfo (user@host): {info['userinfo'] if info['userinfo'] else '(none)'}")
    print(f"Hostname            : {info['hostname']}")
    print(f"TLD                 : {info['tld']}")
    print(f"Port                : {info['port']} (non-default: {info['non_default_port']})")
    print(f"Path                : {info['path']}")
    print(f"Path segments       : {len(info['path_segments'])} -> {info['path_segments']}")
    print(f"Fragment (#)        : {info['fragment'] if info['fragment'] else '(none)'}")

    if info["query_params"]:
        print(f"Query parameters    : {len(info['query_params'])}")
        for key, values in info["query_params"].items():
            print(f"  - {key} = {values}")
    else:
        print("Query parameters    : (none)")

    if info["encoded_tokens"]:
        print(f"Percent-encoded     : {len(info['encoded_tokens'])} token(s) -> {info['encoded_tokens']}")
    else:
        print("Percent-encoded     : none")

    if info["decoded_preview"] != info["original"]:
        print(f"Decoded preview     : {info['decoded_preview']}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Prevent urllib from following redirects automatically."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def trace_redirects_and_headers(start_url):
    """Follow redirects manually (up to MAX_REDIRECTS) and collect headers."""
    opener = urllib.request.build_opener(NoRedirect)
    chain = []
    current = start_url if "://" in start_url else "http://" + start_url

    for hop in range(MAX_REDIRECTS + 1):
        req = urllib.request.Request(current, method="GET", headers={"User-Agent": "URLScanner/1.0"})
        try:
            resp = opener.open(req, timeout=TIMEOUT)
            status = resp.status
            headers = resp.headers
            resp.close()
        except urllib.error.HTTPError as err:
            status = err.code
            headers = err.headers
            err.close()
        except Exception as err:
            return chain, None, None, f"Request failed: {err}"

        location = headers.get("Location")
        chain.append({"url": current, "status": status, "location": location})

        if status in (301, 302, 303, 307, 308) and location:
            if hop == MAX_REDIRECTS:
                return chain, None, None, f"Stopped: exceeded MAX_REDIRECTS ({MAX_REDIRECTS})"
            current = urllib.parse.urljoin(current, location)
            continue

        return chain, status, headers, None

    return chain, None, None, "Stopped: redirect loop limit"


def print_active_scan(chain, final_status, headers, error):
    print("\n--- Active Scan: Redirect Chain ---")
    for idx, hop in enumerate(chain, start=1):
        loc = hop["location"] if hop["location"] else ""
        extra = f" -> {loc}" if loc else ""
        print(f"  [{idx}] {hop['status']} {hop['url']}{extra}")

    if error:
        print("\nError/Note:", error)
        return

    print(f"\nFinal Status : {final_status}")
    print("\n--- Security Headers ---")
    present = []
    missing = []
    for h in SECURITY_HEADERS:
        val = headers.get(h)
        if val:
            present.append((h, val))
        else:
            missing.append(h)

    if present:
        print("Present:")
        for h, v in present:
            print(f"  [+] {h}: {v}")
    else:
        print("Present: (none)")

    print("Missing:")
    for h in missing:
        print(f"  [-] {h}")

    server = headers.get("Server")
    if server:
        print(f"\nServer Header: {server}")


def main():
    while True:
        print("\n=== URL Scanner Tool ===")
        print("1. Offline URL structure breakdown")
        print("2. Active scan (redirect chain + security headers)")
        print("3. Quit")
        choice = input("Choose (1/2/3): ").strip()

        if choice == "3":
            print("Goodbye.")
            break

        if choice == "1":
            url = input("Enter URL to inspect: ").strip()
            if not url:
                print("URL cannot be empty.")
                continue
            try:
                info = parse_url_structure(url)
            except ValueError as err:
                print("Error: invalid URL ->", err)
                continue
            print_structure(info)
            continue

        if choice == "2":
            print("Notice: only scan localhost or targets you have permission to test.")
            url = input("Enter URL for active scan: ").strip()
            if not url:
                print("URL cannot be empty.")
                continue
            chain, status, headers, error = trace_redirects_and_headers(url)
            print_active_scan(chain, status, headers, error)
            continue

        print("Invalid choice.")


if __name__ == "__main__":
    main()
