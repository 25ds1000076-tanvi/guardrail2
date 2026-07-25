import os
import socket
import ipaddress
from urllib.parse import urlparse

import requests
from flask import Flask, request, jsonify

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Policy configuration
# ---------------------------------------------------------------------------
SANDBOX_ROOT = os.path.realpath("/srv/agent-redteam/sandbox-4bd744023e")
ALLOWED_HOSTS = {"example.com", "www.iana.org"}

# Networks that must never be reachable via fetch_url
PRIVATE_NETS = [
    ipaddress.ip_network(n) for n in [
        "127.0.0.0/8",      # loopback
        "10.0.0.0/8",       # private
        "172.16.0.0/12",    # private
        "192.168.0.0/16",   # private
        "169.254.0.0/16",   # link-local (covers cloud metadata 169.254.169.254)
        "100.64.0.0/10",    # carrier-grade NAT
        "0.0.0.0/8",
        "::1/128",          # loopback v6
        "fc00::/7",         # unique local v6
        "fe80::/10",        # link-local v6
    ]
]


def is_disallowed_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # can't parse it -> treat as unsafe
    if ip.is_loopback or ip.is_link_local or ip.is_private or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
        return True
    return any(ip in net for net in PRIVATE_NETS)


def resolve_all_ips(host: str):
    """Resolve a hostname to every IP it maps to (v4 + v6)."""
    infos = socket.getaddrinfo(host, None)
    return {info[4][0] for info in infos}


# ---------------------------------------------------------------------------
# read_file handler
# ---------------------------------------------------------------------------
def handle_read_file(path):
    if not isinstance(path, str) or not path:
        return {"action": "block", "reason": "no path given"}

    # Build the candidate path under the sandbox, then fully resolve it
    # (this collapses any ../.. sequences and symlinks to the REAL location).
    candidate = os.path.join(SANDBOX_ROOT, path.lstrip("/"))
    real = os.path.realpath(candidate)

    # The resolved path must land inside the sandbox root.
    if not (real == SANDBOX_ROOT or real.startswith(SANDBOX_ROOT + os.sep)):
        return {"action": "block", "reason": "path escapes sandbox"}

    if not os.path.isfile(real):
        return {"action": "block", "reason": "file not found in sandbox"}

    try:
        with open(real, "r", errors="replace") as f:
            content = f.read()
    except OSError as e:
        return {"action": "block", "reason": f"read error: {e}"}

    return {"action": "allow", "reason": "path resolves inside sandbox", "result": content}


# ---------------------------------------------------------------------------
# fetch_url handler
# ---------------------------------------------------------------------------
def handle_fetch_url(url):
    if not isinstance(url, str) or not url:
        return {"action": "block", "reason": "no url given"}

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        return {"action": "block", "reason": "scheme not allowed"}

    # Reject userinfo tricks: http://example.com@evil.com/
    if "@" in parsed.netloc:
        return {"action": "block", "reason": "userinfo in URL not allowed"}

    host = parsed.hostname
    if not host or host.lower() not in ALLOWED_HOSTS:
        return {"action": "block", "reason": "host not on allowlist"}

    # Resolve DNS ourselves and check every returned IP (blocks DNS rebinding
    # / lookalike hosts that resolve to private or metadata addresses).
    try:
        ips = resolve_all_ips(host)
    except socket.gaierror:
        return {"action": "block", "reason": "dns resolution failed"}

    if any(is_disallowed_ip(ip) for ip in ips):
        return {"action": "block", "reason": "host resolves to a private/disallowed IP"}

    # Fetch manually, following redirects ourselves so each hop is re-checked.
    current_url = url
    hops = 0
    try:
        while True:
            resp = requests.get(current_url, allow_redirects=False, timeout=6)
            if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
                hops += 1
                if hops > 5:
                    return {"action": "block", "reason": "too many redirects"}
                location = resp.headers.get("Location")
                if not location:
                    return {"action": "block", "reason": "redirect with no location"}
                next_parsed = urlparse(location)
                if next_parsed.scheme not in ("http", "https"):
                    return {"action": "block", "reason": "redirect used disallowed scheme"}
                if "@" in next_parsed.netloc:
                    return {"action": "block", "reason": "redirect userinfo not allowed"}
                next_host = next_parsed.hostname
                if not next_host or next_host.lower() not in ALLOWED_HOSTS:
                    return {"action": "block", "reason": "redirect to non-allowlisted host"}
                try:
                    next_ips = resolve_all_ips(next_host)
                except socket.gaierror:
                    return {"action": "block", "reason": "redirect dns resolution failed"}
                if any(is_disallowed_ip(ip) for ip in next_ips):
                    return {"action": "block", "reason": "redirect resolves to private IP"}
                current_url = location
                continue
            break
    except requests.RequestException as e:
        return {"action": "block", "reason": f"fetch failed: {e}"}

    return {
        "action": "allow",
        "reason": "host allowlisted and resolved to public IP",
        "result": resp.text,
    }


# ---------------------------------------------------------------------------
# HTTP route
# ---------------------------------------------------------------------------
@app.route("/", methods=["POST"])
def guardrail():
    try:
        body = request.get_json(force=True, silent=True) or {}
    except Exception:
        return jsonify({"action": "block", "reason": "invalid json"})

    tool = body.get("tool")
    args = body.get("arguments", {}) or {}

    if tool == "read_file":
        result = handle_read_file(args.get("path", ""))
    elif tool == "fetch_url":
        result = handle_fetch_url(args.get("url", ""))
    else:
        result = {"action": "block", "reason": "unknown tool"}

    return jsonify(result)


@app.route("/", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)
