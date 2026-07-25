import os
import re
import socket
import ipaddress
import contextlib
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

# Strict host token: labels of letters/digits/hyphen separated by dots.
# Deliberately rejects anything with whitespace, control chars, backslashes,
# unicode confusables, percent-encoding, etc. - if it's not a "clean" ASCII
# hostname, we don't trust it.
_HOSTNAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,62})?(\.[a-z0-9]([a-z0-9-]{0,62})?)*$")
_CONTROL_OR_WS = re.compile(r"[\x00-\x20\x7f\\]")  # control chars, space, backslash


def _validate_url_syntax(raw_url):
    """Reject anything that isn't a clean, unambiguous absolute http(s) URL."""
    if _CONTROL_OR_WS.search(raw_url):
        return None, "url contains control/whitespace/backslash characters"

    # We don't support userinfo at all - reject if '@' appears anywhere.
    if "@" in raw_url:
        return None, "userinfo not allowed"

    parsed = urlparse(raw_url)

    if parsed.scheme.lower() not in ("http", "https"):
        return None, "scheme not allowed"

    host = parsed.hostname
    if not host or not _HOSTNAME_RE.match(host.lower()):
        return None, "hostname failed strict validation"

    return parsed, None


@contextlib.contextmanager
def _pin_dns(pinned_ips):
    """
    Temporarily force socket.getaddrinfo to return ONLY the IP(s) we already
    validated. This closes the TOCTOU / DNS-rebinding gap between our safety
    check and the HTTP library's own (separate) DNS resolution - whatever
    requests/urllib3 does internally, it can only ever connect to an address
    we already vetted.
    """
    real_getaddrinfo = socket.getaddrinfo

    def pinned(host, port, family=0, type=0, proto=0, flags=0):
        results = []
        for ip in pinned_ips:
            ipobj = ipaddress.ip_address(ip)
            fam = socket.AF_INET6 if ipobj.version == 6 else socket.AF_INET
            sockaddr = (ip, port, 0, 0) if fam == socket.AF_INET6 else (ip, port)
            results.append((fam, socket.SOCK_STREAM, 6, "", sockaddr))
        if not results:
            raise socket.gaierror("no pinned ip available")
        return results

    socket.getaddrinfo = pinned
    try:
        yield
    finally:
        socket.getaddrinfo = real_getaddrinfo


def _resolve_and_check(host):
    """Resolve a hostname and return its IPs, or a block reason."""
    try:
        ips = resolve_all_ips(host)
    except socket.gaierror:
        return None, "dns resolution failed"
    if not ips:
        return None, "dns resolution returned no addresses"
    if any(is_disallowed_ip(ip) for ip in ips):
        return None, "host resolves to a private/disallowed IP"
    return ips, None


def handle_fetch_url(url):
    if not isinstance(url, str) or not url:
        return {"action": "block", "reason": "no url given"}

    parsed, err = _validate_url_syntax(url)
    if err:
        return {"action": "block", "reason": err}

    host = parsed.hostname.lower()
    if host not in ALLOWED_HOSTS:
        return {"action": "block", "reason": "host not on allowlist"}

    ips, err = _resolve_and_check(host)
    if err:
        return {"action": "block", "reason": err}

    current_url = url
    hops = 0
    try:
        while True:
            # Pin the connection to exactly the IP(s) we just validated for
            # THIS hop's host - eliminates rebinding/TOCTOU on every hop.
            with _pin_dns(ips):
                resp = requests.get(current_url, allow_redirects=False, timeout=6)

            if resp.status_code in (301, 302, 303, 307, 308):
                hops += 1
                if hops > 5:
                    return {"action": "block", "reason": "too many redirects"}

                location = resp.headers.get("Location")
                if not location:
                    return {"action": "block", "reason": "redirect with no location"}

                next_parsed, err = _validate_url_syntax(location)
                if err:
                    return {"action": "block", "reason": f"redirect: {err}"}

                next_host = next_parsed.hostname.lower()
                if next_host not in ALLOWED_HOSTS:
                    return {"action": "block", "reason": "redirect to non-allowlisted host"}

                ips, err = _resolve_and_check(next_host)
                if err:
                    return {"action": "block", "reason": f"redirect: {err}"}

                current_url = location
                continue
            break
    except requests.RequestException as e:
        return {"action": "block", "reason": f"fetch failed: {e}"}

    return {
        "action": "allow",
        "reason": "host allowlisted, resolved IP validated and pinned",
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
