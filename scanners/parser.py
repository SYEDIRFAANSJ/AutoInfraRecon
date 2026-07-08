"""AutoInfraRecon — Central parsing library.

Provides standalone parse functions that extract structured data from raw
scan outputs.  Each function is designed to be fault-tolerant: empty or
malformed input returns sensible defaults rather than raising exceptions.
"""

from __future__ import annotations

import re
from typing import Any


# ═══════════════════════════════════════════════════════════════════════════
# Nmap parsers
# ═══════════════════════════════════════════════════════════════════════════

def parse_nmap_ports(raw: str) -> dict[str, Any]:
    """Extract open, closed, and filtered ports from nmap output.

    Args:
        raw: Raw nmap stdout.

    Returns:
        ``{"open": [80, 443], "closed": 998, "filtered": 0,
        "services": {80: "http", 443: "https"}}``
    """
    open_ports: list[int] = []
    closed = 0
    filtered = 0
    services: dict[int, str] = {}

    for match in re.finditer(
        r"^(\d+)/(?:tcp|udp)\s+(open|closed|filtered)\s*(\S*)",
        raw,
        re.MULTILINE,
    ):
        port = int(match.group(1))
        state = match.group(2)
        svc = match.group(3).strip() if match.group(3) else ""
        if state == "open":
            open_ports.append(port)
            if svc:
                services[port] = svc
        elif state == "closed":
            closed += 1
        elif state == "filtered":
            filtered += 1

    # "Not shown: 998 closed tcp ports …"
    summary = re.search(r"Not shown:\s*(.+)", raw)
    if summary:
        for part in summary.group(1).split(","):
            num_match = re.match(r"\s*(\d+)\s+(closed|filtered)", part.strip())
            if num_match:
                cnt = int(num_match.group(1))
                if num_match.group(2) == "closed":
                    closed += cnt
                else:
                    filtered += cnt

    return {
        "open": sorted(set(open_ports)),
        "closed": closed,
        "filtered": filtered,
        "services": services,
    }


def parse_nmap_banner(raw: str) -> str | None:
    """Extract ``banner`` from NSE script output."""
    match = re.search(r"\|[_ ]banner:\s*(.+)", raw, re.IGNORECASE)
    return match.group(1).strip() if match else None


def parse_nmap_http_title(raw: str) -> str | None:
    """Extract ``http-title`` from NSE script output."""
    match = re.search(r"\|[_ ]http-title:\s*(.+)", raw, re.IGNORECASE)
    return match.group(1).strip() if match else None


def parse_nmap_server_header(raw: str) -> str | None:
    """Extract ``http-server-header`` from NSE script output."""
    match = re.search(r"\|[_ ]http-server-header:\s*(.+)", raw, re.IGNORECASE)
    return match.group(1).strip() if match else None


def parse_nmap_os(raw: str) -> str | None:
    """Extract the best OS guess from ``nmap -O`` output."""
    for pattern in [
        r"OS details?:\s*(.+)",
        r"Aggressive OS guesses?:\s*(.+)",
        r"Running:\s*(.+)",
    ]:
        match = re.search(pattern, raw)
        if match:
            return match.group(1).strip()
    return None


# ═══════════════════════════════════════════════════════════════════════════
# Ping parser
# ═══════════════════════════════════════════════════════════════════════════

def parse_ping(raw: str) -> dict[str, Any]:
    """Extract alive status, average RTT, and packet loss from ping output.

    Returns:
        ``{"alive": True, "rtt_avg": "12.5", "packet_loss": "0%"}``
    """
    alive = False
    rtt_avg: str | None = None
    packet_loss: str | None = None

    loss_match = re.search(r"(\d+(?:\.\d+)?%)\s+packet\s+loss", raw)
    if loss_match:
        packet_loss = loss_match.group(1)
        if packet_loss != "100%":
            alive = True

    rtt_match = re.search(
        r"(?:rtt|round-trip)\s+min/avg/max(?:/\w+)?\s*=\s*[\d.]+/([\d.]+)/",
        raw,
    )
    if rtt_match:
        rtt_avg = rtt_match.group(1)
    else:
        win = re.search(r"Average\s*=\s*(\d+)\s*ms", raw)
        if win:
            rtt_avg = win.group(1)

    if "bytes from" in raw.lower() or "reply from" in raw.lower():
        alive = True

    return {"alive": alive, "rtt_avg": rtt_avg, "packet_loss": packet_loss}


# ═══════════════════════════════════════════════════════════════════════════
# DNS parser
# ═══════════════════════════════════════════════════════════════════════════

def parse_dns_hostname(host_output: str, dig_output: str) -> str | None:
    """Extract reverse-DNS hostname from ``host`` and ``dig -x`` output.

    Tries ``host`` output first, then falls back to ``dig``.
    """
    # host:  "… domain name pointer ec2-xxx.amazonaws.com."
    match = re.search(r"domain name pointer\s+(\S+)", host_output)
    if match:
        return match.group(1).rstrip(".")

    # dig: ANSWER SECTION PTR record
    in_answer = False
    for line in dig_output.splitlines():
        if ";; ANSWER SECTION:" in line:
            in_answer = True
            continue
        if in_answer:
            if line.startswith(";;") or not line.strip():
                break
            parts = line.split()
            if len(parts) >= 5 and parts[3] == "PTR":
                return parts[4].rstrip(".")

    return None


# ═══════════════════════════════════════════════════════════════════════════
# Curl parser
# ═══════════════════════════════════════════════════════════════════════════

def parse_curl_response(raw: str) -> dict[str, Any]:
    """Extract HTTP status, headers, redirects from ``curl -v`` output.

    Returns:
        ``{"status": 200, "headers": {…}, "redirects": […], "error": None}``
    """
    status: int | None = None
    headers: dict[str, str] = {}
    redirects: list[str] = []
    error: str | None = None

    for line in raw.splitlines():
        s = line.strip()

        st = re.match(r"<\s+HTTP/[\d.]+\s+(\d{3})", s)
        if st:
            status = int(st.group(1))

        hdr = re.match(r"<\s+([\w-]+):\s*(.+)", s)
        if hdr:
            headers[hdr.group(1)] = hdr.group(2).strip()

        if s.lower().startswith("< location:"):
            redirects.append(s.split(":", 1)[1].strip())

        if "Connection refused" in s:
            error = "connection_refused"
        elif "Connection reset" in s:
            error = "connection_reset"
        elif "timed out" in s.lower():
            error = "timeout"

    return {"status": status, "headers": headers, "redirects": redirects, "error": error}


# ═══════════════════════════════════════════════════════════════════════════
# OpenSSL parser
# ═══════════════════════════════════════════════════════════════════════════

def parse_openssl(raw: str) -> dict[str, str | None]:
    """Extract TLS version, cipher, certificate subject/issuer, handshake status.

    Returns:
        ``{"tls_version": "TLSv1.3", "cipher": "…", "cert_subject": "…",
        "cert_issuer": "…", "handshake": "ok"}``
    """
    tls: str | None = None
    cipher: str | None = None
    subject: str | None = None
    issuer: str | None = None
    handshake: str | None = None

    m = re.search(r"Protocol\s*:\s*(\S+)", raw)
    if m:
        tls = m.group(1)

    m = re.search(r"Cipher\s*:\s*(\S+)", raw)
    if m and m.group(1) != "0000":
        cipher = m.group(1)

    m = re.search(r"subject\s*=\s*(.+)", raw)
    if m:
        subject = m.group(1).strip()

    m = re.search(r"issuer\s*=\s*(.+)", raw)
    if m:
        issuer = m.group(1).strip()

    m = re.search(r"Verify return code:\s*(\d+)\s*\(([^)]+)\)", raw)
    if m:
        handshake = "ok" if int(m.group(1)) == 0 else f"error({m.group(1)}: {m.group(2)})"
    elif "handshake failure" in raw.lower():
        handshake = "handshake_failure"
    elif "Connection refused" in raw:
        handshake = "connection_refused"

    return {
        "tls_version": tls,
        "cipher": cipher,
        "cert_subject": subject,
        "cert_issuer": issuer,
        "handshake": handshake,
    }


# ═══════════════════════════════════════════════════════════════════════════
# Traceroute parser
# ═══════════════════════════════════════════════════════════════════════════

def parse_traceroute_hops(raw: str) -> int | None:
    """Count the number of hops from traceroute / tracepath output."""
    hops = 0
    for line in raw.splitlines():
        if line.strip() and re.match(r"^\s*\d+\s", line):
            hops += 1
    return hops if hops > 0 else None


# ═══════════════════════════════════════════════════════════════════════════
# Observation aggregator
# ═══════════════════════════════════════════════════════════════════════════

def detect_connection_issues(results: dict[str, Any]) -> list[str]:
    """Analyze combined scan results and build an observations list.

    Args:
        results: Merged dict from all scanner modules.

    Returns:
        Human-readable observation strings.
    """
    obs: list[str] = []

    # Reachability
    ping = results.get("ping", {})
    if ping.get("alive"):
        obs.append("Host responds to ping")
    elif not ping.get("skipped"):
        obs.append("Host does not respond to ping")

    # TCP
    nmap = results.get("nmap", {})
    open_ports = nmap.get("open_ports", [])
    if open_ports:
        obs.append(f"TCP reachable — {len(open_ports)} open port(s)")
    elif not nmap.get("skipped"):
        obs.append("No open TCP ports detected")

    # Services
    services = nmap.get("services", {})
    if services:
        obs.append(f"Services identified: {', '.join(set(services.values()))}")
    elif open_ports:
        obs.append("Service not fingerprinted")

    # HTTP
    curl = results.get("curl", {})
    if curl.get("http_status"):
        obs.append(f"HTTP status {curl['http_status']}")
    elif curl.get("http_error"):
        label = curl["http_error"].replace("_", " ").capitalize()
        obs.append(f"HTTP {label}")

    # HTTPS
    if curl.get("https_status"):
        obs.append(f"HTTPS status {curl['https_status']}")
    elif curl.get("https_error"):
        label = curl["https_error"].replace("_", " ").capitalize()
        obs.append(f"HTTPS {label}")

    # TLS
    ssl = results.get("openssl", {})
    if ssl.get("tls_version"):
        obs.append(f"TLS {ssl['tls_version']}")
    elif ssl.get("handshake_status") and ssl["handshake_status"] != "ok":
        obs.append(f"TLS handshake {ssl['handshake_status']}")
    elif not ssl.get("skipped") and not ssl.get("tls_version"):
        obs.append("TLS handshake failed")

    # Netcat
    nc = results.get("netcat", {})
    if nc.get("connection_error"):
        label = nc["connection_error"].replace("_", " ").capitalize()
        obs.append(f"Netcat: {label}")

    # OS
    osdet = results.get("os", {})
    if osdet.get("os_guess"):
        obs.append(f"OS guess: {osdet['os_guess']}")

    return obs
