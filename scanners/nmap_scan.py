"""AutoInfraRecon — Nmap scanner module.

Runs four distinct nmap scan phases:

1. Full TCP scan (``-Pn -p-``)
2. Service detection (``-Pn -sC -sV``)
3. Version trace (``-Pn -sV --version-all --version-trace``)
4. HTTP NSE scripts
"""

from __future__ import annotations

import logging
import re
from typing import Any

from scanners.utils import ensure_ip_dir, run_command, save_output

logger = logging.getLogger("autorecon")


# ---------------------------------------------------------------------------
# Internal parsers
# ---------------------------------------------------------------------------

def _parse_ports(raw: str) -> tuple[list[int], int, int]:
    """Parse open, closed, and filtered port counts from nmap output.

    Returns:
        Tuple of (open_ports_list, closed_count, filtered_count).
    """
    open_ports: list[int] = []
    closed = 0
    filtered = 0

    # Individual port lines:  80/tcp  open  http
    for match in re.finditer(r"^(\d+)/tcp\s+(open|closed|filtered)", raw, re.MULTILINE):
        port = int(match.group(1))
        state = match.group(2)
        if state == "open":
            open_ports.append(port)
        elif state == "closed":
            closed += 1
        elif state == "filtered":
            filtered += 1

    # Summary line:  "Not shown: 998 closed tcp ports (reset), 1 filtered tcp port"
    summary = re.search(r"Not shown:\s*(.+)", raw)
    if summary:
        for part in summary.group(1).split(","):
            part = part.strip()
            num_match = re.match(r"(\d+)\s+(closed|filtered)", part)
            if num_match:
                count = int(num_match.group(1))
                state = num_match.group(2)
                if state == "closed":
                    closed += count
                elif state == "filtered":
                    filtered += count

    return open_ports, closed, filtered


def _parse_services(raw: str) -> dict[int, str]:
    """Parse port → service name mappings from service-detection output.

    Matches lines like:
        ``80/tcp open  http    Apache httpd 2.4.52``
    """
    services: dict[int, str] = {}
    for match in re.finditer(
        r"^(\d+)/tcp\s+open\s+(\S+)\s*(.*)", raw, re.MULTILINE
    ):
        port = int(match.group(1))
        service = match.group(2)
        version = match.group(3).strip()
        services[port] = f"{service} {version}".strip() if version else service
    return services


def _parse_nse_field(raw: str, field: str) -> str | None:
    """Extract a value from an NSE script output block.

    Example block::

        |_http-title: Welcome
    """
    pattern = rf"\|[_ ]{field}:\s*(.+)"
    match = re.search(pattern, raw, re.IGNORECASE)
    return match.group(1).strip() if match else None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def run_nmap_scans(ip: str, output_dir: str, config: Any) -> dict[str, Any]:
    """Execute all configured nmap scan phases for the target.

    Args:
        ip: Target IP address.
        output_dir: Base reports directory.
        config: ``ScanConfig`` instance.

    Returns:
        Combined dict of parsed results from all phases.
    """
    ip_dir = ensure_ip_dir(output_dir, ip)
    extra = config.nmap.extra_args.split() if config.nmap.extra_args else []
    timeout = config.timeout
    retries = config.retry_count

    open_ports: list[int] = []
    closed_ports: int = 0
    filtered_ports: int = 0
    services: dict[int, str] = {}
    banner: str | None = None
    http_title: str | None = None
    server_header: str | None = None
    raw_full = ""
    raw_service = ""
    raw_http_nse = ""
    version_trace_raw = ""

    # 1. Full TCP scan  (-Pn -p-)
    if config.scans.tcp_full:
        logger.info("[%s] Starting full TCP scan …", ip)
        cmd = ["nmap", "-Pn", "-p-", "--max-rate", str(config.nmap.max_rate)] + extra + [ip]
        result = run_command(cmd, timeout=timeout * 5, retries=retries)
        raw_full = result["stdout"] + result.get("stderr", "")
        save_output(ip_dir / "nmap_full.txt", raw_full)

        if result["error"]:
            logger.warning("[%s] Full TCP scan failed: %s", ip, result["error"])
        else:
            open_ports, closed_ports, filtered_ports = _parse_ports(raw_full)
            logger.info("[%s] Full TCP — %d open ports", ip, len(open_ports))
    else:
        logger.info("[%s] Full TCP scan disabled.", ip)

    # 2. Service detection  (-Pn -sC -sV)
    if config.scans.service_detection:
        logger.info("[%s] Starting service detection …", ip)
        cmd = ["nmap", "-Pn", "-sC", "-sV"] + extra + [ip]
        result = run_command(cmd, timeout=timeout * 3, retries=retries)
        raw_service = result["stdout"] + result.get("stderr", "")
        save_output(ip_dir / "service_detection.txt", raw_service)

        if result["error"]:
            logger.warning("[%s] Service detection failed: %s", ip, result["error"])
        else:
            services = _parse_services(raw_service)
            # Back-fill open ports if the full scan was skipped
            if not open_ports:
                open_ports, _, _ = _parse_ports(raw_service)
            logger.info("[%s] Services detected: %s", ip, services)
    else:
        logger.info("[%s] Service detection disabled.", ip)

    # 3. Version trace  (-Pn -sV --version-all --version-trace)
    if config.scans.version_trace:
        logger.info("[%s] Starting version trace …", ip)
        cmd = ["nmap", "-Pn", "-sV", "--version-all", "--version-trace"] + extra + [ip]
        result = run_command(cmd, timeout=timeout * 3, retries=retries)
        version_trace_raw = result["stdout"] + result.get("stderr", "")
        save_output(ip_dir / "version_trace.txt", version_trace_raw)

        if result["error"]:
            logger.warning("[%s] Version trace failed: %s", ip, result["error"])
        else:
            logger.info("[%s] Version trace complete.", ip)
    else:
        logger.info("[%s] Version trace disabled.", ip)

    # 4. HTTP NSE scripts
    if config.scans.http_nse:
        logger.info("[%s] Starting HTTP NSE scripts …", ip)
        scripts = "banner,http-title,http-headers,http-server-header,http-methods,http-enum"
        cmd = ["nmap", "-Pn", f"--script={scripts}"] + extra + [ip]
        result = run_command(cmd, timeout=timeout * 2, retries=retries)
        raw_http_nse = result["stdout"] + result.get("stderr", "")
        save_output(ip_dir / "http_scripts.txt", raw_http_nse)

        if result["error"]:
            logger.warning("[%s] HTTP NSE scripts failed: %s", ip, result["error"])
        else:
            banner = _parse_nse_field(raw_http_nse, "banner")
            http_title = _parse_nse_field(raw_http_nse, "http-title")
            server_header = _parse_nse_field(raw_http_nse, "http-server-header")
            logger.info("[%s] NSE — banner=%s title=%s server=%s", ip, banner, http_title, server_header)
    else:
        logger.info("[%s] HTTP NSE scripts disabled.", ip)

    return {
        "open_ports": open_ports,
        "closed_ports": closed_ports,
        "filtered_ports": filtered_ports,
        "services": services,
        "banner": banner,
        "http_title": http_title,
        "server_header": server_header,
        "version_trace_raw": version_trace_raw,
        "raw_full": raw_full,
        "raw_service": raw_service,
        "raw_http_nse": raw_http_nse,
    }
