"""AutoInfraRecon — Netcat-based HTTP scanner module.

Performs a simple ``HTTP GET`` via ``nc`` (netcat) and records the raw
response (or connection error).
"""

from __future__ import annotations

import logging
import subprocess
from typing import Any

from scanners.utils import ensure_ip_dir, save_output

logger = logging.getLogger("autorecon")


def run_netcat_scan(ip: str, output_dir: str, config: Any) -> dict[str, Any]:
    """Send a raw HTTP/1.0 GET request through netcat.

    Args:
        ip: Target IP address.
        output_dir: Base reports directory.
        config: ``ScanConfig`` instance.

    Returns:
        Dict with ``response`` (raw body) and ``connection_error``.
    """
    if not config.scans.netcat:
        logger.info("[%s] Netcat scan disabled — skipping.", ip)
        return {"skipped": True}

    ip_dir = ensure_ip_dir(output_dir, ip)
    nc_timeout = str(min(config.timeout, 10))
    http_request = f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n"

    response: str | None = None
    connection_error: str | None = None

    try:
        # Try GNU netcat style first (-w for timeout, -q 1 for quit delay)
        proc = subprocess.run(
            ["nc", "-w", nc_timeout, ip, "80"],
            input=http_request,
            capture_output=True,
            text=True,
            timeout=config.timeout,
        )
        raw = proc.stdout + proc.stderr
        if proc.returncode == 0 and proc.stdout.strip():
            response = proc.stdout
        elif "Connection refused" in raw:
            connection_error = "connection_refused"
        elif "timed out" in raw.lower() or "timeout" in raw.lower():
            connection_error = "timeout"
        elif not proc.stdout.strip():
            connection_error = "empty_response"
        else:
            connection_error = f"exit_code_{proc.returncode}"
            response = raw if raw.strip() else None

    except subprocess.TimeoutExpired:
        connection_error = "timeout"
        raw = ""
        logger.warning("[%s] Netcat timed out.", ip)
    except FileNotFoundError:
        connection_error = "command_not_found: nc"
        raw = ""
        logger.error("[%s] nc (netcat) not found.", ip)
    except OSError as exc:
        connection_error = str(exc)
        raw = ""
        logger.error("[%s] Netcat error: %s", ip, exc)

    save_output(ip_dir / "netcat.txt", response or raw or f"Error: {connection_error}")

    logger.info(
        "[%s] Netcat complete — response=%s error=%s",
        ip,
        "yes" if response else "no",
        connection_error,
    )
    return {
        "response": response,
        "connection_error": connection_error,
    }
