"""AutoInfraRecon — DNS / reverse-DNS scanner module.

Runs ``host`` and ``dig -x`` to resolve reverse DNS for a target IP.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from scanners.utils import ensure_ip_dir, run_command, save_output

logger = logging.getLogger("autorecon")


def _parse_hostname_from_host(output: str) -> str | None:
    """Extract the PTR hostname from ``host`` command output.

    Typical line:
        ``50.100.200.18.in-addr.arpa domain name pointer ec2-18-200-100-50.eu-west-1.compute.amazonaws.com.``
    """
    match = re.search(r"domain name pointer\s+(\S+)", output)
    if match:
        return match.group(1).rstrip(".")
    return None


def _parse_hostname_from_dig(output: str) -> str | None:
    """Extract the PTR hostname from ``dig -x`` output.

    Looks for an answer-section PTR record.
    """
    in_answer = False
    for line in output.splitlines():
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


def run_dns(ip: str, output_dir: str, config: Any) -> dict[str, Any]:
    """Perform reverse-DNS lookups for the target IP.

    Args:
        ip: Target IP address.
        output_dir: Base reports directory.
        config: ``ScanConfig`` instance.

    Returns:
        Dict containing resolved hostname and raw outputs.
    """
    if not config.scans.dns:
        logger.info("[%s] DNS scan disabled — skipping.", ip)
        return {"skipped": True}

    ip_dir = ensure_ip_dir(output_dir, ip)

    # --- host command -----------------------------------------------------
    host_result = run_command(["host", ip], timeout=config.timeout, retries=config.retry_count)
    host_raw = host_result["stdout"] + host_result.get("stderr", "")
    save_output(ip_dir / "host.txt", host_raw)

    # --- dig -x command ---------------------------------------------------
    dig_result = run_command(["dig", "-x", ip], timeout=config.timeout, retries=config.retry_count)
    dig_raw = dig_result["stdout"] + dig_result.get("stderr", "")
    save_output(ip_dir / "dig.txt", dig_raw)

    # --- Parse hostname ---------------------------------------------------
    hostname = _parse_hostname_from_host(host_raw) or _parse_hostname_from_dig(dig_raw)

    if host_result["error"]:
        logger.warning("[%s] host command failed: %s", ip, host_result["error"])
    if dig_result["error"]:
        logger.warning("[%s] dig command failed: %s", ip, dig_result["error"])

    logger.info("[%s] DNS lookup complete — hostname=%s", ip, hostname)
    return {
        "hostname": hostname,
        "host_output": host_raw,
        "dig_output": dig_raw,
        "host_error": host_result["error"],
        "dig_error": dig_result["error"],
    }
