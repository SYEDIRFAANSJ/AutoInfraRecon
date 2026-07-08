"""AutoInfraRecon — OS detection scanner module.

Runs ``nmap -O`` to fingerprint the target operating system.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from scanners.utils import ensure_ip_dir, run_command, save_output

logger = logging.getLogger("autorecon")


def run_os_detection(ip: str, output_dir: str, config: Any) -> dict[str, Any]:
    """Detect the target OS via nmap fingerprinting.

    Args:
        ip: Target IP address.
        output_dir: Base reports directory.
        config: ``ScanConfig`` instance.

    Returns:
        Dict with OS guess and raw output.
    """
    if not config.scans.os_detection:
        logger.info("[%s] OS detection disabled — skipping.", ip)
        return {"skipped": True}

    extra = config.nmap.extra_args.split() if config.nmap.extra_args else []
    cmd = ["nmap", "-O"] + extra + [ip]

    result = run_command(cmd, timeout=config.timeout, retries=config.retry_count)

    ip_dir = ensure_ip_dir(output_dir, ip)
    raw = result["stdout"] + result.get("stderr", "")
    save_output(ip_dir / "os.txt", raw)

    if result["error"]:
        logger.warning("[%s] OS detection failed: %s", ip, result["error"])
        return {"os_guess": None, "raw": raw, "error": result["error"]}

    # --- Parse OS guess ---------------------------------------------------
    os_guess: str | None = None

    # "Aggressive OS guesses:" or "OS details:"
    match = re.search(r"OS details?:\s*(.+)", raw)
    if match:
        os_guess = match.group(1).strip()
    else:
        match = re.search(r"Aggressive OS guesses?:\s*(.+)", raw)
        if match:
            os_guess = match.group(1).strip()
    # Running line (e.g. "Running: Linux 4.X|5.X")
    if os_guess is None:
        match = re.search(r"Running:\s*(.+)", raw)
        if match:
            os_guess = match.group(1).strip()

    logger.info("[%s] OS detection complete — guess=%s", ip, os_guess)
    return {
        "os_guess": os_guess,
        "raw": raw,
        "error": None,
    }
