"""AutoInfraRecon — Traceroute / tracepath scanner module.

Runs ``traceroute`` and ``tracepath`` to map the network path to the target.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from scanners.utils import ensure_ip_dir, run_command, save_output

logger = logging.getLogger("autorecon")


def _count_hops(raw: str) -> int | None:
    """Count the number of hops from traceroute/tracepath output.

    Each numbered hop line starts with a whitespace-padded integer.
    """
    hops = 0
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped and re.match(r"^\d+\s", stripped):
            hops += 1
    return hops if hops > 0 else None


def run_traceroute(ip: str, output_dir: str, config: Any) -> dict[str, Any]:
    """Run traceroute and tracepath against the target.

    Args:
        ip: Target IP address.
        output_dir: Base reports directory.
        config: ``ScanConfig`` instance.

    Returns:
        Dict with raw outputs and parsed hop count.
    """
    ip_dir = ensure_ip_dir(output_dir, ip)
    traceroute_raw = ""
    tracepath_raw = ""
    hop_count: int | None = None

    # --- traceroute -------------------------------------------------------
    if config.scans.traceroute:
        result = run_command(
            ["traceroute", ip],
            timeout=config.timeout,
            retries=config.retry_count,
        )
        traceroute_raw = result["stdout"] + result.get("stderr", "")
        save_output(ip_dir / "traceroute.txt", traceroute_raw)

        if result["error"]:
            logger.warning("[%s] traceroute failed: %s", ip, result["error"])
        else:
            hop_count = _count_hops(traceroute_raw)
            logger.info("[%s] Traceroute complete — %s hops", ip, hop_count)
    else:
        logger.info("[%s] Traceroute disabled — skipping.", ip)

    # --- tracepath --------------------------------------------------------
    if config.scans.tracepath:
        result = run_command(
            ["tracepath", ip],
            timeout=config.timeout,
            retries=config.retry_count,
        )
        tracepath_raw = result["stdout"] + result.get("stderr", "")
        save_output(ip_dir / "tracepath.txt", tracepath_raw)

        if result["error"]:
            logger.warning("[%s] tracepath failed: %s", ip, result["error"])
        else:
            if hop_count is None:
                hop_count = _count_hops(tracepath_raw)
            logger.info("[%s] Tracepath complete.", ip)
    else:
        logger.info("[%s] Tracepath disabled — skipping.", ip)

    if not config.scans.traceroute and not config.scans.tracepath:
        return {"skipped": True}

    return {
        "traceroute": traceroute_raw,
        "tracepath": tracepath_raw,
        "hop_count": hop_count,
    }
