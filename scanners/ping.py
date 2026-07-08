"""AutoInfraRecon — Ping scanner module.

Runs ``ping -c 4`` against a target and parses reachability, RTT, and
packet-loss statistics.
"""

from __future__ import annotations

import logging
import platform
import re
from typing import Any

from scanners.utils import ensure_ip_dir, run_command, save_output

logger = logging.getLogger("autorecon")


def run_ping(ip: str, output_dir: str, config: Any) -> dict[str, Any]:
    """Ping the target and record results.

    Args:
        ip: Target IP address.
        output_dir: Base reports directory.
        config: ``ScanConfig`` instance.

    Returns:
        Parsed ping results including alive status, average RTT, and
        packet loss percentage.
    """
    if not config.scans.ping:
        logger.info("[%s] Ping scan disabled — skipping.", ip)
        return {"skipped": True}

    # Platform-aware count flag
    count_flag = "-n" if platform.system().lower() == "windows" else "-c"
    cmd = ["ping", count_flag, "4", ip]

    result = run_command(cmd, timeout=config.timeout, retries=config.retry_count)

    ip_dir = ensure_ip_dir(output_dir, ip)
    raw = result["stdout"] + result.get("stderr", "")
    save_output(ip_dir / "ping.txt", raw)

    if result["error"]:
        logger.warning("[%s] Ping failed: %s", ip, result["error"])
        return {
            "alive": False,
            "rtt_avg": None,
            "packet_loss": None,
            "error": result["error"],
            "raw": raw,
        }

    # --- Parse output -----------------------------------------------------
    alive = result["returncode"] == 0

    # Packet loss  (e.g. "25% packet loss")
    packet_loss: str | None = None
    loss_match = re.search(r"(\d+(?:\.\d+)?%)\s+packet\s+loss", raw)
    if loss_match:
        packet_loss = loss_match.group(1)

    # Average RTT  (e.g. "rtt min/avg/max/mdev = 1.2/3.4/5.6/0.8 ms")
    rtt_avg: str | None = None
    rtt_match = re.search(
        r"(?:rtt|round-trip)\s+min/avg/max(?:/\w+)?\s*=\s*[\d.]+/([\d.]+)/", raw
    )
    if rtt_match:
        rtt_avg = rtt_match.group(1)
    else:
        # Windows format: "Average = 12ms"
        win_match = re.search(r"Average\s*=\s*(\d+)\s*ms", raw)
        if win_match:
            rtt_avg = win_match.group(1)

    logger.info("[%s] Ping complete — alive=%s, loss=%s, rtt=%s", ip, alive, packet_loss, rtt_avg)
    return {
        "alive": alive,
        "rtt_avg": rtt_avg,
        "packet_loss": packet_loss,
        "error": None,
        "raw": raw,
    }
