"""AutoInfraRecon — Shared scanner utilities.

Provides subprocess wrappers, file I/O helpers, and IP validation used by
every scanner module.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import subprocess
from pathlib import Path
from typing import Any

logger = logging.getLogger("autorecon")


def validate_ip(ip: str) -> bool:
    """Return ``True`` if *ip* is a valid IPv4 or IPv6 address.

    Args:
        ip: The string to validate.

    Returns:
        ``True`` when the string is a valid IP address.
    """
    try:
        ipaddress.ip_address(ip.strip())
        return True
    except ValueError:
        return False


def run_command(
    cmd: list[str],
    timeout: int = 120,
    retries: int = 1,
    capture_stderr: bool = True,
) -> dict[str, Any]:
    """Execute an external command and return structured output.

    Args:
        cmd: Command tokens (e.g. ``["nmap", "-Pn", "1.2.3.4"]``).
        timeout: Per-attempt timeout in seconds.
        retries: Total number of attempts (≥ 1).
        capture_stderr: Merge stderr into stdout when ``True``.

    Returns:
        A dict with keys ``stdout``, ``stderr``, ``returncode``, ``error``.
    """
    last_error: str | None = None
    for attempt in range(1, retries + 1):
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return {
                "stdout": result.stdout,
                "stderr": result.stderr if not capture_stderr else result.stderr,
                "returncode": result.returncode,
                "error": None,
            }
        except subprocess.TimeoutExpired:
            last_error = f"Timeout after {timeout}s (attempt {attempt}/{retries})"
            logger.warning("Command timed out: %s (attempt %d/%d)", " ".join(cmd), attempt, retries)
        except FileNotFoundError:
            last_error = f"Command not found: {cmd[0]}"
            logger.error("Command not found: %s", cmd[0])
            break  # no point retrying
        except PermissionError:
            last_error = f"Permission denied: {cmd[0]}"
            logger.error("Permission denied: %s", cmd[0])
            break
        except OSError as exc:
            last_error = str(exc)
            logger.error("OS error running %s: %s", " ".join(cmd), exc)
            break

    return {"stdout": "", "stderr": "", "returncode": -1, "error": last_error}


def save_output(filepath: str | Path, content: str) -> None:
    """Write *content* to *filepath*, creating parent directories as needed.

    Args:
        filepath: Destination file path.
        content: Text content to write.
    """
    filepath = Path(filepath)
    filepath.parent.mkdir(parents=True, exist_ok=True)
    with open(filepath, "w", encoding="utf-8") as fh:
        fh.write(content)
    logger.debug("Saved output → %s", filepath)


def ensure_ip_dir(output_dir: str, ip: str) -> Path:
    """Return (and create) the per-IP report directory.

    Args:
        output_dir: Base reports directory.
        ip: Target IP address.

    Returns:
        ``Path`` to the IP-specific directory.
    """
    ip_dir = Path(output_dir) / ip
    ip_dir.mkdir(parents=True, exist_ok=True)
    return ip_dir


def load_targets(filepath: str | Path) -> list[str]:
    """Read target IPs from a file, skipping blanks and comments.

    Args:
        filepath: Path to the targets file.

    Returns:
        Deduplicated list of valid IP address strings.

    Raises:
        FileNotFoundError: If the targets file does not exist.
    """
    filepath = Path(filepath)
    if not filepath.exists():
        raise FileNotFoundError(f"Targets file not found: {filepath}")

    seen: set[str] = set()
    targets: list[str] = []

    with open(filepath, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if validate_ip(line) and line not in seen:
                seen.add(line)
                targets.append(line)
            elif not validate_ip(line):
                logger.warning("Skipping invalid IP: %s", line)

    return targets
