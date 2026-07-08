"""AutoInfraRecon — OpenSSL scanner module.

Runs ``openssl s_client`` to collect TLS handshake details, certificate
information, cipher, and protocol version.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from scanners.utils import ensure_ip_dir, run_command, save_output

logger = logging.getLogger("autorecon")


def _parse_openssl_output(raw: str) -> dict[str, str | None]:
    """Extract TLS details from ``openssl s_client`` output.

    Returns:
        Dict with tls_version, cipher, cert_subject, cert_issuer,
        and handshake_status.
    """
    tls_version: str | None = None
    cipher: str | None = None
    cert_subject: str | None = None
    cert_issuer: str | None = None
    handshake_status: str | None = None

    # Protocol  :  TLSv1.3
    match = re.search(r"Protocol\s*:\s*(\S+)", raw)
    if match:
        tls_version = match.group(1)

    # Cipher    :  TLS_AES_256_GCM_SHA384
    match = re.search(r"Cipher\s*:\s*(\S+)", raw)
    if match and match.group(1) != "0000":
        cipher = match.group(1)

    # subject=CN = example.com
    match = re.search(r"subject\s*=\s*(.+)", raw)
    if match:
        cert_subject = match.group(1).strip()

    # issuer=C = US, O = Let's Encrypt, CN = R3
    match = re.search(r"issuer\s*=\s*(.+)", raw)
    if match:
        cert_issuer = match.group(1).strip()

    # Verify return code: 0 (ok)
    match = re.search(r"Verify return code:\s*(\d+)\s*\(([^)]+)\)", raw)
    if match:
        code = int(match.group(1))
        desc = match.group(2)
        handshake_status = "ok" if code == 0 else f"error({code}: {desc})"
    elif "error" in raw.lower() and "handshake" in raw.lower():
        handshake_status = "handshake_failure"
    elif "Connection refused" in raw:
        handshake_status = "connection_refused"

    return {
        "tls_version": tls_version,
        "cipher": cipher,
        "cert_subject": cert_subject,
        "cert_issuer": cert_issuer,
        "handshake_status": handshake_status,
    }


def run_openssl_scan(ip: str, output_dir: str, config: Any) -> dict[str, Any]:
    """Collect TLS/certificate information from the target.

    Args:
        ip: Target IP address.
        output_dir: Base reports directory.
        config: ``ScanConfig`` instance.

    Returns:
        Parsed TLS handshake details and raw output.
    """
    if not config.scans.openssl:
        logger.info("[%s] OpenSSL scan disabled — skipping.", ip)
        return {"skipped": True}

    ip_dir = ensure_ip_dir(output_dir, ip)

    # openssl s_client expects stdin to be closed quickly
    cmd = [
        "openssl", "s_client",
        "-connect", f"{ip}:443",
        "-servername", ip,
    ]

    # We pass empty string as stdin so it terminates after handshake
    try:
        import subprocess
        proc = subprocess.run(
            cmd,
            input="",
            capture_output=True,
            text=True,
            timeout=min(config.timeout, 30),
        )
        raw = proc.stdout + "\n" + proc.stderr
        error = None
    except subprocess.TimeoutExpired:
        raw = ""
        error = "timeout"
        logger.warning("[%s] OpenSSL scan timed out.", ip)
    except FileNotFoundError:
        raw = ""
        error = "command_not_found: openssl"
        logger.error("[%s] openssl not found.", ip)
    except OSError as exc:
        raw = ""
        error = str(exc)
        logger.error("[%s] OpenSSL scan error: %s", ip, exc)

    save_output(ip_dir / "openssl.txt", raw)

    parsed = _parse_openssl_output(raw)
    parsed["raw"] = raw
    parsed["error"] = error

    logger.info(
        "[%s] OpenSSL complete — TLS=%s cipher=%s subject=%s",
        ip,
        parsed["tls_version"],
        parsed["cipher"],
        parsed["cert_subject"],
    )
    return parsed
