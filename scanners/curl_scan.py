"""AutoInfraRecon — Curl scanner module.

Collects HTTP and HTTPS responses using ``curl`` with HTTP/1.0, HTTP/1.1,
and HTTPS (``-k`` for observation-only certificate bypass).
"""

from __future__ import annotations

import logging
import re
from typing import Any

from scanners.utils import ensure_ip_dir, run_command, save_output

logger = logging.getLogger("autorecon")


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

def _parse_curl_verbose(raw: str) -> dict[str, Any]:
    """Parse ``curl -v`` output into structured fields.

    Returns:
        Dict with ``status``, ``headers``, ``redirects``, ``error``.
    """
    status: int | None = None
    headers: dict[str, str] = {}
    redirects: list[str] = []
    error: str | None = None

    for line in raw.splitlines():
        line_stripped = line.strip()

        # Status line:  "< HTTP/1.1 200 OK"
        status_match = re.match(r"<\s+HTTP/[\d.]+\s+(\d{3})", line_stripped)
        if status_match:
            status = int(status_match.group(1))

        # Response header:  "< Content-Type: text/html"
        hdr_match = re.match(r"<\s+([\w-]+):\s*(.+)", line_stripped)
        if hdr_match:
            headers[hdr_match.group(1)] = hdr_match.group(2).strip()

        # Redirect:  "< Location: https://..."
        if line_stripped.lower().startswith("< location:"):
            redirects.append(line_stripped.split(":", 1)[1].strip())

        # Connection errors
        if "Connection refused" in line_stripped:
            error = "connection_refused"
        elif "Connection reset" in line_stripped:
            error = "connection_reset"
        elif "timed out" in line_stripped.lower():
            error = "timeout"
        elif "Could not resolve host" in line_stripped:
            error = "dns_failure"
        elif "SSL" in line_stripped and ("error" in line_stripped.lower() or "alert" in line_stripped.lower()):
            if error is None:
                error = "tls_error"

    return {
        "status": status,
        "headers": headers,
        "redirects": redirects,
        "error": error,
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def run_curl_scan(ip: str, output_dir: str, config: Any) -> dict[str, Any]:
    """Run curl-based HTTP/HTTPS probes against the target.

    Args:
        ip: Target IP address.
        output_dir: Base reports directory.
        config: ``ScanConfig`` instance.

    Returns:
        Combined results from HTTP/1.0, HTTP/1.1, and HTTPS requests.
    """
    if not config.scans.curl:
        logger.info("[%s] Curl scan disabled — skipping.", ip)
        return {"skipped": True}

    ip_dir = ensure_ip_dir(output_dir, ip)
    timeout_str = str(min(config.timeout, 30))  # curl timeout shouldn't be too long

    # --- HTTP/1.0 ---------------------------------------------------------
    cmd_10 = ["curl", "-v", "-0", "--max-time", timeout_str, f"http://{ip}/"]
    res_10 = run_command(cmd_10, timeout=config.timeout, retries=config.retry_count)
    raw_10 = f"=== HTTP/1.0 ===\n{res_10['stderr']}\n{res_10['stdout']}\n"

    # --- HTTP/1.1 ---------------------------------------------------------
    cmd_11 = ["curl", "-v", "--http1.1", "--max-time", timeout_str, f"http://{ip}/"]
    res_11 = run_command(cmd_11, timeout=config.timeout, retries=config.retry_count)
    raw_11 = f"=== HTTP/1.1 ===\n{res_11['stderr']}\n{res_11['stdout']}\n"

    # Save combined HTTP output
    http_combined = raw_10 + "\n" + raw_11
    save_output(ip_dir / "curl_http.txt", http_combined)

    # --- HTTPS (ignore cert validation — observation only) ----------------
    cmd_https = ["curl", "-v", "-k", "--max-time", timeout_str, f"https://{ip}/"]
    res_https = run_command(cmd_https, timeout=config.timeout, retries=config.retry_count)
    raw_https = res_https["stderr"] + "\n" + res_https["stdout"]
    save_output(ip_dir / "curl_https.txt", raw_https)

    # --- Parse results ----------------------------------------------------
    http_parsed = _parse_curl_verbose(http_combined)
    https_parsed = _parse_curl_verbose(raw_https)

    # Check for command-level errors
    if res_10["error"] and res_11["error"]:
        http_error = res_10["error"]
    else:
        http_error = http_parsed["error"]

    https_error = res_https.get("error") or https_parsed["error"]

    logger.info(
        "[%s] Curl complete — HTTP=%s HTTPS=%s",
        ip,
        http_parsed["status"] or http_error,
        https_parsed["status"] or https_error,
    )

    return {
        "http_status": http_parsed["status"],
        "https_status": https_parsed["status"],
        "http_headers": http_parsed["headers"],
        "https_headers": https_parsed["headers"],
        "http_redirects": http_parsed["redirects"],
        "https_redirects": https_parsed["redirects"],
        "http_error": http_error,
        "https_error": https_error,
    }
