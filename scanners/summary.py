"""AutoInfraRecon — Summary & report generator.

Aggregates per-IP scan results into ``summary.json``, produces a combined
``report.csv``, and renders the HTML dashboard via Jinja2 templates.
"""

from __future__ import annotations

import csv
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader

from scanners.parser import detect_connection_issues

logger = logging.getLogger("autorecon")


# ═══════════════════════════════════════════════════════════════════════════
# Per-IP summary
# ═══════════════════════════════════════════════════════════════════════════

def generate_summary(ip: str, results: dict[str, Any]) -> dict[str, Any]:
    """Build the canonical summary dict for a single target.

    Args:
        ip: Target IP address.
        results: Merged dict produced by the scan pipeline.

    Returns:
        Summary dict matching the project's JSON schema.
    """
    ping = results.get("ping", {})
    dns = results.get("dns", {})
    nmap = results.get("nmap", {})
    curl = results.get("curl", {})
    ssl = results.get("openssl", {})

    # Determine HTTP / HTTPS status labels
    http_label = _status_label(curl.get("http_status"), curl.get("http_error"))
    https_label = _status_label(curl.get("https_status"), curl.get("https_error"))

    # Certificate
    cert = ssl.get("cert_subject") if ssl.get("cert_subject") else None

    observations = detect_connection_issues(results)

    return {
        "ip": ip,
        "hostname": dns.get("hostname"),
        "alive": ping.get("alive", False),
        "ports": nmap.get("open_ports", []),
        "services": nmap.get("services", {}),
        "http": http_label,
        "https": https_label,
        "tls_version": ssl.get("tls_version"),
        "certificate": cert,
        "certificate_issuer": ssl.get("cert_issuer"),
        "cipher": ssl.get("cipher"),
        "banner": nmap.get("banner"),
        "server_header": nmap.get("server_header"),
        "http_title": nmap.get("http_title"),
        "os_guess": results.get("os", {}).get("os_guess"),
        "possible_observations": observations,
        "scan_time": datetime.now(timezone.utc).isoformat(),
    }


def _status_label(status_code: int | None, error: str | None) -> str:
    """Return a human-friendly label for an HTTP(S) probe result."""
    if status_code is not None:
        return str(status_code)
    if error:
        return error
    return "no_response"


# ═══════════════════════════════════════════════════════════════════════════
# File writers
# ═══════════════════════════════════════════════════════════════════════════

def save_summary(ip_dir: str | Path, summary: dict[str, Any]) -> None:
    """Write ``summary.json`` into the per-IP report directory.

    Args:
        ip_dir: Path to the IP-specific output directory.
        summary: Summary dict to serialise.
    """
    path = Path(ip_dir) / "summary.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2, default=str)
    logger.debug("Saved summary → %s", path)


def generate_csv_report(summaries: list[dict[str, Any]], output_path: str | Path) -> None:
    """Generate ``report.csv`` from all IP summaries.

    Columns: IP, Hostname, Open Ports, HTTP, HTTPS, TLS, Certificate,
    Banner, Observations.

    Args:
        summaries: List of per-IP summary dicts.
        output_path: Destination CSV file path.
    """
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "IP",
        "Hostname",
        "Open Ports",
        "HTTP",
        "HTTPS",
        "TLS",
        "Certificate",
        "Banner",
        "Observations",
    ]

    with open(output_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for s in summaries:
            writer.writerow({
                "IP": s.get("ip", ""),
                "Hostname": s.get("hostname", ""),
                "Open Ports": ", ".join(str(p) for p in s.get("ports", [])),
                "HTTP": s.get("http", ""),
                "HTTPS": s.get("https", ""),
                "TLS": s.get("tls_version", ""),
                "Certificate": s.get("certificate", ""),
                "Banner": s.get("banner", ""),
                "Observations": "; ".join(s.get("possible_observations", [])),
            })

    logger.info("CSV report saved → %s", output_path)


# ═══════════════════════════════════════════════════════════════════════════
# HTML dashboard
# ═══════════════════════════════════════════════════════════════════════════

def generate_html_report(
    summaries: list[dict[str, Any]],
    output_path: str | Path,
    template_dir: str | Path,
) -> None:
    """Render the HTML dashboard from Jinja2 templates.

    Dashboard statistics:
    - Hosts Scanned, Reachable, HTTP Working, HTTPS Working,
      TLS Failures, Connection Resets, Unknown Services.

    Args:
        summaries: List of per-IP summary dicts.
        output_path: Destination HTML file path.
        template_dir: Directory containing ``dashboard.html`` and
            ``style.css`` Jinja2 templates.
    """
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    template_dir = Path(template_dir)

    # Compute stats
    total = len(summaries)
    reachable = sum(1 for s in summaries if s.get("alive"))
    http_ok = sum(1 for s in summaries if _is_http_ok(s.get("http")))
    https_ok = sum(1 for s in summaries if _is_http_ok(s.get("https")))
    tls_fail = sum(1 for s in summaries if _is_tls_failure(s))
    conn_reset = sum(1 for s in summaries if _has_reset(s))
    unknown_svc = sum(1 for s in summaries if _has_unknown_services(s))

    stats = {
        "total": total,
        "reachable": reachable,
        "http_ok": http_ok,
        "https_ok": https_ok,
        "tls_fail": tls_fail,
        "conn_reset": conn_reset,
        "unknown_svc": unknown_svc,
    }

    # Read CSS
    css_path = template_dir / "style.css"
    css_content = ""
    if css_path.exists():
        with open(css_path, "r", encoding="utf-8") as fh:
            css_content = fh.read()

    # Render template
    env = Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=True,
    )
    template = env.get_template("dashboard.html")
    html = template.render(
        stats=stats,
        summaries=summaries,
        css=css_content,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    )

    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write(html)

    logger.info("HTML dashboard saved → %s", output_path)


# ---------------------------------------------------------------------------
# Stat helpers
# ---------------------------------------------------------------------------

def _is_http_ok(status: str | None) -> bool:
    if status is None:
        return False
    try:
        code = int(status)
        return 200 <= code < 400
    except (ValueError, TypeError):
        return False


def _is_tls_failure(s: dict[str, Any]) -> bool:
    tls = s.get("tls_version")
    https = s.get("https", "")
    if tls is None and https not in ("", "no_response", None):
        return True
    obs = s.get("possible_observations", [])
    return any("tls" in o.lower() and "fail" in o.lower() for o in obs)


def _has_reset(s: dict[str, Any]) -> bool:
    for field in ("http", "https"):
        if "reset" in str(s.get(field, "")).lower():
            return True
    return any("reset" in o.lower() for o in s.get("possible_observations", []))


def _has_unknown_services(s: dict[str, Any]) -> bool:
    return any("not fingerprinted" in o.lower() for o in s.get("possible_observations", []))
