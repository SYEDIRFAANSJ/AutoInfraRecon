#!/usr/bin/env python3
"""AutoInfraRecon — External Infrastructure Reconnaissance Automation Framework.

A production-quality framework that automates standard external
infrastructure enumeration and evidence collection for authorized
penetration testing engagements.

Usage::

    python autorecon.py -i targets.txt
    python autorecon.py -i targets.txt -t 20
    python autorecon.py -i targets.txt --output reports --config config.yaml

This tool does **not** attempt to bypass authentication, exploit systems,
brute-force credentials, or evade security controls.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)
from rich.table import Table
from rich.text import Text

from config import ScanConfig
from scanners.utils import load_targets, ensure_ip_dir
from scanners.ping import run_ping
from scanners.dns import run_dns
from scanners.nmap_scan import run_nmap_scans
from scanners.curl_scan import run_curl_scan
from scanners.openssl_scan import run_openssl_scan
from scanners.http_scan import run_netcat_scan
from scanners.traceroute import run_traceroute
from scanners.osdetect import run_os_detection
from scanners.summary import (
    generate_summary,
    save_summary,
    generate_csv_report,
    generate_html_report,
)

# ═══════════════════════════════════════════════════════════════════════════
# Constants
# ═══════════════════════════════════════════════════════════════════════════

BANNER = r"""
   ___         __        ____       ____                   ___                  
  / _ | __ __ / /_ ___  /  _/___   / _/_____ _  / _ \ ___ / _/___  ___          
 / __ |/ // // __// _ \_/ / / _ \ / _// __// _ \/ , _// -_)  _/ _ \/ _ \         
/_/ |_|\___/ \__/ \___/___//_//_//_/ /_/   \_,_/_/|_| \__/_/  \___/_//_/         
                                                                               
    External Infrastructure Reconnaissance Framework
    For Authorized Penetration Testing Only
"""

VALID_THREAD_COUNTS = {1, 5, 10, 20, 50}

console = Console()
logger = logging.getLogger("autorecon")


# ═══════════════════════════════════════════════════════════════════════════
# Logging setup
# ═══════════════════════════════════════════════════════════════════════════

def setup_logging(config: ScanConfig) -> None:
    """Configure Python logging with file and console handlers.

    Args:
        config: Active scan configuration.
    """
    log_dir = os.path.dirname(config.log_file)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)

    file_handler = logging.FileHandler(config.log_file, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(
        logging.Formatter(
            "%(asctime)s  %(levelname)-8s  %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    )

    root = logging.getLogger("autorecon")
    root.setLevel(getattr(logging, config.log_level.upper(), logging.INFO))
    root.addHandler(file_handler)


# ═══════════════════════════════════════════════════════════════════════════
# Scan pipeline  (runs per-IP)
# ═══════════════════════════════════════════════════════════════════════════

def scan_target(ip: str, config: ScanConfig, progress: Progress, task_id: Any) -> dict[str, Any]:
    """Execute the full scan pipeline for a single target IP.

    Args:
        ip: Target IP address.
        config: Active scan configuration.
        progress: Rich progress bar instance.
        task_id: Progress bar task identifier.

    Returns:
        Per-IP summary dict.
    """
    results: dict[str, Any] = {}
    output_dir = config.output_dir
    ip_dir = ensure_ip_dir(output_dir, ip)

    scan_steps: list[tuple[str, Any]] = [
        ("Ping", lambda: run_ping(ip, output_dir, config)),
        ("DNS", lambda: run_dns(ip, output_dir, config)),
        ("Nmap scans", lambda: run_nmap_scans(ip, output_dir, config)),
        ("Curl", lambda: run_curl_scan(ip, output_dir, config)),
        ("OpenSSL", lambda: run_openssl_scan(ip, output_dir, config)),
        ("Netcat", lambda: run_netcat_scan(ip, output_dir, config)),
        ("Traceroute", lambda: run_traceroute(ip, output_dir, config)),
        ("OS Detection", lambda: run_os_detection(ip, output_dir, config)),
    ]

    result_keys = ["ping", "dns", "nmap", "curl", "openssl", "netcat", "traceroute", "os"]

    for (label, func), key in zip(scan_steps, result_keys):
        progress.update(task_id, description=f"[cyan]{ip}[/] → {label}")
        try:
            results[key] = func()
        except Exception as exc:
            logger.error("[%s] %s scan raised exception: %s", ip, label, exc, exc_info=True)
            results[key] = {"error": str(exc)}

    # --- Generate per-IP summary & report --------------------------------
    progress.update(task_id, description=f"[cyan]{ip}[/] → Summary")
    summary = generate_summary(ip, results)
    save_summary(ip_dir, summary)

    # Per-IP HTML report
    try:
        _generate_per_ip_html(ip, summary, ip_dir, config)
    except Exception as exc:
        logger.error("[%s] Failed to generate per-IP HTML: %s", ip, exc)

    progress.advance(task_id)
    return summary


def _generate_per_ip_html(
    ip: str,
    summary: dict[str, Any],
    ip_dir: Path,
    config: ScanConfig,
) -> None:
    """Render the per-IP HTML report using the report.html template."""
    from jinja2 import Environment, FileSystemLoader

    template_dir = Path(__file__).parent / "templates"
    css_path = template_dir / "style.css"
    css = ""
    if css_path.exists():
        with open(css_path, "r", encoding="utf-8") as fh:
            css = fh.read()

    env = Environment(loader=FileSystemLoader(str(template_dir)), autoescape=True)
    template = env.get_template("report.html")
    html = template.render(
        ip=ip,
        summary=summary,
        css=css,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    )
    with open(ip_dir / "report.html", "w", encoding="utf-8") as fh:
        fh.write(html)


# ═══════════════════════════════════════════════════════════════════════════
# Orchestrator
# ═══════════════════════════════════════════════════════════════════════════

class ScanOrchestrator:
    """Coordinates multi-threaded scanning across all target IPs.

    Attributes:
        config: Active scan configuration.
        targets: List of validated target IP addresses.
    """

    def __init__(self, config: ScanConfig, targets: list[str]) -> None:
        self.config = config
        self.targets = targets
        self.summaries: list[dict[str, Any]] = []

    def run(self) -> list[dict[str, Any]]:
        """Execute scans across all targets using a thread pool.

        Returns:
            List of per-IP summary dicts.
        """
        total = len(self.targets)
        console.print(
            f"\n[bold green]▶ Starting scan[/] of [bold]{total}[/] target(s) "
            f"with [bold]{self.config.threads}[/] thread(s)\n"
        )

        progress = Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]{task.description}"),
            BarColumn(bar_width=40),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            TimeRemainingColumn(),
            console=console,
        )

        with progress:
            task_id = progress.add_task("Scanning …", total=total)

            with ThreadPoolExecutor(max_workers=self.config.threads) as executor:
                future_to_ip = {
                    executor.submit(scan_target, ip, self.config, progress, task_id): ip
                    for ip in self.targets
                }

                try:
                    for future in as_completed(future_to_ip):
                        ip = future_to_ip[future]
                        try:
                            summary = future.result()
                            self.summaries.append(summary)
                            self._print_ip_status(summary)
                        except Exception as exc:
                            logger.error("[%s] Scan failed: %s", ip, exc, exc_info=True)
                            console.print(f"  [red]✗[/] {ip} — {exc}")
                except KeyboardInterrupt:
                    console.print("\n[bold yellow]⚠ Interrupted — shutting down …[/]")
                    executor.shutdown(wait=False, cancel_futures=True)
                    logger.warning("Scan interrupted by user.")

        return self.summaries

    def _print_ip_status(self, summary: dict[str, Any]) -> None:
        """Print a one-line status for a completed IP scan."""
        ip = summary["ip"]
        alive = summary.get("alive", False)
        ports = summary.get("ports", [])
        http = summary.get("http", "—")
        https = summary.get("https", "—")

        status = "[green]UP[/]" if alive else "[red]DOWN[/]"
        port_str = ", ".join(str(p) for p in ports[:10])
        if len(ports) > 10:
            port_str += f" (+{len(ports) - 10} more)"

        console.print(
            f"  {status}  [bold]{ip}[/]  "
            f"Ports: [cyan]{port_str or '—'}[/]  "
            f"HTTP: {http}  HTTPS: {https}"
        )


# ═══════════════════════════════════════════════════════════════════════════
# Report generation
# ═══════════════════════════════════════════════════════════════════════════

def generate_reports(summaries: list[dict[str, Any]], config: ScanConfig) -> None:
    """Generate CSV and HTML aggregate reports.

    Args:
        summaries: List of per-IP summary dicts.
        config: Active scan configuration.
    """
    output = Path(config.output_dir)
    template_dir = Path(__file__).parent / "templates"

    # CSV
    csv_path = output / "report.csv"
    generate_csv_report(summaries, csv_path)
    console.print(f"  [green]✓[/] CSV  → [link=file://{csv_path.resolve()}]{csv_path}[/]")

    # HTML dashboard
    html_path = output / "report.html"
    generate_html_report(summaries, html_path, template_dir)
    console.print(f"  [green]✓[/] HTML → [link=file://{html_path.resolve()}]{html_path}[/]")


# ═══════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════

def build_parser() -> argparse.ArgumentParser:
    """Construct the argument parser."""
    parser = argparse.ArgumentParser(
        prog="autorecon",
        description="AutoInfraRecon — External Infrastructure Reconnaissance Framework",
        epilog="For authorized penetration testing only.",
    )
    parser.add_argument(
        "-i", "--input",
        required=True,
        metavar="FILE",
        help="Path to targets file (one IP per line).",
    )
    parser.add_argument(
        "-t", "--threads",
        type=int,
        default=None,
        metavar="N",
        help=f"Number of worker threads ({', '.join(str(n) for n in sorted(VALID_THREAD_COUNTS))}).",
    )
    parser.add_argument(
        "--output",
        default=None,
        metavar="DIR",
        help="Output directory (default: reports).",
    )
    parser.add_argument(
        "--config",
        default="config.yaml",
        metavar="FILE",
        help="Path to YAML configuration file (default: config.yaml).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=None,
        metavar="SEC",
        help="Default command timeout in seconds.",
    )
    return parser


def main() -> None:
    """Entry point for the AutoInfraRecon CLI."""
    start_time = time.time()

    # --- Parse CLI --------------------------------------------------------
    parser = build_parser()
    args = parser.parse_args()

    # --- Banner -----------------------------------------------------------
    console.print(Text(BANNER, style="bold cyan"))

    # --- Load config ------------------------------------------------------
    config = ScanConfig.from_yaml(args.config)
    config.apply_overrides(
        threads=args.threads,
        output_dir=args.output,
        timeout=args.timeout,
    )

    # Validate thread count
    if config.threads not in VALID_THREAD_COUNTS:
        console.print(
            f"[yellow]⚠ Thread count {config.threads} is not standard. "
            f"Allowed: {sorted(VALID_THREAD_COUNTS)}. Falling back to 10.[/]"
        )
        config.threads = 10

    config.ensure_dirs()
    setup_logging(config)

    logger.info("=" * 60)
    logger.info("AutoInfraRecon started")
    logger.info("Config: threads=%d timeout=%d output=%s", config.threads, config.timeout, config.output_dir)

    # --- Load targets -----------------------------------------------------
    try:
        targets = load_targets(args.input)
    except FileNotFoundError as exc:
        console.print(f"[bold red]✗ {exc}[/]")
        sys.exit(1)

    if not targets:
        console.print("[bold red]✗ No valid targets found in input file.[/]")
        sys.exit(1)

    console.print(f"[bold]Targets loaded:[/] {len(targets)} IP(s)")
    for ip in targets:
        console.print(f"  • {ip}")

    # --- Print configuration summary --------------------------------------
    _print_config_table(config)

    # --- Run scans --------------------------------------------------------
    orchestrator = ScanOrchestrator(config, targets)
    try:
        summaries = orchestrator.run()
    except KeyboardInterrupt:
        console.print("\n[bold yellow]⚠ Scan aborted by user.[/]")
        summaries = orchestrator.summaries
        logger.warning("Scan aborted. Generating partial reports.")

    # --- Generate aggregate reports ---------------------------------------
    if summaries:
        console.print("\n[bold]Generating reports …[/]")
        generate_reports(summaries, config)
    else:
        console.print("[yellow]No results to report.[/]")

    # --- Done -------------------------------------------------------------
    elapsed = time.time() - start_time
    minutes, seconds = divmod(int(elapsed), 60)
    console.print(
        f"\n[bold green]✓ Scan complete[/] — "
        f"{len(summaries)}/{len(targets)} target(s) processed "
        f"in {minutes}m {seconds}s"
    )
    logger.info("Scan complete. %d/%d targets. Elapsed: %dm%ds", len(summaries), len(targets), minutes, seconds)


def _print_config_table(config: ScanConfig) -> None:
    """Print a Rich table summarising the active configuration."""
    table = Table(title="Configuration", show_header=False, border_style="dim")
    table.add_column("Key", style="bold")
    table.add_column("Value")
    table.add_row("Threads", str(config.threads))
    table.add_row("Timeout", f"{config.timeout}s")
    table.add_row("Output", config.output_dir)
    table.add_row("Max Nmap Rate", str(config.nmap.max_rate))
    table.add_row("Retries", str(config.retry_count))
    table.add_row("Log File", config.log_file)

    # Scan toggles
    scans = config.scans
    enabled = []
    disabled = []
    for field_name in sorted(scans.__dataclass_fields__):
        val = getattr(scans, field_name)
        (enabled if val else disabled).append(field_name)

    table.add_row("Enabled Scans", ", ".join(enabled) or "—")
    table.add_row("Disabled Scans", ", ".join(disabled) or "—")

    console.print()
    console.print(table)
    console.print()


if __name__ == "__main__":
    main()
