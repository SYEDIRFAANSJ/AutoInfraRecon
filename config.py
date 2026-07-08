"""AutoInfraRecon — Configuration loader.

Parses ``config.yaml``, applies CLI overrides, and exposes a typed
``ScanConfig`` dataclass used throughout the framework.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class ScanToggles:
    """Per-scan enable / disable flags."""

    ping: bool = True
    dns: bool = True
    tcp_full: bool = True
    service_detection: bool = True
    version_trace: bool = True
    http_nse: bool = True
    curl: bool = True
    openssl: bool = True
    netcat: bool = True
    os_detection: bool = True
    traceroute: bool = True
    tracepath: bool = True


@dataclass
class NmapConfig:
    """Nmap-specific tuning knobs."""

    max_rate: int = 5000
    extra_args: str = ""


@dataclass
class ScanConfig:
    """Central configuration object for a scan session."""

    threads: int = 10
    timeout: int = 120
    output_dir: str = "reports"
    retry_count: int = 2
    log_level: str = "INFO"
    log_file: str = "logs/scan.log"
    scans: ScanToggles = field(default_factory=ScanToggles)
    nmap: NmapConfig = field(default_factory=NmapConfig)

    # --- helpers ---------------------------------------------------------

    @classmethod
    def from_yaml(cls, path: str | Path) -> "ScanConfig":
        """Load configuration from a YAML file.

        Args:
            path: Filesystem path to the YAML configuration file.

        Returns:
            A populated ``ScanConfig`` instance.
        """
        path = Path(path)
        if not path.exists():
            return cls()

        with open(path, "r", encoding="utf-8") as fh:
            raw: dict[str, Any] = yaml.safe_load(fh) or {}

        scans_raw = raw.pop("scans", {})
        nmap_raw = raw.pop("nmap", {})

        scans = ScanToggles(**{k: v for k, v in scans_raw.items() if k in ScanToggles.__dataclass_fields__})
        nmap = NmapConfig(**{k: v for k, v in nmap_raw.items() if k in NmapConfig.__dataclass_fields__})

        known = {f for f in ScanConfig.__dataclass_fields__ if f not in ("scans", "nmap")}
        base = {k: v for k, v in raw.items() if k in known}

        return cls(**base, scans=scans, nmap=nmap)

    def apply_overrides(self, **kwargs: Any) -> None:
        """Merge CLI-supplied overrides into this config.

        Only non-``None`` values are applied.
        """
        for key, value in kwargs.items():
            if value is None:
                continue
            if hasattr(self, key):
                setattr(self, key, value)

    def ensure_dirs(self) -> None:
        """Create output and log directories if they don't exist."""
        os.makedirs(self.output_dir, exist_ok=True)
        log_dir = os.path.dirname(self.log_file)
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)
