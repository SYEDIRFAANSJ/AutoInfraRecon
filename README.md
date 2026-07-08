# AutoInfraRecon

**External Infrastructure Reconnaissance Automation Framework**

A production-quality Python framework that automates standard external infrastructure enumeration and evidence collection for **authorized penetration testing** engagements.

> **⚠️ Legal Disclaimer:** This tool is intended for **authorized security assessments only**. Unauthorized scanning of systems you do not own or have explicit permission to test is **illegal**. Always obtain proper written authorization before scanning any target.

---

## Features

- **Automated Reconnaissance** — Runs 12+ scan types per target IP automatically
- **Multi-threaded** — Configurable thread pool (1, 5, 10, 20, or 50 workers)
- **Rich Terminal UI** — Progress bars, colored output, elapsed time, per-target status
- **Structured Output** — Raw scan files + parsed `summary.json` per IP
- **CSV & HTML Reports** — Aggregate dashboard with stats cards and sortable table
- **YAML Configuration** — Fine-grained control over every scan type and parameter
- **Robust Error Handling** — Continues scanning on failures, logs everything

## Scans Performed

| Scan | Tool | Output File |
|------|------|-------------|
| Reverse DNS | `host`, `dig -x` | `host.txt`, `dig.txt` |
| Ping | `ping -c 4` | `ping.txt` |
| Full TCP | `nmap -Pn -p-` | `nmap_full.txt` |
| Service Detection | `nmap -Pn -sC -sV` | `service_detection.txt` |
| Version Trace | `nmap -Pn -sV --version-all --version-trace` | `version_trace.txt` |
| HTTP NSE Scripts | `nmap --script=banner,http-title,…` | `http_scripts.txt` |
| HTTP/HTTPS Probe | `curl -v` | `curl_http.txt`, `curl_https.txt` |
| TLS/Certificate | `openssl s_client` | `openssl.txt` |
| Netcat HTTP | `nc` | `netcat.txt` |
| OS Detection | `nmap -O` | `os.txt` |
| Traceroute | `traceroute` | `traceroute.txt` |
| Tracepath | `tracepath` | `tracepath.txt` |

---

## Requirements

### System Dependencies

This tool requires the following command-line utilities (pre-installed on Kali Linux):

- `nmap`
- `dig` (from `dnsutils` / `bind-utils`)
- `host` (from `dnsutils` / `bind-utils`)
- `ping`
- `traceroute`
- `tracepath`
- `curl`
- `openssl`
- `nc` (netcat)

### Python Dependencies

- Python 3.13+
- `pyyaml` — YAML configuration parsing
- `rich` — Terminal UI (progress bars, tables, colors)
- `jinja2` — HTML report templating

---

## Installation

### On Kali Linux / Ubuntu

```bash
# Clone or copy the project
cd AutoInfraRecon

# Install system dependencies (if not already present)
sudo apt update
sudo apt install -y nmap dnsutils traceroute iputils-ping curl openssl netcat-openbsd

# Install Python dependencies
pip install -r requirements.txt
```

### Verify Installation

```bash
# Check all tools are available
which nmap dig host ping traceroute tracepath curl openssl nc

# Test import
python -c "from autorecon import main; print('OK')"
```

---

## Usage

### Basic Scan

```bash
python autorecon.py -i targets.txt
```

### With Custom Thread Count

```bash
python autorecon.py -i targets.txt -t 20
```

### With Custom Output Directory

```bash
python autorecon.py -i targets.txt --output results
```

### With Custom Configuration

```bash
python autorecon.py -i targets.txt --config custom_config.yaml
```

### Full Example

```bash
python autorecon.py -i targets.txt -t 10 --output reports --timeout 180
```

### CLI Options

| Flag | Description | Default |
|------|-------------|---------|
| `-i`, `--input` | Path to targets file (required) | — |
| `-t`, `--threads` | Worker threads (1, 5, 10, 20, 50) | 10 |
| `--output` | Output directory | `reports` |
| `--config` | YAML config file | `config.yaml` |
| `--timeout` | Command timeout in seconds | 120 |

---

## Targets File

Create `targets.txt` with one IP address per line:

```text
# AWS Production Servers
18.200.100.50
54.210.55.10

# Azure Staging
44.230.80.20

# Comments and blank lines are ignored
```

---

## Configuration

Edit `config.yaml` to customise scan behavior:

```yaml
threads: 10
timeout: 120
output_dir: "reports"
retry_count: 2

scans:
  ping: true
  dns: true
  tcp_full: true
  service_detection: true
  version_trace: true
  http_nse: true
  curl: true
  openssl: true
  netcat: true
  os_detection: true
  traceroute: true
  tracepath: true

nmap:
  max_rate: 5000
  extra_args: ""

log_level: "INFO"
log_file: "logs/scan.log"
```

---

## Output Structure

```
reports/
├── report.csv              # Aggregate CSV report
├── report.html             # HTML dashboard
│
├── 18.200.100.50/
│   ├── ping.txt
│   ├── host.txt
│   ├── dig.txt
│   ├── nmap_full.txt
│   ├── service_detection.txt
│   ├── version_trace.txt
│   ├── http_scripts.txt
│   ├── curl_http.txt
│   ├── curl_https.txt
│   ├── openssl.txt
│   ├── netcat.txt
│   ├── os.txt
│   ├── traceroute.txt
│   ├── tracepath.txt
│   ├── summary.json
│   └── report.html
│
├── 54.210.55.10/
│   └── …
```

### summary.json Example

```json
{
  "ip": "18.200.100.50",
  "hostname": "ec2-18-200-100-50.eu-west-1.compute.amazonaws.com",
  "alive": true,
  "ports": [80, 443],
  "services": {"80": "http", "443": "https"},
  "http": "200",
  "https": "200",
  "tls_version": "TLSv1.3",
  "certificate": "CN = example.com",
  "certificate_issuer": "C = US, O = Let's Encrypt, CN = R3",
  "cipher": "TLS_AES_256_GCM_SHA384",
  "banner": "Apache/2.4.52",
  "possible_observations": [
    "Host responds to ping",
    "TCP reachable — 2 open port(s)",
    "Services identified: http, https",
    "HTTP status 200",
    "HTTPS status 200",
    "TLS TLSv1.3"
  ],
  "scan_time": "2026-07-08T15:30:00+00:00"
}
```

---

## HTML Dashboard

The generated `report.html` provides a dark-themed dashboard with:

- **Stats Cards** — Hosts Scanned, Reachable, HTTP Working, HTTPS Working, TLS Failures, Connection Resets, Unknown Services
- **Results Table** — Sortable table with all IPs, clickable links to per-IP report folders
- **Status Badges** — Color-coded UP/DOWN, HTTP status codes, TLS status

---

## Logging

All activity is logged to `logs/scan.log` with timestamps:

```
2026-07-08 15:30:01  INFO      AutoInfraRecon started
2026-07-08 15:30:01  INFO      Config: threads=10 timeout=120 output=reports
2026-07-08 15:30:02  INFO      [18.200.100.50] Ping complete — alive=True, loss=0%, rtt=12.5
2026-07-08 15:30:15  WARNING   [54.210.55.10] OpenSSL scan timed out.
2026-07-08 15:32:00  INFO      Scan complete. 3/3 targets. Elapsed: 2m0s
```

---

## Project Architecture

```
autorecon.py          → CLI entry point, orchestrator, Rich UI
config.py             → ScanConfig dataclass, YAML loading
scanners/
├── utils.py          → Subprocess wrapper, file I/O, IP validation
├── ping.py           → Ping scanner
├── dns.py            → Reverse DNS (host, dig)
├── nmap_scan.py      → 4-phase nmap scanning
├── curl_scan.py      → HTTP/HTTPS probing via curl
├── openssl_scan.py   → TLS/certificate collection
├── http_scan.py      → Netcat-based HTTP probe
├── traceroute.py     → Traceroute + tracepath
├── osdetect.py       → OS fingerprinting
├── parser.py         → Central parsing library
└── summary.py        → JSON/CSV/HTML report generation
templates/
├── dashboard.html    → Jinja2 aggregate dashboard
├── report.html       → Jinja2 per-IP report
└── style.css         → Dark-themed responsive CSS
```

---

## Extending

To add a new scanner module:

1. Create `scanners/new_scan.py` with a function matching the pattern:
   ```python
   def run_new_scan(ip: str, output_dir: str, config: Any) -> dict[str, Any]:
       ...
   ```
2. Import and add it to the `scan_steps` list in `autorecon.py` → `scan_target()`
3. Update `parser.py` with a new parse function if needed
4. Add a toggle to `ScanToggles` in `config.py` and `config.yaml`

---

## License

This project is provided for educational and authorized security testing purposes only. Use responsibly and in compliance with all applicable laws and regulations.
