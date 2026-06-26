# WebRecon

> Automated web reconnaissance tool for Kali Linux. Passive recon, technology fingerprinting, active scanning, and vulnerability assessment in one pipeline.

**Credits: [github.com/sronaal](https://github.com/sronaal)**

---

## Table of Contents

- [Features](#features)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Scan Strategies](#scan-strategies)
- [Phases](#phases)
- [CLI Reference](#cli-reference)
- [Examples](#examples)
- [Output](#output)
- [Project Structure](#project-structure)
- [Tools by Phase](#tools-by-phase)

---

## Features

- **8 scan strategies**: Stealth, Quick, Aggressive, Full, Safe, Web Focus, Infra, OSINT
- **4 reconnaissance phases**: Passive, Tech Recon, Active, Vulnerability Scan
- **Multi-domain**: Scan multiple targets from a file
- **3 vulnerability levels**: Progressive depth (safe → deep → full exploitation)
- **Dual output**: JSON, HTML (interactive dashboard), TXT reports
- **Auto-installer**: `--requirements-install` installs all Kali tools + Python deps
- **Modular**: Each phase is independent and extensible

---

## Installation

### 1. Clone and setup

```bash
git clone https://github.com/sronaal/webrecon.git
cd webrecon
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
chmod +x webrecon.py
```

### 2. Install system tools (optional, auto)

```bash
# Installs all required Kali tools (apt + go + pip)
sudo ./webrecon.py --requirements-install

# Skip confirmation prompt
sudo ./webrecon.py --requirements-install -y
```

Or install manually from your package manager:

```bash
sudo apt update
sudo apt install -y dnsrecon dnsenum dnsmap dmitry amass theharvester whois \
  recon-ng lbd whatweb nmap masscan gobuster ffuf dirb dirbuster sslscan \
  nikto wpscan sqlmap exploitdb testssl.sh dnsutils

# Go tools (requires golang)
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/lc/gau/v2/cmd/gau@latest
```

### Requirements

- Python 3.11+
- Kali Linux (or Debian-based with Kali repos)
- Go (for some tools)

---

## Quick Start

```bash
# Full reconnaissance on a domain
./webrecon.py -t example.com -a

# Stealth scan (avoid detection)
./webrecon.py -t example.com --stealth

# Aggressive full audit for bug bounty
./webrecon.py -t target.com --aggressive -o json

# Passive OSINT only
./webrecon.py -t example.com --osint

# Multi-domain from file
./webrecon.py -f targets.txt --web-focus
```

---

## Scan Strategies

Strategies modify tool selection, parallelism, intensity, and timing.

| Strategy | Flag | Intensity | Parallel | Best For |
|----------|------|-----------|----------|----------|
| **Stealth** | `--stealth` | Low | No | Evading WAF/IDS, production targets |
| **Quick** | `--quick` | Medium | Yes | Fast reconnaissance, CTF warmup |
| **Aggressive** | `--aggressive` | High | Yes | Bug bounty, CTF, authorized pentests |
| **Full** | `--full` | High | Yes | Complete audit (default) |
| **Safe** | `--safe` | Low | No | Production environments, non-intrusive |
| **Web Focus** | `--web-focus` | Medium | Yes | Web application pentesting |
| **Infra** | `--infra` | High | Yes | Infrastructure/network pentesting |
| **OSINT** | `--osint` | Low | No | Passive reconnaissance only |

---

## Phases

### 1. Passive Recon `--passive`

Gathers information without touching the target.

| Module | Data Collected | Tools |
|--------|---------------|-------|
| DNS Enumeration | A, AAAA, MX, NS, TXT, CNAME, SOA, AXFR | `dig`, `dnsrecon`, `dnsenum` |
| Subdomain Discovery | Subdomains from multiple sources | `subfinder`, `amass`, `crt.sh` |
| WHOIS Lookup | Registrar, dates, name servers | `whois` |
| Email Harvesting | Associated email addresses | `theHarvester` |
| URL History | Historical URLs | `waybackurls`, `gau` |

### 2. Tech Recon `--tech-recon`

Identifies the technology stack of the target.

| Module | Detection Method | Tools |
|--------|-----------------|-------|
| HTTP Headers | Server, X-Powered-By, security headers | `curl`, Python requests |
| HTML Analysis | Meta tags, scripts, JS frameworks | Custom pattern DB |
| WhatWeb | 1800+ fingerprints | `whatweb` |
| Certificate | Subject, issuer, SANs, validity | `openssl`, `cryptography` |
| Load Balancer | Load balancer detection | `lbd` |

### 3. Active Recon `--active`

Direct interaction with the target.

| Module | Data Collected | Tools |
|--------|---------------|-------|
| Port Scanning | Open ports, services, versions, OS | `nmap`, `masscan` |
| Directory Enumeration | Hidden directories and files | `gobuster`, `ffuf`, `dirb`, `dirbuster` |
| SSL/TLS Analysis | Protocols, ciphers, vulnerabilities | `sslscan`, `testssl.sh` |
| Parameter Discovery | GET/POST parameters | `ffuf` |

### 4. Vulnerability Scan `--vuln`

Progressive vulnerability assessment in 3 levels.

| Level | Tools | Depth | Time |
|-------|-------|-------|------|
| **1** (Safe) | `nmap --script vuln`, `nikto`, WAF detection | Surface scan | ~2-5 min |
| **2** (Standard) | `nuclei`, `wpscan`, `sqlmap` auto | Targeted scan | ~5-15 min |
| **3** (Deep) | `searchsploit` correlation + tech stack matching | Full exploitation | ~1 min |

---

## CLI Reference

```
usage: webrecon -t <domain> [options]

TARGET SELECTION:
  -t, --targets <domain>...     Target domain(s)
  -f, --targets-file <file>     File with domain list

SCAN STRATEGIES:
  --stealth                     Slow rate, minimal tools
  --quick                       Quick scan (~2-5 min/domain)
  --aggressive                  Full intensity, all tools
  --full                        Complete audit (default)
  --safe                        Non-intrusive scan
  --web-focus                   Web app focused
  --infra                       Infrastructure focused
  --osint                       Passive recon only

INDIVIDUAL PHASES:
  -a, --all                     Run all phases
  --passive                     Passive reconnaissance
  --tech-recon                  Technology fingerprinting
  --active                      Active reconnaissance
  --vuln                        Vulnerability scanning

VULNERABILITY SCANNING:
  --vuln-level {1,2,3}          Scan depth (default: 3)
  --vuln-only                   Vulns only

OUTPUT & REPORTS:
  -o, --output {json,html,txt}  Output formats (default: json html txt)
  --output-dir <dir>            Output directory (default: output)
  --export-csv                  Export tables as CSV

SETUP:
  --requirements-install        Install all required Kali tools + Python deps
  -y, --yes                     Skip confirmation prompt

CONFIGURATION:
  -c, --config <file>           Config YAML path (default: config.yaml)

GENERAL:
  -v, --verbose                 Debug output
  -q, --quiet                   Errors and summary only
  -h, --help                    Show this help
```

---

## Examples

```bash
# Full recon pipeline
./webrecon.py -t example.com -a

# Stealth mode for production target
./webrecon.py -t example.com --stealth

# Aggressive bug bounty scan
./webrecon.py -t target.com --aggressive -o json

# Multi-domain web app audit
./webrecon.py -f targets.txt --web-focus --vuln-level 2

# Passive only + technology detection
./webrecon.py -t example.com --passive --tech-recon

# Custom output directory
./webrecon.py -t example.com -a --output-dir ./reports

# Infrastructure pentest with custom config
./webrecon.py -t example.com --infra -c custom_config.yaml

# Quick scan with verbose logging
./webrecon.py -t example.com --quick -v -o json html
```

---

## Output

Each scan generates structured reports in the output directory:

```
output/
  example_com/
    webrecon_20260625_103000.json    # Machine-readable JSON
    webrecon_20260625_103000.txt     # Plain text summary
    report.html                      # Interactive dashboard
```

### HTML Dashboard

The HTML report is an interactive dashboard featuring:

- Summary cards with key metrics
- Severity distribution charts (Chart.js)
- Filterable, sortable vulnerability table
- Color-coded severity badges
- Tabbed navigation by phase
- Technology breakdown visualization
- Port mapping visual
- CSV export option

---

## Project Structure

```
webrecon/
├── webrecon.py                  # Entry point / orchestrator
├── config.yaml                  # Global configuration
├── requirements.txt             # Python dependencies
├── targets_example.txt          # Example target file
├── output/                      # Scan results (per domain)
│
├── lib/
│   ├── cli.py                   # Argument parser (English help)
│   ├── banner.py                # pyfiglet ASCII banner
│   ├── target.py                # Target loading & validation
│   ├── installer.py             # Requirements installer (apt/go/pip)
│   │
│   ├── passive/                 # Reconnaissance phase 1
│   │   ├── dns_enum.py          # dig, dnsrecon, dnsenum
│   │   ├── subdomain_find.py    # subfinder, amass, crt.sh
│   │   ├── whois_info.py        # WHOIS lookup
│   │   ├── email_harvest.py     # theHarvester
│   │   ├── url_extract.py       # waybackurls, gau
│   │   └── run.py               # Passive orchestrator
│   │
│   ├── tech_recon/              # Technology fingerprinting
│   │   ├── core.py              # Consolidation engine
│   │   ├── header_analyzer.py   # HTTP headers + cookies
│   │   ├── html_analyzer.py     # HTML/JS pattern matching
│   │   ├── whatweb_wrapper.py   # WhatWeb integration
│   │   ├── cert_analyzer.py     # SSL certificate analysis
│   │   └── patterns/            # Fingerprint databases
│   │       ├── cms.json
│   │       ├── frameworks.json
│   │       ├── servers.json
│   │       └── analytics.json
│   │
│   ├── active/                  # Reconnaissance phase 3
│   │   ├── port_scan.py         # nmap, masscan
│   │   ├── dir_enum.py          # gobuster, ffuf, dirb, dirbuster
│   │   ├── ssl_check.py         # sslscan, testssl.sh
│   │   ├── param_discover.py    # Parameter fuzzing
│   │   └── run.py               # Active orchestrator
│   │
│   ├── vuln_scan/               # Vulnerability assessment
│   │   ├── core.py              # Level orchestrator
│   │   ├── waf_detect.py        # WAF detection
│   │   ├── nmap_vuln.py         # nmap --script vuln
│   │   ├── nikto_scan.py        # nikto scanner
│   │   ├── nuclei_scan.py       # nuclei template engine
│   │   ├── cms_scanner.py       # wpscan, joomscan
│   │   ├── sqlmap_check.py      # SQL injection test
│   │   └── searchsploit_lookup.py # ExploitDB correlation
│   │
│   ├── output/                  # Report generators
│   │   ├── json_report.py       # JSON output
│   │   ├── txt_report.py        # Plain text output
│   │   └── html_report.py       # HTML dashboard
│   │
│   └── utils/                   # Shared utilities
│       ├── logger.py            # Colored logging
│       ├── helpers.py           # File, command, JSON helpers
│       └── check_deps.py        # Dependency verification
```

---

## Tools by Phase

| Phase | Tools |
|-------|-------|
| **Passive** | `dnsrecon`, `dig`, `dnsenum`, `subfinder`, `amass`, `theHarvester`, `whois`, `waybackurls`, `gau`, `crt.sh`, `dmitry`, `dnsmap`, `recon-ng` |
| **Tech Recon** | `whatweb`, `curl`, `openssl`, `lbd`, pattern database (CMS, frameworks, servers, analytics) |
| **Active** | `nmap`, `masscan`, `gobuster`, `ffuf`, `dirb`, `dirbuster`, `sslscan`, `testssl.sh` |
| **Vulnerability** | `nmap --script vuln`, `nikto`, `nuclei`, `wpscan`, `sqlmap`, `searchsploit` |

---

## License

This project is for authorized security testing and educational purposes only.

**Credits: [github.com/sronaal](https://github.com/sronaal)**
