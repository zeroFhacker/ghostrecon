# GhostRecon 👁️

> **Passive OSINT attack surface harvester — see your target the way attackers do, without ever touching it.**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=flat-square)](CONTRIBUTING.md)
[![Ethical Use](https://img.shields.io/badge/Use-Ethical%20Only-red?style=flat-square)](#legal-disclaimer)

---

## The Problem

An attacker researching your organization spends **hours** in passive reconnaissance before ever sending a single packet your way. They map your subdomains, find leaked credentials, discover misconfigured cloud storage, and correlate employees across breached datasets — all without triggering a single alert.

**GhostRecon does the same thing, so defenders get there first.**

Zero active probing. Zero contact with the target. 100% passive.

---

## What It Does

GhostRecon harvests and correlates public data from multiple intelligence sources into a single **risk-scored attack surface report**:

| Source | What It Finds |
|--------|--------------|
| Certificate Transparency logs | Subdomains, wildcard certs, expiring certs |
| Shodan | Exposed services, open ports, banners, CVEs |
| DNS records | MX, TXT, SPF/DMARC misconfiguration |
| GitHub/GitLab | Leaked secrets, API keys, internal URLs in public repos |
| Have I Been Pwned | Breached employee email addresses |
| Web Archive | Historical endpoints, removed pages, old tech stacks |
| ASN/IP data | IP ranges, hosting providers, cloud infrastructure map |

Everything is correlated into a **visual attack surface graph** and a machine-readable JSON report.

---

## Demo

```
$ ghostrecon scan --target example.com --output report/

[*] GhostRecon v1.0.0 — Passive OSINT Engine
[*] Target: example.com
[*] Mode: full-passive (no direct contact)

[+] CT Logs ............. 47 subdomains discovered
[+] DNS ................. SPF misconfiguration detected (CRITICAL)
[+] Shodan .............. 3 exposed services (port 8080, 3306, 6379)
[!] HIBP ................ 12 breached employee accounts
[!] GitHub scan ......... 2 potential secret leaks in public repos
[+] ASN mapping ......... 4 IP ranges attributed to target
[+] Web Archive ......... 18 historical endpoints

[*] Risk Score: 74/100 (HIGH)
[*] Report saved to report/example.com_20240115_142033/
    report.html     (visual attack surface graph)
    report.json     (machine-readable data)
    report.md       (executive summary)
```

---

## Installation

```bash
git clone https://github.com/yourusername/ghostrecon.git
cd ghostrecon
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp config.example.yaml config.yaml
# Edit config.yaml with your free API keys
```

### Required API Keys (all free tier)

| Service | Config Key | Get It |
|---------|-----------|--------|
| Shodan | `shodan_api_key` | shodan.io/register |
| Have I Been Pwned | `hibp_api_key` | haveibeenpwned.com/API/Key |
| SecurityTrails | `securitytrails_api_key` | securitytrails.com |

CT logs, DNS, ASN, and Web Archive modules need no API keys.

---

## Usage

```bash
# Full passive scan
ghostrecon scan --target example.com

# Specific modules only
ghostrecon scan --target example.com --modules ct,dns,shodan

# Output formats
ghostrecon scan --target example.com --format json,html,md

# Scan multiple targets
ghostrecon scan --targets-file targets.txt --output ./reports/
```

---

## Architecture

```
ghostrecon/
├── ghostrecon/
│   ├── cli.py                  # Click-based CLI entrypoint
│   ├── engine.py               # Async scan orchestrator
│   ├── models.py               # Pydantic data models
│   ├── modules/
│   │   ├── base.py             # BaseModule abstract class
│   │   ├── ct_logs.py          # Certificate Transparency harvester
│   │   ├── dns_recon.py        # DNS + SPF/DMARC audit
│   │   ├── shodan_scan.py      # Shodan passive lookup
│   │   ├── hibp.py             # Have I Been Pwned correlation
│   │   ├── github_dorking.py   # Public repo secret scanning
│   │   ├── web_archive.py      # Wayback Machine harvester
│   │   └── asn_mapper.py       # ASN/IP range mapper
│   ├── utils/
│   │   ├── rate_limiter.py     # Async rate limiting
│   │   ├── validator.py        # Input sanitization
│   │   └── risk_scorer.py      # Risk scoring engine
│   └── reporters/
│       ├── json_reporter.py
│       ├── html_reporter.py    # Interactive visual graph
│       └── md_reporter.py
└── tests/
```

---

## Legal Disclaimer

GhostRecon is for authorized security assessments only. You are responsible for ensuring authorization before scanning any target. Unauthorized use may violate the CFAA or equivalent laws in your jurisdiction. This tool only queries passive, publicly available data sources — it sends zero traffic to the target.

---

## License

MIT
