<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:070b12,50:0d131f,100:10b981&height=200&section=header&text=NetSentry-Framework&fontSize=54&fontColor=34d399&fontAlignY=38&desc=Automated%20Reconnaissance%2C%20Security%20Posture%20%26%20Vulnerability%20Assessment&descSize=16&descAlignY=63&descColor=22d3ee&animation=fadeIn" width="100%" alt="NetSentry-Framework Banner" />

[![CI](https://github.com/trmxvibs/NetSentry-Framework/actions/workflows/ci.yml/badge.svg)](https://github.com/trmxvibs/NetSentry-Framework/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.9%2B-34d399?style=for-the-badge&logo=python&logoColor=white&labelColor=0d131f)](https://www.python.org/)
[![License](https://img.shields.io/github/license/trmxvibs/NetSentry-Framework?style=for-the-badge&color=22d3ee&labelColor=0d131f)](LICENSE)
[![Stars](https://img.shields.io/github/stars/trmxvibs/NetSentry-Framework?style=for-the-badge&color=10b981&labelColor=0d131f)](https://github.com/trmxvibs/NetSentry-Framework/stargazers)

**Built for Authorized Security Assessments, Bug Bounty Recon, and Defensive Posture Auditing.**

</div>

---

## ⚡ Overview

**NetSentry-Framework** is a modular reconnaissance and security assessment platform featuring both a **hardened Flask Web Dashboard** and a **colorized CLI**, backed by SQLite scan history, multi-threaded scanning (`ThreadPoolExecutor`), and **PDF / HTML / JSON / SARIF v2.1.0** reporting.

---

## 🛡️ Key Capabilities

| Category | Modules & Features |
| :--- | :--- |
| **Recon & Network** | Nmap service/version scanning, SSL/TLS inspection, passive & active subdomain enum, zone transfer, Geo-Intel & Shodan Oracle |
| **Web & Posture Audit** | **Security Headers & Cookie Grade (A–F)** (`HSTS`, `CSP`, `X-Frame-Options`, `HttpOnly`/`Secure`/`SameSite`), WAF & tech stack detection, CORS, clickjacking, broken link hijacking |
| **Email & DNS Security** | **SPF**, **DMARC**, and **CAA** record auditing via `dnspython` |
| **Cloud, K8s & API** | Firebase exposure, mobile config checks, Kubernetes exposure, GraphQL & API fuzzing |
| **Reporting & CI/CD** | Executive **PDF** & **HTML** reports, plus structured **JSON** (`/api/export/<id>`) and **SARIF v2.1.0** (`/api/sarif/<id>`) exports |
| **Security Hardening** | Werkzeug password hashing, authenticated API endpoints, `shell=False` diagnostic command allowlist on `/execute`, configurable `NETSENTRY_SECRET_KEY` |

---

## 🚀 Quick Start

### 1. Clone & Install
```bash
git clone https://github.com/trmxvibs/NetSentry-Framework.git
cd NetSentry-Framework
pip install -e .
```
*(Or install dependencies directly with `pip install -r requirements.txt`.)*

### 2. Launch Web Dashboard
```bash
netsentry-web
# or: python app.py
```
- **Default Login:** `lokesh` / `lokesh` *(change immediately via Dashboard or `/change_password`)*
- **Environment Variables (optional):**
  - `NETSENTRY_PORT` — Server port (default `5000`, skips interactive prompt)
  - `NETSENTRY_SECRET_KEY` — Custom Flask session secret
  - `NETSENTRY_DB_PATH` — Custom SQLite database path (default `netsentry.db`)

### 3. Run CLI Scanner
```bash
netsentry -t example.com -m medium -o
# or: python cli_tool.py -t example.com -m advance -o
```

| Flag | Description |
| :--- | :--- |
| `-t, --target` | Target domain or IP address |
| `-m, --mode` | Scan profile: `basic`, `medium`, `advance`, `custom` |
| `--flags` | Custom Nmap flags |
| `-o, --output` | Save clean report to `report_<target>.txt` |
| `--config` | Reset CLI admin username & password |

---

## 🔌 Web API Endpoints (Authenticated)

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/scan` | `POST` | Launch background scan (`domain`, `mode`, `custom_flags`) |
| `/api/scans` | `GET` | List all recorded scans |
| `/report/<id>` | `GET` | View interactive HTML report |
| `/download/<id>` | `GET` | Download PDF report (in-memory stream) |
| `/api/export/<id>` | `GET` | Export structured JSON report |
| `/api/sarif/<id>` | `GET` | Export **SARIF v2.1.0** report for GitHub / IDEs |

---

## 🧪 Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## ⚠️ Disclaimer

> **For authorized security testing and educational research only.**
> Always obtain explicit written permission before scanning any target you do not own. The author is not responsible for misuse.

---

<div align="center">
  <sub>Maintained by <a href="https://github.com/trmxvibs">Lokesh Kumar (@trmxvibs)</a> · <a href="https://trmxvibs.github.io/">trmxvibs.github.io</a></sub>
</div>
