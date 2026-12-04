<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:070b12,50:0d131f,100:10b981&height=200&section=header&text=NetSentry-Framework&fontSize=54&fontColor=34d399&fontAlignY=38&desc=Automated%20Reconnaissance%2C%20Security%20Posture%20%26%20Vulnerability%20Assessment&descSize=16&descAlignY=63&descColor=22d3ee&animation=fadeIn" width="100%" alt="NetSentry-Framework Banner" />

[![CI](https://github.com/trmxvibs/NetSentry-Framework/actions/workflows/ci.yml/badge.svg)](https://github.com/trmxvibs/NetSentry-Framework/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.9%2B-34d399?style=for-the-badge&logo=python&logoColor=white&labelColor=0d131f)](https://www.python.org/)
[![License](https://img.shields.io/github/license/trmxvibs/NetSentry-Framework?style=for-the-badge&color=22d3ee&labelColor=0d131f)](LICENSE)
[![Stars](https://img.shields.io/github/stars/trmxvibs/NetSentry-Framework?style=for-the-badge&color=10b981&labelColor=0d131f)](https://github.com/trmxvibs/NetSentry-Framework/stargazers)

**Clean, fast, and modular security reconnaissance — built for Authorized Assessments, Bug Bounty Recon & Blue-Team Posture Audits.**

</div>

---

## 📸 Live UI Screenshots

<table>
  <tr>
    <td align="center" width="60%">
      <b>Tactical Web Dashboard</b><br /><br />
      <img src="docs/screenshots/dashboard.png" alt="NetSentry Dashboard" width="100%" />
    </td>
    <td align="center" width="40%">
      <b>Authenticated Login Gate</b><br /><br />
      <img src="docs/screenshots/login.png" alt="NetSentry Login" width="100%" />
    </td>
  </tr>
</table>

---

## ⚡ Why NetSentry-Framework?

- **Dual Interface:** Run scans from an interactive **Cyber-Terminal Web Dashboard** or directly from your **CLI** (`netsentry`).
- **Multi-Threaded Engine:** Parallel execution via `ThreadPoolExecutor` across **20+ specialized modules**.
- **Actionable Grading:** Automated **0–100 Risk Score**, **A–F Security Header Grade**, and **SPF / DMARC / CAA** email/DNS posture checks.
- **CI/CD Ready Exports:** Download executive **PDF** & **HTML** reports, or export **JSON** and **SARIF v2.1.0** for GitHub Code Scanning.
- **Hardened by Design:** Werkzeug password hashing, authenticated API endpoints, `shell=False` command allowlist on `/execute`, and `NETSENTRY_SECRET_KEY` support.

---

## 🛡️ Module Matrix

| Domain | What It Checks |
| :--- | :--- |
| **Recon & Network** | Nmap service & version detection, SSL/TLS inspection, passive & active subdomains, DNS zone transfer, Shodan Oracle |
| **Headers & Cookies** | `HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `HttpOnly` / `Secure` / `SameSite` flags |
| **Email & DNS Posture** | `SPF` (`-all` / `~all` / `+all`), `DMARC` policy enforcement, and `CAA` certificate authority restrictions |
| **Web & API** | WAF fingerprinting, tech stack detection, CORS wildcard, clickjacking, broken link hijacking, GraphQL & API fuzzing |
| **Cloud & Containers** | Firebase exposure, mobile configs, Kubernetes exposure, Elastic/Kibana checks |

---

## 📊 Live Sample Output

Example scan run against a local test target (`127.0.0.1:8899`, `mode="medium"`):

```text
[★] RISK SCORE: 7/100 (LOW)
----------------------------------------
[*] TARGET: 127.0.0.1
[*] MODE: MEDIUM

[*] THE ORACLE (SHODAN DB):
[✓] NO WAF DETECTED.

Starting Nmap 7.98 ( https://nmap.org )
PORT     STATE SERVICE       VERSION
8899/tcp open  http          Apache httpd 2.4.49 (PHP 8.1.0)

[*] SECURITY HEADERS & COOKIE AUDIT (http://127.0.0.1:8899):
   [+] Header Grade: F (0/100)
   [!] Missing Strict-Transport-Security — Enforces HTTPS connections (HSTS)
   [!] Missing Content-Security-Policy — Mitigates XSS and data injection
   [!] Missing X-Frame-Options — Protects against clickjacking
   [!] Missing Referrer-Policy — Controls referrer leakage

[*] EMAIL & DNS SECURITY POSTURE:
   [i] Skipped (IP/localhost target has no public DNS records).
```

<details>
<summary><b>Sample JSON Export (<code>GET /api/export/1</code>)</b></summary>

```json
{
  "tool": "NetSentry-Framework",
  "version": "2.1.0",
  "target": "127.0.0.1:8899",
  "mode": "medium",
  "risk_score": 7,
  "findings_count": 4,
  "findings": [
    { "line": 14, "level": "warning", "message": "Missing Strict-Transport-Security — Enforces HTTPS connections (HSTS)" },
    { "line": 15, "level": "warning", "message": "Missing Content-Security-Policy — Mitigates XSS and data injection" }
  ]
}
```

</details>

---

## 🚀 Quick Start

### 1. Install
```bash
git clone https://github.com/trmxvibs/NetSentry-Framework.git
cd NetSentry-Framework
pip install -e .
```
*(Or install dependencies with `pip install -r requirements.txt`.)*

### 2. Start the Web Dashboard
```bash
netsentry-web
# or: python app.py
```
- **Default Login:** `lokesh` / `lokesh` *(change immediately after first login)*
- **Optional Env Vars:** `NETSENTRY_PORT` (default `5000`), `NETSENTRY_SECRET_KEY`, `NETSENTRY_DB_PATH`

### 3. Run the CLI Scanner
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

## 🔌 Authenticated API Endpoints

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/scan` | `POST` | Launch background scan (`domain`, `mode`, `custom_flags`) |
| `/api/scans` | `GET` | List all recorded scans |
| `/report/<id>` | `GET` | Interactive HTML report |
| `/download/<id>` | `GET` | PDF report (streamed in-memory) |
| `/api/export/<id>` | `GET` | Structured JSON report |
| `/api/sarif/<id>` | `GET` | **SARIF v2.1.0** report for GitHub / IDEs |

---

## 🧪 Tests

```bash
python -m unittest discover -s tests -v
```

---

## ⚠️ Disclaimer

> **For authorized security testing and educational research only.**
> Always obtain explicit written permission before scanning any target you do not own. The author is not responsible for misuse.

---

<div align="center">
  <sub>Crafted by <a href="https://github.com/trmxvibs">Lokesh Kumar (@trmxvibs)</a> · <a href="https://trmxvibs.github.io/">trmxvibs.github.io</a></sub>
</div>
