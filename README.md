<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:070b12,50:0d131f,100:10b981&height=200&section=header&text=NetSentry-Framework&fontSize=54&fontColor=34d399&fontAlignY=38&desc=Automated%20Reconnaissance%2C%20Security%20Posture%20%26%20Vulnerability%20Assessment&descSize=16&descAlignY=63&descColor=22d3ee&animation=fadeIn" width="100%" alt="NetSentry-Framework Banner" />

[![CI](https://github.com/trmxvibs/NetSentry-Framework/actions/workflows/ci.yml/badge.svg)](https://github.com/trmxvibs/NetSentry-Framework/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.9%2B-34d399?style=for-the-badge&logo=python&logoColor=white&labelColor=0d131f)](https://www.python.org/)
[![License](https://img.shields.io/github/license/trmxvibs/NetSentry-Framework?style=for-the-badge&color=22d3ee&labelColor=0d131f)](LICENSE)
[![Stars](https://img.shields.io/github/stars/trmxvibs/NetSentry-Framework?style=for-the-badge&color=10b981&labelColor=0d131f)](https://github.com/trmxvibs/NetSentry-Framework/stargazers)

**Clean, fast, and modular security reconnaissance — built for Authorized Assessments, Bug Bounty Recon & Blue-Team Posture Audits.**

[🌐 Live Web Console (GitHub Pages)](https://trmxvibs.github.io/NetSentry-Framework/) · [🚀 Quick Start](#-quick-start) · [🧪 Proof & Evidence](#-proof--evidence) · [👨‍💻 Author](#-author--ecosystem)

</div>

---

## 📸 Live UI Screenshots

<table>
  <tr>
    <td align="center" width="55%">
      <b>Local Tactical Web Dashboard</b><br /><br />
      <img src="docs/screenshots/dashboard.png" alt="NetSentry Dashboard" width="100%" />
    </td>
    <td align="center" width="45%">
      <b>GitHub Pages Browser Scanner (<code>docs/</code>)</b><br /><br />
      <img src="docs/screenshots/github_web.png" alt="NetSentry GitHub Pages Web Scanner" width="100%" />
    </td>
  </tr>
  <tr>
    <td align="center" colspan="2">
      <b>Authenticated System Lock Gate</b><br /><br />
      <img src="docs/screenshots/login.png" alt="NetSentry Login Gate" width="55%" />
    </td>
  </tr>
</table>

---

## 🌐 GitHub Pages Web Scanner vs. Local Engine

| Mode | Where It Runs | What It Can Scan |
| :--- | :--- | :--- |
| **GitHub Pages Console (`docs/index.html`)** | Directly in your browser on GitHub (`Settings → Pages → /docs`) | Live **DNS-over-HTTPS** recon (`A`, `MX`, `SPF`, `DMARC`, `CAA`) + Email/DNS Posture Grade (`A–F`) |
| **Full Local Engine (`netsentry-web` / `netsentry`)** | Your Linux, Termux, or Windows machine | Full **Nmap** port & service fingerprinting, **SSL/TLS**, **HTTP Security Headers & Cookie Grade**, **WAF**, **K8s**, **PDF / HTML / JSON / SARIF** reports |

---

## 🧪 Proof & Evidence

### 1. Live Local Target Benchmark (`127.0.0.1:8899`, `mode="medium"`)
Tested against a local HTTP server configured with `Apache/2.4.49`, `PHP/8.1.0`, wildcard CORS, and missing security headers:

```text
=== SCAN COMPLETED IN 46.53s ===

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

=== ACCURACY CHECKS ===
  Target identified: PASS
  CORS wildcard detected: PASS
  Clickjacking / X-Frame-Options: PASS
  Risk score calculated: PASS
```

### 2. Automated Test Suite (`10/10` Passing)
```text
$ python -m unittest discover -s tests -v
test_execute_blocks_non_allowlisted_commands ... ok
test_execute_rejects_empty_command ... ok
test_login_and_access_scans ... ok
test_protected_routes_require_login ... ok
test_hash_password_is_deterministic_sha256 ... ok
test_init_db_creates_tables_and_hashed_admin ... ok
test_email_dns_skips_ip_target ... ok
test_evaluate_dns_records ... ok
test_evaluate_headers_grade_a_and_f ... ok
test_json_and_sarif_export ... ok
----------------------------------------------------------------------
Ran 10 tests in 1.971s — OK
```

### 3. Security Hardening Verification
- Unauthenticated `/api/scans` & `/api/me` requests → **`302 Redirect`** to `/login`
- Non-allowlisted `/execute` command (`whoami`) → **`403 Blocked`** (`shell=False` allowlist)
- Allowlisted `/execute` command (`ping -n 1 127.0.0.1`) → **`200 OK`**
- Default passwords hashed via **Werkzeug PBKDF2** (`generate_password_hash`)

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
```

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

## 👨‍💻 Author & Ecosystem

**Lokesh Kumar (`@trmxvibs`)** — Security Researcher & CLI Automation Architect from India, building open-source security, OSINT, and Linux/Termux tooling.

- 🌐 **Portfolio:** [trmxvibs.github.io](https://trmxvibs.github.io/)
- 💻 **GitHub:** [github.com/trmxvibs](https://github.com/trmxvibs)
- 📺 **YouTube:** [@trmxvibs](https://www.youtube.com/@trmxvibs)
- 🛠️ **Related Projects:**
  - **[Tool-X](https://github.com/trmxvibs/Tool-X)** — Centralized CLI installer for 1000+ security & OSINT tools
  - **[wifi-audit-tool](https://github.com/trmxvibs/wifi-audit-tool)** — WiFi network scanning & auditing toolkit
  - **[ip-tracker](https://github.com/trmxvibs/ip-tracker)** — IP & device fingerprinting tool
  - **[pkgwrap](https://github.com/trmxvibs/pkgwrap)** — Universal CLI wrapper across 17 package managers
  - **[EnvSanityCheck](https://github.com/trmxvibs/EnvSanityCheck)** — Pre-boot `.env` sanity validator

---

## ⚠️ Disclaimer

> **For authorized security testing and educational research only.**
> Always obtain explicit written permission before scanning any target you do not own. The author is not responsible for misuse.
