# NetOps Toolkit

A zero-dependency, open-source **Windows PowerShell** diagnostic suite for IT support specialists, sysadmins, and web developers. Double-click to run locally—no installation, no backend servers, and no ExecutionPolicy configuration required.

![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011-0078D6?style=flat-square)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

---

## Features

| Option | Module | What It Does |
| :---: | :--- | :--- |
| **1** | **Full DNS Overview** | Fetches `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `SOA`, `CAA`, and `DS` (DNSSEC) records in one clean view. |
| **2** | **Unique Record Lookup** | Query any single record type (`A`, `TXT`, `MX`, `PTR`, `SRV`, etc.) against default DNS or a specific resolver IP (`1.1.1.1`, `8.8.8.8`, etc.). |
| **3** | **DNS Propagation & Live Watch** | Checks authoritative NS + 8 global public resolvers simultaneously, validates against an expected target value, calculates remaining TTL, and supports auto-refresh Watch Mode with completion beep. |
| **4** | **Email Auth Auditor** | Audits `MX`, `SPF` (including recursive **RFC 7208 10-DNS-lookup limit** counting), `DMARC`, `DKIM` (auto-probes common selectors or custom selector), `MTA-STS`, and `BIMI`. |
| **5** | **Email Header Forensics** | Parses raw headers from clipboard, `.eml`/`.txt` files, or manual paste. Reconstructs the chronological server hop timeline with per-hop delays, checks `From`/`Return-Path`/`Reply-To` alignment, parses `Authentication-Results`, and runs `PTR` lookup on the originating IP. |
| **6** | **SSL & HTTP Security Audit** | Inspects live TLS certificates on port 443 (issuer, expiry countdown, SANs, protocol), traces full `HTTP -> HTTPS` redirect chains, and audits security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`). |
| **7** | **RDAP / WHOIS Domain Radar** | Queries modern JSON RDAP registries (including `.pl` and global TLDs) for registrar, expiration countdown, nameservers, DNSSEC status, and plain-English translations of EPP status/lock codes. |
| **C / S** | **Client Summary & Export** | Press **`C`** after any check to copy a plain-English summary straight to your clipboard, or **`S`** to save the full report to `exports/`. |

---

## Quick Start (2-Click Run)

1. Download or clone this repository.
2. Double-click **`Start-NetOpsToolkit.bat`**.
3. Pick a module (`1`–`7`) and enter a domain.

> **Why a `.bat` launcher?** Windows blocks double-clicking `.ps1` scripts by default due to PowerShell's ExecutionPolicy. `Start-NetOpsToolkit.bat` safely invokes PowerShell with `-ExecutionPolicy Bypass` for that single session only—no system settings are modified and no Administrator privileges are needed.

---

## Requirements

- Windows 10 or Windows 11 (uses built-in **PowerShell 5.1** or **PowerShell 7+**)
- Internet access (uses native DNS + DNS-over-HTTPS fallback)
- Zero third-party modules or API keys required

---

## Project Structure

```text
NetOps-Toolkit/
├── Start-NetOpsToolkit.bat   # 2-click Windows launcher
├── NetOpsToolkit.ps1         # Main self-contained PowerShell application
├── README.md                 # Documentation
├── LICENSE                   # MIT License
└── .gitignore                # Excludes generated exports/ reports
```

---

## Roadmap

- [ ] Standalone single-file HTML/JS web version for browser deployment
- [ ] Batch domain scanning from CSV/TXT list
- [ ] Optional JSON export format

---

## License

Released under the [MIT License](LICENSE). Free to use, modify, and share.
