# SOC Triage Toolkit

A zero-dependency, open-source **Blue Team / SOC L1 Incident Triage Suite** written in pure **PowerShell 5.1+**. Built for Junior Cybersecurity Analysts (SOC L1), Incident Responders, and IT Security Engineers to perform fast, safe **Phishing Forensics, Domain Age & Risk Checks, Email Auth Audits, SSL/HTTP Hardening Reviews, and Local Log Triage**—with zero third-party modules, zero backend servers, and **no Administrator privileges required**.

![Profile](https://img.shields.io/badge/Role-SOC%20L1%20%2F%20Blue%20Team-DC2626?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011-0078D6?style=flat-square)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE?style=flat-square)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero-16A34A?style=flat-square)
![Languages](https://img.shields.io/badge/UI%20%26%20Reports-EN%20%7C%20PL-7C3AED?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

---

## Key SOC Capabilities

| Option | Module | Mode | What It Does |
| :---: | :--- | :---: | :--- |
| **1** | **Full DNS Overview** | Online | Enumerates `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `SOA`, `CAA`, and `DS` (DNSSEC) records. |
| **2** | **Single Record Lookup** | Online | Queries any DNS record type against system DNS/DoH or a specific resolver (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`). |
| **3** | **DNS Propagation Checker** | Online | Compares Authoritative NS + 8 global resolvers with TTL expiry ETA and Live Watch Mode. |
| **4** | **Email Auth Auditor** | Online | Audits `MX`, `SPF` (recursive **RFC 7208 10-DNS-lookup** check + `+all`/`?all` risk), `DMARC`, `DKIM`, `MTA-STS`, and `BIMI`. |
| **5** | **Email Header & Phishing Triage** | **Offline Safe** | Parses raw `.eml`/headers from clipboard, file, or console. Detects `From`/`Return-Path`/`Reply-To` spoofing, display-name brand impersonation, `SPF/DKIM/DMARC` alignment mismatches, hop delays, and extracts **defanged** IPs & URLs (`hxxps://`, `[.]`) while flagging punycode (`xn--`), raw IP URLs, shorteners, and unusual ports. |
| **6** | **SSL/TLS & HTTP Security Audit** | Online | Inspects live TLS certificates (`443`), flags deprecated TLS protocols, traces `HTTP -> HTTPS` redirect chains, and grades `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy` as `OK / WARN / FAIL`. |
| **7** | **RDAP Domain Age & Phishing Radar** | Online | Calculates exact domain age from RDAP `registration` events (`<30d` = **HIGH RISK / FAIL**, `30–90d` = **WARN**, `>90d` = **OK**), checks expiry countdown, DNSSEC, and highlights critical EPP holds (`clientHold`, `serverHold`, `pendingDelete`). |
| **8** | **Local Log Triage (Mini-SOC)** | **Offline Safe** | 100% local streaming parser for `auth.log`, Nginx/Apache `access.log`, and CSV logs. Detects SSH/auth brute-force bursts, `403/404` scanners, sensitive probes (`.env`, `wp-login.php`, `.git/`), SQLi, XSS, and LFI/JNDI attempts—ranking Top Suspicious IPs. |
| **T** | **SOC L1 Ticket Exporter** | Offline | Exports structured SOC L1 Incident Notes (`.md` + `.txt`) with **Summary, Risk Score (0–100), Defanged IOCs, Key Findings, and Recommended Next Action** (`Block` / `Monitor` / `Escalate to L2` / `False Positive`). |
| **M / L** | **Mode & Language Toggle** | Any | Switch anytime between **`OFFLINE (Air-Gap Safe)` / `ONLINE`** (`M`) and **`EN` / `PL`** (`L`). |

---

## Security & Architecture Design

- **Zero-Dependency & No Admin Rights Needed:** Runs on built-in Windows **PowerShell 5.1+** via `Start-SOC-Triage.bat` (`-ExecutionPolicy Bypass` scoped strictly to the single process—never modifies system policy or registry).
- **Untrusted Input Handling:** Email artifacts, domains, and log lines are treated strictly as untrusted strings—**zero `Invoke-Expression`**, zero script evaluation, and zero HTML rendering.
- **Mandatory IOC Defanging:** All extracted URLs, IPs, domains, and emails are automatically defanged (`hxxps://`, `[.]`, `[@]`) across console output and exported `.md`/`.txt` tickets to prevent accidental analyst clicks.
- **Strict Offline / Online Separation:**
  - Modules `[5]` (Email Phishing Triage) and `[8]` (Log Triage) are **100% passive offline** by default (optional PTR enrichment in `[5]` requires both `ONLINE` mode and explicit confirmation).
  - Flipping **`[M]` to `OFFLINE`** blocks all outbound DNS, DoH, TCP/TLS, HTTP, and RDAP calls at the engine layer.
- **Windows Sandbox Ready (`ReadOnly`):** Includes `Start-SOC-Triage-Sandbox.wsb` and `Start-SOC-Triage-Sandbox.bat` (auto-mounts the repository as `ReadOnly` with `Networking=Disable`). When running from a read-only directory, `exports/` automatically falls back to `%USERPROFILE%\Desktop\SOC-Exports`.

---

## Quick Start

### Standard Local Launch (2-Click, No Admin Required)
1. Clone or download this repository.
2. Double-click **`Start-SOC-Triage.bat`**.
3. Optional CLI flags for automation or shortcuts:
   ```bat
   Start-SOC-Triage.bat -Lang PL -Mode OFFLINE
   ```

### Windows Sandbox Launch (Isolated + Air-Gapped + ReadOnly)
> Prerequisite: Windows 10/11 Pro/Enterprise with the built-in **Windows Sandbox** feature enabled.
- **Recommended:** Double-click **`Start-SOC-Triage-Sandbox.bat`** — it dynamically maps your current repository folder as `<ReadOnly>true</ReadOnly>` with `<Networking>Disable</Networking>` and launches the toolkit in `OFFLINE` mode inside a disposable VM.
- Or edit the `<HostFolder>` path inside **`Start-SOC-Triage-Sandbox.wsb`** and double-click the `.wsb` file directly.

---

## Practical Usage Examples (Included `samples/`)

### Example 1: Triaging a Suspicious Phishing Email (`[5]` -> `samples/phishing-example.eml`)
1. Press **`5`** (works in `OFFLINE` mode), choose **`[2]` Load from file**, and select `samples\phishing-example.eml`.
2. What the toolkit catches automatically:
   - **Brand Impersonation:** Display name `"Microsoft Security"` vs sender domain `microsoft-security[.]example`.
   - **Reply-To Redirect:** `Reply-To: attacker[@]evil[.]example[.]com` differs from `From`.
   - **DMARC Alignment Mismatch:** `Authentication-Results` reports `spf=fail`, `dkim=fail`, `dmarc=fail` and `header.from=microsoft.com` mismatch.
   - **URL Red Flags (Defanged):** Punycode (`hxxps://xn--microsft-verify[.]example:8443/reset`), unusual port `:8443`, shortener (`hxxps://bit[.]ly/3xSamplePhish`), raw IP URL (`hxxp://203[.]0[.]113[.]77/webscr/login.php`), and tracking pixel.
3. Press **`T`** to generate the SOC L1 ticket in `exports/`.

### Example 2: Hunting Brute-Force & Web Attacks (`[8]` -> `samples/*.log`)
1. Press **`8`** (`Local Log Triage`), press `Enter` to pick from `samples\`, and select:
   - `auth-bruteforce.log` → flags `198[.]51[.]100[.]23` (7 auth failures) and `203[.]0[.]113[.]88` (5 auth failures) as `Brute-Force`, while ignoring the legitimate `10.10.20.5` login.
   - `nginx-attacks.log` → ranks `192[.]0[.]2[.]50` (`Sensitive Probe`: `.env`, `.git/config`, `wp-login.php`), `198[.]51[.]100[.]99` (`SQLi`: `OR 1=1--`, `UNION SELECT`), and `203[.]0[.]113[.]42` (`XSS` + `LFI` `/etc/passwd`).

### Example 3: Checking Freshly Registered Phishing Domains (`[7]`)
1. Switch to `ONLINE` (`[M]`), press **`7`**, and enter a domain.
2. RDAP calculates exact domain age:
   - `< 30 days` → `[ FAIL ] HIGH RISK: Newly registered domain`
   - `30–90 days` → `[ WARN ] Elevated watch: Young domain`
   - `> 90 days` → `[ OK ] Established domain age`
   - EPP flags like `clientHold` / `serverHold` / `pendingDelete` are highlighted immediately.

### Example Exported SOC L1 Ticket (`exports/SOC_Ticket_*.md`)

```markdown
# SOC L1 Incident Triage Note

## 1. Summary
- **Timestamp:** 2026-12-02 13:55:10
- **Module:** Email Header & Phishing Forensics
- **Target / Artifact:** `microsoft-security[.]example`
- **Execution Mode:** OFFLINE

## 2. Risk Score
- **Severity:** **CRITICAL** (100 / 100)

## 3. Defanged IOCs
- **IPs:** `198[.]51[.]100[.]45`, `203[.]0[.]113[.]77`
- **Domains:** `microsoft-security[.]example`, `evil[.]example[.]com`
- **Emails:** `it-support[@]microsoft-security[.]example`
- **URLs:**
  - `hxxp://microsoft-security-verify[.]example[.]com/login?user=victim@corp.example`
  - `hxxps://xn--microsft-verify[.]example:8443/reset`
  - `hxxps://bit[.]ly/3xSamplePhish`
  - `hxxp://203[.]0[.]113[.]77/webscr/login.php`

## 4. Key Findings
- Reply-To (evil.example.com) differs from From (microsoft-security.example) — classic BEC/phishing redirect!
- Brand impersonation / lookalike suspected: Display Name 'Microsoft Security' vs From domain 'microsoft-security.example'
- Header From mismatch: From=microsoft-security.example vs Authentication-Results header.from=microsoft.com!
- Suspicious URL (PUNYCODE (xn--), UNUSUAL PORT :8443): hxxps://xn--microsft-verify[.]example:8443/reset

## 5. Recommended Next Action
- **Escalate to L2**
```

---

## Project Structure

```text
SOC-Triage-Toolkit/
├── Start-SOC-Triage.bat           # 2-click Windows launcher (UTF-8, ExecutionPolicy Bypass)
├── Start-SOC-Triage-Sandbox.wsb   # Windows Sandbox config (ReadOnly + Networking Disabled)
├── Start-SOC-Triage-Sandbox.bat   # Auto-path Sandbox launcher (works from any folder)
├── SOC-Triage-Toolkit.ps1         # Self-contained PowerShell 5.1+ application (EN / PL)
├── samples/                       # Safe RFC 5737 / .example artifacts for testing & training
│   ├── phishing-example.eml
│   ├── auth-bruteforce.log
│   └── nginx-attacks.log
├── tests/
│   └── Run-Tests.ps1              # Automated PowerShell 5.1 verification suite (34 checks)
├── README.md
├── LICENSE
└── .gitignore
```

---

## Verification Tests

Run the built-in PowerShell test suite (verifies EN/PL parity, IOC defanging, RDAP age thresholds, phishing header & URL parsing, HTTP security header grading, log triage detections, ticket export, and offline network blocking):

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1
```

---

## License

Released under the [MIT License](LICENSE).
