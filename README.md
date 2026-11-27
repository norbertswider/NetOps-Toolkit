# DNS & SSL Diagnostic Tool for Windows

A single-file, zero-configuration Windows PowerShell diagnostic tool for inspecting **DNS**, **DNSSEC**, **CAA (Type 257)**, **DMARC**, and **HTTPS/SSL certificates**.

Designed as a self-contained `.cmd` + PowerShell hybrid launcher so it **works immediately on any Windows PC** — even when PowerShell script execution (`ExecutionPolicy`) is restricted.

---

## Features

- **Double-Click Ready**: Opens PowerShell automatically with a clean Windows GUI popup to enter the domain name — no manual terminal setup required.
- **Zero ExecutionPolicy Hassle**: Launches via `-ExecutionPolicy Bypass` in memory, so it works out of the box without admin rights or policy changes.
- **Comprehensive DNS Inspection**: Queries `SOA`, `NS`, `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `_dmarc`, `www`, plus DNSSEC (`DNSKEY`, `DS`, `NSEC3PARAM`, `RRSIG`).
- **Native UDP CAA Lookup**: Sends a raw EDNS0/DNSSEC-enabled UDP packet to query `CAA` (Type 257) records directly.
- **HTTPS & SSL Certificate Check**: Verifies HTTP status, TLS protocol version, certificate subject, issuer, and expiration countdown (including invalid or self-signed certificates).
- **Dual Mode**: Use the GUI dialog on double-click, or pass arguments directly in PowerShell/CMD for fast CLI workflows.

---

## Quick Start

### Option 1: Double-Click (GUI Mode)

1. Double-click `dns-check.cmd`.
2. A PowerShell window opens and displays the **Domain Name** input window.
3. Enter a domain (e.g., `example.com`), optionally choose a DNS server or toggle flags, and click **Check Domain** (or press **Enter**).
4. Review the color-coded results in the PowerShell console. Press **Enter** to check another domain, **R** to re-run, or **Q** to exit.

### Option 2: Command-Line (PowerShell or CMD)

```powershell
# Basic lookup (uses 8.8.8.8 by default)
.\dns-check.cmd example.com

# Query a specific DNS server
.\dns-check.cmd example.com 1.1.1.1
.\dns-check.cmd example.com ns1.example.com

# Hide DNSSEC RRSIG records for cleaner output
.\dns-check.cmd example.com -NoSig

# Skip the HTTPS/SSL check
.\dns-check.cmd example.com -NoHttps

# Optional: register a global 'dns-check' alias in your PowerShell profile
.\dns-check.cmd -Install
```

---

## How to Upload Both Files to GitHub

You can upload `dns-check.cmd` and `README.md` to a new GitHub repository using either the GitHub website or Git on the command line.

### Method 1: Upload via GitHub Web Browser (Easiest)

1. Sign in to [GitHub](https://github.com) and click **+** (top right) -> **New repository**.
2. Enter a repository name (for example, `dns-check-tool`), choose **Public** or **Private**, and leave the checkboxes ("Add a README file", etc.) **unchecked**.
3. Click **Create repository**.
4. On the new repository page, click **uploading an existing file**.
5. Drag and drop both `dns-check.cmd` and `README.md` into the upload area.
6. Enter a commit message (e.g., `Initial commit: add dns-check tool and README`) and click **Commit changes**.

### Method 2: Upload via Git CLI (PowerShell / Terminal)

1. Create an empty repository on GitHub (do **not** initialize it with a README).
2. Open PowerShell in the folder containing `dns-check.cmd` and `README.md`.
3. Run the following commands (replace `<your-username>` and `<repo-name>` with your own):

```powershell
git init
git add dns-check.cmd README.md
git commit -m "Initial commit: add DNS & SSL diagnostic tool"
git branch -M main
git remote add origin https://github.com/<your-username>/<repo-name>.git
git push -u origin main
```

> **Tip:** To update the repository later after editing a file, run:
> ```powershell
> git add .
> git commit -m "Update tool"
> git push
> ```

---

## Requirements

- Windows 10 or Windows 11 (uses built-in Windows PowerShell 5.1 and `.NET` / `System.Windows.Forms`).
- No external modules, third-party packages, or administrator privileges required.

---

## License

Free to use, modify, and distribute under the MIT License.
