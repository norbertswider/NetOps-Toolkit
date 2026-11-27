# `dns-check.ps1` — PowerShell DNS, DNSSEC & SSL Diagnostic Tool

A zero-dependency, single-file PowerShell equivalent of **DigWebInterface** with built-in **HTTPS/SSL certificate inspection**. Designed for Windows administrators, DevOps engineers, and webmasters who want fast, color-coded DNS and TLS diagnostics without installing WSL, BIND `dig`, or third-party modules.

---

## ✨ Features

* **Full DNS & DNSSEC Resolution:** Queries `SOA`, `NS`, `A`, `AAAA`, `CNAME`, `MX`, `TXT` (SPF), `DNSKEY`, `DS`, `NSEC3PARAM`, `_dmarc`, and `www` records with `+dnssec` enabled.
* **Native UDP `CAA` Lookup (Type 257):** Bypasses Windows PowerShell's `Resolve-DnsName` limitation (which lacks `CAA` support) by crafting a raw EDNS0/DNSSEC-OK UDP packet on port 53.
* **Color-Coded Terminal Output:** Highlights core records (`MX`, `TXT`, `CAA`, `DNSKEY`, `DS`) while dimming cryptographic `RRSIG` signatures in gray for instant readability.
* **Deep HTTPS & SSL/TLS Inspector:** Checks HTTP status codes and opens a direct `SslStream` socket to inspect the server's TLS protocol version, certificate `Subject`, `Issuer`, and expiration countdown—even when the certificate is untrusted, expired, or mismatched.
* **One-Command Installation (`-Install`):** Automatically configures `RemoteSigned` execution policy for the current user, unblocks the file, and registers a global `digweb` alias in your PowerShell `$PROFILE`.

---

## 🚀 Quick Start

### Option 1: Run Instantly from GitHub (No Clone Required)
Run the script directly in memory without changing execution policies or saving files locally:

```powershell
& ([scriptblock]::Create((irm "https://raw.githubusercontent.com/<YOUR_USERNAME>/<YOUR_REPO>/main/digweb.ps1"))) example.com
```

### Option 2: Clone & Install Globally (Recommended)
Clone the repository and run the built-in installer so you can call `digweb` from any folder:

```powershell
git clone https://github.com/<YOUR_USERNAME>/<YOUR_REPO>.git
cd <YOUR_REPO>
powershell -ExecutionPolicy Bypass -File .\digweb.ps1 -Install
```

Reload your PowerShell profile (or open a new terminal window):

```powershell
. $PROFILE
digweb example.com
```

---

## 📖 Usage Examples

```powershell
# Standard lookup against Google Public DNS (8.8.8.8) + SSL check
digweb example.com

# Query a specific authoritative nameserver directly
digweb example.com ns1.example.com

# Hide DNSSEC RRSIG signature lines for a compact view
digweb example.com -NoSig

# Run DNS queries only (skip HTTPS and SSL certificate inspection)
digweb example.com -NoHttps

# View built-in PowerShell documentation
Get-Help .\digweb.ps1 -Full
```

---

## 🖥️ Sample Output

```text
  DIGWEB   example.com @8.8.8.8 (+dnssec)
------------------------------------------------------------------------------
example.com.              3600  IN  SOA        ns1.example.com. hostmaster.example.com. 2026112701 28800 7200 604800 86400
example.com.              3600  IN  NS         ns1.example.com.
example.com.              3600  IN  NS         ns2.example.com.
example.com.              3600  IN  A          93.184.216.34
example.com.              3600  IN  MX         10 mail.example.com.
example.com.              3600  IN  TXT        "v=spf1 mx a ~all"
_dmarc.example.com.       3600  IN  TXT        "v=DMARC1; p=quarantine;"
example.com.              3600  IN  CAA        0 issue "letsencrypt.org"
------------------------------------------------------------------------------
  HTTPS / SSL CHECK
  HTTP Status : 200 OK
  TLS Version : Tls13
  Cert Subject: CN=example.com
  Cert Issuer : CN=R10, O=Let's Encrypt, C=US
  Valid Until : 2027-02-20 12:00 (85 days left)
------------------------------------------------------------------------------
```

---

## 📋 Requirements

* **OS:** Windows 10 / Windows 11 / Windows Server 2016+
* **Shell:** Windows PowerShell 5.1 or PowerShell 7+
* **Permissions:** Standard user account (Administrator privileges are **not** required)

---

## 📄 License

MIT License — feel free to use, modify, and share.
