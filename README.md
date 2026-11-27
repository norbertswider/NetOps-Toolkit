# IT Support & DNS/SSL Diagnostics Toolkit

A lightweight collection of **Bash** and **PowerShell** diagnostic scripts used in daily L1/L2 technical support to quickly troubleshoot domain, email deliverability, HTTP, and SSL/TLS certificate issues.

## What's Included

- **`dns-mail-check.sh`** *(Linux / macOS / Git Bash)*  
  Queries `NS`, `A`, `AAAA`, `MX`, `SPF`, `DMARC`, and `DNSSEC` (`DS`/`DNSKEY`) records using `dig`, checks HTTP redirect headers via `curl`, and inspects SSL/TLS certificate expiry & issuer via `openssl`.
- **`dns-mail-check.ps1`** *(Windows PowerShell)*  
  Uses native `Resolve-DnsName` to inspect domain DNS records (`NS`, `A`, `MX`, `TXT`, `_dmarc`) and verifies TLS/HTTPS response status.

## Quick Usage

### Linux / Bash
```bash
chmod +x dns-mail-check.sh
./dns-mail-check.sh example.com
```

### Windows PowerShell
```powershell
.\dns-mail-check.ps1 -Domain "example.com"
```

## Why This Exists
In L1/L2 technical support and incident triage, checking DNS propagation, spotting broken SPF/DMARC records, or catching expired SSL certificates quickly saves time before escalating tickets to L2/L3 system administrators.
