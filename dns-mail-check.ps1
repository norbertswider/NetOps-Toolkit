<#
.SYNOPSIS
    Quick DNS, Email Security (SPF/DMARC), and HTTPS diagnostic script for Windows.
.EXAMPLE
    .\dns-mail-check.ps1 -Domain "example.com"
#>

param(
    [Parameter(Mandatory = $true)]
    [string]$Domain
)

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host " Diagnostic Report for: $Domain" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

Write-Host "`n[1] Name Servers (NS):" -ForegroundColor Yellow
Resolve-DnsName -Name $Domain -Type NS -ErrorAction SilentlyContinue | Select-Object NameHost, TTL

Write-Host "`n[2] A / AAAA Records:" -ForegroundColor Yellow
Resolve-DnsName -Name $Domain -Type A -ErrorAction SilentlyContinue | Select-Object IPAddress, TTL
Resolve-DnsName -Name $Domain -Type AAAA -ErrorAction SilentlyContinue | Select-Object IPAddress, TTL

Write-Host "`n[3] Mail Exchangers (MX):" -ForegroundColor Yellow
Resolve-DnsName -Name $Domain -Type MX -ErrorAction SilentlyContinue | Select-Object NameExchange, Preference, TTL

Write-Host "`n[4] TXT / SPF Records:" -ForegroundColor Yellow
Resolve-DnsName -Name $Domain -Type TXT -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Strings

Write-Host "`n[5] DMARC Record (_dmarc.$Domain):" -ForegroundColor Yellow
Resolve-DnsName -Name "_dmarc.$Domain" -Type TXT -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Strings

Write-Host "`n[6] HTTPS Status Check:" -ForegroundColor Yellow
try {
    $response = Invoke-WebRequest -Uri "https://$Domain" -Method Head -TimeoutSec 5 -UseBasicParsing
    Write-Host "Status: $($response.StatusCode) $($response.StatusDescription)" -ForegroundColor Green
}
catch {
    Write-Host "HTTPS check failed: $($_.Exception.Message)" -ForegroundColor Red
}
