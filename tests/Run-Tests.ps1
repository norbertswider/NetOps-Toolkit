# Automated verification suite for SOC-Triage-Toolkit.ps1 (PowerShell 5.1+ compatible)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $root 'SOC-Triage-Toolkit.ps1'

. $scriptPath -NoInteractive

$passed = 0
$failed = 0

function Assert-True {
    param([bool]$Condition, [string]$Name)
    if ($Condition) {
        Write-Host ("[PASS] " + $Name) -ForegroundColor Green
        $script:passed++
    } else {
        Write-Host ("[FAIL] " + $Name) -ForegroundColor Red
        $script:failed++
    }
}

# 1. Security static check: No Invoke-Expression
$rawSource = Get-Content -Path $scriptPath -Raw -Encoding UTF8
Assert-True ($rawSource -notmatch '\bInvoke-Expression\b') 'No Invoke-Expression in SOC-Triage-Toolkit.ps1'

# 2. i18n EN / PL key parity
$enKeys = @($Script:Strings['EN'].Keys)
$plKeys = @($Script:Strings['PL'].Keys)
$missingInPl = @($enKeys | Where-Object { $plKeys -notcontains $_ })
$missingInEn = @($plKeys | Where-Object { $enKeys -notcontains $_ })
Assert-True ($missingInPl.Count -eq 0 -and $missingInEn.Count -eq 0) ("i18n EN/PL key parity (EN=$($enKeys.Count), PL=$($plKeys.Count))")

# 3. Defanging checks
Assert-True ((ConvertTo-DefangedIoc 'https://evil.example.com/login' 'URL') -eq 'hxxps://evil[.]example[.]com/login') 'Defang HTTPS URL'
Assert-True ((ConvertTo-DefangedIoc 'http://198.51.100.45:8080/a' 'URL') -eq 'hxxp://198[.]51[.]100[.]45:8080/a') 'Defang HTTP IP URL with port'
Assert-True ((ConvertTo-DefangedIoc '198.51.100.45' 'IP') -eq '198[.]51[.]100[.]45') 'Defang IPv4'
Assert-True ((ConvertTo-DefangedIoc 'attacker@evil.example.com' 'Email') -eq 'attacker[@]evil[.]example[.]com') 'Defang Email'

# 4. RDAP Domain Age classification
$refDate = [datetime]::new(2026, 12, 2, 12, 0, 0, [DateTimeKind]::Utc)
$ageFresh = Get-RdapDomainAgeInfo -Events @(@{ eventAction = 'registration'; eventDate = '2026-11-20T00:00:00Z' }) -ReferenceUtc $refDate
$ageYoung = Get-RdapDomainAgeInfo -Events @(@{ eventAction = 'registration'; eventDate = '2026-10-01T00:00:00Z' }) -ReferenceUtc $refDate
$ageOld   = Get-RdapDomainAgeInfo -Events @(@{ eventAction = 'registration'; eventDate = '2020-01-01T00:00:00Z' }) -ReferenceUtc $refDate
Assert-True ($ageFresh.Level -eq 'FAIL' -and $ageFresh.AgeDays -lt 30) "RDAP age <30d flagged FAIL ($($ageFresh.AgeDays)d)"
Assert-True ($ageYoung.Level -eq 'WARN' -and $ageYoung.AgeDays -ge 30 -and $ageYoung.AgeDays -le 90) "RDAP age 30-90d flagged WARN ($($ageYoung.AgeDays)d)"
Assert-True ($ageOld.Level -eq 'OK' -and $ageOld.AgeDays -gt 90) "RDAP age >90d flagged OK ($($ageOld.AgeDays)d)"

# 5. Email Header & Phishing Forensics on sample .eml
$emlPath = Join-Path $root 'samples\phishing-example.eml'
$emlRaw = Get-Content -Path $emlPath -Raw -Encoding UTF8
$emlRes = Analyze-EmailPhishingArtifact -RawContent $emlRaw
Assert-True ($emlRes.RiskScore -ge 75) "Phishing sample triggers HIGH/CRITICAL RiskScore ($($emlRes.RiskScore))"
Assert-True ($emlRes.OriginIp -eq '198.51.100.45') "Phishing sample extracts originating IP ($($emlRes.OriginIp))"
Assert-True ($emlRes.Urls.Count -ge 4) "Phishing sample extracts all URLs ($($emlRes.Urls.Count))"
$allUrlFlags = ($emlRes.Urls | ForEach-Object { $_.Flags }) -join ' '
Assert-True ($allUrlFlags -match 'PUNYCODE') 'Phishing parser flags punycode (xn--)'
Assert-True ($allUrlFlags -match 'RAW IP') 'Phishing parser flags raw IP URL'
Assert-True ($allUrlFlags -match 'SHORTENER') 'Phishing parser flags URL shortener'
Assert-True ($allUrlFlags -match 'UNUSUAL PORT') 'Phishing parser flags non-standard port'
$findingText = ($emlRes.Findings | ForEach-Object { $_.Message }) -join "`n"
Assert-True ($findingText -match 'Reply-To') 'Phishing parser flags Reply-To mismatch'
Assert-True ($findingText -match 'Brand impersonation') 'Phishing parser flags brand impersonation'
Assert-True ($findingText -match 'Header From mismatch') 'Phishing parser flags DMARC header.from alignment mismatch'

# 6. HTTP Security Headers Evaluator
$weakHdrs = @{
    'Strict-Transport-Security' = 'max-age=300'
    'Content-Security-Policy'   = "default-src 'self' 'unsafe-inline'"
    'X-Content-Type-Options'    = 'nosniff'
}
$hdrEval = Evaluate-HttpSecurityHeaders -Headers $weakHdrs -IsHttps $true
$hstsRes = $hdrEval | Where-Object { $_.Header -eq 'HSTS' }
$cspRes  = $hdrEval | Where-Object { $_.Header -eq 'CSP' }
$xfoRes  = $hdrEval | Where-Object { $_.Header -eq 'X-Frame-Options' }
$xctoRes = $hdrEval | Where-Object { $_.Header -eq 'X-Content-Type-Options' }
Assert-True ($hstsRes.Level -eq 'WARN') 'HTTP Audit flags short HSTS max-age as WARN'
Assert-True ($cspRes.Level  -eq 'WARN') 'HTTP Audit flags unsafe-inline CSP as WARN'
Assert-True ($xfoRes.Level  -eq 'FAIL') 'HTTP Audit flags missing X-Frame-Options as FAIL'
Assert-True ($xctoRes.Level -eq 'OK')   'HTTP Audit passes X-Content-Type-Options: nosniff as OK'

# 7. Log Triage on auth-bruteforce.log & nginx-attacks.log
$authLog = Join-Path $root 'samples\auth-bruteforce.log'
$authRes = Invoke-LogTriageAnalysis -FilePath $authLog -BruteForceThreshold 5
Assert-True ($authRes.AuthFailTotal -ge 11) "Auth log counts failures ($($authRes.AuthFailTotal))"
Assert-True ($authRes.TopIps.Count -eq 2) "Auth log identifies 2 brute-force IPs ($($authRes.TopIps.Count))"

$ngLog = Join-Path $root 'samples\nginx-attacks.log'
$ngRes = Invoke-LogTriageAnalysis -FilePath $ngLog -ScanThreshold 6
Assert-True ($ngRes.ProbeTotal -ge 8) "Nginx log detects sensitive probes ($($ngRes.ProbeTotal))"
Assert-True ($ngRes.SqliTotal  -ge 2) "Nginx log detects SQLi attempts ($($ngRes.SqliTotal))"
Assert-True ($ngRes.XssTotal   -ge 1) "Nginx log detects XSS attempts ($($ngRes.XssTotal))"
Assert-True ($ngRes.LfiTotal   -ge 1) "Nginx log detects LFI attempts ($($ngRes.LfiTotal))"
Assert-True ($ngRes.TopIps.Count -eq 3) "Nginx log ranks 3 attacker IPs ($($ngRes.TopIps.Count))"

# 8. SOC Ticket Export Builder (EN & PL, strictly defanged)
Reset-TriageState -Module 'Email Header & Phishing Forensics' -Target 'microsoft-security.example'
Add-TriageIoc -Type 'URL' -RawValue 'https://evil.example.com/login'
Add-TriageIoc -Type 'IP'  -RawValue '198.51.100.45'
Add-TriageFinding 'DMARC alignment mismatch' 40
Add-TriageFinding 'Reply-To differs from From' 40
$Script:Lang = 'EN'
$mdEn = Build-SocIncidentNote -Format 'MD'
$Script:Lang = 'PL'
$mdPl = Build-SocIncidentNote -Format 'MD'
Assert-True ($mdEn -match 'Recommended Next Action' -and $mdEn -match 'hxxps://evil\[.\]example\[.\]com' -and ($mdEn -notmatch 'https?://')) 'EN Markdown ticket contains required sections & zero live URLs'
Assert-True ($mdPl -match 'Rekomendowana Akcja' -and $mdPl -match '198\[.\]51\[.\]100\[.\]45' -and ($mdPl -notmatch 'https?://')) 'PL Markdown ticket contains required sections & defanged IP'

# 9. Offline mode network block guarantee
$Script:WorkMode = 'OFFLINE'
$offlineDns = Query-DnsRecord -Domain 'example.com' -Type 'A'
Assert-True ($offlineDns.Count -eq 0) 'OFFLINE mode strictly blocks Query-DnsRecord'

# 10. Safe export directory check
$expDir = Get-SafeExportDir
Assert-True (Test-Path $expDir) "Get-SafeExportDir returns writable path ($expDir)"

Write-Host ''
Write-Host ("SUMMARY: Passed={0}, Failed={1}" -f $passed, $failed) -ForegroundColor $(if ($failed -eq 0) { 'Green' } else { 'Red' })
if ($failed -gt 0) { exit 1 }
