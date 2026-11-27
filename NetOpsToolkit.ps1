<#
.SYNOPSIS
    NetOps Toolkit - All-in-One Local DNS, Propagation, Email Auth, Header Forensics, SSL/HTTP & RDAP Tool.
.DESCRIPTION
    Zero-dependency, open-source PowerShell toolkit for IT support, sysadmins, and web developers.
    Double-click Start-NetOpsToolkit.bat to run without changing PowerShell ExecutionPolicy.
.LICENSE
    MIT License
#>

# Ensure TLS 1.2+ for HTTPS calls on Windows PowerShell 5.1
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$ErrorActionPreference = 'SilentlyContinue'
$Script:Version = '1.0.0'
$Script:CurrentDomain = ''
$Script:LastReportLines = New-Object System.Collections.Generic.List[string]
$Script:LastClientSummary = ''
$Script:ExportDir = Join-Path $PSScriptRoot 'exports'

# Standard public DNS resolvers for propagation checks
$Script:PropagationResolvers = @(
    @{ Name = 'Cloudflare (Global)';   IP = '1.1.1.1' },
    @{ Name = 'Google DNS (Global)';   IP = '8.8.8.8' },
    @{ Name = 'Quad9 (Global/EU)';     IP = '9.9.9.9' },
    @{ Name = 'OpenDNS (Cisco)';       IP = '208.67.222.222' },
    @{ Name = 'AdGuard DNS';           IP = '94.140.14.14' },
    @{ Name = 'DNS.WATCH (Germany)';   IP = '84.200.69.80' },
    @{ Name = 'Level3 (US)';           IP = '4.2.2.1' },
    @{ Name = 'Verisign (US)';         IP = '64.6.64.6' }
)

# ==============================================================================
# UI & REPORT HELPERS
# ==============================================================================

function Reset-ReportBuffer {
    $Script:LastReportLines.Clear()
    $Script:LastClientSummary = ''
}

function Write-Line {
    param(
        [string]$Text = '',
        [string]$Color = 'Gray',
        [switch]$NoRecord
    )
    Write-Host $Text -ForegroundColor $Color
    if (-not $NoRecord) {
        $Script:LastReportLines.Add($Text)
    }
}

function Write-Section {
    param([string]$Title)
    $bar = ('=' * 72)
    Write-Line ''
    Write-Line $bar 'DarkCyan'
    Write-Line ("  " + $Title.ToUpper()) 'Cyan'
    Write-Line $bar 'DarkCyan'
}

function Write-Status {
    param(
        [string]$Level, # OK, WARN, FAIL, INFO
        [string]$Message
    )
    switch ($Level) {
        'OK'   { $tag = '[  OK  ]'; $col = 'Green' }
        'WARN' { $tag = '[ WARN ]'; $col = 'Yellow' }
        'FAIL' { $tag = '[ FAIL ]'; $col = 'Red' }
        default { $tag = '[ INFO ]'; $col = 'Cyan' }
    }
    Write-Host $tag -ForegroundColor $col -NoNewline
    Write-Host (' ' + $Message) -ForegroundColor 'White'
    $Script:LastReportLines.Add("$tag $Message")
}

function Pause-Return {
    Write-Host ''
    Write-Host '------------------------------------------------------------------------' -ForegroundColor DarkGray
    Write-Host '  [C] Copy Client Summary   [S] Save Report to File   [Enter] Main Menu' -ForegroundColor DarkYellow
    $choice = Read-Host 'Action'
    if ($choice -eq 'c' -or $choice -eq 'C') {
        if (-not [string]::IsNullOrWhiteSpace($Script:LastClientSummary)) {
            $Script:LastClientSummary | Set-Clipboard
            Write-Host '  -> Client summary copied to clipboard!' -ForegroundColor Green
        } elseif ($Script:LastReportLines.Count -gt 0) {
            ($Script:LastReportLines -join [Environment]::NewLine) | Set-Clipboard
            Write-Host '  -> Full report copied to clipboard!' -ForegroundColor Green
        } else {
            Write-Host '  -> Nothing to copy.' -ForegroundColor Yellow
        }
        Start-Sleep -Milliseconds 1100
    } elseif ($choice -eq 's' -or $choice -eq 'S') {
        Save-LastReport
        Start-Sleep -Milliseconds 1400
    }
}

function Save-LastReport {
    if ($Script:LastReportLines.Count -eq 0) {
        Write-Host '  -> No report data available to save yet.' -ForegroundColor Yellow
        return
    }
    if (-not (Test-Path $Script:ExportDir)) {
        New-Item -ItemType Directory -Path $Script:ExportDir -Force | Out-Null
    }
    $safeDomain = if ($Script:CurrentDomain) { ($Script:CurrentDomain -replace '[^a-zA-Z0-9\.-]', '_') } else { 'report' }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $filePath = Join-Path $Script:ExportDir ("{0}_{1}.txt" -f $safeDomain, $stamp)
    $Script:LastReportLines | Out-File -FilePath $filePath -Encoding UTF8
    Write-Host ("  -> Report saved to: " + $filePath) -ForegroundColor Green
}

function Normalize-Domain {
    param([string]$InputText)
    if ([string]::IsNullOrWhiteSpace($InputText)) { return '' }
    $d = $InputText.Trim().ToLower()
    $d = $d -replace '^https?://', ''
    $d = ($d -split '/')[0]
    $d = ($d -split ':')[0]
    $d = $d.TrimEnd('.')
    return $d
}

function Prompt-Domain {
    param([switch]$ForcePrompt)
    if (-not $ForcePrompt -and -not [string]::IsNullOrWhiteSpace($Script:CurrentDomain)) {
        Write-Host ("  Active domain: " + $Script:CurrentDomain) -ForegroundColor Green
        $inp = Read-Host '  Press Enter to keep active domain, or type a new domain'
        if ([string]::IsNullOrWhiteSpace($inp)) {
            return $Script:CurrentDomain
        }
        $clean = Normalize-Domain $inp
        if ($clean) { $Script:CurrentDomain = $clean }
        return $Script:CurrentDomain
    } else {
        while ($true) {
            $inp = Read-Host '  Enter domain (e.g. example.com)'
            $clean = Normalize-Domain $inp
            if ($clean -and $clean.Contains('.')) {
                $Script:CurrentDomain = $clean
                return $clean
            }
            Write-Host '  [!] Please enter a valid domain name.' -ForegroundColor Yellow
        }
    }
}

# ==============================================================================
# CORE DNS QUERY ENGINE (Native Resolve-DnsName + DoH Fallback)
# ==============================================================================

function Invoke-DoHQuery {
    param(
        [string]$Domain,
        [string]$Type = 'A',
        [string]$Endpoint = 'https://cloudflare-dns.com/dns-query'
    )
    $results = @()
    try {
        $queryName = $Domain
        if ($Type.ToUpper() -eq 'PTR' -and $Domain -match '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$') {
            $queryName = "{0}.{1}.{2}.{3}.in-addr.arpa" -f $Matches[4], $Matches[3], $Matches[2], $Matches[1]
        }
        $uri = "{0}?name={1}&type={2}" -f $Endpoint, [Uri]::EscapeDataString($queryName), [Uri]::EscapeDataString($Type)
        $headers = @{ 'Accept' = 'application/dns-json' }
        $resp = Invoke-RestMethod -Uri $uri -Headers $headers -TimeoutSec 6 -ErrorAction Stop
        if ($resp -and $resp.Answer) {
            foreach ($ans in $resp.Answer) {
                $val = [string]$ans.data
                $val = $val.Trim('"').TrimEnd('.')
                $results += [PSCustomObject]@{
                    Name  = ([string]$ans.name).TrimEnd('.')
                    Type  = $Type.ToUpper()
                    TTL   = [int]$ans.TTL
                    Value = $val
                }
            }
        }
    } catch {
        # Ignore DoH errors and return empty array
    }
    return $results
}

function Query-DnsRecord {
    param(
        [string]$Domain,
        [string]$Type = 'A',
        [string]$Server = ''
    )
    $Type = $Type.ToUpper()
    $out = @()

    # CAA, DS, DNSKEY, TLSA are handled most reliably via DoH on Windows PowerShell 5.1
    $dohPreferred = @('CAA', 'DS', 'DNSKEY', 'TLSA', 'HTTPS', 'SVCB')
    if (($dohPreferred -contains $Type) -and [string]::IsNullOrWhiteSpace($Server)) {
        return (Invoke-DoHQuery -Domain $Domain -Type $Type)
    }

    try {
        $params = @{
            Name        = $Domain
            Type        = $Type
            DnsOnly     = $true
            NoHostsFile = $true
            ErrorAction = 'Stop'
        }
        if (-not [string]::IsNullOrWhiteSpace($Server)) {
            $params['Server'] = $Server
        }

        $raw = Resolve-DnsName @params
        foreach ($r in $raw) {
            # Filter out unrelated section records (e.g. SOA in authority section when querying A)
            $rType = [string]$r.Type
            if ($Type -ne 'ANY' -and $rType -and ($rType.ToUpper() -ne $Type)) {
                # Keep CNAME chains when querying A/AAAA
                if (-not (($Type -eq 'A' -or $Type -eq 'AAAA') -and $rType.ToUpper() -eq 'CNAME')) {
                    continue
                }
            }

            $val = ''
            switch ($rType.ToUpper()) {
                'A'     { $val = $r.IPAddress }
                'AAAA'  { $val = $r.IPAddress }
                'CNAME' { $val = $r.NameHost }
                'NS'    { $val = $r.NameHost }
                'PTR'   { $val = $r.NameHost }
                'MX'    { $val = ("{0} {1}" -f $r.Preference, $r.NameExchange) }
                'TXT'   { $val = ($r.Strings -join '') }
                'SOA'   { $val = ("Primary: {0} | Admin: {1} | Serial: {2} | MinTTL: {3}" -f $r.PrimaryServer, $r.NameAdministrator, $r.SerialNumber, $r.DefaultTTL) }
                'SRV'   { $val = ("Priority: {0} Weight: {1} Port: {2} Target: {3}" -f $r.Priority, $r.Weight, $r.Port, $r.NameTarget) }
                default {
                    if ($r.Strings) { $val = ($r.Strings -join ' ') }
                    elseif ($r.IPAddress) { $val = $r.IPAddress }
                    elseif ($r.NameHost) { $val = $r.NameHost }
                    else { $val = ($r | Out-String).Trim() }
                }
            }
            if (-not [string]::IsNullOrWhiteSpace($val)) {
                $out += [PSCustomObject]@{
                    Name  = $r.Name
                    Type  = if ($rType) { $rType.ToUpper() } else { $Type }
                    TTL   = $r.TTL
                    Value = $val.Trim()
                }
            }
        }
    } catch {
        # Fallback to Cloudflare/Google DoH if no specific server IP was requested
        if ([string]::IsNullOrWhiteSpace($Server)) {
            $out = Invoke-DoHQuery -Domain $Domain -Type $Type -Endpoint 'https://cloudflare-dns.com/dns-query'
            if ($out.Count -eq 0) {
                $out = Invoke-DoHQuery -Domain $Domain -Type $Type -Endpoint 'https://dns.google/resolve'
            }
        }
    }
    return $out
}

# ==============================================================================
# FEATURE 1: FULL DNS OVERVIEW
# ==============================================================================

function Invoke-FullDnsOverview {
    Reset-ReportBuffer
    $domain = Prompt-Domain
    Write-Section "Full DNS Overview: $domain"

    $types = @('A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'CAA', 'DS')
    $summaryParts = New-Object System.Collections.Generic.List[string]

    foreach ($t in $types) {
        $recs = Query-DnsRecord -Domain $domain -Type $t
        if ($recs.Count -gt 0) {
            Write-Line ("  [{0}] ({1} record(s))" -f $t, $recs.Count) 'Yellow'
            foreach ($rec in $recs) {
                $ttlStr = if ($null -ne $rec.TTL) { ("TTL: {0,5}s" -f $rec.TTL) } else { 'TTL:   n/a' }
                Write-Line ("      {0}  |  {1}" -f $ttlStr, $rec.Value) 'White'
            }
            if ($t -in @('A', 'MX', 'NS')) {
                $vals = ($recs | ForEach-Object { $_.Value }) -join ', '
                $summaryParts.Add("$t`: $vals")
            }
        } else {
            Write-Line ("  [{0}] (none)" -f $t) 'DarkGray'
        }
    }

    # DNSSEC quick verdict
    $dsRecs = Query-DnsRecord -Domain $domain -Type 'DS'
    Write-Line ''
    if ($dsRecs.Count -gt 0) {
        Write-Status 'OK' 'DNSSEC DS record is published in parent zone.'
    } else {
        Write-Status 'INFO' 'No DNSSEC DS record detected.'
    }

    $Script:LastClientSummary = "DNS Summary for $domain`r`n" + ($summaryParts -join "`r`n")
    Pause-Return
}

# ==============================================================================
# FEATURE 2: SINGLE / UNIQUE RECORD LOOKUP
# ==============================================================================

function Invoke-SingleRecordLookup {
    Reset-ReportBuffer
    $domain = Prompt-Domain
    Write-Host ''
    Write-Host '  Common types: A, AAAA, TXT, MX, CNAME, NS, SOA, PTR, SRV, CAA, DS' -ForegroundColor DarkGray
    $recType = Read-Host '  Record type (default: A)'
    if ([string]::IsNullOrWhiteSpace($recType)) { $recType = 'A' }
    $recType = $recType.Trim().ToUpper()

    $customServer = Read-Host '  Specific DNS server IP (e.g. 1.1.1.1, 8.8.8.8, or Enter for default)'
    $customServer = $customServer.Trim()

    $srvLabel = if ($customServer) { $customServer } else { 'System Default / DoH' }
    Write-Section "DNS Lookup: $domain [$recType] via $srvLabel"

    $recs = Query-DnsRecord -Domain $domain -Type $recType -Server $customServer
    if ($recs.Count -eq 0) {
        Write-Status 'WARN' "No $recType records found for $domain via $srvLabel."
        $Script:LastClientSummary = "No $recType records currently found for $domain (checked via $srvLabel)."
    } else {
        Write-Line ("  {0,-8} {1,-10} {2}" -f 'TYPE', 'TTL (s)', 'VALUE') 'Cyan'
        Write-Line ('  ' + ('-' * 68)) 'DarkGray'
        $vals = @()
        foreach ($r in $recs) {
            Write-Line ("  {0,-8} {1,-10} {2}" -f $r.Type, $r.TTL, $r.Value) 'White'
            $vals += $r.Value
        }
        $Script:LastClientSummary = "$domain ($recType via $srvLabel): " + ($vals -join '; ')
    }

    Pause-Return
}

# ==============================================================================
# FEATURE 3: GLOBAL DNS PROPAGATION CHECKER + LIVE WATCH MODE
# ==============================================================================

function Invoke-PropagationChecker {
    Reset-ReportBuffer
    $domain = Prompt-Domain
    Write-Host ''
    $recType = Read-Host '  Record type to check (A, AAAA, MX, TXT, CNAME, NS - default: A)'
    if ([string]::IsNullOrWhiteSpace($recType)) { $recType = 'A' }
    $recType = $recType.Trim().ToUpper()

    $expected = Read-Host '  Expected value to match (optional - leave blank to just compare)'
    $expected = $expected.Trim().ToLower()

    $watchAns = Read-Host '  Enable Live Watch Mode (auto-refresh)? [y/N]'
    $watchMode = ($watchAns -eq 'y' -or $watchAns -eq 'Y')
    $interval = 30
    if ($watchMode) {
        $intInput = Read-Host '  Refresh interval in seconds (default: 30)'
        if ($intInput -match '^\d+$' -and [int]$intInput -ge 5) {
            $interval = [int]$intInput
        }
    }

    # Try to discover first Authoritative NS to include in check
    $resolversToCheck = New-Object System.Collections.Generic.List[hashtable]
    $nsRecs = Query-DnsRecord -Domain $domain -Type 'NS'
    if ($nsRecs.Count -gt 0) {
        $authNs = $nsRecs[0].Value
        $authIpRec = Query-DnsRecord -Domain $authNs -Type 'A'
        if ($authIpRec.Count -gt 0) {
            $resolversToCheck.Add(@{ Name = ("Authoritative ({0})" -f $authNs); IP = $authIpRec[0].Value })
        }
    }
    foreach ($res in $Script:PropagationResolvers) {
        $resolversToCheck.Add($res)
    }

    $iteration = 0
    while ($true) {
        $iteration++
        Reset-ReportBuffer
        if ($watchMode) { Clear-Host }
        $nowStr = Get-Date -Format 'HH:mm:ss'
        Write-Section "DNS Propagation: $domain [$recType]  (Run #$iteration at $nowStr)"
        if ($expected) {
            Write-Line ("  Expected target: " + $expected) 'Cyan'
        }
        Write-Line ''
        Write-Line ("  {0,-28} {1,-15} {2,-8} {3,-10} {4}" -f 'RESOLVER', 'SERVER IP', 'TTL', 'STATUS', 'RETURNED VALUE(S)') 'Cyan'
        Write-Line ('  ' + ('-' * 88)) 'DarkGray'

        $total = $resolversToCheck.Count
        $matched = 0
        $maxRemainingTtl = 0
        $seenValues = @{}

        foreach ($res in $resolversToCheck) {
            $recs = Query-DnsRecord -Domain $domain -Type $recType -Server $res.IP
            $valList = ($recs | ForEach-Object { $_.Value }) -join ', '
            $ttlVal = if ($recs.Count -gt 0 -and $null -ne $recs[0].TTL) { [int]$recs[0].TTL } else { -1 }
            $ttlDisp = if ($ttlVal -ge 0) { ("{0}s" -f $ttlVal) } else { '-' }

            if ([string]::IsNullOrWhiteSpace($valList)) {
                $valList = '(no record / NXDOMAIN)'
            } else {
                if (-not $seenValues.ContainsKey($valList)) { $seenValues[$valList] = 0 }
                $seenValues[$valList]++
            }

            $statusText = 'FOUND'
            $rowColor = 'White'

            if ($expected) {
                if ($valList.ToLower().Contains($expected)) {
                    $statusText = 'MATCH'
                    $rowColor = 'Green'
                    $matched++
                } else {
                    $statusText = 'OLD/DIFF'
                    $rowColor = 'Red'
                    if ($ttlVal -gt $maxRemainingTtl) { $maxRemainingTtl = $ttlVal }
                }
            } else {
                if ($valList -eq '(no record / NXDOMAIN)') {
                    $statusText = 'EMPTY'
                    $rowColor = 'Yellow'
                } else {
                    $statusText = 'OK'
                    $rowColor = 'Green'
                }
            }

            $shortName = if ($res.Name.Length -gt 27) { $res.Name.Substring(0, 27) } else { $res.Name }
            Write-Line ("  {0,-28} {1,-15} {2,-8} {3,-10} {4}" -f $shortName, $res.IP, $ttlDisp, $statusText, $valList) $rowColor
        }

        Write-Line ''
        if ($expected) {
            $pct = [math]::Round(($matched / $total) * 100)
            if ($matched -eq $total) {
                Write-Status 'OK' ("Propagation COMPLETE! {0}/{1} resolvers ({2}%) match '{3}'." -f $matched, $total, $pct, $expected)
                $Script:LastClientSummary = "DNS update for $domain ($recType) is fully propagated across all $total checked global resolvers (matching '$expected')."
                if ($watchMode) {
                    try { [Console]::Beep(880, 250); [Console]::Beep(1174, 350) } catch {}
                    Write-Line '  -> Target reached on all resolvers. Exiting Live Watch Mode.' 'Green'
                    break
                }
            } else {
                $etaMin = if ($maxRemainingTtl -gt 0) { [math]::Ceiling($maxRemainingTtl / 60) } else { 0 }
                $etaText = if ($etaMin -gt 0) { " Old cache TTL expires in ~$etaMin min." } else { '' }
                Write-Status 'WARN' ("Propagation in progress: {0}/{1} resolvers ({2}%) match.{3}" -f $matched, $total, $pct, $etaText)
                $Script:LastClientSummary = "Your domain $domain ($recType) has propagated on $matched/$total global DNS resolvers (matching '$expected').$etaText"
            }
        } else {
            if ($seenValues.Count -eq 1) {
                $onlyVal = ($seenValues.Keys | Select-Object -First 1)
                Write-Status 'OK' ("Consistent across resolvers! Value: $onlyVal")
                $Script:LastClientSummary = "DNS for $domain ($recType) is consistent across global resolvers: $onlyVal"
            } elseif ($seenValues.Count -gt 1) {
                Write-Status 'WARN' ("Propagation mismatch detected: $($seenValues.Count) different answers returned across resolvers.")
                $Script:LastClientSummary = "DNS for $domain ($recType) is currently propagating (multiple values still cached across global resolvers)."
            } else {
                Write-Status 'FAIL' "No resolvers returned a $recType record for $domain."
                $Script:LastClientSummary = "No $recType record is currently visible for $domain on public DNS resolvers."
            }
        }

        if (-not $watchMode) { break }

        Write-Host ''
        Write-Host ("  Live Watch active: refreshing in {0}s... Press [Q] to stop." -f $interval) -ForegroundColor DarkYellow
        $stopWatch = $false
        for ($s = 0; $s -lt ($interval * 4); $s++) {
            if ([Console]::KeyAvailable) {
                $key = [Console]::ReadKey($true)
                if ($key.Key -eq 'Q' -or $key.Key -eq 'Escape') {
                    $stopWatch = $true
                    break
                }
            }
            Start-Sleep -Milliseconds 250
        }
        if ($stopWatch) { break }
    }

    Pause-Return
}

# ==============================================================================
# FEATURE 4: EMAIL AUTHENTICATION AUDITOR (SPF / DKIM / DMARC / MX / MTA-STS)
# ==============================================================================

function Count-SpfLookups {
    param(
        [string]$Domain,
        [hashtable]$Visited,
        [int]$Depth = 0
    )
    if ($Depth -gt 10) { return @{ Count = 0; Notes = @("Max recursion depth hit at $Domain") } }
    if ($Visited.ContainsKey($Domain.ToLower())) { return @{ Count = 0; Notes = @("Loop skipped: $Domain") } }
    $Visited[$Domain.ToLower()] = $true

    $txts = Query-DnsRecord -Domain $Domain -Type 'TXT'
    $spfRecs = @($txts | Where-Object { $_.Value -match '^v=spf1(\s|$)' })
    if ($spfRecs.Count -eq 0) {
        return @{ Count = 0; Notes = @("No SPF at included domain: $Domain") }
    }

    $record = $spfRecs[0].Value
    $tokens = $record -split '\s+'
    $count = 0
    $notes = New-Object System.Collections.Generic.List[string]

    foreach ($tok in $tokens) {
        $cleanTok = $tok -replace '^[\+\-\~\?]', ''
        if ($cleanTok -match '^include:(.+)$') {
            $target = $Matches[1]
            $count++
            $notes.Add(("  " * $Depth) + "+1 include:$target")
            $sub = Count-SpfLookups -Domain $target -Visited $Visited -Depth ($Depth + 1)
            $count += $sub.Count
            foreach ($n in $sub.Notes) { $notes.Add($n) }
        } elseif ($cleanTok -match '^redirect=(.+)$') {
            $target = $Matches[1]
            $count++
            $notes.Add(("  " * $Depth) + "+1 redirect=$target")
            $sub = Count-SpfLookups -Domain $target -Visited $Visited -Depth ($Depth + 1)
            $count += $sub.Count
            foreach ($n in $sub.Notes) { $notes.Add($n) }
        } elseif ($cleanTok -match '^(a|mx|ptr|exists)(:|/|$)') {
            $count++
            $notes.Add(("  " * $Depth) + "+1 $cleanTok")
        }
    }

    return @{ Count = $count; Notes = $notes }
}

function Invoke-EmailAuthAudit {
    Reset-ReportBuffer
    $domain = Prompt-Domain
    Write-Host ''
    $customDkim = Read-Host '  Custom DKIM selector (optional - press Enter to auto-probe common selectors)'
    $customDkim = $customDkim.Trim()

    Write-Section "Email Deliverability & Auth Audit: $domain"
    $issues = New-Object System.Collections.Generic.List[string]

    # 1. MX Records
    Write-Line '  [1] MX Records' 'Yellow'
    $mxRecs = Query-DnsRecord -Domain $domain -Type 'MX'
    if ($mxRecs.Count -gt 0) {
        foreach ($m in $mxRecs) {
            Write-Line ("      " + $m.Value) 'White'
        }
        Write-Status 'OK' ("Found $($mxRecs.Count) MX record(s).")
    } else {
        Write-Status 'FAIL' 'No MX records found! Domain cannot receive email.'
        $issues.Add('Missing MX records')
    }

    # 2. SPF Audit
    Write-Line ''
    Write-Line '  [2] SPF Record & RFC 7208 10-Lookup Audit' 'Yellow'
    $txtRecs = Query-DnsRecord -Domain $domain -Type 'TXT'
    $spfRecs = @($txtRecs | Where-Object { $_.Value -match '^v=spf1(\s|$)' })

    if ($spfRecs.Count -eq 0) {
        Write-Status 'FAIL' 'No SPF record found.'
        Write-Line '      Fix: Add a TXT record like "v=spf1 include:_spf.yourmail.com ~all"' 'DarkGray'
        $issues.Add('Missing SPF record')
    } elseif ($spfRecs.Count -gt 1) {
        Write-Status 'FAIL' ("Multiple SPF records detected ($($spfRecs.Count))! RFC 7208 treats this as PermError.")
        foreach ($s in $spfRecs) { Write-Line ("      " + $s.Value) 'Red' }
        $issues.Add('Multiple SPF records (must be merged into one)')
    } else {
        $spfVal = $spfRecs[0].Value
        Write-Line ("      Record: " + $spfVal) 'White'

        $visited = @{}
        $lookupAudit = Count-SpfLookups -Domain $domain -Visited $visited
        $lCount = $lookupAudit.Count
        if ($lCount -le 10) {
            Write-Status 'OK' ("Recursive DNS lookups: $lCount / 10 (within RFC 7208 limit).")
        } else {
            Write-Status 'FAIL' ("Recursive DNS lookups: $lCount / 10 EXCEEDED! Receivers will fail SPF (PermError).")
            $issues.Add("SPF exceeds 10 DNS lookup limit ($lCount/10)")
        }
        foreach ($note in $lookupAudit.Notes) {
            Write-Line ("      " + $note) 'DarkGray'
        }

        if ($spfVal -match '\-all(\s|$)') {
            Write-Status 'OK' 'Enforcement policy: -all (HardFail - strict).'
        } elseif ($spfVal -match '\~all(\s|$)') {
            Write-Status 'OK' 'Enforcement policy: ~all (SoftFail - standard).'
        } elseif ($spfVal -match '\?all(\s|$)') {
            Write-Status 'WARN' 'Enforcement policy: ?all (Neutral - provides no spoofing protection).'
            $issues.Add('SPF uses weak ?all policy')
        } elseif ($spfVal -match '\+all(\s|$)') {
            Write-Status 'FAIL' 'Enforcement policy: +all (CRITICAL - allows ANY server on the internet to spoof!).'
            $issues.Add('SPF uses dangerous +all policy')
        } else {
            Write-Status 'WARN' 'No terminal "all" mechanism found in SPF.'
            $issues.Add('SPF missing ~all or -all qualifier')
        }

        if ($spfVal -match '\sptr(:|\s|$)') {
            Write-Status 'WARN' 'Deprecated "ptr" mechanism detected in SPF (slow and discouraged by RFC 7208).'
        }
        if ($spfVal.Length -gt 255) {
            Write-Status 'INFO' ("SPF length is $($spfVal.Length) chars (>255). Ensure your DNS panel splits TXT strings properly.")
        }
    }

    # 3. DMARC Audit
    Write-Line ''
    Write-Line '  [3] DMARC Record (_dmarc)' 'Yellow'
    $dmarcRecs = Query-DnsRecord -Domain ("_dmarc." + $domain) -Type 'TXT'
    $dmarc = @($dmarcRecs | Where-Object { $_.Value -match '^v=DMARC1' })
    if ($dmarc.Count -eq 0) {
        Write-Status 'FAIL' ("No DMARC record found at _dmarc." + $domain)
        Write-Line ("      Fix: Add TXT at _dmarc.$domain -> `"v=DMARC1; p=quarantine; rua=mailto:dmarc@$domain`"") 'DarkGray'
        $issues.Add('Missing DMARC record')
    } else {
        $dVal = $dmarc[0].Value
        Write-Line ("      Record: " + $dVal) 'White'
        if ($dVal -match 'p=reject') {
            Write-Status 'OK' 'DMARC policy: p=reject (Maximum spoofing protection).'
        } elseif ($dVal -match 'p=quarantine') {
            Write-Status 'OK' 'DMARC policy: p=quarantine (Suspicious mail sent to Spam).'
        } elseif ($dVal -match 'p=none') {
            Write-Status 'WARN' 'DMARC policy: p=none (Monitoring only - does not block spoofed emails).'
            $issues.Add('DMARC set to p=none (monitor only)')
        } else {
            Write-Status 'WARN' 'Could not parse p= tag in DMARC record.'
        }
        if ($dVal -notmatch 'rua=') {
            Write-Status 'INFO' 'No rua= aggregate reporting address configured.'
        }
    }

    # 4. DKIM Probe
    Write-Line ''
    Write-Line '  [4] DKIM Selectors' 'Yellow'
    $selectors = @('default', 'google', 'selector1', 'selector2', 'k1', 's1', 's2', 'dkim', 'mail', 'smtp', 'nazwa')
    if ($customDkim) {
        $selectors = @($customDkim) + ($selectors | Where-Object { $_ -ne $customDkim })
    }
    $foundDkim = @()
    foreach ($sel in $selectors) {
        $dkimHost = "{0}._domainkey.{1}" -f $sel, $domain
        $dkRec = Query-DnsRecord -Domain $dkimHost -Type 'TXT'
        $dkCname = if ($dkRec.Count -eq 0) { Query-DnsRecord -Domain $dkimHost -Type 'CNAME' } else { @() }
        if ($dkRec.Count -gt 0) {
            $preview = $dkRec[0].Value
            if ($preview.Length -gt 65) { $preview = $preview.Substring(0, 65) + '...' }
            Write-Status 'OK' ("Selector '$sel' found (TXT): $preview")
            $foundDkim += $sel
        } elseif ($dkCname.Count -gt 0) {
            Write-Status 'OK' ("Selector '$sel' found (CNAME -> $($dkCname[0].Value))")
            $foundDkim += $sel
        }
    }
    if ($foundDkim.Count -eq 0) {
        Write-Status 'WARN' 'No DKIM found among tested selectors. (Custom selector may still exist on mail server.)'
    }

    # 5. MTA-STS & BIMI
    Write-Line ''
    Write-Line '  [5] Bonus: MTA-STS & BIMI' 'Yellow'
    $mtaSts = Query-DnsRecord -Domain ("_mta-sts." + $domain) -Type 'TXT'
    $bimi = Query-DnsRecord -Domain ("default._bimi." + $domain) -Type 'TXT'
    if ($mtaSts.Count -gt 0) { Write-Status 'OK' ("MTA-STS present: " + $mtaSts[0].Value) } else { Write-Line '      MTA-STS: not configured' 'DarkGray' }
    if ($bimi.Count -gt 0)   { Write-Status 'OK' ("BIMI present: " + $bimi[0].Value) }      else { Write-Line '      BIMI: not configured' 'DarkGray' }

    if ($issues.Count -eq 0) {
        $Script:LastClientSummary = "Email auth audit for $domain PASSED: MX, SPF, and DMARC are properly configured."
    } else {
        $Script:LastClientSummary = "Email auth audit for $domain found $($issues.Count) item(s) to address: " + ($issues -join '; ') + "."
    }

    Pause-Return
}

# ==============================================================================
# FEATURE 5: EMAIL HEADER FORENSIC PARSER (.eml / Raw Headers)
# ==============================================================================

function Invoke-HeaderForensics {
    Reset-ReportBuffer
    Write-Section 'Email Header Forensic Parser'
    Write-Host '  Choose input method:' -ForegroundColor Yellow
    Write-Host '    [1] Read raw headers from Windows Clipboard (fastest!)' -ForegroundColor White
    Write-Host '    [2] Load from a .eml or .txt file' -ForegroundColor White
    Write-Host '    [3] Paste manually into console (type END on a new line when done)' -ForegroundColor White
    $mode = Read-Host '  Select [1-3]'

    $rawText = ''
    if ($mode -eq '1') {
        $rawText = (Get-Clipboard -Raw)
    } elseif ($mode -eq '2') {
        $path = Read-Host '  Enter full path to .eml or .txt file (you can drag & drop file here)'
        $path = $path.Trim('"').Trim("'")
        if (Test-Path $path) {
            $rawText = Get-Content -Path $path -Raw -ErrorAction SilentlyContinue
        } else {
            Write-Status 'FAIL' "File not found: $path"
            Pause-Return
            return
        }
    } elseif ($mode -eq '3') {
        Write-Host '  Paste headers now, then type END on a blank line and press Enter:' -ForegroundColor Cyan
        $lines = New-Object System.Collections.Generic.List[string]
        while ($true) {
            $ln = Read-Host
            if ($ln -eq 'END') { break }
            $lines.Add($ln)
        }
        $rawText = ($lines -join "`n")
    } else {
        return
    }

    if ([string]::IsNullOrWhiteSpace($rawText)) {
        Write-Status 'WARN' 'No header text provided.'
        Pause-Return
        return
    }

    # Isolate header block (stop at first blank line if full .eml was provided)
    $rawText = $rawText -replace "`r`n", "`n"
    $parts = $rawText -split "`n`n", 2
    $headerBlock = $parts[0]

    # Unfold RFC 5322 folded headers (continuation lines starting with space/tab)
    $unfolded = $headerBlock -replace "`n[ \t]+", ' '
    $headerLines = $unfolded -split "`n"

    $headersMap = @{}
    $receivedList = New-Object System.Collections.Generic.List[string]
    $authResults = New-Object System.Collections.Generic.List[string]

    foreach ($hl in $headerLines) {
        if ($hl -match '^([A-Za-z0-9\-]+):\s*(.*)$') {
            $k = $Matches[1].ToLower()
            $v = $Matches[2].Trim()
            if ($k -eq 'received') {
                $receivedList.Add($v)
            } elseif ($k -eq 'authentication-results' -or $k -eq 'arc-authentication-results') {
                $authResults.Add($v)
            }
            if (-not $headersMap.ContainsKey($k)) {
                $headersMap[$k] = $v
            }
        }
    }

    Write-Section 'Forensic Header Analysis'
    $keyFields = @('from', 'to', 'subject', 'date', 'return-path', 'reply-to', 'message-id')
    foreach ($kf in $keyFields) {
        if ($headersMap.ContainsKey($kf)) {
            Write-Line ("  {0,-14}: {1}" -f $kf.ToUpper(), $headersMap[$kf]) 'White'
        }
    }

    # Spoofing / Alignment Checks
    Write-Line ''
    Write-Line '  [Spoofing & Alignment Checks]' 'Yellow'
    $fromDom = if ($headersMap['from'] -match '@([A-Za-z0-9\.-]+)') { $Matches[1].ToLower().TrimEnd('>') } else { '' }
    $retDom  = if ($headersMap['return-path'] -match '@([A-Za-z0-9\.-]+)') { $Matches[1].ToLower().TrimEnd('>') } else { '' }
    $repDom  = if ($headersMap['reply-to'] -match '@([A-Za-z0-9\.-]+)') { $Matches[1].ToLower().TrimEnd('>') } else { '' }

    if ($fromDom -and $retDom) {
        if ($fromDom -eq $retDom -or $retDom.EndsWith(".$fromDom")) {
            Write-Status 'OK' ("From ($fromDom) aligns with Return-Path ($retDom).")
        } else {
            Write-Status 'WARN' ("Domain mismatch: From ($fromDom) != Return-Path ($retDom). Common in newsletters or spoofing.")
        }
    }
    if ($fromDom -and $repDom -and ($fromDom -ne $repDom)) {
        Write-Status 'WARN' ("Reply-To ($repDom) differs from From ($fromDom)! Verify before replying.")
    }

    # Authentication-Results extraction
    Write-Line ''
    Write-Line '  [Authentication-Results]' 'Yellow'
    if ($authResults.Count -eq 0) {
        Write-Status 'INFO' 'No Authentication-Results header found.'
    } else {
        $joinedAuth = ($authResults -join ' | ')
        foreach ($mech in @('spf', 'dkim', 'dmarc')) {
            if ($joinedAuth -match "$mech=([a-zA-Z0-9_-]+)") {
                $verdict = $Matches[1].ToLower()
                $lvl = if ($verdict -eq 'pass') { 'OK' } elseif ($verdict -in @('fail', 'softfail', 'permerror')) { 'FAIL' } else { 'WARN' }
                Write-Status $lvl ("{0}: {1}" -f $mech.ToUpper(), $verdict)
            }
        }
    }

    # Hop Timeline (Reverse Received headers so Hop 1 = origin)
    Write-Line ''
    Write-Line '  [Delivery Hop Timeline (Origin -> Recipient)]' 'Yellow'
    $hopCount = $receivedList.Count
    $originIp = ''
    if ($hopCount -eq 0) {
        Write-Status 'INFO' 'No Received: headers found.'
    } else {
        $prevTime = $null
        $hopIndex = 0
        for ($i = $hopCount - 1; $i -ge 0; $i--) {
            $hopIndex++
            $h = $receivedList[$i]
            $fromHost = if ($h -match 'from\s+([^\s\(;]+)') { $Matches[1] } else { 'unknown' }
            $byHost   = if ($h -match 'by\s+([^\s\(;]+)')   { $Matches[1] } else { 'unknown' }
            $ipMatch  = if ($h -match '\[(\d{1,3}(?:\.\d{1,3}){3})\]') { $Matches[1] } else { '' }
            if (-not $originIp -and $ipMatch -and ($ipMatch -notmatch '^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)')) {
                $originIp = $ipMatch
            }

            $delayStr = '   -'
            $timeStr = ''
            if ($h -match ';\s*(.+)$') {
                $rawDate = ($Matches[1] -replace '\([^\)]*\)', '').Trim()
                $parsedDt = [DateTimeOffset]::MinValue
                if ([DateTimeOffset]::TryParse($rawDate, [ref]$parsedDt)) {
                    $timeStr = $parsedDt.ToUniversalTime().ToString('HH:mm:ss UTC')
                    if ($null -ne $prevTime) {
                        $diffSec = [math]::Round(($parsedDt - $prevTime).TotalSeconds, 1)
                        $delayStr = if ($diffSec -ge 0) { ("+{0}s" -f $diffSec) } else { ("{0}s" -f $diffSec) }
                    } else {
                        $delayStr = 'START'
                    }
                    $prevTime = $parsedDt
                }
            }

            $ipDisp = if ($ipMatch) { "[$ipMatch]" } else { '' }
            Write-Line ("  Hop {0,2} | {1,-12} | {2,-8} | {3} {4} -> {5}" -f $hopIndex, $timeStr, $delayStr, $fromHost, $ipDisp, $byHost) 'White'
        }
    }

    # Reverse DNS on originating public IP
    if ($originIp) {
        Write-Line ''
        Write-Line ("  [Originating Public IP PTR Lookup: $originIp]") 'Yellow'
        $ptr = Query-DnsRecord -Domain $originIp -Type 'PTR'
        if ($ptr.Count -gt 0) {
            Write-Status 'OK' ("PTR (Reverse DNS): " + (($ptr | ForEach-Object { $_.Value }) -join ', '))
        } else {
            Write-Status 'WARN' "No PTR record found for $originIp (missing rDNS hurts deliverability)."
        }
    }

    $Script:LastClientSummary = "Email Header Analysis: From=$fromDom, Return-Path=$retDom, Hops=$hopCount, OriginIP=$originIp."
    Pause-Return
}

# ==============================================================================
# FEATURE 6: SSL CERTIFICATE & HTTP SECURITY HEADERS AUDIT
# ==============================================================================

function Invoke-WebSecurityAudit {
    Reset-ReportBuffer
    $domain = Prompt-Domain
    Write-Section "SSL Certificate & HTTP Security Audit: $domain"

    # 1. Live SSL/TLS Certificate Inspection (Port 443 with SNI)
    Write-Line '  [1] Live SSL/TLS Certificate (Port 443)' 'Yellow'
    $tcp = $null
    $ssl = $null
    $sslSummary = 'SSL unavailable'
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $connectTask = $tcp.ConnectAsync($domain, 443)
        if (-not $connectTask.Wait(5000)) {
            throw 'Connection to port 443 timed out.'
        }

        $script:SslPolicyErrors = 'None'
        $cb = [System.Net.Security.RemoteCertificateValidationCallback]{
            param($sender, $certificate, $chain, $sslPolicyErrors)
            $script:SslPolicyErrors = $sslPolicyErrors.ToString()
            return $true
        }

        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $cb)
        $ssl.AuthenticateAsClient($domain)

        $cert2 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
        $daysLeft = [math]::Floor(($cert2.NotAfter - (Get-Date)).TotalDays)

        Write-Line ("      Subject      : " + $cert2.Subject) 'White'
        Write-Line ("      Issuer       : " + $cert2.Issuer) 'White'
        Write-Line ("      Valid From   : " + $cert2.NotBefore.ToString('yyyy-MM-dd')) 'White'
        Write-Line ("      Expires On   : " + $cert2.NotAfter.ToString('yyyy-MM-dd') + " ($daysLeft days left)") 'White'
        Write-Line ("      TLS Protocol : " + $ssl.SslProtocol.ToString()) 'White'

        # Extract SANs
        $sanExt = $cert2.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
        if ($sanExt) {
            $sanText = $sanExt.Format($false)
            if ($sanText.Length -gt 90) { $sanText = $sanText.Substring(0, 90) + '...' }
            Write-Line ("      SANs         : " + $sanText) 'DarkGray'
        }

        if ($script:SslPolicyErrors -ne 'None') {
            Write-Status 'FAIL' ("Certificate validation warning: " + $script:SslPolicyErrors)
            $sslSummary = "SSL ERROR ($($script:SslPolicyErrors))"
        } elseif ($daysLeft -lt 0) {
            Write-Status 'FAIL' "Certificate EXPIRED $([math]::Abs($daysLeft)) day(s) ago!"
            $sslSummary = 'SSL EXPIRED'
        } elseif ($daysLeft -le 14) {
            Write-Status 'WARN' "Certificate expires soon ($daysLeft days remaining)."
            $sslSummary = "SSL valid ($daysLeft days left - renew soon)"
        } else {
            Write-Status 'OK' "Certificate is valid and trusted ($daysLeft days remaining)."
            $sslSummary = "SSL valid ($daysLeft days left)"
        }
    } catch {
        Write-Status 'FAIL' ("Could not inspect SSL certificate: " + $_.Exception.Message)
    } finally {
        if ($ssl) { $ssl.Dispose() }
        if ($tcp) { $tcp.Dispose() }
    }

    # 2. HTTP -> HTTPS Redirect Chain & Security Headers
    Write-Line ''
    Write-Line '  [2] Redirect Chain (starting from http://)' 'Yellow'
    $currentUrl = "http://$domain/"
    $finalHeaders = $null
    $finalStatus = ''

    for ($hop = 1; $hop -le 8; $hop++) {
        try {
            $req = [System.Net.HttpWebRequest]::Create($currentUrl)
            $req.Method = 'GET'
            $req.AllowAutoRedirect = $false
            $req.Timeout = 7000
            $req.UserAgent = 'NetOps-Toolkit/1.0'

            $resp = $null
            try {
                $resp = $req.GetResponse()
            } catch [System.Net.WebException] {
                if ($_.Exception.Response) { $resp = $_.Exception.Response } else { throw }
            }

            $code = [int]$resp.StatusCode
            $desc = $resp.StatusDescription
            $loc  = $resp.Headers['Location']
            $finalHeaders = $resp.Headers
            $finalStatus = "$code $desc"
            $resp.Close()

            if ($code -ge 300 -and $code -lt 400 -and $loc) {
                Write-Line ("      Hop $hop : [$code] $currentUrl -> $loc") 'Cyan'
                if ($loc -notmatch '^https?://') {
                    $baseUri = [Uri]$currentUrl
                    $currentUrl = (New-Object System.Uri($baseUri, $loc)).AbsoluteUri
                } else {
                    $currentUrl = $loc
                }
            } else {
                Write-Line ("      Hop $hop : [$code $desc] $currentUrl (FINAL)") 'Green'
                break
            }
        } catch {
            Write-Status 'WARN' ("HTTP request failed at $currentUrl : " + $_.Exception.Message)
            break
        }
    }

    # 3. Security Headers Check
    Write-Line ''
    Write-Line '  [3] HTTP Security Headers Audit' 'Yellow'
    if ($finalHeaders) {
        $secHeaders = @(
            @{ Key = 'Strict-Transport-Security'; Label = 'HSTS' },
            @{ Key = 'Content-Security-Policy';   Label = 'CSP' },
            @{ Key = 'X-Frame-Options';           Label = 'X-Frame-Options' },
            @{ Key = 'X-Content-Type-Options';    Label = 'X-Content-Type-Options' },
            @{ Key = 'Referrer-Policy';           Label = 'Referrer-Policy' },
            @{ Key = 'Permissions-Policy';        Label = 'Permissions-Policy' }
        )
        $score = 0
        foreach ($sh in $secHeaders) {
            $val = $finalHeaders[$sh.Key]
            if ($val) {
                $score++
                $disp = if ($val.Length -gt 60) { $val.Substring(0, 60) + '...' } else { $val }
                Write-Status 'OK' ("{0,-24}: {1}" -f $sh.Label, $disp)
            } else {
                Write-Status 'WARN' ("{0,-24}: MISSING" -f $sh.Label)
            }
        }

        foreach ($leak in @('Server', 'X-Powered-By')) {
            if ($finalHeaders[$leak]) {
                Write-Status 'INFO' ("Header disclosure -> {0}: {1}" -f $leak, $finalHeaders[$leak])
            }
        }
        Write-Line ("      Security Header Score: $score / $($secHeaders.Count)") 'Cyan'
        $Script:LastClientSummary = "Web/SSL Audit for $domain`: $sslSummary | Final HTTP: $finalStatus ($currentUrl) | Security Headers: $score/$($secHeaders.Count)."
    } else {
        $Script:LastClientSummary = "Web/SSL Audit for $domain`: $sslSummary | Could not fetch HTTP headers."
    }

    Pause-Return
}

# ==============================================================================
# FEATURE 7: RDAP / WHOIS DOMAIN STATUS & EXPIRY RADAR
# ==============================================================================

function Explain-EppStatus {
    param([string]$Code)
    $map = @{
        'clienttransferprohibited' = 'Transfer lock active (protects against hijacking)'
        'servertransferprohibited' = 'Registry-level transfer lock'
        'clientdeleteprohibited'   = 'Delete lock active (prevents accidental deletion)'
        'clientupdateprohibited'   = 'Update lock active (blocks unauthorized changes)'
        'clienthold'               = 'WARNING: Domain suspended by registrar (DNS disabled!)'
        'serverhold'               = 'WARNING: Domain suspended by registry (DNS disabled!)'
        'redemptionperiod'         = 'CRITICAL: Expired - in redemption grace period!'
        'pendingdelete'            = 'CRITICAL: Scheduled for permanent deletion!'
        'active'                   = 'Domain is active and functioning normally'
        'ok'                       = 'Domain is active with no pending restrictions'
    }
    $norm = ($Code -replace '[^a-zA-Z]', '').ToLower()
    if ($map.ContainsKey($norm)) { return $map[$norm] }
    return 'Standard EPP registry status'
}

function Invoke-RdapLookup {
    Reset-ReportBuffer
    $domain = Prompt-Domain
    Write-Section "RDAP / WHOIS Domain Radar: $domain"

    $tld = ($domain -split '\.')[-1].ToLower()
    $rdapEndpoints = @()
    if ($tld -eq 'pl') {
        $rdapEndpoints += "https://rdap.dns.pl/domain/$domain"
    }
    $rdapEndpoints += "https://rdap.org/domain/$domain"

    $data = $null
    $usedUrl = ''
    foreach ($url in $rdapEndpoints) {
        try {
            $data = Invoke-RestMethod -Uri $url -TimeoutSec 10 -ErrorAction Stop
            $usedUrl = $url
            break
        } catch {
            continue
        }
    }

    if (-not $data) {
        Write-Status 'WARN' "RDAP query failed or TLD '.$tld' does not expose public RDAP."
        Write-Line ("      Tip: Check manually at https://lookup.icann.org/en/lookup?name=$domain") 'DarkGray'
        Pause-Return
        return
    }

    Write-Line ("  Source     : " + $usedUrl) 'DarkGray'
    Write-Line ("  Domain     : " + $data.ldhName) 'White'

    # Extract Registrar
    $registrar = 'Unknown'
    if ($data.entities) {
        foreach ($ent in $data.entities) {
            if ($ent.roles -contains 'registrar') {
                if ($ent.vcardArray -and $ent.vcardArray.Count -gt 1) {
                    foreach ($vc in $ent.vcardArray[1]) {
                        if ($vc[0] -eq 'fn') { $registrar = $vc[3] }
                    }
                }
            }
        }
    }
    Write-Line ("  Registrar  : " + $registrar) 'White'

    # Events (Registration, Expiration, Last Changed)
    $expSummary = 'Unknown'
    if ($data.events) {
        Write-Line ''
        Write-Line '  [Timeline & Expiry]' 'Yellow'
        foreach ($ev in $data.events) {
            $dtStr = [string]$ev.eventDate
            $extra = ''
            $col = 'White'
            if ($ev.eventAction -eq 'expiration') {
                $parsed = [DateTimeOffset]::MinValue
                if ([DateTimeOffset]::TryParse($dtStr, [ref]$parsed)) {
                    $days = [math]::Floor(($parsed.UtcDateTime - (Get-Date).ToUniversalTime()).TotalDays)
                    $extra = "  --> $days days remaining"
                    $expSummary = "$($parsed.ToString('yyyy-MM-dd')) ($days days left)"
                    $col = if ($days -le 14) { 'Red' } elseif ($days -le 45) { 'Yellow' } else { 'Green' }
                }
            }
            Write-Line ("      {0,-20}: {1}{2}" -f $ev.eventAction, $dtStr, $extra) $col
        }
    }

    # Nameservers
    if ($data.nameservers) {
        Write-Line ''
        Write-Line '  [Nameservers]' 'Yellow'
        foreach ($ns in $data.nameservers) {
            Write-Line ("      " + $ns.ldhName) 'White'
        }
    }

    # DNSSEC
    if ($data.secureDNS) {
        Write-Line ''
        if ($data.secureDNS.delegationSigned -eq $true) {
            Write-Status 'OK' 'DNSSEC delegationSigned: TRUE'
        } else {
            Write-Status 'INFO' 'DNSSEC delegationSigned: FALSE'
        }
    }

    # EPP Status Codes
    if ($data.status) {
        Write-Line ''
        Write-Line '  [EPP Status Codes]' 'Yellow'
        foreach ($st in $data.status) {
            $meaning = Explain-EppStatus $st
            $lvl = if ($meaning -match 'WARNING|CRITICAL') { 'FAIL' } else { 'OK' }
            Write-Status $lvl ("{0,-28} -> {1}" -f $st, $meaning)
        }
    }

    $Script:LastClientSummary = "RDAP Info for $domain`: Registrar=$registrar | Expiration=$expSummary."
    Pause-Return
}

# ==============================================================================
# MAIN MENU LOOP
# ==============================================================================

function Show-Banner {
    Clear-Host
    Write-Host '========================================================================' -ForegroundColor DarkCyan
    Write-Host ("   NETOPS TOOLKIT v{0}  |  Local DNS, Mail & Security Diagnostics" -f $Script:Version) -ForegroundColor Cyan
    Write-Host '========================================================================' -ForegroundColor DarkCyan
    $domDisp = if ($Script:CurrentDomain) { $Script:CurrentDomain } else { '(none selected yet)' }
    Write-Host ("   Active Domain: " + $domDisp) -ForegroundColor Green
    Write-Host '------------------------------------------------------------------------' -ForegroundColor DarkGray
    Write-Host ''
    Write-Host '   [1] Full DNS Overview             (A, AAAA, MX, NS, TXT, SOA, CAA, DS)' -ForegroundColor White
    Write-Host '   [2] Single / Unique Record Lookup (Pick A, TXT, MX, PTR, SRV + Server)' -ForegroundColor White
    Write-Host '   [3] DNS Propagation Checker       (Global resolvers + Live Watch Mode)' -ForegroundColor White
    Write-Host '   [4] Email Auth Auditor            (MX, SPF 10-lookup, DKIM, DMARC)' -ForegroundColor White
    Write-Host '   [5] Email Header Forensics        (Hop timeline, delays, spoof flags)' -ForegroundColor White
    Write-Host '   [6] SSL Cert & HTTP Security      (Cert expiry, redirects, HSTS/CSP)' -ForegroundColor White
    Write-Host '   [7] RDAP / WHOIS Domain Radar     (Registrar, expiry, EPP lock codes)' -ForegroundColor White
    Write-Host ''
    Write-Host '   [D] Change Active Domain          [S] Save Last Report' -ForegroundColor DarkYellow
    Write-Host '   [0] Exit' -ForegroundColor DarkGray
    Write-Host ''
}

while ($true) {
    Show-Banner
    $opt = (Read-Host '   Select option').Trim().ToUpper()
    switch ($opt) {
        '1' { Invoke-FullDnsOverview }
        '2' { Invoke-SingleRecordLookup }
        '3' { Invoke-PropagationChecker }
        '4' { Invoke-EmailAuthAudit }
        '5' { Invoke-HeaderForensics }
        '6' { Invoke-WebSecurityAudit }
        '7' { Invoke-RdapLookup }
        'D' { $null = Prompt-Domain -ForcePrompt }
        'S' { Save-LastReport; Start-Sleep -Milliseconds 1300 }
        '0' { Write-Host '   Goodbye!' -ForegroundColor Cyan; break }
        'Q' { Write-Host '   Goodbye!' -ForegroundColor Cyan; break }
        default {
            Write-Host '   [!] Invalid option. Choose 0-7, D, or S.' -ForegroundColor Yellow
            Start-Sleep -Milliseconds 900
        }
    }
    if ($opt -eq '0' -or $opt -eq 'Q') { break }
}
