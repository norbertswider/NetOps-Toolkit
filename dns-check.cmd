@echo off
setlocal
title DNS / SSL Diagnostic Tool
set "DNS_CHECK_SELF=%~f0"
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "$c=[IO.File]::ReadAllText($env:DNS_CHECK_SELF,[Text.Encoding]::UTF8);$m='#==='+'POWERSHELL_START'+'===';$i=$c.IndexOf($m);if($i -lt 0){throw 'Script marker not found.'};& ([ScriptBlock]::Create($c.Substring($i)))" %*
exit /b %errorlevel%

#===POWERSHELL_START===
<#
.SYNOPSIS
    All-in-one Windows PowerShell DNS, DNSSEC, CAA, Email Security, and HTTPS/SSL diagnostic tool.
.DESCRIPTION
    Double-click dns-check.cmd to launch PowerShell automatically (bypassing ExecutionPolicy)
    and open a GUI domain input window. Can also be run directly from PowerShell or CMD with
    command-line arguments.
.EXAMPLE
    .\dns-check.cmd
    .\dns-check.cmd example.com
    .\dns-check.cmd example.com 1.1.1.1
    .\dns-check.cmd example.com -NoSig
    .\dns-check.cmd example.com -NoHttps
    .\dns-check.cmd -Install
#>

[CmdletBinding(DefaultParameterSetName = 'Query')]
param(
    [Parameter(Position = 0, ParameterSetName = 'Query')]
    [string]$Domain = "",

    [Parameter(Position = 1, ParameterSetName = 'Query')]
    [string]$Server = "8.8.8.8",

    [Parameter(ParameterSetName = 'Query')]
    [switch]$NoSig,

    [Parameter(ParameterSetName = 'Query')]
    [switch]$NoHttps,

    [Parameter(Mandatory = $true, ParameterSetName = 'Install')]
    [switch]$Install,

    [Parameter(Mandatory = $true, ParameterSetName = 'Help')]
    [switch]$Help
)

try {
    $Host.UI.RawUI.WindowTitle = "DNS & SSL Diagnostic Tool"
} catch {}

# ==========================================
# Help Mode (-Help)
# ==========================================
if ($Help) {
    Write-Host ""
    Write-Host "  DNS & SSL Diagnostic Tool" -ForegroundColor Cyan
    Write-Host "  -------------------------" -ForegroundColor DarkGray
    Write-Host "  Double-click dns-check.cmd to open the domain input window." -ForegroundColor Gray
    Write-Host ""
    Write-Host "  CLI Usage:" -ForegroundColor White
    Write-Host "    .\dns-check.cmd <domain> [dns-server] [-NoSig] [-NoHttps]" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  Examples:" -ForegroundColor White
    Write-Host "    .\dns-check.cmd example.com" -ForegroundColor Gray
    Write-Host "    .\dns-check.cmd example.com 1.1.1.1" -ForegroundColor Gray
    Write-Host "    .\dns-check.cmd example.com -NoSig -NoHttps" -ForegroundColor Gray
    Write-Host "    .\dns-check.cmd -Install" -ForegroundColor Gray
    Write-Host ""
    return
}

# ==========================================
# Self-Installer (-Install)
# ==========================================
if ($Install) {
    $scriptPath = if ($env:DNS_CHECK_SELF) { $env:DNS_CHECK_SELF } else { $PSCommandPath }
    if (-not $scriptPath -or -not (Test-Path $scriptPath)) {
        Write-Host "[ERROR] Save dns-check.cmd locally before running -Install." -ForegroundColor Red
        return
    }

    try {
        Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned -Force -ErrorAction Stop
        Write-Host "[OK] ExecutionPolicy set to RemoteSigned (CurrentUser)." -ForegroundColor Green
    }
    catch {
        Write-Host "[WARN] Could not change ExecutionPolicy (possibly managed by GPO): $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Host "       Note: dns-check.cmd still works directly via double-click or .\dns-check.cmd." -ForegroundColor Gray
    }

    try {
        Unblock-File -Path $scriptPath -ErrorAction SilentlyContinue
    } catch {}

    if (-not (Test-Path $PROFILE)) {
        New-Item -ItemType File -Path $PROFILE -Force | Out-Null
    }

    $escapedPath = $scriptPath.Replace("'", "''")
    $aliasLine = "Set-Alias -Name dns-check -Value '$escapedPath'"
    $profileContent = Get-Content -Path $PROFILE -Raw -ErrorAction SilentlyContinue

    if ($profileContent -and $profileContent -match '(?m)^Set-Alias\s+-Name\s+dns-check\b.*$') {
        $updated = [regex]::Replace($profileContent, '(?m)^Set-Alias\s+-Name\s+dns-check\b.*$', $aliasLine)
        Set-Content -Path $PROFILE -Value $updated -Encoding UTF8
        Write-Host "[OK] Updated 'dns-check' alias in $PROFILE" -ForegroundColor Green
    }
    else {
        Add-Content -Path $PROFILE -Value "`r`n$aliasLine" -Encoding UTF8
        Write-Host "[OK] Added 'dns-check' alias to $PROFILE" -ForegroundColor Green
    }

    Write-Host "`nReload your profile or open a new terminal, then run:" -ForegroundColor Cyan
    Write-Host "  . `$PROFILE" -ForegroundColor White
    Write-Host "  dns-check example.com`n" -ForegroundColor White
    return
}

# ==========================================
# Helper Functions
# ==========================================
$script:HideRrsig = $false

function Resolve-CleanDomain {
    param([string]$InputDomain)
    $d = $InputDomain.Trim()
    $d = $d -replace '^[a-zA-Z][a-zA-Z0-9+\-.]*://', ''
    $d = $d -replace '/.*$', ''
    $d = $d -replace ':\d+$', ''
    return $d.Trim().TrimEnd('.').ToLowerInvariant()
}

function ConvertTo-ByteArray {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [byte[]]) { return $Value }
    $list = New-Object System.Collections.Generic.List[byte]
    foreach ($item in $Value) {
        $list.Add([byte]$item)
    }
    return $list.ToArray()
}

function ConvertTo-HexString {
    param($Value)
    $bytes = ConvertTo-ByteArray $Value
    if (-not $bytes -or $bytes.Length -eq 0) { return "-" }
    return ([BitConverter]::ToString($bytes) -replace '-', '')
}

function ConvertTo-Base64 {
    param($Value)
    if ($Value -is [string]) { return $Value }
    $bytes = ConvertTo-ByteArray $Value
    if (-not $bytes -or $bytes.Length -eq 0) { return "" }
    return [Convert]::ToBase64String($bytes)
}

function Write-DigLine {
    param(
        [string]$Name,
        [uint32]$TTL,
        [string]$Type,
        [string]$RData
    )

    if ($script:HideRrsig -and $Type -eq 'RRSIG') { return }

    $prefix  = "{0,-23} {1,6}  IN  " -f $Name, $TTL
    $typeCol = "{0,-11}" -f $Type

    $typeColor = switch ($Type) {
        'RRSIG'      { 'DarkGray' }
        'DNSKEY'     { 'Magenta' }
        'DS'         { 'Magenta' }
        'NSEC3PARAM' { 'Magenta' }
        'CAA'        { 'Green' }
        'MX'         { 'Cyan' }
        'TXT'        { 'Yellow' }
        default      { 'White' }
    }

    $dataColor = if ($Type -eq 'RRSIG') { 'DarkGray' } else { 'Gray' }

    Write-Host $prefix -NoNewline -ForegroundColor DarkCyan
    Write-Host $typeCol -NoNewline -ForegroundColor $typeColor
    Write-Host $RData -ForegroundColor $dataColor
}

function Get-CaaRecords {
    param(
        [string]$QName,
        [string]$DnsServer
    )

    $udp = $null
    $foundCaa = $false
    try {
        $parsedIp = $null
        if ([System.Net.IPAddress]::TryParse($DnsServer, [ref]$parsedIp)) {
            $resolvedIp = $DnsServer
        }
        else {
            $aRec = Resolve-DnsName -Name $DnsServer -Type A -ErrorAction Stop |
                    Where-Object { $_.Section -eq 'Answer' -and $_.Type -eq 'A' } |
                    Select-Object -First 1
            if (-not $aRec) { return $false }
            $resolvedIp = $aRec.IPAddress
        }

        $packet = New-Object System.Collections.Generic.List[byte]
        # DNS Header: ID=0x1234, Flags=0x0100 (RD), QDCOUNT=1, ARCOUNT=1 (EDNS0 DO=1)
        $packet.AddRange([byte[]](0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01))

        foreach ($label in $QName.Split('.')) {
            $bytes = [System.Text.Encoding]::ASCII.GetBytes($label)
            $packet.Add([byte]$bytes.Length)
            $packet.AddRange($bytes)
        }
        $packet.Add(0x00)
        # QTYPE = 257 (CAA), QCLASS = 1 (IN)
        $packet.AddRange([byte[]](0x01, 0x01, 0x00, 0x01))
        # OPT pseudo-record (EDNS0 + DNSSEC OK)
        $packet.AddRange([byte[]](0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00))

        $udp = New-Object System.Net.Sockets.UdpClient
        $udp.Client.ReceiveTimeout = 3000
        $udp.Connect($resolvedIp, 53)
        [void]$udp.Send($packet.ToArray(), $packet.Count)

        $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $resp = $udp.Receive([ref]$ep)

        if (-not $resp -or $resp.Length -lt 12) { return $false }
        $anCount = ([int]$resp[6] -shl 8) -bor $resp[7]
        if ($anCount -eq 0) { return $false }

        $pos = 12
        while ($pos -lt $resp.Length -and $resp[$pos] -ne 0) {
            $pos += $resp[$pos] + 1
        }
        $pos += 5

        for ($i = 0; $i -lt $anCount -and $pos -lt $resp.Length; $i++) {
            while ($pos -lt $resp.Length) {
                $lenByte = $resp[$pos]
                if ($lenByte -eq 0) {
                    $pos += 1
                    break
                }
                elseif (($lenByte -band 0xC0) -eq 0xC0) {
                    $pos += 2
                    break
                }
                else {
                    $pos += $lenByte + 1
                }
            }

            if ($pos + 10 -gt $resp.Length) { break }

            $rType = ([int]$resp[$pos] -shl 8) -bor $resp[$pos + 1]
            $ttl   = ([uint32]$resp[$pos + 4] -shl 24) -bor ([uint32]$resp[$pos + 5] -shl 16) -bor ([uint32]$resp[$pos + 6] -shl 8) -bor [uint32]$resp[$pos + 7]
            $rdLen = ([int]$resp[$pos + 8] -shl 8) -bor $resp[$pos + 9]
            $pos  += 10

            if ($rType -eq 257 -and $rdLen -ge 3 -and ($pos + $rdLen) -le $resp.Length) {
                $flags  = $resp[$pos]
                $tagLen = $resp[$pos + 1]
                $tag    = [System.Text.Encoding]::ASCII.GetString($resp, $pos + 2, $tagLen)
                $valLen = $rdLen - (2 + $tagLen)
                $val    = [System.Text.Encoding]::ASCII.GetString($resp, $pos + 2 + $tagLen, $valLen)
                Write-DigLine -Name "$QName." -TTL $ttl -Type 'CAA' -RData "$flags $tag `"$val`""
                $foundCaa = $true
            }
            $pos += $rdLen
        }
    }
    catch {
        # Silently skip if UDP CAA lookup times out
    }
    finally {
        if ($udp) { $udp.Close() }
    }
    return $foundCaa
}

function Format-DigRecord {
    param([Parameter(Mandatory = $true)]$Record)

    $name = "$($Record.Name)."
    $ttl  = $Record.TTL
    $type = $Record.Type.ToString()

    $rdata = switch ($type) {
        'A'          { $Record.IPAddress }
        'AAAA'       { $Record.IPAddress }
        'NS'         { "$($Record.NameHost)." }
        'CNAME'      { "$($Record.NameHost)." }
        'MX'         { "$($Record.Preference) $($Record.NameExchange)." }
        'TXT'        { '"' + ($Record.Strings -join '" "') + '"' }
        'SOA'        {
            "$($Record.PrimaryServer). $($Record.NameAdministrator). $($Record.SerialNumber) $($Record.TimeToZoneRefresh) $($Record.TimeToZoneFailureRetry) $($Record.TimeToExpiration) $($Record.DefaultTTL)"
        }
        'DNSKEY'     {
            $rawKey = if ($Record.Key) { $Record.Key } else { $Record.PublicKey }
            $key    = ConvertTo-Base64 $rawKey
            $proto  = if ($Record.Protocol -eq 'DNSSEC') { 3 } else { $Record.Protocol }
            "$($Record.Flags) $proto $($Record.Algorithm) $key"
        }
        'DS'         {
            $digest = ConvertTo-HexString $Record.Digest
            "$($Record.KeyTag) $($Record.Algorithm) $($Record.DigestType) $digest"
        }
        'NSEC3PARAM' {
            $hashAlg = if ($Record.HashAlgorithm) { $Record.HashAlgorithm } else { 1 }
            $salt    = ConvertTo-HexString $Record.Salt
            "$hashAlg $($Record.Flags) $($Record.Iterations) $salt"
        }
        'RRSIG'      {
            $sig = ConvertTo-Base64 $Record.Signature
            "$($Record.TypeCovered) $($Record.Algorithm) $($Record.LabelCount) $($Record.OriginalTtl) [$($Record.Expiration)] $($Record.KeyTag) $($Record.Signer). $sig"
        }
        default      { ($Record | Out-String).Trim() }
    }

    Write-DigLine -Name $name -TTL $ttl -Type $type -RData $rdata
}

function Test-HttpsAndSsl {
    param([string]$TargetDomain)

    # Enable TLS 1.2 (and TLS 1.3 if supported by OS/.NET)
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor 12288
    }
    catch {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    }

    Write-Host "  HTTPS / SSL CHECK" -ForegroundColor Cyan

    # 1. Standard HTTPS request (verifies OS trust + HTTP status)
    try {
        $resp = Invoke-WebRequest -Uri "https://$TargetDomain" -Method Head -TimeoutSec 5 -UseBasicParsing -ErrorAction Stop
        Write-Host "  HTTP Status : " -NoNewline -ForegroundColor DarkCyan
        Write-Host "$($resp.StatusCode) $($resp.StatusDescription)" -ForegroundColor Green
    }
    catch {
        Write-Host "  HTTP Status : " -NoNewline -ForegroundColor DarkCyan
        Write-Host "FAILED - $($_.Exception.Message)" -ForegroundColor Red
    }

    # 2. Direct TLS socket handshake to inspect actual certificate (even if invalid/mismatched)
    $tcp = $null
    $ssl = $null
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $async = $tcp.BeginConnect($TargetDomain, 443, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne(4000, $false)) {
            throw "TCP port 443 connection timed out."
        }
        $tcp.EndConnect($async)

        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, { param($s, $c, $ch, $e) return $true })
        $ssl.AuthenticateAsClient($TargetDomain)

        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
        $daysLeft = ($cert.NotAfter - (Get-Date)).Days
        $expColor = if ($daysLeft -lt 0) { 'Red' } elseif ($daysLeft -lt 14) { 'Yellow' } else { 'Green' }

        Write-Host "  TLS Version : " -NoNewline -ForegroundColor DarkCyan
        Write-Host $ssl.SslProtocol -ForegroundColor Gray

        Write-Host "  Cert Subject: " -NoNewline -ForegroundColor DarkCyan
        Write-Host $cert.Subject -ForegroundColor White

        Write-Host "  Cert Issuer : " -NoNewline -ForegroundColor DarkCyan
        Write-Host $cert.Issuer -ForegroundColor Gray

        Write-Host "  Valid Until : " -NoNewline -ForegroundColor DarkCyan
        Write-Host "$($cert.NotAfter.ToString('yyyy-MM-dd HH:mm')) ($daysLeft days left)" -ForegroundColor $expColor
    }
    catch {
        Write-Host "  SSL Inspect : " -NoNewline -ForegroundColor DarkCyan
        Write-Host "Could not retrieve certificate ($($_.Exception.Message))" -ForegroundColor Yellow
    }
    finally {
        if ($ssl) { $ssl.Dispose() }
        if ($tcp) { $tcp.Close() }
    }
}

function Invoke-DnsDiagnostic {
    param(
        [Parameter(Mandatory = $true)][string]$TargetDomain,
        [string]$DnsServer = "8.8.8.8",
        [bool]$SkipSig = $false,
        [bool]$SkipHttps = $false
    )

    $cleanDomain = Resolve-CleanDomain $TargetDomain
    if ([string]::IsNullOrWhiteSpace($cleanDomain)) {
        Write-Host "  [ERROR] Invalid or empty domain name." -ForegroundColor Red
        return
    }

    $script:HideRrsig = $SkipSig

    $queries = @(
        @{ Name = $cleanDomain;          Type = 'SOA' },
        @{ Name = $cleanDomain;          Type = 'NS' },
        @{ Name = $cleanDomain;          Type = 'A' },
        @{ Name = $cleanDomain;          Type = 'AAAA' },
        @{ Name = $cleanDomain;          Type = 'CNAME' },
        @{ Name = $cleanDomain;          Type = 'MX' },
        @{ Name = $cleanDomain;          Type = 'TXT' },
        @{ Name = $cleanDomain;          Type = 'DNSKEY' },
        @{ Name = $cleanDomain;          Type = 'DS' },
        @{ Name = $cleanDomain;          Type = 'NSEC3PARAM' },
        @{ Name = "_dmarc.$cleanDomain"; Type = 'TXT' },
        @{ Name = "www.$cleanDomain";    Type = 'A' },
        @{ Name = "www.$cleanDomain";    Type = 'CNAME' }
    )

    Write-Host ""
    Write-Host "  DNS-CHECK  " -NoNewline -BackgroundColor DarkCyan -ForegroundColor White
    Write-Host " $cleanDomain " -NoNewline -ForegroundColor Cyan
    Write-Host "@$DnsServer (+dnssec)" -ForegroundColor DarkGray
    Write-Host ("-" * 78) -ForegroundColor DarkGray

    $foundAny = $false
    foreach ($q in $queries) {
        $raw = $null
        $raw = Resolve-DnsName -Name $q.Name -Type $q.Type -Server $DnsServer -DnssecOk -NoHostsFile -ErrorAction SilentlyContinue
        if ($raw) {
            foreach ($rec in $raw) {
                if ($rec.Section -eq 'Answer') {
                    $foundAny = $true
                    Format-DigRecord -Record $rec
                }
            }
        }
    }

    if (Get-CaaRecords -QName $cleanDomain -DnsServer $DnsServer) {
        $foundAny = $true
    }

    if (-not $foundAny) {
        Write-Host "  No DNS records returned for $cleanDomain from $DnsServer." -ForegroundColor Red
    }

    if (-not $SkipHttps) {
        Write-Host ("-" * 78) -ForegroundColor DarkGray
        Test-HttpsAndSsl -TargetDomain $cleanDomain
    }

    Write-Host ("-" * 78) -ForegroundColor DarkGray
    Write-Host ""
}

function Show-DomainInputDialog {
    param(
        [string]$DefaultDomain = "",
        [string]$DefaultServer = "8.8.8.8",
        [bool]$DefaultNoSig = $false,
        [bool]$DefaultNoHttps = $false
    )

    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $form = New-Object System.Windows.Forms.Form
    $form.Text = "DNS & SSL Diagnostic Tool"
    $form.ClientSize = New-Object System.Drawing.Size(440, 265)
    $form.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
    $form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false
    $form.TopMost = $true
    $form.Font = New-Object System.Drawing.Font("Segoe UI", 9.5)

    $lblDomain = New-Object System.Windows.Forms.Label
    $lblDomain.Text = "Domain Name (e.g. example.com):"
    $lblDomain.Location = New-Object System.Drawing.Point(18, 16)
    $lblDomain.AutoSize = $true
    $form.Controls.Add($lblDomain)

    $txtDomain = New-Object System.Windows.Forms.TextBox
    $txtDomain.Location = New-Object System.Drawing.Point(18, 38)
    $txtDomain.Size = New-Object System.Drawing.Size(404, 26)
    $txtDomain.Text = $DefaultDomain
    $form.Controls.Add($txtDomain)

    $lblServer = New-Object System.Windows.Forms.Label
    $lblServer.Text = "DNS Server (IP or hostname):"
    $lblServer.Location = New-Object System.Drawing.Point(18, 76)
    $lblServer.AutoSize = $true
    $form.Controls.Add($lblServer)

    $cmbServer = New-Object System.Windows.Forms.ComboBox
    $cmbServer.Location = New-Object System.Drawing.Point(18, 98)
    $cmbServer.Size = New-Object System.Drawing.Size(404, 26)
    $cmbServer.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDown
    [void]$cmbServer.Items.Add("8.8.8.8 (Google)")
    [void]$cmbServer.Items.Add("1.1.1.1 (Cloudflare)")
    [void]$cmbServer.Items.Add("9.9.9.9 (Quad9)")
    [void]$cmbServer.Items.Add("208.67.222.222 (OpenDNS)")
    $cmbServer.Text = $DefaultServer
    $form.Controls.Add($cmbServer)

    $chkNoSig = New-Object System.Windows.Forms.CheckBox
    $chkNoSig.Text = "Hide RRSIG signatures (-NoSig)"
    $chkNoSig.Location = New-Object System.Drawing.Point(18, 138)
    $chkNoSig.AutoSize = $true
    $chkNoSig.Checked = $DefaultNoSig
    $form.Controls.Add($chkNoSig)

    $chkNoHttps = New-Object System.Windows.Forms.CheckBox
    $chkNoHttps.Text = "Skip HTTPS / SSL check (-NoHttps)"
    $chkNoHttps.Location = New-Object System.Drawing.Point(18, 164)
    $chkNoHttps.AutoSize = $true
    $chkNoHttps.Checked = $DefaultNoHttps
    $form.Controls.Add($chkNoHttps)

    $lblError = New-Object System.Windows.Forms.Label
    $lblError.Text = ""
    $lblError.ForeColor = [System.Drawing.Color]::Firebrick
    $lblError.Location = New-Object System.Drawing.Point(18, 192)
    $lblError.Size = New-Object System.Drawing.Size(404, 20)
    $form.Controls.Add($lblError)

    $btnRun = New-Object System.Windows.Forms.Button
    $btnRun.Text = "Check Domain"
    $btnRun.Location = New-Object System.Drawing.Point(224, 220)
    $btnRun.Size = New-Object System.Drawing.Size(112, 30)
    $form.Controls.Add($btnRun)

    $btnCancel = New-Object System.Windows.Forms.Button
    $btnCancel.Text = "Cancel"
    $btnCancel.Location = New-Object System.Drawing.Point(344, 220)
    $btnCancel.Size = New-Object System.Drawing.Size(78, 30)
    $btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.Controls.Add($btnCancel)

    $form.AcceptButton = $btnRun
    $form.CancelButton = $btnCancel

    $btnRun.Add_Click({
        if ([string]::IsNullOrWhiteSpace($txtDomain.Text)) {
            $lblError.Text = "Please enter a domain name."
            $txtDomain.Focus()
            return
        }
        $form.DialogResult = [System.Windows.Forms.DialogResult]::OK
        $form.Close()
    })

    $form.Add_Shown({
        $form.Activate()
        $txtDomain.Focus()
        $txtDomain.SelectAll()
    })

    $result = $form.ShowDialog()
    if ($result -ne [System.Windows.Forms.DialogResult]::OK) {
        $form.Dispose()
        return $null
    }

    $chosenServer = ($cmbServer.Text -replace '\s*\(.*\)$', '').Trim()
    if ([string]::IsNullOrWhiteSpace($chosenServer)) {
        $chosenServer = "8.8.8.8"
    }

    $out = [PSCustomObject]@{
        Domain  = $txtDomain.Text.Trim()
        Server  = $chosenServer
        NoSig   = [bool]$chkNoSig.Checked
        NoHttps = [bool]$chkNoHttps.Checked
    }
    $form.Dispose()
    return $out
}

# ==========================================
# Main Entry Point
# ==========================================
if (-not [string]::IsNullOrWhiteSpace($Domain)) {
    # Direct CLI mode
    Invoke-DnsDiagnostic -TargetDomain $Domain -DnsServer $Server -SkipSig ([bool]$NoSig) -SkipHttps ([bool]$NoHttps)
}
else {
    # Interactive double-click GUI mode
    $lastDomain  = ""
    $lastServer  = $Server
    $lastNoSig   = [bool]$NoSig
    $lastNoHttps = [bool]$NoHttps

    while ($true) {
        try {
            $inputData = Show-DomainInputDialog -DefaultDomain $lastDomain -DefaultServer $lastServer -DefaultNoSig $lastNoSig -DefaultNoHttps $lastNoHttps
            if ($null -eq $inputData) {
                break
            }

            $lastDomain  = $inputData.Domain
            $lastServer  = $inputData.Server
            $lastNoSig   = $inputData.NoSig
            $lastNoHttps = $inputData.NoHttps

            Invoke-DnsDiagnostic -TargetDomain $lastDomain -DnsServer $lastServer -SkipSig $lastNoSig -SkipHttps $lastNoHttps

            Write-Host "  [Enter] Check another domain   |   [R] Re-run   |   [Q] Quit" -ForegroundColor DarkCyan
            $choice = (Read-Host "  Action").Trim().ToLowerInvariant()

            while ($choice -eq 'r') {
                Invoke-DnsDiagnostic -TargetDomain $lastDomain -DnsServer $lastServer -SkipSig $lastNoSig -SkipHttps $lastNoHttps
                Write-Host "  [Enter] Check another domain   |   [R] Re-run   |   [Q] Quit" -ForegroundColor DarkCyan
                $choice = (Read-Host "  Action").Trim().ToLowerInvariant()
            }

            if ($choice -eq 'q' -or $choice -eq 'exit') {
                break
            }
        }
        catch {
            Write-Host "`n  [ERROR] $($_.Exception.Message)" -ForegroundColor Red
            Read-Host "`n  Press Enter to continue"
        }
    }
}
