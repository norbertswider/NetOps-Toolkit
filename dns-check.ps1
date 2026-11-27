<#
.SYNOPSIS
    All-in-one PowerShell DNS, DNSSEC, CAA, Email Security, and HTTPS/SSL diagnostic tool.
.DESCRIPTION
    Replicates DigWebInterface in Windows PowerShell with color-coded output, native UDP CAA
    lookups (Type 257), DNSSEC records, HTTPS status, and SSL certificate inspection.
    Includes a built-in -Install switch for instant setup on any new Windows PC.
.EXAMPLE
    .\digweb.ps1 swiider.pl
    .\digweb.ps1 swiider.pl ns1.nazwa.pl
    .\digweb.ps1 swiider.pl -NoSig
    .\digweb.ps1 swiider.pl -NoHttps
    powershell -ExecutionPolicy Bypass -File .\digweb.ps1 -Install
#>

[CmdletBinding(DefaultParameterSetName = 'Query')]
param(
    [Parameter(Mandatory = $true, Position = 0, ParameterSetName = 'Query')]
    [string]$Domain,

    [Parameter(Position = 1, ParameterSetName = 'Query')]
    [string]$Server = "8.8.8.8",

    [Parameter(ParameterSetName = 'Query')]
    [switch]$NoSig,

    [Parameter(ParameterSetName = 'Query')]
    [switch]$NoHttps,

    [Parameter(Mandatory = $true, ParameterSetName = 'Install')]
    [switch]$Install
)

# ==========================================
# Self-Installer for New PCs (-Install)
# ==========================================
if ($Install) {
    $scriptPath = $PSCommandPath
    if (-not $scriptPath) {
        Write-Host "Save digweb.ps1 locally before running -Install." -ForegroundColor Red
        return
    }

    try {
        Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned -Force -ErrorAction Stop
        Write-Host "[OK] ExecutionPolicy set to RemoteSigned (CurrentUser)." -ForegroundColor Green
    }
    catch {
        Write-Host "[WARN] Could not change ExecutionPolicy (possibly managed by GPO): $($_.Exception.Message)" -ForegroundColor Yellow
    }

    try {
        Unblock-File -Path $scriptPath -ErrorAction SilentlyContinue
    } catch {}

    if (-not (Test-Path $PROFILE)) {
        New-Item -ItemType File -Path $PROFILE -Force | Out-Null
    }

    $aliasLine = "Set-Alias -Name digweb -Value '$scriptPath'"
    $profileContent = Get-Content -Path $PROFILE -Raw -ErrorAction SilentlyContinue

    if ($profileContent -and $profileContent -match '(?m)^Set-Alias\s+-Name\s+digweb\b.*$') {
        $updated = [regex]::Replace($profileContent, '(?m)^Set-Alias\s+-Name\s+digweb\b.*$', $aliasLine)
        Set-Content -Path $PROFILE -Value $updated -Encoding UTF8
        Write-Host "[OK] Updated 'digweb' alias in $PROFILE" -ForegroundColor Green
    }
    else {
        Add-Content -Path $PROFILE -Value "`r`n$aliasLine" -Encoding UTF8
        Write-Host "[OK] Added 'digweb' alias to $PROFILE" -ForegroundColor Green
    }

    Write-Host "`nReload your profile or open a new terminal, then run:" -ForegroundColor Cyan
    Write-Host "  . `$PROFILE" -ForegroundColor White
    Write-Host "  digweb swiider.pl`n" -ForegroundColor White
    return
}

# Normalize domain input
$Domain = ($Domain -replace '^https?://', '' -replace '/.*$', '').TrimEnd('.')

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

    if ($NoSig -and $Type -eq 'RRSIG') { return }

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
    try {
        $parsedIp = $null
        if ([System.Net.IPAddress]::TryParse($DnsServer, [ref]$parsedIp)) {
            $resolvedIp = $DnsServer
        }
        else {
            $aRec = Resolve-DnsName -Name $DnsServer -Type A -ErrorAction Stop |
                    Where-Object { $_.Section -eq 'Answer' -and $_.Type -eq 'A' } |
                    Select-Object -First 1
            if (-not $aRec) { return }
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

        if (-not $resp -or $resp.Length -lt 12) { return }
        $anCount = ([int]$resp[6] -shl 8) -bor $resp[7]
        if ($anCount -eq 0) { return }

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

        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, { return $true })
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

# ==========================================
# Main Execution
# ==========================================
$queries = @(
    @{ Name = $Domain;          Type = 'SOA' },
    @{ Name = $Domain;          Type = 'NS' },
    @{ Name = $Domain;          Type = 'A' },
    @{ Name = $Domain;          Type = 'AAAA' },
    @{ Name = $Domain;          Type = 'CNAME' },
    @{ Name = $Domain;          Type = 'MX' },
    @{ Name = $Domain;          Type = 'TXT' },
    @{ Name = $Domain;          Type = 'DNSKEY' },
    @{ Name = $Domain;          Type = 'DS' },
    @{ Name = $Domain;          Type = 'NSEC3PARAM' },
    @{ Name = "_dmarc.$Domain"; Type = 'TXT' },
    @{ Name = "www.$Domain";    Type = 'A' },
    @{ Name = "www.$Domain";    Type = 'CNAME' }
)

Write-Host ""
Write-Host "  DIGWEB  " -NoNewline -BackgroundColor DarkCyan -ForegroundColor White
Write-Host " $Domain " -NoNewline -ForegroundColor Cyan
Write-Host "@$Server (+dnssec)" -ForegroundColor DarkGray
Write-Host ("-" * 78) -ForegroundColor DarkGray

$foundAny = $false
foreach ($q in $queries) {
    $raw = $null
    $raw = Resolve-DnsName -Name $q.Name -Type $q.Type -Server $Server -DnssecOk -NoHostsFile -ErrorAction SilentlyContinue
    if ($raw) {
        foreach ($rec in $raw) {
            if ($rec.Section -eq 'Answer') {
                $foundAny = $true
                Format-DigRecord -Record $rec
            }
        }
    }
}

Get-CaaRecords -QName $Domain -DnsServer $Server

if (-not $foundAny) {
    Write-Host "  No DNS records returned for $Domain from $Server." -ForegroundColor Red
}

if (-not $NoHttps) {
    Write-Host ("-" * 78) -ForegroundColor DarkGray
    Test-HttpsAndSsl -TargetDomain $Domain
}

Write-Host ("-" * 78) -ForegroundColor DarkGray
Write-Host ""
