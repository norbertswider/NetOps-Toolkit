<#
.SYNOPSIS
    SOC Triage Toolkit - Local Blue Team L1 Tool for Phishing, Header, Domain, SSL & Log Triage.
.DESCRIPTION
    Zero-dependency, open-source PowerShell 5.1+ SOC L1 diagnostic and triage suite.
    Double-click Start-SOC-Triage.bat to run without changing PowerShell ExecutionPolicy
    and without Administrator privileges.
    Supports bilingual UI & reports (EN / PL) and strict Offline (Safe) vs Online modes.
.LICENSE
    MIT License
#>
param(
    [switch]$NoInteractive,
    [ValidateSet('EN', 'PL')]
    [string]$Lang = 'EN',
    [ValidateSet('ONLINE', 'OFFLINE')]
    [string]$Mode = 'ONLINE'
)

# Ensure UTF-8 rendering for box-drawing characters and Polish diacritics in PS 5.1+
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    [Console]::InputEncoding  = [System.Text.Encoding]::UTF8
} catch {}

# Ensure TLS 1.2+ for HTTPS calls on Windows PowerShell 5.1
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$ErrorActionPreference = 'SilentlyContinue'
$Script:Version = '2.0.0'
$Script:Lang = $Lang
$Script:WorkMode = $Mode
$Script:CurrentDomain = ''
$Script:LastReportLines = New-Object System.Collections.Generic.List[string]
$Script:LastClientSummary = ''
$Script:BaseDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }

# Public DNS resolvers for global propagation checks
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

# Known URL shortener domains for phishing triage
$Script:UrlShorteners = @(
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
    'cutt.ly', 'rb.gy', 'shorturl.at', 'rebrand.ly', 'tiny.cc', 's.id',
    'v.gd', 'clck.ru', 'lnkd.in', 'ift.tt', 'dlvr.it', 't.ly', 'bit.do'
)

# Brand names often impersonated in phishing display names
$Script:ImpersonatedBrands = @(
    'microsoft', 'office365', 'outlook', 'paypal', 'google', 'apple', 'icloud',
    'amazon', 'netflix', 'dhl', 'fedex', 'ups', 'inpost', 'dpd', 'poczta',
    'allegro', 'olx', 'mbank', 'pkobp', 'ipko', 'santander', 'ing', 'pekao',
    'millennium', 'revolut', 'binance', 'coinbase', 'docusign', 'dropbox'
)

# Session SOC Triage State for Incident Ticket Export
$Script:TriageState = @{
    Module            = 'None'
    Target            = ''
    Timestamp         = ''
    RiskScore         = 0
    Findings          = (New-Object System.Collections.Generic.List[string])
    IocIps            = (New-Object System.Collections.Generic.List[string])
    IocDomains        = (New-Object System.Collections.Generic.List[string])
    IocUrls           = (New-Object System.Collections.Generic.List[string])
    IocEmails         = (New-Object System.Collections.Generic.List[string])
    RecommendedAction = ''
}

# ==============================================================================
# BILINGUAL I18N DICTIONARY (EN / PL)
# ==============================================================================

$Script:Strings = @{
    EN = @{
        AppTitle          = 'SOC TRIAGE TOOLKIT'
        AppSubtitle       = 'Blue Team L1 • Phishing, Header, Domain, SSL & Log Triage'
        LblDomain         = 'Domain'
        LblNone           = '(none)'
        LblMode           = 'Mode'
        ModeOnline        = 'ONLINE (ACTIVE)'
        ModeOffline       = 'OFFLINE (SAFE / AIR-GAP)'
        LblLang           = 'Lang'
        LblRisk           = 'Risk'
        LblIocs           = 'IOCs'
        Menu1             = 'Full DNS Overview             (A, AAAA, MX, NS, TXT, SOA, CAA, DS)'
        Menu2             = 'Single / Unique Record Lookup (Pick A, TXT, MX, PTR, SRV + Server)'
        Menu3             = 'DNS Propagation Checker       (Global resolvers + Live Watch Mode)'
        Menu4             = 'Email Auth Auditor            (MX, SPF 10-lookup, DKIM, DMARC)'
        Menu5             = 'Email Header & Phishing Triage(Spoof, alignment, defanged IOCs) [OFFLINE SAFE]'
        Menu6             = 'SSL/TLS & HTTP Sec Headers    (Cert, redirects, HSTS/CSP/XFO/XCTO)'
        Menu7             = 'RDAP Domain Age & Risk Radar  (Age <30d flag, expiry, EPP locks)'
        Menu8             = 'Local Log Triage (Mini-SOC)   (Brute-force, 404 scan, SQLi/XSS) [OFFLINE SAFE]'
        MenuD             = 'Change Active Domain'
        MenuM             = 'Toggle Mode (OFFLINE / ONLINE)'
        MenuL             = 'Switch Language (EN / PL)'
        MenuT             = 'Export SOC L1 Ticket (.md/.txt)'
        MenuS             = 'Save Raw Report'
        Menu0             = 'Exit'
        PromptSelect      = 'Select option'
        InvalidOption     = 'Invalid option. Choose 0-8, D, M, L, T, or S.'
        Goodbye           = 'Session closed. Stay sharp!'
        PauseBar          = '[C] Copy Summary   [T] Export SOC Ticket   [S] Save Report   [Enter] Main Menu'
        ActionPrompt      = 'Action'
        CopiedSummary     = 'Summary copied to clipboard!'
        CopiedFull        = 'Full report copied to clipboard!'
        NothingToCopy     = 'Nothing to copy yet.'
        NoReportData      = 'No report data available to save yet.'
        ReportSaved       = 'Report saved to: {0}'
        ActiveDomain      = 'Active domain: {0}'
        KeepOrNewDomain   = 'Press Enter to keep active domain, or type a new domain'
        EnterDomain       = 'Enter domain (e.g. example.com)'
        InvalidDomain     = 'Please enter a valid domain name.'
        OfflineBlocked    = 'OFFLINE SAFE MODE is active — outbound network requests are blocked.'
        OfflineSwitchAsk  = 'Switch to ONLINE mode to run this module? [y/N]'
        OfflineStaying    = 'Staying in OFFLINE SAFE MODE. Module cancelled.'
        ModeSwitchedOn    = 'Switched to ONLINE mode (active DNS / HTTP / RDAP queries enabled).'
        ModeSwitchedOff   = 'Switched to OFFLINE SAFE MODE (all outbound network calls blocked).'
        RiskLow           = 'LOW'
        RiskMedium        = 'MEDIUM'
        RiskHigh          = 'HIGH'
        RiskCritical      = 'CRITICAL'
        ActFalsePositive  = 'False Positive'
        ActMonitor        = 'Monitor'
        ActBlock          = 'Block'
        ActEscalateL2     = 'Escalate to L2'
        HeaderInputTitle  = 'Email Header & Phishing Forensics (Passive / Offline)'
        HeaderMode1       = '[1] Read raw .eml / headers from Windows Clipboard (fastest)'
        HeaderMode2       = '[2] Load from a .eml or .txt file'
        HeaderMode3       = '[3] Paste manually into console (type END on a new line when done)'
        Select13          = 'Select [1-3]'
        EnterFilePath     = 'Enter full path to .eml or .txt file (drag & drop supported)'
        FileNotFound      = 'File not found: {0}'
        PasteUntilEnd     = 'Paste headers/body now, then type END on a blank line and press Enter:'
        NoHeaderText      = 'No email text provided.'
        AskOptionalPtr    = 'ONLINE mode: run optional PTR/RDAP enrichment on originating IP/domain? [y/N]'
        LogInputTitle     = 'Local Log Triage - Mini-SOC (100% Offline)'
        LogPromptPath     = 'Enter path to log file (.log / .txt / .csv) — or press Enter to inspect samples/'
        LogPickSample     = 'Available local files in samples/:'
        LogInvalidChoice  = 'No valid log file selected.'
        TicketTitle       = 'SOC L1 Incident Ticket Exporter'
        TicketSuggested   = 'Suggested Recommended Action: {0}'
        TicketOverride    = 'Choose action [1] Block  [2] Monitor  [3] Escalate to L2  [4] False Positive  [Enter=Keep]'
        TicketSavedMd     = 'SOC L1 Ticket (.md)  saved: {0}'
        TicketSavedTxt    = 'SOC L1 Ticket (.txt) saved: {0}'
        TicketCopyAsk     = 'Copy Markdown ticket to clipboard? [Y/n]'
        TicketCopied      = 'Markdown SOC ticket copied to clipboard!'
        SandboxRoNotice   = 'ReadOnly directory detected (e.g. Windows Sandbox) — saving exports to: {0}'
    }
    PL = @{
        AppTitle          = 'SOC TRIAGE TOOLKIT'
        AppSubtitle       = 'Blue Team L1 • Phishing, Nagłówki, Domeny, SSL i Analiza Logów'
        LblDomain         = 'Domena'
        LblNone           = '(brak)'
        LblMode           = 'Tryb'
        ModeOnline        = 'ONLINE (AKTYWNY)'
        ModeOffline       = 'OFFLINE (BEZPIECZNY)'
        LblLang           = 'Język'
        LblRisk           = 'Ryzyko'
        LblIocs           = 'IOC'
        Menu1             = 'Pełny przegląd DNS            (A, AAAA, MX, NS, TXT, SOA, CAA, DS)'
        Menu2             = 'Pojedyncze zapytanie DNS      (Wybierz A, TXT, MX, PTR, SRV + serwer)'
        Menu3             = 'Propagacja DNS                (Globalne resolvery + Live Watch Mode)'
        Menu4             = 'Audyt uwierzytelniania Email  (MX, SPF limit 10, DKIM, DMARC)'
        Menu5             = 'Analiza nagłówków i Phishing  (Spoofing, alignment, defang IOC) [OFFLINE]'
        Menu6             = 'Audyt SSL/TLS i Nagłówki HTTP (Certyfikat, przekierowania, HSTS/CSP)'
        Menu7             = 'Radar RDAP: Wiek i Ryzyko     (Wiek <30d alert, wygasanie, EPP)'
        Menu8             = 'Lokalny Log Triage (Mini-SOC) (Brute-force, skan 404, SQLi/XSS) [OFFLINE]'
        MenuD             = 'Zmień aktywną domenę'
        MenuM             = 'Przełącz tryb (OFFLINE / ONLINE)'
        MenuL             = 'Zmień język (PL / EN)'
        MenuT             = 'Eksport notatki SOC L1 (.md/.txt)'
        MenuS             = 'Zapisz surowy raport'
        Menu0             = 'Wyjście'
        PromptSelect      = 'Wybierz opcję'
        InvalidOption     = 'Nieprawidłowa opcja. Wybierz 0-8, D, M, L, T lub S.'
        Goodbye           = 'Sesja zakończona. Powodzenia na dyżurze!'
        PauseBar          = '[C] Kopiuj skrót   [T] Eksport notatki SOC   [S] Zapisz raport   [Enter] Menu'
        ActionPrompt      = 'Akcja'
        CopiedSummary     = 'Podsumowanie skopiowane do schowka!'
        CopiedFull        = 'Pełny raport skopiowany do schowka!'
        NothingToCopy     = 'Brak danych do skopiowania.'
        NoReportData      = 'Brak danych raportu do zapisania.'
        ReportSaved       = 'Raport zapisany w: {0}'
        ActiveDomain      = 'Aktywna domena: {0}'
        KeepOrNewDomain   = 'Naciśnij Enter aby zostawić aktywną, lub wpisz nową domenę'
        EnterDomain       = 'Podaj domenę (np. example.com)'
        InvalidDomain     = 'Podaj poprawną nazwę domeny.'
        OfflineBlocked    = 'Aktywny jest tryb OFFLINE (BEZPIECZNY) — ruch sieciowy jest zablokowany.'
        OfflineSwitchAsk  = 'Przełączyć na tryb ONLINE, aby uruchomić ten moduł? [t/N]'
        OfflineStaying    = 'Pozostano w trybie OFFLINE. Moduł anulowany.'
        ModeSwitchedOn    = 'Przełączono na tryb ONLINE (aktywne zapytania DNS / HTTP / RDAP).'
        ModeSwitchedOff   = 'Przełączono na tryb OFFLINE (wszelkie zapytania sieciowe zablokowane).'
        RiskLow           = 'NISKIE (LOW)'
        RiskMedium        = 'ŚREDNIE (MEDIUM)'
        RiskHigh          = 'WYSOKIE (HIGH)'
        RiskCritical      = 'KRYTYCZNE (CRITICAL)'
        ActFalsePositive  = 'False Positive (Fałszywy alarm)'
        ActMonitor        = 'Monitor (Obserwować)'
        ActBlock          = 'Block (Zablokować IOC)'
        ActEscalateL2     = 'Escalate to L2 (Eskalacja do L2)'
        HeaderInputTitle  = 'Analiza Nagłówków E-mail i Phishingu (Pasywnie / Offline)'
        HeaderMode1       = '[1] Wczytaj surowe .eml / nagłówki ze schowka Windows (najszybciej)'
        HeaderMode2       = '[2] Wczytaj z pliku .eml lub .txt'
        HeaderMode3       = '[3] Wklej ręcznie w konsoli (wpisz END w nowej linii na koniec)'
        Select13          = 'Wybierz [1-3]'
        EnterFilePath     = 'Podaj pełną ścieżkę do pliku .eml lub .txt (możesz przeciągnąć plik)'
        FileNotFound      = 'Nie znaleziono pliku: {0}'
        PasteUntilEnd     = 'Wklej nagłówki/treść, a następnie wpisz END w pustej linii i naciśnij Enter:'
        NoHeaderText      = 'Nie podano treści wiadomości.'
        AskOptionalPtr    = 'Tryb ONLINE: wykonać opcjonalne sprawdzenie PTR/RDAP dla źródłowego IP/domeny? [t/N]'
        LogInputTitle     = 'Lokalny Log Triage - Mini-SOC (100% Offline)'
        LogPromptPath     = 'Podaj ścieżkę do pliku logów (.log / .txt / .csv) — lub Enter aby wybrać z samples/'
        LogPickSample     = 'Dostępne lokalne pliki w samples/:'
        LogInvalidChoice  = 'Nie wybrano poprawnego pliku logów.'
        TicketTitle       = 'Generator Notatki Incydentu SOC L1'
        TicketSuggested   = 'Sugerowana akcja: {0}'
        TicketOverride    = 'Wybierz akcję [1] Block  [2] Monitor  [3] Escalate to L2  [4] False Positive  [Enter=Zostaw]'
        TicketSavedMd     = 'Notatka SOC L1 (.md)  zapisana: {0}'
        TicketSavedTxt    = 'Notatka SOC L1 (.txt) zapisana: {0}'
        TicketCopyAsk     = 'Skopiować notatkę Markdown do schowka? [T/n]'
        TicketCopied      = 'Notatka SOC Markdown skopiowana do schowka!'
        SandboxRoNotice   = 'Wykryto folder ReadOnly (np. Windows Sandbox) — zapisuję eksporty do: {0}'
    }
}

function T {
    param(
        [string]$Key,
        [object[]]$ArgsList = @()
    )
    $langTable = $Script:Strings[$Script:Lang]
    if (-not $langTable) { $langTable = $Script:Strings['EN'] }
    $val = $langTable[$Key]
    if (-not $val) { $val = $Script:Strings['EN'][$Key] }
    if (-not $val) { return $Key }
    if ($ArgsList -and $ArgsList.Count -gt 0) {
        return ($val -f $ArgsList)
    }
    return $val
}

# ==============================================================================
# SECURITY, DEFANGING & SANDBOX EXPORT HELPERS
# ==============================================================================

function Test-IsPrivateOrLoopbackIp {
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip)) { return $false }
    if ($Ip -match '^(10\.|127\.|192\.168\.|169\.254\.|0\.|172\.(1[6-9]|2\d|3[01])\.)') {
        return $true
    }
    return $false
}

function ConvertTo-DefangedIoc {
    <#
    .SYNOPSIS
        Safely defangs URLs, IP addresses, domains, and emails so IOCs cannot be clicked accidentally.
    #>
    param(
        [string]$Value,
        [ValidateSet('Auto', 'URL', 'IP', 'Domain', 'Email')]
        [string]$Kind = 'Auto'
    )
    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    $v = $Value.Trim()

    if ($Kind -eq 'Auto') {
        if ($v -match '^https?://') { $Kind = 'URL' }
        elseif ($v -match '@') { $Kind = 'Email' }
        else { $Kind = 'Domain' }
    }

    switch ($Kind) {
        'URL' {
            if ($v -match '^(https?)://([^/]+)(.*)$') {
                $scheme = $Matches[1].ToLower() -replace '^http', 'hxxp'
                $authority = $Matches[2] -replace '\.', '[.]'
                $rest = $Matches[3]
                return ("{0}://{1}{2}" -f $scheme, $authority, $rest)
            }
            return ($v -replace '(?i)^http', 'hxxp' -replace '\.', '[.]')
        }
        'Email' {
            $parts = $v -split '@', 2
            if ($parts.Count -eq 2) {
                return ("{0}[@]{1}" -f $parts[0], ($parts[1] -replace '\.', '[.]'))
            }
            return ($v -replace '@', '[@]' -replace '\.', '[.]')
        }
        default {
            return ($v -replace '\.', '[.]')
        }
    }
}

function Get-SafeExportDir {
    <#
    .SYNOPSIS
        Returns a writable exports directory. Falls back to Desktop or TEMP when running from ReadOnly Windows Sandbox.
    #>
    $candidates = @(
        (Join-Path $Script:BaseDir 'exports'),
        (Join-Path $env:USERPROFILE 'Desktop\SOC-Exports'),
        (Join-Path $env:TEMP 'SOC-Exports')
    )
    $usedFallback = $false
    foreach ($dir in $candidates) {
        if ([string]::IsNullOrWhiteSpace($dir)) { continue }
        try {
            if (-not (Test-Path $dir)) {
                New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
            }
            $probe = Join-Path $dir (".write_probe_{0}.tmp" -f ([Guid]::NewGuid().ToString('N')))
            [System.IO.File]::WriteAllText($probe, 'ok')
            Remove-Item -Path $probe -Force -ErrorAction SilentlyContinue
            if ($usedFallback) {
                Write-Host ('  [!] ' + (T 'SandboxRoNotice' @($dir))) -ForegroundColor Yellow
            }
            return $dir
        } catch {
            $usedFallback = $true
            continue
        }
    }
    return $env:TEMP
}

function Test-IsOnlineAllowed {
    param([switch]$Silent)
    if ($Script:WorkMode -eq 'ONLINE') { return $true }
    if ($Silent) { return $false }

    Write-Host ''
    Write-Status 'WARN' (T 'OfflineBlocked')
    $ans = (Read-Host ('  ' + (T 'OfflineSwitchAsk'))).Trim().ToLower()
    if ($ans -in @('y', 'yes', 't', 'tak')) {
        $Script:WorkMode = 'ONLINE'
        Write-Status 'INFO' (T 'ModeSwitchedOn')
        return $true
    }
    Write-Status 'INFO' (T 'OfflineStaying')
    Start-Sleep -Milliseconds 900
    return $false
}

# ==============================================================================
# TRIAGE STATE, RISK SCORING & UI HELPERS
# ==============================================================================

function Reset-TriageState {
    param(
        [string]$Module = 'General',
        [string]$Target = ''
    )
    $Script:TriageState.Module = $Module
    $Script:TriageState.Target = $Target
    $Script:TriageState.Timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $Script:TriageState.RiskScore = 0
    $Script:TriageState.Findings.Clear()
    $Script:TriageState.IocIps.Clear()
    $Script:TriageState.IocDomains.Clear()
    $Script:TriageState.IocUrls.Clear()
    $Script:TriageState.IocEmails.Clear()
    $Script:TriageState.RecommendedAction = ''
}

function Add-TriageFinding {
    param(
        [string]$Finding,
        [int]$Points = 0
    )
    if (-not [string]::IsNullOrWhiteSpace($Finding)) {
        if (-not $Script:TriageState.Findings.Contains($Finding)) {
            $Script:TriageState.Findings.Add($Finding)
        }
    }
    if ($Points -gt 0) {
        $newScore = $Script:TriageState.RiskScore + $Points
        $Script:TriageState.RiskScore = if ($newScore -gt 100) { 100 } else { $newScore }
    }
}

function Add-TriageIoc {
    param(
        [ValidateSet('IP', 'Domain', 'URL', 'Email')]
        [string]$Type,
        [string]$RawValue
    )
    if ([string]::IsNullOrWhiteSpace($RawValue)) { return }
    $defanged = ConvertTo-DefangedIoc -Value $RawValue -Kind $Type
    switch ($Type) {
        'IP'     { if (-not $Script:TriageState.IocIps.Contains($defanged))     { $Script:TriageState.IocIps.Add($defanged) } }
        'Domain' { if (-not $Script:TriageState.IocDomains.Contains($defanged)) { $Script:TriageState.IocDomains.Add($defanged) } }
        'URL'    { if (-not $Script:TriageState.IocUrls.Contains($defanged))    { $Script:TriageState.IocUrls.Add($defanged) } }
        'Email'  { if (-not $Script:TriageState.IocEmails.Contains($defanged))  { $Script:TriageState.IocEmails.Add($defanged) } }
    }
}

function Get-RiskLevelFromScore {
    param([int]$Score)
    if ($Score -ge 80) { return @{ Level = 'CRITICAL'; Label = (T 'RiskCritical'); Color = 'Magenta' } }
    if ($Score -ge 55) { return @{ Level = 'HIGH';     Label = (T 'RiskHigh');     Color = 'Red' } }
    if ($Score -ge 25) { return @{ Level = 'MEDIUM';   Label = (T 'RiskMedium');   Color = 'Yellow' } }
    return @{ Level = 'LOW'; Label = (T 'RiskLow'); Color = 'Green' }
}

function Get-RecommendedAction {
    param([int]$Score, [int]$FindingCount = 0)
    if ($Score -ge 75) { return (T 'ActEscalateL2') }
    if ($Score -ge 50) { return (T 'ActBlock') }
    if ($Score -ge 20 -or $FindingCount -gt 0) { return (T 'ActMonitor') }
    return (T 'ActFalsePositive')
}

function Format-RiskBar {
    param([int]$Score)
    $clamped = [math]::Max(0, [math]::Min(100, $Score))
    $filled = [math]::Round($clamped / 10)
    $empty = 10 - $filled
    $bar = ([string]([char]0x2588) * $filled) + ([string]([char]0x2591) * $empty)
    $meta = Get-RiskLevelFromScore -Score $clamped
    return ("[{0}] {1} ({2}/100)" -f $bar, $meta.Label, $clamped)
}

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
    $bar = ('=' * 76)
    Write-Line ''
    Write-Line $bar 'DarkCyan'
    Write-Line ("  >> " + $Title.ToUpper()) 'Cyan'
    Write-Line $bar 'DarkCyan'
}

function Write-Status {
    param(
        [string]$Level, # OK, WARN, FAIL, CRIT, INFO
        [string]$Message
    )
    switch ($Level.ToUpper()) {
        'OK'   { $tag = '[  OK  ]'; $col = 'Green' }
        'WARN' { $tag = '[ WARN ]'; $col = 'Yellow' }
        'FAIL' { $tag = '[ FAIL ]'; $col = 'Red' }
        'CRIT' { $tag = '[ CRIT ]'; $col = 'Magenta' }
        default { $tag = '[ INFO ]'; $col = 'Cyan' }
    }
    Write-Host $tag -ForegroundColor $col -NoNewline
    Write-Host (' ' + $Message) -ForegroundColor 'White'
    $Script:LastReportLines.Add("$tag $Message")
}

function Show-RiskSummaryBox {
    $score = $Script:TriageState.RiskScore
    $meta = Get-RiskLevelFromScore -Score $score
    $barStr = Format-RiskBar -Score $score
    $recAct = if ($Script:TriageState.RecommendedAction) { $Script:TriageState.RecommendedAction } else { Get-RecommendedAction -Score $score -FindingCount $Script:TriageState.Findings.Count }
    $Script:TriageState.RecommendedAction = $recAct

    Write-Line ''
    Write-Line ('  ' + ('-' * 72)) 'DarkGray'
    Write-Line ("  SOC TRIAGE RISK : $barStr") $meta.Color
    Write-Line ("  NEXT ACTION     : $recAct") 'Cyan'
    $iocTotal = $Script:TriageState.IocIps.Count + $Script:TriageState.IocDomains.Count + $Script:TriageState.IocUrls.Count + $Script:TriageState.IocEmails.Count
    Write-Line ("  CAPTURED IOCs   : $iocTotal (IP: $($Script:TriageState.IocIps.Count), Domain: $($Script:TriageState.IocDomains.Count), URL: $($Script:TriageState.IocUrls.Count), Email: $($Script:TriageState.IocEmails.Count))") 'DarkGray'
}

function Pause-Return {
    Write-Host ''
    Write-Host '----------------------------------------------------------------------------' -ForegroundColor DarkGray
    Write-Host ('  ' + (T 'PauseBar')) -ForegroundColor DarkYellow
    $choice = (Read-Host (T 'ActionPrompt')).Trim().ToUpper()
    if ($choice -eq 'C') {
        if (-not [string]::IsNullOrWhiteSpace($Script:LastClientSummary)) {
            $Script:LastClientSummary | Set-Clipboard
            Write-Host ('  -> ' + (T 'CopiedSummary')) -ForegroundColor Green
        } elseif ($Script:LastReportLines.Count -gt 0) {
            ($Script:LastReportLines -join [Environment]::NewLine) | Set-Clipboard
            Write-Host ('  -> ' + (T 'CopiedFull')) -ForegroundColor Green
        } else {
            Write-Host ('  -> ' + (T 'NothingToCopy')) -ForegroundColor Yellow
        }
        Start-Sleep -Milliseconds 1000
    } elseif ($choice -eq 'T') {
        Export-SocIncidentNote
        Start-Sleep -Milliseconds 1200
    } elseif ($choice -eq 'S') {
        Save-LastReport
        Start-Sleep -Milliseconds 1200
    }
}

function Save-LastReport {
    if ($Script:LastReportLines.Count -eq 0) {
        Write-Host ('  -> ' + (T 'NoReportData')) -ForegroundColor Yellow
        return
    }
    $exportDir = Get-SafeExportDir
    $safeTarget = if ($Script:TriageState.Target) { ($Script:TriageState.Target -replace '[^a-zA-Z0-9\.-]', '_') } elseif ($Script:CurrentDomain) { ($Script:CurrentDomain -replace '[^a-zA-Z0-9\.-]', '_') } else { 'report' }
    if ($safeTarget.Length -gt 40) { $safeTarget = $safeTarget.Substring(0, 40) }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $filePath = Join-Path $exportDir ("{0}_{1}.txt" -f $safeTarget, $stamp)
    $Script:LastReportLines | Out-File -FilePath $filePath -Encoding UTF8
    Write-Host ('  -> ' + (T 'ReportSaved' @($filePath))) -ForegroundColor Green
}

function Normalize-Domain {
    param([string]$InputText)
    if ([string]::IsNullOrWhiteSpace($InputText)) { return '' }
    $d = $InputText.Trim().ToLower()
    $d = $d -replace '^hxxps?://', ''
    $d = $d -replace '^https?://', ''
    $d = $d -replace '\[\.\]', '.'
    $d = ($d -split '/')[0]
    $d = ($d -split ':')[0]
    $d = $d.TrimEnd('.')
    return $d
}

function Prompt-Domain {
    param([switch]$ForcePrompt)
    if (-not $ForcePrompt -and -not [string]::IsNullOrWhiteSpace($Script:CurrentDomain)) {
        Write-Host ('  ' + (T 'ActiveDomain' @($Script:CurrentDomain))) -ForegroundColor Green
        $inp = Read-Host ('  ' + (T 'KeepOrNewDomain'))
        if ([string]::IsNullOrWhiteSpace($inp)) {
            return $Script:CurrentDomain
        }
        $clean = Normalize-Domain $inp
        if ($clean -and $clean.Contains('.')) { $Script:CurrentDomain = $clean }
        return $Script:CurrentDomain
    } else {
        while ($true) {
            $inp = Read-Host ('  ' + (T 'EnterDomain'))
            $clean = Normalize-Domain $inp
            if ($clean -and $clean.Contains('.')) {
                $Script:CurrentDomain = $clean
                return $clean
            }
            Write-Host ('  [!] ' + (T 'InvalidDomain')) -ForegroundColor Yellow
        }
    }
}

# ==============================================================================
# CORE DNS QUERY ENGINE (Native Resolve-DnsName + DoH Fallback, Respects OFFLINE)
# ==============================================================================

function Invoke-DoHQuery {
    param(
        [string]$Domain,
        [string]$Type = 'A',
        [string]$Endpoint = 'https://cloudflare-dns.com/dns-query'
    )
    if ($Script:WorkMode -eq 'OFFLINE') { return @() }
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
    } catch {}
    return $results
}

function Query-DnsRecord {
    param(
        [string]$Domain,
        [string]$Type = 'A',
        [string]$Server = ''
    )
    if ($Script:WorkMode -eq 'OFFLINE') { return @() }
    $Type = $Type.ToUpper()
    $out = @()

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
            $rType = [string]$r.Type
            if ($Type -ne 'ANY' -and $rType -and ($rType.ToUpper() -ne $Type)) {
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
# MODULE 1: FULL DNS OVERVIEW
# ==============================================================================

function Invoke-FullDnsOverview {
    if (-not (Test-IsOnlineAllowed)) { return }
    Reset-ReportBuffer
    $domain = Prompt-Domain
    Reset-TriageState -Module 'Full DNS Overview' -Target $domain
    Add-TriageIoc -Type 'Domain' -RawValue $domain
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
                if ($t -eq 'A') { Add-TriageIoc -Type 'IP' -RawValue $rec.Value }
            }
            if ($t -in @('A', 'MX', 'NS')) {
                $vals = ($recs | ForEach-Object { $_.Value }) -join ', '
                $summaryParts.Add("$t`: $vals")
            }
        } else {
            Write-Line ("  [{0}] (none)" -f $t) 'DarkGray'
        }
    }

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
# MODULE 2: SINGLE / UNIQUE RECORD LOOKUP
# ==============================================================================

function Invoke-SingleRecordLookup {
    if (-not (Test-IsOnlineAllowed)) { return }
    Reset-ReportBuffer
    $domain = Prompt-Domain
    Reset-TriageState -Module 'DNS Record Lookup' -Target $domain
    Add-TriageIoc -Type 'Domain' -RawValue $domain
    Write-Host ''
    Write-Host '  Common types: A, AAAA, TXT, MX, CNAME, NS, SOA, PTR, SRV, CAA, DS' -ForegroundColor DarkGray
    $recType = Read-Host '  Record type (default: A)'
    if ([string]::IsNullOrWhiteSpace($recType)) { $recType = 'A' }
    $recType = $recType.Trim().ToUpper()

    $customServer = (Read-Host '  Specific DNS server IP (e.g. 1.1.1.1, 8.8.8.8, or Enter for default)').Trim()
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
            if ($r.Type -eq 'A') { Add-TriageIoc -Type 'IP' -RawValue $r.Value }
        }
        $Script:LastClientSummary = "$domain ($recType via $srvLabel): " + ($vals -join '; ')
    }

    Pause-Return
}

# ==============================================================================
# MODULE 3: GLOBAL DNS PROPAGATION CHECKER + LIVE WATCH MODE
# ==============================================================================

function Invoke-PropagationChecker {
    if (-not (Test-IsOnlineAllowed)) { return }
    Reset-ReportBuffer
    $domain = Prompt-Domain
    Reset-TriageState -Module 'DNS Propagation Check' -Target $domain
    Add-TriageIoc -Type 'Domain' -RawValue $domain
    Write-Host ''
    $recType = Read-Host '  Record type to check (A, AAAA, MX, TXT, CNAME, NS - default: A)'
    if ([string]::IsNullOrWhiteSpace($recType)) { $recType = 'A' }
    $recType = $recType.Trim().ToUpper()

    $expected = (Read-Host '  Expected value to match (optional - leave blank to just compare)').Trim().ToLower()
    $watchAns = Read-Host '  Enable Live Watch Mode (auto-refresh)? [y/N]'
    $watchMode = ($watchAns -eq 'y' -or $watchAns -eq 'Y')
    $interval = 30
    if ($watchMode) {
        $intInput = Read-Host '  Refresh interval in seconds (default: 30)'
        if ($intInput -match '^\d+$' -and [int]$intInput -ge 5) { $interval = [int]$intInput }
    }

    $resolversToCheck = New-Object System.Collections.Generic.List[hashtable]
    $nsRecs = Query-DnsRecord -Domain $domain -Type 'NS'
    if ($nsRecs.Count -gt 0) {
        $authNs = $nsRecs[0].Value
        $authIpRec = Query-DnsRecord -Domain $authNs -Type 'A'
        if ($authIpRec.Count -gt 0) {
            $resolversToCheck.Add(@{ Name = ("Authoritative ({0})" -f $authNs); IP = $authIpRec[0].Value })
        }
    }
    foreach ($res in $Script:PropagationResolvers) { $resolversToCheck.Add($res) }

    $iteration = 0
    while ($true) {
        $iteration++
        Reset-ReportBuffer
        if ($watchMode) { Clear-Host }
        $nowStr = Get-Date -Format 'HH:mm:ss'
        Write-Section "DNS Propagation: $domain [$recType]  (Run #$iteration at $nowStr)"
        if ($expected) { Write-Line ("  Expected target: " + $expected) 'Cyan' }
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
                    $statusText = 'MATCH'; $rowColor = 'Green'; $matched++
                } else {
                    $statusText = 'OLD/DIFF'; $rowColor = 'Red'
                    if ($ttlVal -gt $maxRemainingTtl) { $maxRemainingTtl = $ttlVal }
                }
            } else {
                if ($valList -eq '(no record / NXDOMAIN)') {
                    $statusText = 'EMPTY'; $rowColor = 'Yellow'
                } else {
                    $statusText = 'OK'; $rowColor = 'Green'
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
                if ($key.Key -eq 'Q' -or $key.Key -eq 'Escape') { $stopWatch = $true; break }
            }
            Start-Sleep -Milliseconds 250
        }
        if ($stopWatch) { break }
    }

    Pause-Return
}

# ==============================================================================
# MODULE 4: EMAIL AUTHENTICATION AUDITOR (SPF / DKIM / DMARC / MX / MTA-STS)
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
    if (-not (Test-IsOnlineAllowed)) { return }
    Reset-ReportBuffer
    $domain = Prompt-Domain
    Reset-TriageState -Module 'Email Auth Audit' -Target $domain
    Add-TriageIoc -Type 'Domain' -RawValue $domain
    Write-Host ''
    $customDkim = (Read-Host '  Custom DKIM selector (optional - press Enter to auto-probe)').Trim()

    Write-Section "Email Deliverability & Spoofing Defense Audit: $domain"
    $issues = New-Object System.Collections.Generic.List[string]

    Write-Line '  [1] MX Records' 'Yellow'
    $mxRecs = Query-DnsRecord -Domain $domain -Type 'MX'
    if ($mxRecs.Count -gt 0) {
        foreach ($m in $mxRecs) { Write-Line ("      " + $m.Value) 'White' }
        Write-Status 'OK' ("Found $($mxRecs.Count) MX record(s).")
    } else {
        Write-Status 'FAIL' 'No MX records found! Domain cannot receive email.'
        $issues.Add('Missing MX records')
        Add-TriageFinding 'Missing MX records' 10
    }

    Write-Line ''
    Write-Line '  [2] SPF Record & RFC 7208 10-Lookup Audit' 'Yellow'
    $txtRecs = Query-DnsRecord -Domain $domain -Type 'TXT'
    $spfRecs = @($txtRecs | Where-Object { $_.Value -match '^v=spf1(\s|$)' })

    if ($spfRecs.Count -eq 0) {
        Write-Status 'FAIL' 'No SPF record found (domain vulnerable to sender spoofing).'
        $issues.Add('Missing SPF record')
        Add-TriageFinding 'Missing SPF record (spoofing risk)' 25
    } elseif ($spfRecs.Count -gt 1) {
        Write-Status 'FAIL' ("Multiple SPF records detected ($($spfRecs.Count))! RFC 7208 treats this as PermError.")
        foreach ($s in $spfRecs) { Write-Line ("      " + $s.Value) 'Red' }
        $issues.Add('Multiple SPF records (PermError)')
        Add-TriageFinding 'Multiple SPF records causing PermError' 25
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
            Add-TriageFinding "SPF exceeds 10 DNS lookup limit ($lCount/10)" 20
        }
        foreach ($note in $lookupAudit.Notes) { Write-Line ("      " + $note) 'DarkGray' }

        if ($spfVal -match '\-all(\s|$)') {
            Write-Status 'OK' 'Enforcement policy: -all (HardFail - strict).'
        } elseif ($spfVal -match '\~all(\s|$)') {
            Write-Status 'OK' 'Enforcement policy: ~all (SoftFail - standard).'
        } elseif ($spfVal -match '\?all(\s|$)') {
            Write-Status 'WARN' 'Enforcement policy: ?all (Neutral - provides no spoofing protection).'
            $issues.Add('SPF uses weak ?all policy')
            Add-TriageFinding 'SPF uses weak ?all neutral policy' 15
        } elseif ($spfVal -match '\+all(\s|$)') {
            Write-Status 'CRIT' 'Enforcement policy: +all (CRITICAL - allows ANY server on the internet to spoof!).'
            $issues.Add('SPF uses dangerous +all policy')
            Add-TriageFinding 'CRITICAL: SPF uses +all (open spoofing)' 50
        } else {
            Write-Status 'WARN' 'No terminal "all" mechanism found in SPF.'
            $issues.Add('SPF missing ~all or -all qualifier')
            Add-TriageFinding 'SPF missing terminal all qualifier' 15
        }
    }

    Write-Line ''
    Write-Line '  [3] DMARC Record (_dmarc)' 'Yellow'
    $dmarcRecs = Query-DnsRecord -Domain ("_dmarc." + $domain) -Type 'TXT'
    $dmarc = @($dmarcRecs | Where-Object { $_.Value -match '^v=DMARC1' })
    if ($dmarc.Count -eq 0) {
        Write-Status 'FAIL' ("No DMARC record found at _dmarc." + $domain)
        $issues.Add('Missing DMARC record')
        Add-TriageFinding 'Missing DMARC policy (spoofing risk)' 25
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
            Add-TriageFinding 'DMARC set to p=none (no spoofing enforcement)' 15
        } else {
            Write-Status 'WARN' 'Could not parse p= tag in DMARC record.'
        }
    }

    Write-Line ''
    Write-Line '  [4] DKIM Selectors' 'Yellow'
    $selectors = @('default', 'google', 'selector1', 'selector2', 'k1', 's1', 's2', 'dkim', 'mail', 'smtp', 'nazwa')
    if ($customDkim) { $selectors = @($customDkim) + ($selectors | Where-Object { $_ -ne $customDkim }) }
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
        Write-Status 'WARN' 'No DKIM found among tested selectors.'
    }

    Write-Line ''
    Write-Line '  [5] MTA-STS & BIMI' 'Yellow'
    $mtaSts = Query-DnsRecord -Domain ("_mta-sts." + $domain) -Type 'TXT'
    $bimi = Query-DnsRecord -Domain ("default._bimi." + $domain) -Type 'TXT'
    if ($mtaSts.Count -gt 0) { Write-Status 'OK' ("MTA-STS present: " + $mtaSts[0].Value) } else { Write-Line '      MTA-STS: not configured' 'DarkGray' }
    if ($bimi.Count -gt 0)   { Write-Status 'OK' ("BIMI present: " + $bimi[0].Value) }      else { Write-Line '      BIMI: not configured' 'DarkGray' }

    $Script:LastClientSummary = if ($issues.Count -eq 0) {
        "Email auth audit for $domain PASSED: MX, SPF, and DMARC are properly configured."
    } else {
        "Email auth audit for $domain found $($issues.Count) item(s): " + ($issues -join '; ') + "."
    }

    Show-RiskSummaryBox
    Pause-Return
}

# ==============================================================================
# MODULE 5: EMAIL HEADER & PHISHING FORENSICS (100% PASSIVE / OFFLINE SAFE)
# ==============================================================================

function Analyze-EmailPhishingArtifact {
    <#
    .SYNOPSIS
        Pure, passive parser for raw .eml / email headers + body. Performs zero network calls and zero script evaluation.
    #>
    param([string]$RawContent)

    $normalized = ($RawContent -replace "`r`n", "`n")
    # Split headers from body at first double newline
    $parts = $normalized -split "`n`n", 2
    $headerBlock = $parts[0]
    $bodyBlock = if ($parts.Count -gt 1) { $parts[1] } else { '' }

    # Unfold RFC 5322 continuation lines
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

    # Parse From, Return-Path, Reply-To addresses and domains
    $fromRaw = if ($headersMap.ContainsKey('from')) { $headersMap['from'] } else { '' }
    $retRaw  = if ($headersMap.ContainsKey('return-path')) { $headersMap['return-path'] } else { '' }
    $repRaw  = if ($headersMap.ContainsKey('reply-to')) { $headersMap['reply-to'] } else { '' }
    $subjRaw = if ($headersMap.ContainsKey('subject')) { $headersMap['subject'] } else { '' }

    $fromEmail = if ($fromRaw -match '([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})') { $Matches[1].ToLower() } else { '' }
    $retEmail  = if ($retRaw  -match '([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})') { $Matches[1].ToLower() } else { '' }
    $repEmail  = if ($repRaw  -match '([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})') { $Matches[1].ToLower() } else { '' }

    $fromDom = if ($fromEmail -match '@(.+)$') { $Matches[1] } else { '' }
    $retDom  = if ($retEmail  -match '@(.+)$') { $Matches[1] } else { '' }
    $repDom  = if ($repEmail  -match '@(.+)$') { $Matches[1] } else { '' }
    $fromDisplay = ($fromRaw -replace '<[^>]+>', '' -replace '"', '').Trim()

    $findings = New-Object System.Collections.Generic.List[PSObject]
    $scoreBox = @{ Value = 0 }

    $addFinding = {
        param([string]$Level, [string]$Msg, [int]$Pts)
        $findings.Add([PSCustomObject]@{ Level = $Level; Message = $Msg; Points = $Pts })
        $scoreBox.Value += $Pts
    }

    # Spoofing checks: From vs Return-Path vs Reply-To
    if ($fromDom -and $retDom -and ($fromDom -ne $retDom) -and (-not $retDom.EndsWith(".$fromDom"))) {
        & $addFinding 'WARN' ("From ($fromDom) != Return-Path ($retDom) — possible spoofing or third-party relay.") 15
    }
    if ($fromDom -and $repDom -and ($fromDom -ne $repDom)) {
        & $addFinding 'FAIL' ("Reply-To ($repDom) differs from From ($fromDom) — classic BEC/phishing redirect!") 25
    }

    # Display Name Brand Impersonation / Lookalike check
    if ($fromDisplay -and $fromDom) {
        $dispLower = $fromDisplay.ToLower()
        foreach ($brand in $Script:ImpersonatedBrands) {
            if ($dispLower.Contains($brand)) {
                # Check if From domain is a lookalike (contains brand + extra chars or lacks official exact brand SLD)
                $sld = ($fromDom -split '\.')[0]
                if ($sld -ne $brand -and $fromDom -notmatch "(^|\.)$brand\.(com|pl|org|net|eu|co\.uk)$") {
                    & $addFinding 'CRIT' ("Brand impersonation / lookalike suspected: Display Name '$fromDisplay' vs From domain '$fromDom'") 30
                    break
                }
            }
        }
        if ($fromDisplay -match '@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})') {
            $dispDom = $Matches[1].ToLower()
            if ($dispDom -ne $fromDom) {
                & $addFinding 'CRIT' ("Display-Name Spoofing: '$dispDom' inside display name does not match actual sender '$fromDom'!") 30
            }
        }
    }

    # Subject Urgency Phishing Keywords
    if ($subjRaw -match '(?i)(urgent|password|expires|verify|suspended|action required|account locked|invoice|wire transfer|pilne|has[łl]o|weryfikacja|zawieszon|faktura)') {
        & $addFinding 'WARN' ("Phishing urgency / credential-lure keywords detected in Subject: `"$subjRaw`"") 10
    }

    # Authentication-Results & Alignment Analysis
    $authSummary = @()
    $joinedAuth = ($authResults -join ' ; ')
    if ($authResults.Count -eq 0) {
        & $addFinding 'WARN' 'No Authentication-Results header found (cannot verify SPF/DKIM/DMARC verdicts).' 10
    } else {
        foreach ($mech in @('spf', 'dkim', 'dmarc')) {
            if ($joinedAuth -match "(?i)\b$mech=([a-zA-Z0-9_-]+)") {
                $verdict = $Matches[1].ToLower()
                $lvl = if ($verdict -eq 'pass') { 'OK' } elseif ($verdict -in @('fail', 'softfail', 'permerror')) { 'FAIL' } else { 'WARN' }
                $pts = if ($verdict -eq 'fail') { 20 } elseif ($verdict -in @('softfail', 'permerror')) { 15 } elseif ($verdict -eq 'none') { 5 } else { 0 }
                $authSummary += [PSCustomObject]@{ Mechanism = $mech.ToUpper(); Verdict = $verdict; Level = $lvl }
                if ($pts -gt 0) {
                    & $addFinding $lvl ("$($mech.ToUpper()) verdict is '$verdict' in Authentication-Results.") $pts
                }
            }
        }

        # Alignment checks from Authentication-Results properties
        $smtpMailFromDom = if ($joinedAuth -match '(?i)smtp\.mailfrom=[^;\s]*@([A-Za-z0-9.\-]+)') { $Matches[1].ToLower() } else { '' }
        $dkimHeaderDom   = if ($joinedAuth -match '(?i)header\.d=([A-Za-z0-9.\-]+)') { $Matches[1].ToLower() } else { '' }
        $dmarcHeaderFrom = if ($joinedAuth -match '(?i)header\.from=([A-Za-z0-9.\-]+)') { $Matches[1].ToLower() } else { '' }

        if ($fromDom -and $dmarcHeaderFrom -and ($fromDom -ne $dmarcHeaderFrom)) {
            & $addFinding 'CRIT' ("Header From mismatch: From=$fromDom vs Authentication-Results header.from=$dmarcHeaderFrom!") 25
        }
        if ($fromDom -and $smtpMailFromDom -and ($fromDom -ne $smtpMailFromDom) -and (-not $smtpMailFromDom.EndsWith(".$fromDom"))) {
            & $addFinding 'WARN' ("SPF alignment mismatch: From=$fromDom vs smtp.mailfrom=$smtpMailFromDom.") 10
        }
        if ($fromDom -and $dkimHeaderDom -and ($fromDom -ne $dkimHeaderDom) -and (-not $dkimHeaderDom.EndsWith(".$fromDom"))) {
            & $addFinding 'WARN' ("DKIM alignment mismatch: From=$fromDom vs header.d=$dkimHeaderDom.") 10
        }
    }

    # Parse Received Hops (reverse order -> origin first)
    $hops = New-Object System.Collections.Generic.List[PSObject]
    $originIp = ''
    $prevTime = $null
    $hopIndex = 0
    for ($i = $receivedList.Count - 1; $i -ge 0; $i--) {
        $hopIndex++
        $h = $receivedList[$i]
        $fromHost = if ($h -match 'from\s+([^\s\(;]+)') { $Matches[1] } else { 'unknown' }
        $byHost   = if ($h -match 'by\s+([^\s\(;]+)')   { $Matches[1] } else { 'unknown' }
        $ipMatch  = if ($h -match '\[(\d{1,3}(?:\.\d{1,3}){3})\]') { $Matches[1] } else { '' }
        if (-not $originIp -and $ipMatch -and (-not (Test-IsPrivateOrLoopbackIp $ipMatch))) {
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
        $hops.Add([PSCustomObject]@{
            Hop      = $hopIndex
            TimeUtc  = $timeStr
            Delay    = $delayStr
            FromHost = $fromHost
            Ip       = $ipMatch
            ByHost   = $byHost
        })
    }

    # Clean quoted-printable soft line breaks before extracting IOCs from full artifact
    $cleanText = ($normalized -replace "=\n", '' -replace '=3D', '=' -replace '=3d', '=')

    # Extract all IPv4 IOCs
    $ipMatches = [regex]::Matches($cleanText, '\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b')
    $publicIps = New-Object System.Collections.Generic.List[string]
    foreach ($m in $ipMatches) {
        $ipVal = $m.Value
        if (-not (Test-IsPrivateOrLoopbackIp $ipVal)) {
            if (-not $publicIps.Contains($ipVal)) { $publicIps.Add($ipVal) }
        }
    }

    # Extract all URLs and evaluate red flags
    $urlMatches = [regex]::Matches($cleanText, '(?i)\bhttps?://[^\s"''<>\)\]]+')
    $urlResults = New-Object System.Collections.Generic.List[PSObject]
    $seenUrls = @{}
    foreach ($um in $urlMatches) {
        $rawUrl = $um.Value.TrimEnd('.', ',', ';', ')')
        if ($seenUrls.ContainsKey($rawUrl)) { continue }
        $seenUrls[$rawUrl] = $true

        $flags = New-Object System.Collections.Generic.List[string]
        $urlPts = 0
        try {
            $uObj = [Uri]$rawUrl
            $uHost = $uObj.Host.ToLower()
            $uPort = $uObj.Port

            if ($uHost -match 'xn--') {
                $flags.Add('PUNYCODE (xn--)'); $urlPts += 20
            }
            if ($uHost -match '^\d{1,3}(\.\d{1,3}){3}$') {
                $flags.Add('RAW IP IN URL'); $urlPts += 25
            }
            if ($Script:UrlShorteners -contains $uHost) {
                $flags.Add('URL SHORTENER'); $urlPts += 20
            }
            if (-not $uObj.IsDefaultPort -and $uPort -notin @(80, 443)) {
                $flags.Add("UNUSUAL PORT :$uPort"); $urlPts += 20
            }
            if ($uObj.Scheme -eq 'http') {
                $flags.Add('INSECURE HTTP'); $urlPts += 5
            }
            if ($rawUrl -match '(?i)(login|verify|signin|password|reset|webscr|update-account|pixel\.gif|track)') {
                $flags.Add('LURE / TRACKING PATH'); $urlPts += 10
            }
            if ($fromDom -and $uHost -and ($uHost -ne $fromDom) -and (-not $uHost.EndsWith(".$fromDom")) -and ($uHost -notmatch '(w3\.org|schema\.org)')) {
                $flags.Add("EXTERNAL HOST ($uHost)"); $urlPts += 5
            }
        } catch {
            $flags.Add('MALFORMED URL'); $urlPts += 15
        }

        if ($flags.Count -gt 0 -and $urlPts -gt 0) {
            $defanged = ConvertTo-DefangedIoc -Value $rawUrl -Kind 'URL'
            & $addFinding 'WARN' ("Suspicious URL ($($flags -join ', ')): $defanged") ([math]::Min($urlPts, 30))
        }

        $urlResults.Add([PSCustomObject]@{
            RawUrl      = $rawUrl
            DefangedUrl = (ConvertTo-DefangedIoc -Value $rawUrl -Kind 'URL')
            Flags       = @($flags)
        })
    }

    # Check Punycode in sender domains
    foreach ($dCheck in @($fromDom, $retDom, $repDom)) {
        if ($dCheck -and $dCheck -match 'xn--') {
            & $addFinding 'CRIT' ("Punycode (IDN homograph risk) detected in email header domain: " + (ConvertTo-DefangedIoc $dCheck 'Domain')) 25
        }
    }

    $clampedScore = [math]::Min(100, $scoreBox.Value)

    return [PSCustomObject]@{
        Headers     = $headersMap
        FromRaw     = $fromRaw
        FromEmail   = $fromEmail
        FromDomain  = $fromDom
        ReturnPath  = $retDom
        ReplyTo     = $repDom
        Subject     = $subjRaw
        AuthSummary = @($authSummary)
        Hops        = $hops.ToArray()
        OriginIp    = $originIp
        PublicIps   = $publicIps.ToArray()
        Urls        = $urlResults.ToArray()
        Findings    = $findings.ToArray()
        RiskScore   = $clampedScore
    }
}

function Invoke-HeaderForensics {
    Reset-ReportBuffer
    Write-Section (T 'HeaderInputTitle')
    Write-Host ('  ' + (T 'HeaderMode1')) -ForegroundColor White
    Write-Host ('  ' + (T 'HeaderMode2')) -ForegroundColor White
    Write-Host ('  ' + (T 'HeaderMode3')) -ForegroundColor White
    $mode = (Read-Host ('  ' + (T 'Select13'))).Trim()

    $rawText = ''
    if ($mode -eq '1') {
        $rawText = (Get-Clipboard -Raw)
    } elseif ($mode -eq '2') {
        $path = (Read-Host ('  ' + (T 'EnterFilePath'))).Trim('"').Trim("'")
        if (Test-Path $path) {
            $rawText = Get-Content -Path $path -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
        } else {
            Write-Status 'FAIL' (T 'FileNotFound' @($path))
            Pause-Return
            return
        }
    } elseif ($mode -eq '3') {
        Write-Host ('  ' + (T 'PasteUntilEnd')) -ForegroundColor Cyan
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
        Write-Status 'WARN' (T 'NoHeaderText')
        Pause-Return
        return
    }

    $res = Analyze-EmailPhishingArtifact -RawContent $rawText
    $targetLabel = if ($res.FromDomain) { $res.FromDomain } elseif ($res.OriginIp) { $res.OriginIp } else { 'email-artifact' }
    Reset-TriageState -Module 'Email Header & Phishing Forensics' -Target $targetLabel

    if ($res.FromEmail)  { Add-TriageIoc -Type 'Email'  -RawValue $res.FromEmail }
    if ($res.FromDomain) { Add-TriageIoc -Type 'Domain' -RawValue $res.FromDomain }
    if ($res.ReturnPath) { Add-TriageIoc -Type 'Domain' -RawValue $res.ReturnPath }
    if ($res.ReplyTo)    { Add-TriageIoc -Type 'Domain' -RawValue $res.ReplyTo }
    foreach ($ip in $res.PublicIps) { Add-TriageIoc -Type 'IP'  -RawValue $ip }
    foreach ($u  in $res.Urls)      { Add-TriageIoc -Type 'URL' -RawValue $u.RawUrl }

    Write-Section 'Forensic Header & Phishing Triage (Passive Offline)'
    $keyFields = @('from', 'to', 'subject', 'date', 'return-path', 'reply-to', 'message-id')
    foreach ($kf in $keyFields) {
        if ($res.Headers.ContainsKey($kf)) {
            Write-Line ("  {0,-14}: {1}" -f $kf.ToUpper(), $res.Headers[$kf]) 'White'
        }
    }

    Write-Line ''
    Write-Line '  [1] Authentication-Results' 'Yellow'
    if ($res.AuthSummary.Count -eq 0) {
        Write-Status 'INFO' 'No Authentication-Results header present.'
    } else {
        foreach ($a in $res.AuthSummary) {
            Write-Status $a.Level ("{0,-6}: {1}" -f $a.Mechanism, $a.Verdict)
        }
    }

    Write-Line ''
    Write-Line '  [2] Spoofing, Alignment & Phishing Red Flags' 'Yellow'
    if ($res.Findings.Count -eq 0) {
        Write-Status 'OK' 'No spoofing, alignment, or URL red flags detected.'
    } else {
        foreach ($f in $res.Findings) {
            Write-Status $f.Level $f.Message
            Add-TriageFinding $f.Message $f.Points
        }
    }

    Write-Line ''
    Write-Line '  [3] Delivery Hop Timeline (Origin -> Recipient)' 'Yellow'
    if ($res.Hops.Count -eq 0) {
        Write-Status 'INFO' 'No Received: headers found.'
    } else {
        foreach ($hp in $res.Hops) {
            $ipDisp = if ($hp.Ip) { "[" + (ConvertTo-DefangedIoc $hp.Ip 'IP') + "]" } else { '' }
            Write-Line ("  Hop {0,2} | {1,-12} | {2,-8} | {3} {4} -> {5}" -f $hp.Hop, $hp.TimeUtc, $hp.Delay, $hp.FromHost, $ipDisp, $hp.ByHost) 'White'
        }
    }

    Write-Line ''
    Write-Line '  [4] Extracted & Defanged IOCs' 'Yellow'
    if ($res.PublicIps.Count -gt 0) {
        $defIps = ($res.PublicIps | ForEach-Object { ConvertTo-DefangedIoc $_ 'IP' }) -join ', '
        Write-Line ("  Public IPs : " + $defIps) 'Cyan'
    } else {
        Write-Line '  Public IPs : (none)' 'DarkGray'
    }
    if ($res.Urls.Count -gt 0) {
        foreach ($u in $res.Urls) {
            $flagTxt = if ($u.Flags.Count -gt 0) { " [" + ($u.Flags -join ' | ') + "]" } else { '' }
            $uCol = if ($u.Flags.Count -gt 0) { 'Yellow' } else { 'White' }
            Write-Line ("  URL        : {0}{1}" -f $u.DefangedUrl, $flagTxt) $uCol
        }
    } else {
        Write-Line '  URLs       : (none)' 'DarkGray'
    }

    # Optional Online Enrichment ONLY if Online mode + explicit analyst confirmation
    if ($Script:WorkMode -eq 'ONLINE' -and $res.OriginIp) {
        Write-Host ''
        $enrich = (Read-Host ('  ' + (T 'AskOptionalPtr'))).Trim().ToLower()
        if ($enrich -in @('y', 'yes', 't', 'tak')) {
            Write-Line ''
            Write-Line ("  [5] Optional Online PTR Lookup: " + (ConvertTo-DefangedIoc $res.OriginIp 'IP')) 'Yellow'
            $ptr = Query-DnsRecord -Domain $res.OriginIp -Type 'PTR'
            if ($ptr.Count -gt 0) {
                Write-Status 'OK' ("PTR (Reverse DNS): " + (($ptr | ForEach-Object { $_.Value }) -join ', '))
            } else {
                Write-Status 'WARN' ("No PTR record found for " + (ConvertTo-DefangedIoc $res.OriginIp 'IP'))
            }
        }
    }

    $Script:LastClientSummary = "Email Triage: From=$($res.FromDomain), Risk=$($Script:TriageState.RiskScore)/100, URLs=$($res.Urls.Count), Findings=$($res.Findings.Count)."
    Show-RiskSummaryBox
    Pause-Return
}

# ==============================================================================
# MODULE 6: SSL/TLS & HTTP SECURITY HEADERS AUDIT
# ==============================================================================

function Evaluate-HttpSecurityHeaders {
    <#
    .SYNOPSIS
        Pure evaluator for HTTP security headers returning OK / WARN / FAIL assessments and risk points.
    #>
    param(
        $Headers,
        [bool]$IsHttps = $true
    )
    $results = New-Object System.Collections.Generic.List[PSObject]

    # 1. HSTS
    $hsts = $Headers['Strict-Transport-Security']
    if (-not $IsHttps) {
        $results.Add([PSCustomObject]@{ Header = 'HSTS'; Level = 'FAIL'; Detail = 'Not served over HTTPS'; Points = 20 })
    } elseif ([string]::IsNullOrWhiteSpace($hsts)) {
        $results.Add([PSCustomObject]@{ Header = 'HSTS'; Level = 'FAIL'; Detail = 'MISSING (vulnerable to SSL stripping)'; Points = 15 })
    } elseif ($hsts -match 'max-age=(\d+)' -and [int64]$Matches[1] -ge 15552000) {
        $results.Add([PSCustomObject]@{ Header = 'HSTS'; Level = 'OK'; Detail = $hsts; Points = 0 })
    } else {
        $results.Add([PSCustomObject]@{ Header = 'HSTS'; Level = 'WARN'; Detail = ("Weak max-age (<180d): $hsts"); Points = 5 })
    }

    # 2. CSP
    $csp = $Headers['Content-Security-Policy']
    if ([string]::IsNullOrWhiteSpace($csp)) {
        $results.Add([PSCustomObject]@{ Header = 'CSP'; Level = 'FAIL'; Detail = 'MISSING (no XSS/injection defense header)'; Points = 15 })
    } elseif ($csp -match "(?i)unsafe-inline|unsafe-eval|\*\s*;") {
        $preview = if ($csp.Length -gt 55) { $csp.Substring(0, 55) + '...' } else { $csp }
        $results.Add([PSCustomObject]@{ Header = 'CSP'; Level = 'WARN'; Detail = ("Permissive directives (unsafe-inline/eval/*): $preview"); Points = 10 })
    } else {
        $preview = if ($csp.Length -gt 60) { $csp.Substring(0, 60) + '...' } else { $csp }
        $results.Add([PSCustomObject]@{ Header = 'CSP'; Level = 'OK'; Detail = $preview; Points = 0 })
    }

    # 3. X-Frame-Options
    $xfo = $Headers['X-Frame-Options']
    $hasFrameAncestors = ($csp -and $csp -match '(?i)frame-ancestors')
    if ([string]::IsNullOrWhiteSpace($xfo)) {
        if ($hasFrameAncestors) {
            $results.Add([PSCustomObject]@{ Header = 'X-Frame-Options'; Level = 'OK'; Detail = 'Covered by CSP frame-ancestors'; Points = 0 })
        } else {
            $results.Add([PSCustomObject]@{ Header = 'X-Frame-Options'; Level = 'FAIL'; Detail = 'MISSING (Clickjacking risk)'; Points = 10 })
        }
    } elseif ($xfo.Trim().ToUpper() -in @('DENY', 'SAMEORIGIN')) {
        $results.Add([PSCustomObject]@{ Header = 'X-Frame-Options'; Level = 'OK'; Detail = $xfo.Trim(); Points = 0 })
    } else {
        $results.Add([PSCustomObject]@{ Header = 'X-Frame-Options'; Level = 'WARN'; Detail = ("Unexpected value: $xfo"); Points = 5 })
    }

    # 4. X-Content-Type-Options
    $xcto = $Headers['X-Content-Type-Options']
    if ([string]::IsNullOrWhiteSpace($xcto)) {
        $results.Add([PSCustomObject]@{ Header = 'X-Content-Type-Options'; Level = 'FAIL'; Detail = 'MISSING (MIME-sniffing risk)'; Points = 10 })
    } elseif ($xcto.Trim().ToLower() -eq 'nosniff') {
        $results.Add([PSCustomObject]@{ Header = 'X-Content-Type-Options'; Level = 'OK'; Detail = 'nosniff'; Points = 0 })
    } else {
        $results.Add([PSCustomObject]@{ Header = 'X-Content-Type-Options'; Level = 'WARN'; Detail = ("Expected nosniff, got: $xcto"); Points = 5 })
    }

    # 5. Referrer-Policy
    $ref = $Headers['Referrer-Policy']
    if ([string]::IsNullOrWhiteSpace($ref)) {
        $results.Add([PSCustomObject]@{ Header = 'Referrer-Policy'; Level = 'WARN'; Detail = 'MISSING'; Points = 5 })
    } elseif ($ref -match '(?i)unsafe-url') {
        $results.Add([PSCustomObject]@{ Header = 'Referrer-Policy'; Level = 'WARN'; Detail = ("Leaky policy: $ref"); Points = 5 })
    } else {
        $results.Add([PSCustomObject]@{ Header = 'Referrer-Policy'; Level = 'OK'; Detail = $ref.Trim(); Points = 0 })
    }

    # 6. Permissions-Policy
    $perm = $Headers['Permissions-Policy']
    if ([string]::IsNullOrWhiteSpace($perm)) {
        $results.Add([PSCustomObject]@{ Header = 'Permissions-Policy'; Level = 'WARN'; Detail = 'MISSING (browser features unrestricted)'; Points = 0 })
    } else {
        $preview = if ($perm.Length -gt 60) { $perm.Substring(0, 60) + '...' } else { $perm }
        $results.Add([PSCustomObject]@{ Header = 'Permissions-Policy'; Level = 'OK'; Detail = $preview; Points = 0 })
    }

    return $results.ToArray()
}

function Invoke-WebSecurityAudit {
    if (-not (Test-IsOnlineAllowed)) { return }
    Reset-ReportBuffer
    $domain = Prompt-Domain
    Reset-TriageState -Module 'SSL/TLS & HTTP Security Audit' -Target $domain
    Add-TriageIoc -Type 'Domain' -RawValue $domain
    Write-Section "SSL Certificate & HTTP Security Audit: $domain"

    Write-Line '  [1] Live SSL/TLS Certificate (Port 443)' 'Yellow'
    $tcp = $null
    $ssl = $null
    $sslSummary = 'SSL unavailable'
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $connectTask = $tcp.ConnectAsync($domain, 443)
        if (-not $connectTask.Wait(5000)) { throw 'Connection to port 443 timed out.' }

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
        $proto = $ssl.SslProtocol.ToString()

        Write-Line ("      Subject      : " + $cert2.Subject) 'White'
        Write-Line ("      Issuer       : " + $cert2.Issuer) 'White'
        Write-Line ("      Valid From   : " + $cert2.NotBefore.ToString('yyyy-MM-dd')) 'White'
        Write-Line ("      Expires On   : " + $cert2.NotAfter.ToString('yyyy-MM-dd') + " ($daysLeft days left)") 'White'
        Write-Line ("      TLS Protocol : " + $proto) 'White'

        $sanExt = $cert2.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
        if ($sanExt) {
            $sanText = $sanExt.Format($false)
            if ($sanText.Length -gt 90) { $sanText = $sanText.Substring(0, 90) + '...' }
            Write-Line ("      SANs         : " + $sanText) 'DarkGray'
        }

        if ($proto -match 'Tls11|Tls$|Ssl') {
            Write-Status 'FAIL' ("Deprecated TLS/SSL protocol negotiated: $proto")
            Add-TriageFinding "Deprecated TLS protocol negotiated ($proto)" 20
        }

        if ($script:SslPolicyErrors -ne 'None') {
            Write-Status 'FAIL' ("Certificate validation warning: " + $script:SslPolicyErrors)
            $sslSummary = "SSL ERROR ($($script:SslPolicyErrors))"
            Add-TriageFinding "TLS certificate validation error: $($script:SslPolicyErrors)" 30
        } elseif ($daysLeft -lt 0) {
            Write-Status 'FAIL' "Certificate EXPIRED $([math]::Abs($daysLeft)) day(s) ago!"
            $sslSummary = 'SSL EXPIRED'
            Add-TriageFinding 'TLS certificate expired' 30
        } elseif ($daysLeft -le 14) {
            Write-Status 'WARN' "Certificate expires soon ($daysLeft days remaining)."
            $sslSummary = "SSL valid ($daysLeft days left - renew soon)"
            Add-TriageFinding "TLS certificate expiring in $daysLeft days" 10
        } else {
            Write-Status 'OK' "Certificate is valid and trusted ($daysLeft days remaining)."
            $sslSummary = "SSL valid ($daysLeft days left)"
        }
    } catch {
        Write-Status 'FAIL' ("Could not inspect SSL certificate: " + $_.Exception.Message)
        Add-TriageFinding 'HTTPS / Port 443 unreachable or TLS handshake failed' 25
    } finally {
        if ($ssl) { $ssl.Dispose() }
        if ($tcp) { $tcp.Dispose() }
    }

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
            $req.UserAgent = 'SOC-Triage-Toolkit/2.0'

            $resp = $null
            try { $resp = $req.GetResponse() } catch [System.Net.WebException] {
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

    $isFinalHttps = ($currentUrl -match '^https://')
    if (-not $isFinalHttps -and $finalHeaders) {
        Write-Status 'FAIL' 'Site does NOT redirect HTTP -> HTTPS automatically!'
        Add-TriageFinding 'Missing HTTP to HTTPS redirect' 15
    }

    Write-Line ''
    Write-Line '  [3] HTTP Security Headers Audit (OK / WARN / FAIL)' 'Yellow'
    if ($finalHeaders) {
        $evals = Evaluate-HttpSecurityHeaders -Headers $finalHeaders -IsHttps $isFinalHttps
        $okCount = 0
        foreach ($ev in $evals) {
            Write-Status $ev.Level ("{0,-24}: {1}" -f $ev.Header, $ev.Detail)
            if ($ev.Level -eq 'OK') { $okCount++ }
            if ($ev.Points -gt 0) {
                Add-TriageFinding ("$($ev.Header): $($ev.Detail)") $ev.Points
            }
        }
        foreach ($leak in @('Server', 'X-Powered-By')) {
            if ($finalHeaders[$leak]) {
                Write-Status 'INFO' ("Header disclosure -> {0}: {1}" -f $leak, $finalHeaders[$leak])
            }
        }
        Write-Line ("      Security Header Score: $okCount / $($evals.Count) OK") 'Cyan'
        $Script:LastClientSummary = "Web/SSL Audit for $domain`: $sslSummary | Final HTTP: $finalStatus | Security Headers OK: $okCount/$($evals.Count)."
    } else {
        $Script:LastClientSummary = "Web/SSL Audit for $domain`: $sslSummary | Could not fetch HTTP headers."
    }

    Show-RiskSummaryBox
    Pause-Return
}

# ==============================================================================
# MODULE 7: RDAP DOMAIN AGE & PHISHING RISK RADAR
# ==============================================================================

function Explain-EppStatus {
    param([string]$Code)
    $map = @{
        'clienttransferprohibited' = 'Transfer lock active (protects against hijacking)'
        'servertransferprohibited' = 'Registry-level transfer lock'
        'clientdeleteprohibited'   = 'Delete lock active (prevents accidental deletion)'
        'clientupdateprohibited'   = 'Update lock active (blocks unauthorized changes)'
        'clienthold'               = 'CRITICAL: Domain suspended by registrar (DNS disabled / abuse hold!)'
        'serverhold'               = 'CRITICAL: Domain suspended by registry (DNS disabled / abuse hold!)'
        'redemptionperiod'         = 'CRITICAL: Expired - in redemption grace period!'
        'pendingdelete'            = 'CRITICAL: Scheduled for permanent deletion!'
        'active'                   = 'Domain is active and functioning normally'
        'ok'                       = 'Domain is active with no pending restrictions'
    }
    $norm = ($Code -replace '[^a-zA-Z]', '').ToLower()
    if ($map.ContainsKey($norm)) { return $map[$norm] }
    return 'Standard EPP registry status'
}

function Get-RdapDomainAgeInfo {
    <#
    .SYNOPSIS
        Pure helper calculating exact domain age in days and phishing risk classification from RDAP events.
    #>
    param(
        [array]$Events,
        [datetime]$ReferenceUtc = (Get-Date).ToUniversalTime()
    )
    $regEvent = $Events | Where-Object { $_.eventAction -in @('registration', 'registered') } | Select-Object -First 1
    if (-not $regEvent) {
        return [PSCustomObject]@{ Found = $false; AgeDays = -1; Level = 'INFO'; Label = 'Registration date not exposed by RDAP'; Points = 0; DateUtc = $null }
    }
    $parsed = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse([string]$regEvent.eventDate, [ref]$parsed)) {
        return [PSCustomObject]@{ Found = $false; AgeDays = -1; Level = 'INFO'; Label = 'Could not parse registration date'; Points = 0; DateUtc = $null }
    }
    $ageDays = [math]::Floor(($ReferenceUtc - $parsed.UtcDateTime).TotalDays)
    if ($ageDays -lt 0) { $ageDays = 0 }

    if ($ageDays -lt 30) {
        return [PSCustomObject]@{
            Found   = $true
            AgeDays = $ageDays
            Level   = 'FAIL'
            Label   = ("HIGH RISK: Newly registered domain ($ageDays days old, <30d) — common phishing indicator!")
            Points  = 45
            DateUtc = $parsed.UtcDateTime.ToString('yyyy-MM-dd')
        }
    } elseif ($ageDays -le 90) {
        return [PSCustomObject]@{
            Found   = $true
            AgeDays = $ageDays
            Level   = 'WARN'
            Label   = ("Elevated watch: Young domain ($ageDays days old, 30-90d).")
            Points  = 20
            DateUtc = $parsed.UtcDateTime.ToString('yyyy-MM-dd')
        }
    } else {
        return [PSCustomObject]@{
            Found   = $true
            AgeDays = $ageDays
            Level   = 'OK'
            Label   = ("Established domain age: $ageDays days (>90d).")
            Points  = 0
            DateUtc = $parsed.UtcDateTime.ToString('yyyy-MM-dd')
        }
    }
}

function Invoke-RdapLookup {
    if (-not (Test-IsOnlineAllowed)) { return }
    Reset-ReportBuffer
    $domain = Prompt-Domain
    Reset-TriageState -Module 'RDAP Domain Age & Phishing Radar' -Target $domain
    Add-TriageIoc -Type 'Domain' -RawValue $domain
    Write-Section "RDAP Domain Age & Phishing Risk Radar: $domain"

    $tld = ($domain -split '\.')[-1].ToLower()
    $rdapEndpoints = @()
    if ($tld -eq 'pl') { $rdapEndpoints += "https://rdap.dns.pl/domain/$domain" }
    $rdapEndpoints += "https://rdap.org/domain/$domain"

    $data = $null
    $usedUrl = ''
    foreach ($url in $rdapEndpoints) {
        try {
            $data = Invoke-RestMethod -Uri $url -TimeoutSec 10 -ErrorAction Stop
            $usedUrl = $url
            break
        } catch { continue }
    }

    if (-not $data) {
        Write-Status 'WARN' "RDAP query failed or TLD '.$tld' does not expose public RDAP."
        Write-Line ("      Tip: Check manually at https://lookup.icann.org/en/lookup?name=$domain") 'DarkGray'
        Pause-Return
        return
    }

    Write-Line ("  Source     : " + $usedUrl) 'DarkGray'
    Write-Line ("  Domain     : " + (ConvertTo-DefangedIoc $data.ldhName 'Domain')) 'White'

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

    # Domain Age Phishing Risk Flag
    Write-Line ''
    Write-Line '  [Domain Age & Phishing Risk]' 'Yellow'
    $ageInfo = Get-RdapDomainAgeInfo -Events $data.events
    Write-Status $ageInfo.Level $ageInfo.Label
    if ($ageInfo.Points -gt 0) {
        Add-TriageFinding $ageInfo.Label $ageInfo.Points
    }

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

    if ($data.nameservers) {
        Write-Line ''
        Write-Line '  [Nameservers]' 'Yellow'
        foreach ($ns in $data.nameservers) { Write-Line ("      " + $ns.ldhName) 'White' }
    }

    if ($data.secureDNS) {
        Write-Line ''
        if ($data.secureDNS.delegationSigned -eq $true) {
            Write-Status 'OK' 'DNSSEC delegationSigned: TRUE'
        } else {
            Write-Status 'INFO' 'DNSSEC delegationSigned: FALSE'
        }
    }

    if ($data.status) {
        Write-Line ''
        Write-Line '  [EPP Status Codes]' 'Yellow'
        foreach ($st in $data.status) {
            $meaning = Explain-EppStatus $st
            $isBad = ($meaning -match 'WARNING|CRITICAL')
            $lvl = if ($isBad) { 'FAIL' } else { 'OK' }
            Write-Status $lvl ("{0,-28} -> {1}" -f $st, $meaning)
            if ($isBad) {
                Add-TriageFinding "Suspicious EPP Status '$st': $meaning" 30
            }
        }
    }

    $ageTxt = if ($ageInfo.Found) { "$($ageInfo.AgeDays)d old" } else { 'age n/a' }
    $Script:LastClientSummary = "RDAP Triage for $domain`: $ageTxt | Registrar=$registrar | Expiration=$expSummary."
    Show-RiskSummaryBox
    Pause-Return
}

# ==============================================================================
# MODULE 8: LOCAL LOG TRIAGE (MINI-SOC, 100% OFFLINE)
# ==============================================================================

function Invoke-LogTriageAnalysis {
    <#
    .SYNOPSIS
        Pure local log parser for auth.log, Nginx/Apache access.log, or CSV logs. Zero network calls.
    #>
    param(
        [string]$FilePath,
        [int]$BruteForceThreshold = 5,
        [int]$ScanThreshold = 8
    )

    $ipStats = @{}
    $ensureIp = {
        param([string]$Ip)
        if (-not $ipStats.ContainsKey($Ip)) {
            $ipStats[$Ip] = [PSCustomObject]@{
                Ip          = $Ip
                TotalHits   = 0
                AuthFails   = 0
                Scan4xx     = 0
                AdminProbes = 0
                SqliHits    = 0
                XssHits     = 0
                LfiHits     = 0
                SamplePaths = (New-Object System.Collections.Generic.List[string])
            }
        }
        return $ipStats[$Ip]
    }

    $totalLines = 0
    $authFailTotal = 0
    $probeTotal = 0
    $sqliTotal = 0
    $xssTotal = 0
    $lfiTotal = 0

    $sensitiveRegex = '(?i)(\.env|\.git/|wp-login\.php|xmlrpc\.php|wp-admin|phpmyadmin|actuator|/etc/passwd|boaform|config\.php|shell\.php|\.aws/credentials|admin\.php)'
    $sqliRegex      = '(?i)(union(\+|%20|\s)+select|(%27|'')(\+|%20|\s)*or(\+|%20|\s)*1(\s|%3d|=)1|sleep\(|benchmark\(|waitfor(\+|%20|\s)+delay|information_schema|1=1--)'
    $xssRegex       = '(?i)(<script|%3cscript|onerror\s*=|onload\s*=|javascript:|alert\()'
    $lfiRegex       = '(?i)(\.\./\.\./|%2e%2e%2f|/etc/passwd|\$\{jndi:)'
    $authFailRegex  = '(?i)(Failed password|Invalid user|authentication failure|Failed publickey|EventID[,;:\s]+4625|401\s+\d+|logon failure)'

    foreach ($line in [System.IO.File]::ReadLines($FilePath)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $totalLines++

        $ip = ''
        if ($line -match '\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b') {
            $ip = $Matches[0]
        }
        if (-not $ip) { continue }

        $st = & $ensureIp $ip
        $flagged = $false

        # Extract URL path if HTTP access log style
        $reqPath = ''
        if ($line -match '"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS)\s+([^\s"]+)') {
            $reqPath = $Matches[1]
        }

        if ($line -match $authFailRegex) {
            $st.AuthFails++; $authFailTotal++; $flagged = $true
        }
        if ($line -match '\s(403|404)\s') {
            $st.Scan4xx++; $flagged = $true
        }
        if ($line -match $sensitiveRegex) {
            $st.AdminProbes++; $probeTotal++; $flagged = $true
        }
        if ($line -match $sqliRegex) {
            $st.SqliHits++; $sqliTotal++; $flagged = $true
        }
        if ($line -match $xssRegex) {
            $st.XssHits++; $xssTotal++; $flagged = $true
        }
        if ($line -match $lfiRegex) {
            $st.LfiHits++; $lfiTotal++; $flagged = $true
        }

        if ($flagged) {
            $st.TotalHits++
            if ($reqPath -and $st.SamplePaths.Count -lt 3 -and (-not $st.SamplePaths.Contains($reqPath))) {
                $st.SamplePaths.Add($reqPath)
            }
        }
    }

    $suspicious = New-Object System.Collections.Generic.List[PSObject]
    $findings = New-Object System.Collections.Generic.List[PSObject]
    $riskScore = 0

    foreach ($k in $ipStats.Keys) {
        $s = $ipStats[$k]
        $tags = New-Object System.Collections.Generic.List[string]
        $score = 0
        if ($s.AuthFails -ge $BruteForceThreshold) {
            $tags.Add("Brute-Force ($($s.AuthFails))"); $score += 30
        } elseif ($s.AuthFails -gt 0) {
            $tags.Add("AuthFail ($($s.AuthFails))"); $score += 5
        }
        if ($s.Scan4xx -ge $ScanThreshold) {
            $tags.Add("4xx Burst ($($s.Scan4xx))"); $score += 20
        }
        if ($s.AdminProbes -gt 0) {
            $tags.Add("Sensitive Probe ($($s.AdminProbes))"); $score += 20
        }
        if ($s.SqliHits -gt 0) {
            $tags.Add("SQLi ($($s.SqliHits))"); $score += 35
        }
        if ($s.XssHits -gt 0) {
            $tags.Add("XSS ($($s.XssHits))"); $score += 30
        }
        if ($s.LfiHits -gt 0) {
            $tags.Add("LFI/JNDI ($($s.LfiHits))"); $score += 35
        }

        if ($score -ge 15) {
            $suspicious.Add([PSCustomObject]@{
                Ip          = $s.Ip
                DefangedIp  = (ConvertTo-DefangedIoc $s.Ip 'IP')
                TotalHits   = $s.TotalHits
                ThreatScore = $score
                Categories  = ($tags -join ', ')
                SamplePaths = ($s.SamplePaths -join ' | ')
            })
        }
    }

    $topIps = @($suspicious.ToArray() | Sort-Object -Property ThreatScore, TotalHits -Descending | Select-Object -First 15)
    foreach ($ti in $topIps) {
        $lvl = if ($ti.ThreatScore -ge 50) { 'CRIT' } elseif ($ti.ThreatScore -ge 30) { 'FAIL' } else { 'WARN' }
        $findings.Add([PSCustomObject]@{
            Level   = $lvl
            Message = ("Suspicious IP $($ti.DefangedIp): $($ti.Categories)" + $(if ($ti.SamplePaths) { " -> $($ti.SamplePaths)" } else { '' }))
        })
        $riskScore += [math]::Min(35, $ti.ThreatScore)
    }

    return [PSCustomObject]@{
        TotalLines    = $totalLines
        AuthFailTotal = $authFailTotal
        ProbeTotal    = $probeTotal
        SqliTotal     = $sqliTotal
        XssTotal      = $xssTotal
        LfiTotal      = $lfiTotal
        TopIps        = $topIps
        Findings      = $findings.ToArray()
        RiskScore     = [math]::Min(100, $riskScore)
    }
}

function Invoke-LogTriage {
    Reset-ReportBuffer
    Write-Section (T 'LogInputTitle')

    $logPath = (Read-Host ('  ' + (T 'LogPromptPath'))).Trim('"').Trim("'")
    if ([string]::IsNullOrWhiteSpace($logPath)) {
        $samplesDir = Join-Path $Script:BaseDir 'samples'
        if (Test-Path $samplesDir) {
            $files = @(Get-ChildItem -Path $samplesDir -File | Where-Object { $_.Extension -in @('.log', '.txt', '.csv') })
            if ($files.Count -gt 0) {
                Write-Host ''
                Write-Host ('  ' + (T 'LogPickSample')) -ForegroundColor Yellow
                for ($i = 0; $i -lt $files.Count; $i++) {
                    Write-Host ("    [{0}] {1}" -f ($i + 1), $files[$i].Name) -ForegroundColor White
                }
                $pick = (Read-Host '  Select number').Trim()
                if ($pick -match '^\d+$' -and [int]$pick -ge 1 -and [int]$pick -le $files.Count) {
                    $logPath = $files[[int]$pick - 1].FullName
                }
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($logPath) -or (-not (Test-Path $logPath))) {
        Write-Status 'WARN' (T 'LogInvalidChoice')
        Pause-Return
        return
    }

    $fileName = [System.IO.Path]::GetFileName($logPath)
    Reset-TriageState -Module 'Local Log Triage (Mini-SOC)' -Target $fileName

    $res = Invoke-LogTriageAnalysis -FilePath $logPath
    Write-Section "Log Triage Report: $fileName"
    Write-Line ("  Lines Parsed       : {0}" -f $res.TotalLines) 'White'
    Write-Line ("  Auth Failures      : {0}" -f $res.AuthFailTotal) $(if ($res.AuthFailTotal -gt 0) { 'Yellow' } else { 'DarkGray' })
    Write-Line ("  Sensitive Probes   : {0}" -f $res.ProbeTotal)    $(if ($res.ProbeTotal -gt 0)    { 'Yellow' } else { 'DarkGray' })
    Write-Line ("  SQLi Signatures    : {0}" -f $res.SqliTotal)     $(if ($res.SqliTotal -gt 0)     { 'Red' }    else { 'DarkGray' })
    Write-Line ("  XSS Signatures     : {0}" -f $res.XssTotal)      $(if ($res.XssTotal -gt 0)      { 'Red' }    else { 'DarkGray' })
    Write-Line ("  LFI / JNDI Hits    : {0}" -f $res.LfiTotal)      $(if ($res.LfiTotal -gt 0)      { 'Red' }    else { 'DarkGray' })

    Write-Line ''
    Write-Line '  [Top Suspicious IPs]' 'Yellow'
    if ($res.TopIps.Count -eq 0) {
        Write-Status 'OK' 'No brute-force, scanner bursts, or injection patterns detected.'
    } else {
        Write-Line ("  {0,-18} {1,-7} {2,-36} {3}" -f 'IP (DEFANGED)', 'HITS', 'DETECTIONS', 'SAMPLE PATHS') 'Cyan'
        Write-Line ('  ' + ('-' * 88)) 'DarkGray'
        foreach ($ti in $res.TopIps) {
            $col = if ($ti.ThreatScore -ge 50) { 'Magenta' } elseif ($ti.ThreatScore -ge 30) { 'Red' } else { 'Yellow' }
            $pathsShort = if ($ti.SamplePaths.Length -gt 35) { $ti.SamplePaths.Substring(0, 35) + '...' } else { $ti.SamplePaths }
            Write-Line ("  {0,-18} {1,-7} {2,-36} {3}" -f $ti.DefangedIp, $ti.TotalHits, $ti.Categories, $pathsShort) $col
            Add-TriageIoc -Type 'IP' -RawValue $ti.Ip
        }
    }

    Write-Line ''
    Write-Line '  [Key Detections]' 'Yellow'
    foreach ($f in $res.Findings) {
        Write-Status $f.Level $f.Message
        Add-TriageFinding $f.Message 0
    }
    $Script:TriageState.RiskScore = $res.RiskScore

    $Script:LastClientSummary = "Log Triage ($fileName): $($res.TotalLines) lines | Top Suspicious IPs=$($res.TopIps.Count) | SQLi=$($res.SqliTotal), XSS=$($res.XssTotal), AuthFails=$($res.AuthFailTotal)."
    Show-RiskSummaryBox
    Pause-Return
}

# ==============================================================================
# MODULE [T]: SOC L1 INCIDENT NOTE GENERATOR (.md / .txt)
# ==============================================================================

function Build-SocIncidentNote {
    param(
        [string]$Format = 'MD', # MD or TXT
        [string]$OverrideAction = ''
    )
    $st = $Script:TriageState
    $score = $st.RiskScore
    $riskMeta = Get-RiskLevelFromScore -Score $score
    $action = if ($OverrideAction) { $OverrideAction } elseif ($st.RecommendedAction) { $st.RecommendedAction } else { Get-RecommendedAction -Score $score -FindingCount $st.Findings.Count }
    $ts = if ($st.Timestamp) { $st.Timestamp } else { (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') }
    $tgt = if ($st.Target) { ConvertTo-DefangedIoc $st.Target 'Domain' } else { 'N/A' }

    $ips     = if ($st.IocIps.Count -gt 0)     { ($st.IocIps     -join ', ') } else { 'None' }
    $domains = if ($st.IocDomains.Count -gt 0) { ($st.IocDomains -join ', ') } else { 'None' }
    $urls    = if ($st.IocUrls.Count -gt 0)    { $st.IocUrls } else { @('None') }
    $emails  = if ($st.IocEmails.Count -gt 0)  { ($st.IocEmails  -join ', ') } else { 'None' }
    $finds   = if ($st.Findings.Count -gt 0)   { $st.Findings } else { @('No critical anomalies detected during triage.') }

    if ($Script:Lang -eq 'PL') {
        if ($Format -eq 'MD') {
            $sb = New-Object System.Text.StringBuilder
            [void]$sb.AppendLine("# Raport Incydentu SOC L1")
            [void]$sb.AppendLine("")
            [void]$sb.AppendLine("## 1. Podsumowanie (Summary)")
            [void]$sb.AppendLine("- **Data analizy:** $ts")
            [void]$sb.AppendLine("- **Moduł:** $($st.Module)")
            [void]$sb.AppendLine("- **Obiekt / Cel:** ``$tgt``")
            [void]$sb.AppendLine("- **Tryb pracy:** $($Script:WorkMode)")
            [void]$sb.AppendLine("")
            [void]$sb.AppendLine("## 2. Ocena Ryzyka (Risk Score)")
            [void]$sb.AppendLine("- **Poziom:** **$($riskMeta.Label)** ($score / 100)")
            [void]$sb.AppendLine("")
            [void]$sb.AppendLine("## 3. Zneutralizowane IOC (Defanged IOCs)")
            [void]$sb.AppendLine("- **Adresy IP:** ``$ips``")
            [void]$sb.AppendLine("- **Domeny:** ``$domains``")
            [void]$sb.AppendLine("- **Adresy E-mail:** ``$emails``")
            [void]$sb.AppendLine("- **Adresy URL:**")
            foreach ($u in $urls) { [void]$sb.AppendLine("  - ``$u``") }
            [void]$sb.AppendLine("")
            [void]$sb.AppendLine("## 4. Kluczowe Ustalenia (Key Findings)")
            foreach ($fn in $finds) { [void]$sb.AppendLine("- $fn") }
            [void]$sb.AppendLine("")
            [void]$sb.AppendLine("## 5. Rekomendowana Akcja (Recommended Next Action)")
            [void]$sb.AppendLine("- **$action**")
            return $sb.ToString()
        } else {
            $lines = @(
                "============================================================"
                "RAPORT INCYDENTU SOC L1"
                "============================================================"
                "Data analizy : $ts"
                "Moduł        : $($st.Module)"
                "Cel          : $tgt"
                "Tryb pracy   : $($Script:WorkMode)"
                "Risk Score   : $($riskMeta.Label) ($score / 100)"
                ""
                "[ZNEUTRALIZOWANE IOC (DEFANGED)]"
                "  IP     : $ips"
                "  Domeny : $domains"
                "  Email  : $emails"
                "  URL    : " + ($urls -join '; ')
                ""
                "[KLUCZOWE USTALENIA]"
            ) + ($finds | ForEach-Object { "  * $_" }) + @(
                ""
                "[REKOMENDOWANA AKCJA]"
                "  >> $action"
                "============================================================"
            )
            return ($lines -join "`r`n")
        }
    } else {
        if ($Format -eq 'MD') {
            $sb = New-Object System.Text.StringBuilder
            [void]$sb.AppendLine("# SOC L1 Incident Triage Note")
            [void]$sb.AppendLine("")
            [void]$sb.AppendLine("## 1. Summary")
            [void]$sb.AppendLine("- **Timestamp:** $ts")
            [void]$sb.AppendLine("- **Module:** $($st.Module)")
            [void]$sb.AppendLine("- **Target / Artifact:** ``$tgt``")
            [void]$sb.AppendLine("- **Execution Mode:** $($Script:WorkMode)")
            [void]$sb.AppendLine("")
            [void]$sb.AppendLine("## 2. Risk Score")
            [void]$sb.AppendLine("- **Severity:** **$($riskMeta.Label)** ($score / 100)")
            [void]$sb.AppendLine("")
            [void]$sb.AppendLine("## 3. Defanged IOCs")
            [void]$sb.AppendLine("- **IPs:** ``$ips``")
            [void]$sb.AppendLine("- **Domains:** ``$domains``")
            [void]$sb.AppendLine("- **Emails:** ``$emails``")
            [void]$sb.AppendLine("- **URLs:**")
            foreach ($u in $urls) { [void]$sb.AppendLine("  - ``$u``") }
            [void]$sb.AppendLine("")
            [void]$sb.AppendLine("## 4. Key Findings")
            foreach ($fn in $finds) { [void]$sb.AppendLine("- $fn") }
            [void]$sb.AppendLine("")
            [void]$sb.AppendLine("## 5. Recommended Next Action")
            [void]$sb.AppendLine("- **$action**")
            return $sb.ToString()
        } else {
            $lines = @(
                "============================================================"
                "SOC L1 INCIDENT TRIAGE NOTE"
                "============================================================"
                "Timestamp : $ts"
                "Module    : $($st.Module)"
                "Target    : $tgt"
                "Mode      : $($Script:WorkMode)"
                "RiskScore : $($riskMeta.Label) ($score / 100)"
                ""
                "[DEFANGED IOCs]"
                "  IPs     : $ips"
                "  Domains : $domains"
                "  Emails  : $emails"
                "  URLs    : " + ($urls -join '; ')
                ""
                "[KEY FINDINGS]"
            ) + ($finds | ForEach-Object { "  * $_" }) + @(
                ""
                "[RECOMMENDED NEXT ACTION]"
                "  >> $action"
                "============================================================"
            )
            return ($lines -join "`r`n")
        }
    }
}

function Export-SocIncidentNote {
    Write-Section (T 'TicketTitle')
    $suggested = Get-RecommendedAction -Score $Script:TriageState.RiskScore -FindingCount $Script:TriageState.Findings.Count
    Write-Host ('  ' + (T 'TicketSuggested' @($suggested))) -ForegroundColor Cyan
    $pick = (Read-Host ('  ' + (T 'TicketOverride'))).Trim()
    $finalAction = switch ($pick) {
        '1' { T 'ActBlock' }
        '2' { T 'ActMonitor' }
        '3' { T 'ActEscalateL2' }
        '4' { T 'ActFalsePositive' }
        default { $suggested }
    }
    $Script:TriageState.RecommendedAction = $finalAction

    $exportDir = Get-SafeExportDir
    $safeTarget = if ($Script:TriageState.Target) { ($Script:TriageState.Target -replace '[^a-zA-Z0-9\.-]', '_') } else { 'incident' }
    if ($safeTarget.Length -gt 35) { $safeTarget = $safeTarget.Substring(0, 35) }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

    $mdPath  = Join-Path $exportDir ("SOC_Ticket_{0}_{1}.md"  -f $safeTarget, $stamp)
    $txtPath = Join-Path $exportDir ("SOC_Ticket_{0}_{1}.txt" -f $safeTarget, $stamp)

    $mdContent  = Build-SocIncidentNote -Format 'MD'  -OverrideAction $finalAction
    $txtContent = Build-SocIncidentNote -Format 'TXT' -OverrideAction $finalAction

    $mdContent  | Out-File -FilePath $mdPath  -Encoding UTF8
    $txtContent | Out-File -FilePath $txtPath -Encoding UTF8

    Write-Status 'OK' (T 'TicketSavedMd'  @($mdPath))
    Write-Status 'OK' (T 'TicketSavedTxt' @($txtPath))

    $cp = (Read-Host ('  ' + (T 'TicketCopyAsk'))).Trim().ToLower()
    if ([string]::IsNullOrWhiteSpace($cp) -or $cp -in @('y', 'yes', 't', 'tak')) {
        $mdContent | Set-Clipboard
        Write-Status 'OK' (T 'TicketCopied')
    }
}

# ==============================================================================
# MAIN MENU DASHBOARD & LOOP
# ==============================================================================

function Show-Banner {
    Clear-Host
    $top    = ([string][char]0x2554) + ([string][char]0x2550 * 74) + ([string][char]0x2557)
    $mid    = ([string][char]0x2560) + ([string][char]0x2550 * 74) + ([string][char]0x2563)
    $bot    = ([string][char]0x255A) + ([string][char]0x2550 * 74) + ([string][char]0x255D)
    $vbar   = [string][char]0x2551

    $titleLine = ("  {0} v{1}" -f (T 'AppTitle'), $Script:Version).PadRight(74)
    $subLine   = ("  {0}" -f (T 'AppSubtitle')).PadRight(74)

    Write-Host $top -ForegroundColor DarkCyan
    Write-Host ("{0}{1}{0}" -f $vbar, $titleLine) -ForegroundColor Cyan
    Write-Host ("{0}{1}{0}" -f $vbar, $subLine) -ForegroundColor Gray
    Write-Host $mid -ForegroundColor DarkCyan

    $domDisp  = if ($Script:CurrentDomain) { $Script:CurrentDomain } else { T 'LblNone' }
    $modeDisp = if ($Script:WorkMode -eq 'OFFLINE') { T 'ModeOffline' } else { T 'ModeOnline' }
    $modeCol  = if ($Script:WorkMode -eq 'OFFLINE') { 'Green' } else { 'Yellow' }
    $riskBar  = Format-RiskBar -Score $Script:TriageState.RiskScore
    $riskCol  = (Get-RiskLevelFromScore -Score $Script:TriageState.RiskScore).Color
    $iocCount = $Script:TriageState.IocIps.Count + $Script:TriageState.IocDomains.Count + $Script:TriageState.IocUrls.Count + $Script:TriageState.IocEmails.Count

    Write-Host ("  {0}: " -f (T 'LblDomain')) -ForegroundColor DarkGray -NoNewline
    Write-Host $domDisp.PadRight(24) -ForegroundColor White -NoNewline
    Write-Host ("{0}: " -f (T 'LblMode')) -ForegroundColor DarkGray -NoNewline
    Write-Host $modeDisp.PadRight(24) -ForegroundColor $modeCol -NoNewline
    Write-Host ("{0}: " -f (T 'LblLang')) -ForegroundColor DarkGray -NoNewline
    Write-Host $Script:Lang -ForegroundColor Cyan

    Write-Host ("  {0}  : " -f (T 'LblRisk')) -ForegroundColor DarkGray -NoNewline
    Write-Host $riskBar.PadRight(38) -ForegroundColor $riskCol -NoNewline
    Write-Host ("{0}: {1}" -f (T 'LblIocs'), $iocCount) -ForegroundColor DarkYellow
    Write-Host $bot -ForegroundColor DarkCyan
    Write-Host ''

    Write-Host ('   [1] ' + (T 'Menu1')) -ForegroundColor White
    Write-Host ('   [2] ' + (T 'Menu2')) -ForegroundColor White
    Write-Host ('   [3] ' + (T 'Menu3')) -ForegroundColor White
    Write-Host ('   [4] ' + (T 'Menu4')) -ForegroundColor White
    Write-Host ('   [5] ' + (T 'Menu5')) -ForegroundColor Cyan
    Write-Host ('   [6] ' + (T 'Menu6')) -ForegroundColor White
    Write-Host ('   [7] ' + (T 'Menu7')) -ForegroundColor Cyan
    Write-Host ('   [8] ' + (T 'Menu8')) -ForegroundColor Cyan
    Write-Host ''
    Write-Host ("   [D] {0,-36} [M] {1}" -f (T 'MenuD'), (T 'MenuM')) -ForegroundColor DarkYellow
    Write-Host ("   [T] {0,-36} [L] {1}" -f (T 'MenuT'), (T 'MenuL')) -ForegroundColor Green
    Write-Host ("   [S] {0,-36} [0] {1}" -f (T 'MenuS'), (T 'Menu0')) -ForegroundColor DarkGray
    Write-Host ''
}

if (-not $NoInteractive) {
    while ($true) {
        Show-Banner
        $opt = (Read-Host ('   ' + (T 'PromptSelect'))).Trim().ToUpper()
        switch ($opt) {
            '1' { Invoke-FullDnsOverview }
            '2' { Invoke-SingleRecordLookup }
            '3' { Invoke-PropagationChecker }
            '4' { Invoke-EmailAuthAudit }
            '5' { Invoke-HeaderForensics }
            '6' { Invoke-WebSecurityAudit }
            '7' { Invoke-RdapLookup }
            '8' { Invoke-LogTriage }
            'D' { $null = Prompt-Domain -ForcePrompt }
            'M' {
                if ($Script:WorkMode -eq 'ONLINE') {
                    $Script:WorkMode = 'OFFLINE'
                    Write-Host ('   -> ' + (T 'ModeSwitchedOff')) -ForegroundColor Green
                } else {
                    $Script:WorkMode = 'ONLINE'
                    Write-Host ('   -> ' + (T 'ModeSwitchedOn')) -ForegroundColor Yellow
                }
                Start-Sleep -Milliseconds 1000
            }
            'L' {
                $Script:Lang = if ($Script:Lang -eq 'EN') { 'PL' } else { 'EN' }
            }
            'T' { Export-SocIncidentNote; Start-Sleep -Milliseconds 1200 }
            'S' { Save-LastReport; Start-Sleep -Milliseconds 1200 }
            '0' { Write-Host ('   ' + (T 'Goodbye')) -ForegroundColor Cyan; break }
            'Q' { Write-Host ('   ' + (T 'Goodbye')) -ForegroundColor Cyan; break }
            default {
                Write-Host ('   [!] ' + (T 'InvalidOption')) -ForegroundColor Yellow
                Start-Sleep -Milliseconds 900
            }
        }
        if ($opt -eq '0' -or $opt -eq 'Q') { break }
    }
}
