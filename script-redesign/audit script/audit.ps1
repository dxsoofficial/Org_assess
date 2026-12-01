param (
    [ValidateSet("Standalone", "USB", "GPO", "RemotePush")]
    [string]$Mode = "Standalone",
    [string]$OutputShare = "",
    [string]$OutputDir = "",
    [string]$JsonOutFile = "",
    [switch]$EmitStdoutJson,
    [switch]$InternalKmsExpected,
    [switch]$SkipBrowserHistory
)

# =========================================================================
# DXSO ENTERPRISE ENDPOINT & BROWSER SECURITY AUDIT (WINDOWS)
# Modes:
#   - Standalone / USB : Writes to script's output\ folder (workgroup / no server)
#   - GPO              : Writes to central UNC -OutputShare (domain + file server)
#                        with automatic fallback to %ProgramData%\DXSO_Audit
#   - RemotePush       : Executed from Linux controller via WinRM / Impacket
# =========================================================================

$ErrorActionPreference = "SilentlyContinue"
$hostname = $env:COMPUTERNAME
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"

# Resolve output directory based on mode
$targetDir = $OutputDir
if ([string]::IsNullOrWhiteSpace($targetDir)) {
    if ($Mode -eq "GPO" -and -not [string]::IsNullOrWhiteSpace($OutputShare)) {
        if (Test-Path $OutputShare) {
            $targetDir = $OutputShare
        } else {
            $targetDir = Join-Path $env:ProgramData "DXSO_Audit"
        }
    } else {
        $baseRoot = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
        $targetDir = Join-Path $baseRoot "output"
    }
}

if (-not $EmitStdoutJson -or -not [string]::IsNullOrWhiteSpace($OutputDir) -or -not [string]::IsNullOrWhiteSpace($OutputShare)) {
    try {
        if (-not (Test-Path $targetDir)) {
            New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
        }
    } catch {
        $targetDir = Join-Path $env:TEMP "DXSO_Audit"
        New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
    }
}

$outputFile = Join-Path $targetDir "${hostname}_${timestamp}.txt"
if ([string]::IsNullOrWhiteSpace($JsonOutFile)) {
    $JsonOutFile = Join-Path $targetDir "${hostname}_${timestamp}.json"
}

$txtLines = New-Object System.Collections.Generic.List[string]
function Add-Txt {
    param([string]$Line)
    $txtLines.Add($Line)
}

Add-Txt "==== DXSO ENTERPRISE ENDPOINT AUDIT START ===="
Add-Txt "Hostname  : $hostname"
Add-Txt "Date      : $(Get-Date -Format 'o')"
Add-Txt "Mode      : $Mode"
Add-Txt "ExecUser  : $env:USERDOMAIN\$env:USERNAME"

# ================= 1. SYSTEM, DOMAIN & VDI ROLE =================
$osInfo   = Get-CimInstance Win32_OperatingSystem
$compInfo = Get-CimInstance Win32_ComputerSystem
$biosInfo = Get-CimInstance Win32_BIOS

$isDomainJoined = [bool]$compInfo.PartOfDomain
$domainName     = $compInfo.Domain
$isVirtual      = ($compInfo.Manufacturer -match "VMware|Microsoft|QEMU|Xen|VirtualBox|Parallels|Nutanix") -or
                  ($compInfo.Model -match "Virtual|VMware|HVM|KVM")
$isServerOS     = ($osInfo.ProductType -ne 1)
$termService    = Get-Service -Name "TermService"
$vdiServices    = Get-Service | Where-Object { $_.Name -match "BrokerAgent|Citrix|Horizon|WSNM|pcoip|VDA" -and $_.Status -eq "Running" } | Select-Object -ExpandProperty Name
$isVdiHost      = ($vdiServices.Count -gt 0) -or ($isServerOS -and $termService.Status -eq "Running")

$activeSessions = @()
try {
    $qOut = & qwinsta 2>$null
    if ($qOut) { $activeSessions = @($qOut | Where-Object { $_ -match "Active|Disc" }) }
} catch {}

Add-Txt ""
Add-Txt "==== SYSTEM & ROLE ===="
Add-Txt "OS           : $($osInfo.Caption) ($($osInfo.Version), $($osInfo.OSArchitecture))"
Add-Txt "DomainJoined : $isDomainJoined ($domainName)"
Add-Txt "Manufacturer : $($compInfo.Manufacturer) | Model: $($compInfo.Model) | Virtual: $isVirtual"
Add-Txt "ServerOS     : $isServerOS | VDI/RDS Role: $isVdiHost ($($vdiServices -join ', '))"

# ================= 2. ACTIVATION & KMS HYGIENE =================
$winActivationStatus = "Unknown"
$kmsHost = ""
$isSuspiciousKms = $false

try {
    $winProduct = Get-CimInstance SoftwareLicensingProduct | Where-Object { $_.PartialProductKey -and $_.Name -like "*Windows*" } | Select-Object -First 1
    $kmsHost = (Get-CimInstance SoftwareLicensingService).KeyManagementServiceMachine
    if ($winProduct) {
        $isKms = (-not [string]::IsNullOrWhiteSpace($kmsHost)) -or ($winProduct.Description -like "*KMS*")
        if ($winProduct.LicenseStatus -eq 1) {
            if ($isKms) {
                $isLoopbackOrPublic = ($kmsHost -match "^127\.|^0\.0\.0\.0|lotro|kms\d*\.")
                if ($isLoopbackOrPublic -or (-not $InternalKmsExpected -and -not $isDomainJoined)) {
                    $winActivationStatus = "Suspicious / Unverified KMS ($kmsHost)"
                    $isSuspiciousKms = $true
                } else {
                    $winActivationStatus = "Enterprise KMS Activated ($kmsHost)"
                }
            } else {
                $winActivationStatus = "Licensed ($($winProduct.Description))"
            }
        } else {
            $winActivationStatus = "Unlicensed / Grace (Status: $($winProduct.LicenseStatus))"
        }
    }
} catch {}

$officeLicenses = @()
$c2rFound = Test-Path "HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration"
$officeCandidates = @(
    "$env:ProgramFiles\Microsoft Office\Office16",
    "${env:ProgramFiles(x86)}\Microsoft Office\Office16",
    "$env:ProgramFiles\Microsoft Office\root\Office16",
    "${env:ProgramFiles(x86)}\Microsoft Office\root\Office16",
    "$env:ProgramFiles\Microsoft Office\Office15",
    "${env:ProgramFiles(x86)}\Microsoft Office\Office15"
)
foreach ($p in $officeCandidates) {
    $ospp = Join-Path $p "OSPP.VBS"
    if (Test-Path $ospp) {
        $rawOspp = (& cscript.exe //NoLogo "$ospp" /dstatus 2>&1) -join "`n"
        foreach ($block in ($rawOspp -split "---------------------------------------")) {
            if ($block -match "LICENSE NAME:\s*(.*)") {
                $ln = $Matches[1].Trim()
                $ls = if ($block -match "LICENSE STATUS:\s*(.*)") { $Matches[1].Trim() } else { "Unknown" }
                $officeLicenses += @{ name = $ln; status = $ls }
            }
        }
    }
}
if ($c2rFound -and $officeLicenses.Count -eq 0) {
    $c2rProps = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration"
    $officeLicenses += @{ name = "Microsoft 365 / Click-to-Run ($($c2rProps.ProductReleaseIds))"; status = "Version $($c2rProps.VersionToReport)" }
}

Add-Txt ""
Add-Txt "==== ACTIVATION ===="
Add-Txt "Windows : $winActivationStatus"
Add-Txt "Office  : $(($officeLicenses | ForEach-Object { "$($_.name) [$($_.status)]" }) -join '; ')"

# ================= 3. SECURITY POSTURE (HARDENING) =================
$fwProfiles = @(Get-NetFirewallProfile | ForEach-Object {
    @{ name = $_.Name; enabled = [bool]$_.Enabled; default_inbound = [string]$_.DefaultInboundAction }
})
$defender = Get-MpComputerStatus
$defenderState = if ($defender) {
    @{
        av_enabled          = [bool]$defender.AntivirusEnabled
        realtime_protection = [bool]$defender.RealTimeProtectionEnabled
        tamper_protection   = [bool]$defender.IsTamperProtected
        sig_age_days        = [int]$defender.AntivirusSignatureAge
    }
} else { @{ av_enabled = $false; realtime_protection = $false; tamper_protection = $false; sig_age_days = -1 } }

# BitLocker status
$bitlockerVols = @()
try {
    if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
        $bitlockerVols = @(Get-BitLockerVolume | ForEach-Object {
            @{ mount = $_.MountPoint; protection_status = [string]$_.ProtectionStatus; encryption_pct = $_.EncryptionPercentage }
        })
    } else {
        $bde = (& manage-bde -status C: 2>$null) -join "`n"
        $prot = if ($bde -match "Protection Status:\s*(.*)") { $Matches[1].Trim() } else { "Unknown" }
        $bitlockerVols = @(@{ mount = "C:"; protection_status = $prot; encryption_pct = $null })
    }
} catch {}

# TPM & Secure Boot
$tpmPresent = $false; $tpmReady = $false
try {
    $tpm = Get-Tpm
    if ($tpm) { $tpmPresent = [bool]$tpm.TpmPresent; $tpmReady = [bool]$tpm.TpmReady }
} catch {}
$secureBoot = $null
try { $secureBoot = Confirm-SecureBootUEFI } catch {}

# SMBv1 & SMB Signing
$smbConfig = Get-SmbServerConfiguration
$smb1Enabled = if ($smbConfig) { [bool]$smbConfig.EnableSMB1Protocol } else { $false }
$smbSigningRequired = if ($smbConfig) { [bool]$smbConfig.RequireSecuritySignature } else { $false }

# LLMNR, UAC, LAPS, Credential Guard, PowerShell Logging, RDP
$llmnrVal = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient").EnableMulticast
$llmnrDisabled = ($llmnrVal -eq 0)

$uacVal = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System").EnableLUA
$uacEnabled = ($uacVal -eq 1)

$lapsInstalled = (Test-Path "$env:ProgramFiles\LAPS\CSE\AdmPwd.dll") -or
                 ((Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS").BackupDirectory -ne $null)

$credGuard = ((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa").LsaCfgFlags -ge 1)
$psLogging = ((Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging").EnableScriptBlockLogging -eq 1)
$rdpDisabled = ((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server").fDenyTSConnections -eq 1)
$nlaRequired = ((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp").UserAuthentication -eq 1)

# Shares & risky ACLs
$shares = @()
foreach ($sh in (Get-SmbShare | Where-Object { $_.Name -notin @("IPC$") })) {
    $accessList = @()
    try {
        $accessList = @(Get-SmbShareAccess -Name $sh.Name | ForEach-Object { "$($_.AccountName):$($_.AccessRight)" })
    } catch {}
    $riskyAcl = ($accessList -match "Everyone:(Full|Change)" -or $accessList -match "Authenticated Users:Full")
    $shares += @{ name = $sh.Name; path = $sh.Path; access = $accessList; risky_acl = [bool]$riskyAcl }
}

# Unquoted service paths (excluding Windows/System32)
$unquotedServices = @()
Get-CimInstance Win32_Service | ForEach-Object {
    $pn = $_.PathName
    if ($pn -and -not $pn.StartsWith('"') -and $pn -notmatch "^C:\\Windows\\" -and $pn -match "^[A-Za-z]:\\[^\s]*\s+.*\.exe") {
        $unquotedServices += @{ name = $_.Name; path = $pn; start_mode = $_.StartMode }
    }
}

# Local users & administrators
$localUsers = @(Get-LocalUser | ForEach-Object {
    @{ name = $_.Name; enabled = [bool]$_.Enabled; password_required = [bool]$_.PasswordRequired; last_logon = if ($_.LastLogon) { $_.LastLogon.ToString("o") } else { $null } }
})
$localAdmins = @(Get-LocalGroupMember -Group "Administrators" | ForEach-Object { $_.Name })

# Patches
$hotfixes = @(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 30 | ForEach-Object {
    @{ id = $_.HotFixID; description = $_.Description; installed_on = if ($_.InstalledOn) { $_.InstalledOn.ToString("yyyy-MM-dd") } else { "" } }
})

# Installed Software (64-bit, 32-bit, HKCU)
function Get-RegApps {
    param($baseKey)
    $list = @()
    if (-not $baseKey) { return $list }
    foreach ($subName in $baseKey.GetSubKeyNames()) {
        try {
            $sk = $baseKey.OpenSubKey($subName)
            $dn = $sk.GetValue("DisplayName")
            if ($dn -and $dn.Trim() -ne "") {
                $list += @{ name = $dn.Trim(); version = [string]$sk.GetValue("DisplayVersion"); publisher = [string]$sk.GetValue("Publisher") }
            }
        } catch {}
    }
    return $list
}
$apps = @()
$apps += Get-RegApps ([Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64).OpenSubKey("SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"))
$apps += Get-RegApps ([Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry32).OpenSubKey("SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"))
$apps += Get-RegApps ([Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"))
$apps = @($apps | Sort-Object { $_.name } -Unique)

# ================= 4. NETWORK & PHASE 5 BROWSER SECURITY =================
$dnsServers = @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses.Count -gt 0 } | ForEach-Object {
    @{ interface = $_.InterfaceAlias; servers = @($_.ServerAddresses) }
})
$wifiProfiles = @((& netsh wlan show profiles 2>$null) | Where-Object { $_ -match "All User Profile\s*:\s*(.+)" } | ForEach-Object { $Matches[1].Trim() })

# Inspect ALL user profiles (critical when executed as SYSTEM via GPO/WinRM!)
$browserData = @{
    proxy_settings = @()
    extensions     = @()
    domain_counts  = @{}
}
$proxyProps = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
if ($proxyProps) {
    $browserData.proxy_settings += @{
        user            = $env:USERNAME
        proxy_enable    = [bool]$proxyProps.ProxyEnable
        proxy_server    = [string]$proxyProps.ProxyServer
        auto_config_url = [string]$proxyProps.AutoConfigURL
    }
}

$userDirs = Get-ChildItem "C:\Users" -Directory | Where-Object { $_.Name -notin @("Public", "Default", "Default User", "All Users") }
$sqliteExe = if ($PSScriptRoot) { Join-Path $PSScriptRoot "sqlite3.exe" } else { "" }

foreach ($ud in $userDirs) {
    $localApp = Join-Path $ud.FullName "AppData\Local"
    $browserPaths = @(
        @{ Name = "Chrome"; Path = Join-Path $localApp "Google\Chrome\User Data" },
        @{ Name = "Edge";   Path = Join-Path $localApp "Microsoft\Edge\User Data" },
        @{ Name = "Brave";  Path = Join-Path $localApp "BraveSoftware\Brave-Browser\User Data" }
    )
    foreach ($bp in $browserPaths) {
        if (-not (Test-Path $bp.Path)) { continue }
        $profDirs = Get-ChildItem $bp.Path -Directory | Where-Object { $_.Name -eq "Default" -or $_.Name -like "Profile*" }
        foreach ($pd in $profDirs) {
            # Extensions (pure PowerShell, no sqlite3.exe required!)
            $extDir = Join-Path $pd.FullName "Extensions"
            if (Test-Path $extDir) {
                foreach ($ext in (Get-ChildItem $extDir -Directory)) {
                    $extName = $ext.Name
                    $manifest = Get-ChildItem $ext.FullName -Recurse -Filter "manifest.json" | Select-Object -First 1
                    $perms = @()
                    if ($manifest) {
                        try {
                            $mj = Get-Content $manifest.FullName -Raw | ConvertFrom-Json
                            if ($mj.name -and -not $mj.name.StartsWith("__MSG_")) { $extName = $mj.name }
                            if ($mj.permissions) { $perms = @($mj.permissions) }
                        } catch {}
                    }
                    $browserData.extensions += @{
                        user = $ud.Name; browser = $bp.Name; profile = $pd.Name
                        id = $ext.Name; name = $extName; permissions = $perms
                    }
                }
            }
            # Optional browser history domain stats if sqlite3.exe is available
            if (-not $SkipBrowserHistory -and $sqliteExe -and (Test-Path $sqliteExe)) {
                $histDb = Join-Path $pd.FullName "History"
                if (Test-Path $histDb) {
                    $tmpDb = Join-Path $env:TEMP "dxso_hist_$($ud.Name)_$($bp.Name).db"
                    try {
                        Copy-Item $histDb $tmpDb -Force
                        $urls = & $sqliteExe $tmpDb "SELECT url FROM urls LIMIT 500;" 2>$null
                        foreach ($u in $urls) {
                            if ($u -match "^https?://([^/]+)") {
                                $dom = $Matches[1].ToLower() -replace "^www\.", ""
                                if ($browserData.domain_counts.ContainsKey($dom)) { $browserData.domain_counts[$dom]++ }
                                else { $browserData.domain_counts[$dom] = 1 }
                            }
                        }
                    } catch {}
                    finally { Remove-Item $tmpDb -Force -ErrorAction SilentlyContinue }
                }
            }
        }
    }
}

# ================= 5. ASSEMBLE STRUCTURED JSON =================
$payload = @{
    schema_version    = "2.0"
    hostname          = $hostname
    collected_at      = (Get-Date).ToString("o")
    collection_mode   = $Mode
    system            = @{
        os                 = $osInfo.Caption
        version            = $osInfo.Version
        architecture       = $osInfo.OSArchitecture
        domain_joined      = $isDomainJoined
        domain             = $domainName
        manufacturer       = $compInfo.Manufacturer
        model              = $compInfo.Model
        bios_version       = $biosInfo.SMBIOSBIOSVersion
        is_virtual         = $isVirtual
        is_server_os       = $isServerOS
        is_vdi_or_rds      = $isVdiHost
        vdi_services       = @($vdiServices)
        active_sessions    = $activeSessions.Count
    }
    activation        = @{
        windows_status    = $winActivationStatus
        kms_host          = $kmsHost
        suspicious_kms    = $isSuspiciousKms
        office_licenses   = @($officeLicenses)
    }
    hardening         = @{
        firewall_profiles     = $fwProfiles
        defender              = $defenderState
        bitlocker             = $bitlockerVols
        tpm_present           = $tpmPresent
        tpm_ready             = $tpmReady
        secure_boot           = $secureBoot
        smb1_enabled          = $smb1Enabled
        smb_signing_required  = $smbSigningRequired
        llmnr_disabled        = $llmnrDisabled
        uac_enabled           = $uacEnabled
        laps_installed        = $lapsInstalled
        credential_guard      = $credGuard
        ps_script_logging     = $psLogging
        rdp_enabled           = (-not $rdpDisabled)
        rdp_nla_required      = $nlaRequired
    }
    identity          = @{
        local_users  = $localUsers
        local_admins = $localAdmins
    }
    shares            = $shares
    unquoted_services = $unquotedServices
    recent_hotfixes   = $hotfixes
    installed_apps    = $apps
    network           = @{
        dns_servers   = $dnsServers
        wifi_profiles = $wifiProfiles
    }
    browser_security  = $browserData
}

Add-Txt ""
Add-Txt "==== HARDENING SUMMARY ===="
Add-Txt "Firewall      : $(($fwProfiles | ForEach-Object { "$($_.name)=$($_.enabled)" }) -join ', ')"
Add-Txt "Defender RT   : $($defenderState.realtime_protection) (Tamper=$($defenderState.tamper_protection))"
Add-Txt "BitLocker     : $(($bitlockerVols | ForEach-Object { "$($_.mount):$($_.protection_status)" }) -join ', ')"
Add-Txt "SMBv1 Enabled : $smb1Enabled | SMB Signing Required: $smbSigningRequired"
Add-Txt "LLMNR Disabled: $llmnrDisabled | UAC: $uacEnabled | LAPS: $lapsInstalled | CredGuard: $credGuard"
Add-Txt "RDP Enabled   : $(-not $rdpDisabled) (NLA=$nlaRequired)"
Add-Txt "Installed Apps: $($apps.Count) | Local Admins: $($localAdmins -join ', ')"
Add-Txt "Browser Exts  : $($browserData.extensions.Count)"
Add-Txt "==== DXSO ENTERPRISE ENDPOINT AUDIT END ===="

$jsonText = $payload | ConvertTo-Json -Depth 6

if ($EmitStdoutJson) {
    Write-Output "@@@ DXSO_JSON_START @@@"
    Write-Output $jsonText
    Write-Output "@@@ DXSO_JSON_END @@@"
} else {
    $txtLines | Out-File -FilePath $outputFile -Encoding UTF8
    $jsonText | Out-File -FilePath $JsonOutFile -Encoding UTF8
    Write-Host "[+] Audit saved:" -ForegroundColor Green
    Write-Host "    TXT : $outputFile"
    Write-Host "    JSON: $JsonOutFile"
}
