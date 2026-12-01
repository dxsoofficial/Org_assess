param (
    [string]$OrgName,
    [string]$Subnet,
    [string]$TargetsFile,
    [ValidateSet("Safe", "Active")]
    [string]$Mode,
    [ValidateSet("cat6", "fiber")]
    [string]$NetTier = "cat6",
    [int]$MaxThreads = 0,
    [switch]$UltraSafe,
    [switch]$RoutedL3,
    [string]$OutputDir
)

# =========================================================================
# DXSO ENTERPRISE HOST DISCOVERY (WINDOWS / L2+L3 / TOPOLOGY-AWARE)
# Default Safe Mode: Layer 2 SendARP (on-link) + Passive rDNS + Offline OUI
#   + optional ICMP TTL (no TCP port probing on targets).
# Routed L3 Mode: Safe ICMP / Firewall-aware probe when crossing VLANs/VPN.
# Active Mode: Service port fingerprinting, HTTP title/header & role tagging.
# =========================================================================

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "   DXSO ENTERPRISE HOST DISCOVERY (SAFE & TOPOLOGY-AWARE) " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

if ([string]::IsNullOrWhiteSpace($OrgName)) {
    $OrgName = Read-Host "Enter Organization Name"
}
if ([string]::IsNullOrWhiteSpace($OrgName)) { $OrgName = "Unknown_Org" }
$OrgName = $OrgName -replace "\s+", "_"

# Determine Scan Mode
$IsSafeMode = $true
if ($UltraSafe) {
    $IsSafeMode = $true
} elseif ($Mode -eq "Active") {
    $IsSafeMode = $false
} elseif ($Mode -eq "Safe") {
    $IsSafeMode = $true
} else {
    Write-Host ""
    Write-Host "Select Scan Mode:" -ForegroundColor Yellow
    Write-Host "  [1] Ultra-Safe Mode (ARP/rDNS/OUI/ICMP ONLY - Zero Port Probing) [DEFAULT]" -ForegroundColor Green
    Write-Host "  [2] Active Service Probing Mode (Port + HTTP Banner Fingerprinting)" -ForegroundColor Red
    $modeInput = Read-Host "Choice [1/2] (Default is 1)"
    if ($modeInput -eq "2") { $IsSafeMode = $false }
}

# Thread / pacing budget based on network tier (cat6 vs fiber)
if ($MaxThreads -le 0) {
    $MaxThreads = if ($NetTier -eq "fiber") { 40 } else { 10 }
}
$PacingDelayMs = if ($NetTier -eq "fiber") { 2 } else { 12 }

function Expand-TargetSpec {
    param([string]$Spec)
    $Spec = $Spec.Trim()
    $ips = New-Object System.Collections.Generic.List[string]

    # Case 1: CIDR e.g. 192.168.1.0/24 or 10.10.0.0/22
    if ($Spec -match "^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})/([0-9]{1,2})$") {
        $baseIp = [System.Net.IPAddress]::Parse($Matches[1])
        $prefix = [int]$Matches[2]
        if ($prefix -lt 16 -or $prefix -gt 32) {
            throw "Prefix /$prefix unsupported (allowed: /16 to /32) to prevent accidental internet-scale scans."
        }
        $bytes = $baseIp.GetAddressBytes()
        [Array]::Reverse($bytes)
        $ipInt = [BitConverter]::ToUInt32($bytes, 0)
        $mask = if ($prefix -eq 0) { [uint32]0 } else { [uint32]([uint32]::MaxValue -shl (32 - $prefix)) }
        $netInt = $ipInt -band $mask
        $bcastInt = $netInt -bor (-bnot $mask)

        $start = if ($prefix -ge 31) { $netInt } else { $netInt + 1 }
        $end   = if ($prefix -ge 31) { $bcastInt } else { $bcastInt - 1 }
        for ($cur = $start; $cur -le $end; $cur++) {
            $b = [BitConverter]::GetBytes([uint32]$cur)
            [Array]::Reverse($b)
            $ips.Add(([System.Net.IPAddress]::new($b)).ToString())
        }
        return $ips
    }

    # Case 2: Last-octet range e.g. 192.168.1.10-120
    if ($Spec -match "^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.([0-9]{1,3})-([0-9]{1,3})$") {
        $p = $Matches[1]; $s = [int]$Matches[2]; $e = [int]$Matches[3]
        for ($i = $s; $i -le $e; $i++) { $ips.Add("$p.$i") }
        return $ips
    }

    # Case 3: 3-octet prefix e.g. 192.168.1 or 192.168.1.0
    if ($Spec -match "^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})(?:\.0)?$") {
        $p = $Matches[1]
        for ($i = 1; $i -le 254; $i++) { $ips.Add("$p.$i") }
        return $ips
    }

    # Case 4: Single IP
    if ($Spec -match "^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})$") {
        $ips.Add($Spec)
        return $ips
    }

    throw "Invalid target specification: $Spec"
}

$TargetSpecs = @()
if ($TargetsFile -and (Test-Path $TargetsFile)) {
    $TargetSpecs = Get-Content $TargetsFile | Where-Object { $_ -and -not $_.Trim().StartsWith("#") }
} elseif (-not [string]::IsNullOrWhiteSpace($Subnet)) {
    $TargetSpecs = $Subnet -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ }
} else {
    while ($true) {
        $inputSubnet = (Read-Host "Enter Subnet/Range/CIDR (e.g., 192.168.1.0/24, 10.0.0.0/22, 192.168.1.1-254)").Trim()
        try {
            $null = Expand-TargetSpec $inputSubnet
            $TargetSpecs = @($inputSubnet)
            break
        } catch {
            Write-Host "[!] $_" -ForegroundColor Yellow
        }
    }
}

$AllTargetIPs = New-Object System.Collections.Generic.List[string]
foreach ($spec in $TargetSpecs) {
    foreach ($ip in (Expand-TargetSpec $spec)) {
        $AllTargetIPs.Add($ip)
    }
}

# Detect local on-link IPv4 interfaces to determine L2 vs routed L3 automatically
$LocalNetworks = @()
try {
    $localAddrs = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -ne "127.0.0.1" }
    foreach ($addr in $localAddrs) {
        $ipBytes = ([System.Net.IPAddress]::Parse($addr.IPAddress)).GetAddressBytes()
        [Array]::Reverse($ipBytes)
        $ipInt = [BitConverter]::ToUInt32($ipBytes, 0)
        $mask = [uint32]([uint32]::MaxValue -shl (32 - [int]$addr.PrefixLength))
        $LocalNetworks += [PSCustomObject]@{
            Network = ($ipInt -band $mask)
            Mask    = $mask
        }
    }
} catch {}

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path (Get-Location) $OrgName
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

$CSVFile  = Join-Path $OutputDir "Host-Discovery.csv"
$JSONFile = Join-Path $OutputDir "Host-Discovery.json"
$TXTFile  = Join-Path $OutputDir "Host-Discovery.txt"
$LOGFile  = Join-Path $OutputDir "Scan.log"

"IPAddress,HostName,MAC,Vendor,DeviceType,DiscoveryMethod,IsVdiOrThinClient,IsInfrastructure" | Out-File $CSVFile -Encoding UTF8

# Load expanded OUI database from ../config/oui_vendors.json if present
$OuiTable = @{}
$ouiJsonPath = Join-Path (Split-Path $PSScriptRoot -Parent) "config\oui_vendors.json"
if (Test-Path $ouiJsonPath) {
    try {
        $rawOui = Get-Content $ouiJsonPath -Raw | ConvertFrom-Json
        foreach ($prop in $rawOui.PSObject.Properties) {
            $OuiTable[$prop.Name.ToUpper()] = @{
                Vendor = $prop.Value.vendor
                Role   = $prop.Value.role
            }
        }
    } catch {}
}

# Compile SendARP C# helper safely (avoid re-adding if already loaded in same session)
if (-not ("NetworkAPI.ARP" -as [type])) {
    $signature = @"
[DllImport("iphlpapi.dll", ExactSpelling=true)]
public static extern int SendARP(int DestIP, int SrcIP, byte[] pMacAddr, ref uint PhyAddrLen);
"@
    Add-Type -MemberDefinition $signature -Name "ARP" -Namespace "NetworkAPI"
}

Write-Host "[*] Scanning $($AllTargetIPs.Count) IPs | Mode: $(if ($IsSafeMode) {'Ultra-Safe'} else {'Active'}) | Tier: $NetTier ($MaxThreads threads)..." -ForegroundColor Cyan

$ScriptBlock = {
    param($ip, $LogFile, $SafeMode, $IsOnLink, $OuiTable)

    $BuiltinVendors = @{
        "00:50:56" = @{ Vendor = "VMware"; Role = "Hypervisor / Virtual Server" }
        "00:0C:29" = @{ Vendor = "VMware"; Role = "Hypervisor / Virtual Server" }
        "00:15:5D" = @{ Vendor = "Microsoft Hyper-V"; Role = "Hypervisor / Virtual Server" }
        "08:00:27" = @{ Vendor = "VirtualBox"; Role = "Hypervisor / Virtual Server" }
        "00:80:64" = @{ Vendor = "Wyse / Dell Thin Client"; Role = "Thin Client" }
        "00:E0:C5" = @{ Vendor = "IGEL / Thin Client"; Role = "Thin Client" }
        "00:13:95" = @{ Vendor = "NComputing"; Role = "Thin Client" }
        "B8:27:EB" = @{ Vendor = "Raspberry Pi"; Role = "Thin Client / IoT" }
        "DC:A6:32" = @{ Vendor = "Raspberry Pi"; Role = "Thin Client / IoT" }
        "00:11:32" = @{ Vendor = "Synology"; Role = "NAS Storage" }
        "00:08:9B" = @{ Vendor = "QNAP"; Role = "NAS Storage" }
        "00:01:42" = @{ Vendor = "Cisco"; Role = "Network Device" }
        "00:1B:17" = @{ Vendor = "Palo Alto"; Role = "Firewall / Security Appliance" }
        "00:09:0F" = @{ Vendor = "Fortinet"; Role = "Firewall / Security Appliance" }
        "00:0E:08" = @{ Vendor = "Ubiquiti"; Role = "Network Device" }
        "18:E8:29" = @{ Vendor = "Ubiquiti"; Role = "Network Device" }
        "00:14:22" = @{ Vendor = "Dell"; Role = "Workstation / Server" }
        "00:0B:CD" = @{ Vendor = "HP / HPE"; Role = "Workstation / Server" }
        "00:22:68" = @{ Vendor = "Lenovo"; Role = "Workstation / Server" }
        "00:1C:B3" = @{ Vendor = "Apple"; Role = "Workstation / Mobile" }
        "70:A7:41" = @{ Vendor = "Hikvision"; Role = "Camera" }
        "3C:EF:8C" = @{ Vendor = "Dahua"; Role = "Camera" }
    }

    function Test-Port {
        param($ip, $port, $timeoutMs = 350)
        $tcp = $null
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $async = $tcp.BeginConnect($ip, $port, $null, $null)
            $wait = $async.AsyncWaitHandle.WaitOne($timeoutMs)
            if ($wait -and $tcp.Connected) {
                $tcp.EndConnect($async)
                return $true
            }
        } catch {}
        finally {
            if ($tcp) { $tcp.Dispose() }
        }
        return $false
    }

    function Get-PingTTL {
        param($ip)
        $ping = $null
        try {
            $ping = New-Object System.Net.NetworkInformation.Ping
            $reply = $ping.Send($ip, 400)
            if ($reply.Status -eq "Success") {
                if ($reply.Options) { return [int]$reply.Options.Ttl }
                return 128
            }
        } catch {}
        finally {
            if ($ping) { $ping.Dispose() }
        }
        return 0
    }

    function Get-HttpDetails {
        param($ip)
        $title = ""
        $serverHeader = ""
        foreach ($proto in @("http", "https")) {
            $sr = $null
            $resp = $null
            try {
                $url = "$proto`://$ip/"
                $req = [System.Net.HttpWebRequest]::Create($url)
                $req.Timeout = 1000
                $req.ReadWriteTimeout = 1000
                $req.AllowAutoRedirect = $true
                $req.ServerCertificateValidationCallback = { $true }
                $resp = $req.GetResponse()
                $serverHeader = $resp.Headers["Server"]
                $sr = [System.IO.StreamReader]::new($resp.GetResponseStream())
                $html = $sr.ReadToEnd()
                if ($html -match '(?i)<title>(.*?)</title>') { $title = $Matches[1].Trim() }
                if ($title -or $serverHeader) { break }
            } catch {}
            finally {
                if ($sr) { $sr.Dispose() }
                if ($resp) { $resp.Close() }
            }
        }
        return [PSCustomObject]@{ Title = $title; Server = $serverHeader }
    }

    $macString = "Unknown"
    $discovered = $false
    $method = ""

    # L2 ARP when on-link
    if ($IsOnLink) {
        $ipAddress = [System.Net.IPAddress]::Parse($ip)
        $destIP = [BitConverter]::ToInt32($ipAddress.GetAddressBytes(), 0)
        $macAddr = New-Object byte[] 6
        $macLen = [uint32]$macAddr.Length
        $ret = [NetworkAPI.ARP]::SendARP($destIP, 0, $macAddr, [ref]$macLen)
        if ($ret -eq 0) {
            $macString = ($macAddr | ForEach-Object { $_.ToString("X2") }) -join ":"
            $discovered = $true
            $method = "L2-ARP"
        }
    }

    # L3 Routed discovery fallback (ICMP, plus minimal TCP probe only in Active mode)
    $ttl = 0
    if (-not $discovered) {
        $ttl = Get-PingTTL $ip
        if ($ttl -gt 0) {
            $discovered = $true
            $method = "L3-ICMP"
        } elseif (-not $SafeMode) {
            foreach ($probePort in @(445, 22, 3389, 80, 443)) {
                if (Test-Port $ip $probePort 250) {
                    $discovered = $true
                    $method = "L3-TCP:$probePort"
                    break
                }
            }
        }
    }

    if (-not $discovered) { return $null }

    $hostname = ""
    try { $hostname = ([System.Net.Dns]::GetHostEntry($ip)).HostName } catch {}

    $vendor = "Unknown"
    $vendorRole = ""
    if ($macString -ne "Unknown") {
        $prefix = ($macString -split ":")[0..2] -join ":"
        if ($OuiTable.ContainsKey($prefix)) {
            $vendor = $OuiTable[$prefix].Vendor
            $vendorRole = $OuiTable[$prefix].Role
        } elseif ($BuiltinVendors.ContainsKey($prefix)) {
            $vendor = $BuiltinVendors[$prefix].Vendor
            $vendorRole = $BuiltinVendors[$prefix].Role
        }
    }

    if ($ttl -eq 0) { $ttl = Get-PingTTL $ip }

    $openPorts = @()
    $type = "Active Device"

    if ($SafeMode) {
        if ($hostname -match "(?i)wyse|igel|thin|vdi|rds|citrix|horizon") { $type = "VDI / Thin Client" }
        elseif ($hostname -match "(?i)nas|storage|san|synology|qnap|truenas") { $type = "NAS Storage" }
        elseif ($hostname -match "(?i)esxi|proxmox|hyperv|vcenter") { $type = "Hypervisor Server" }
        elseif ($hostname -match "(?i)idrac|ilo|ipmi|bmc") { $type = "Server Management (OOB)" }
        elseif ($hostname -match "(?i)dc|domain|ad|sql|db|exchange|mail|srv|server") { $type = "Server System" }
        elseif ($hostname -match "(?i)sw|switch|router|gw|fw|firewall|ap|wifi") { $type = "Network Device" }
        elseif ($hostname -match "(?i)print|prn|cups") { $type = "Printer" }
        elseif ($hostname -match "(?i)cam|cctv|nvr|dvr") { $type = "Camera" }
        elseif ($vendorRole) { $type = $vendorRole }
        elseif ($ttl -gt 128 -and $ttl -le 255) { $type = "Network Switch / Router" }
        elseif ($ttl -ge 100 -and $ttl -le 128) { $type = "Windows Endpoint / Server" }
        elseif ($ttl -gt 0 -and $ttl -le 64) { $type = "Linux / Unix System" }
    } else {
        $checkPorts = @(22, 53, 80, 135, 161, 389, 443, 445, 515, 554, 636, 3389, 5900, 5985, 5986, 8080, 8443, 9100)
        foreach ($cp in $checkPorts) {
            if (Test-Port $ip $cp 250) { $openPorts += $cp }
        }
        $hasSMB   = 445 -in $openPorts
        $hasRDP   = 3389 -in $openPorts
        $hasSSH   = 22 -in $openPorts
        $hasWinRM = (5985 -in $openPorts) -or (5986 -in $openPorts)
        $hasWeb   = (80 -in $openPorts) -or (443 -in $openPorts)
        $hasPrint = (9100 -in $openPorts) -or (515 -in $openPorts)
        $hasCam   = 554 -in $openPorts
        $hasDNS   = 53 -in $openPorts
        $hasLDAP  = (389 -in $openPorts) -or (636 -in $openPorts)

        $web = if ($hasWeb) { Get-HttpDetails $ip } else { [PSCustomObject]@{ Title = ""; Server = "" } }
        $titleStr = "$($web.Title) $($web.Server)"

        if ($vendorRole -eq "Thin Client" -or $titleStr -match "(?i)IGEL|Wyse|ThinOS|NComputing|Citrix Workspace") { $type = "Thin Client" }
        elseif ($titleStr -match "(?i)Citrix|Horizon|RD Web|Remote Desktop") { $type = "VDI / RDS Server" }
        elseif ($titleStr -match "(?i)Synology|QNAP|TrueNAS|FreeNAS|OpenMediaVault") { $type = "NAS Storage" }
        elseif ($titleStr -match "(?i)VMware ESXi|vSphere|Proxmox|Hyper-V") { $type = "Hypervisor Server" }
        elseif ($titleStr -match "(?i)iDRAC|Integrated Lights-Out|iLO|BMC|IPMI") { $type = "Server Management (OOB)" }
        elseif ($titleStr -match "(?i)FortiGate|Palo Alto|pfSense|Sophos|SonicWall|RouterOS|MikroTik|Cisco|Switch") { $type = "Network / Firewall Device" }
        elseif ($hasPrint -or $titleStr -match "(?i)CUPS|LaserJet|OfficeJet|Printer") { $type = "Printer" }
        elseif ($hasCam -or $vendorRole -eq "Camera") { $type = "Camera" }
        elseif (($ttl -ge 100 -and $ttl -le 128) -or $hasSMB -or $hasRDP -or $hasWinRM) {
            if ($hasLDAP -or ($hasDNS -and $hasSMB) -or $hostname -match "(?i)srv|server|dc|domain|sql|db|vcenter") {
                $type = "Windows Server"
            } else {
                $type = "Windows Endpoint"
            }
        }
        elseif ($ttl -gt 0 -and $ttl -le 64) {
            $type = if ($hasSSH) { "Linux / Unix System" } else { "Linux / Appliance" }
        }
        elseif ($ttl -gt 128) { $type = "Network Switch / Router" }
        elseif ($vendorRole) { $type = $vendorRole }
    }

    $isVdiOrThin = ($type -match "(?i)Thin Client|VDI|RDS")
    $isInfra     = ($type -match "(?i)Network|Firewall|Switch|Hypervisor|NAS|OOB|Printer|Camera|Server")

    Add-Content -Path $LogFile -Value "Discovered: $ip ($type) [$vendor] via $method"

    return [PSCustomObject]@{
        IPAddress         = $ip
        HostName          = $hostname
        MAC               = $macString
        Vendor            = $vendor
        DeviceType        = $type
        DiscoveryMethod   = $method
        OpenPorts         = $openPorts
        IsVdiOrThinClient = $isVdiOrThin
        IsInfrastructure  = $isInfra
    }
}

$RunspacePool = [runspacefactory]::CreateRunspacePool(1, $MaxThreads)
$RunspacePool.Open()
$Jobs = @()

foreach ($ip in $AllTargetIPs) {
    $isOnLink = $false
    if (-not $RoutedL3) {
        try {
            $ipB = ([System.Net.IPAddress]::Parse($ip)).GetAddressBytes()
            [Array]::Reverse($ipB)
            $targetInt = [BitConverter]::ToUInt32($ipB, 0)
            foreach ($net in $LocalNetworks) {
                if (($targetInt -band $net.Mask) -eq $net.Network) {
                    $isOnLink = $true
                    break
                }
            }
        } catch {}
    }

    $Pipeline = [powershell]::Create().AddScript($ScriptBlock).AddArgument($ip).AddArgument($LOGFile).AddArgument($IsSafeMode).AddArgument($isOnLink).AddArgument($OuiTable)
    $Pipeline.RunspacePool = $RunspacePool
    $Jobs += [PSCustomObject]@{ Pipe = $Pipeline; Result = $Pipeline.BeginInvoke(); IP = $ip }
    Start-Sleep -Milliseconds $PacingDelayMs
}

Write-Host "Waiting for discovery jobs to complete..." -ForegroundColor Cyan

$devices = @()
foreach ($Job in $Jobs) {
    $Job.Result.AsyncWaitHandle.WaitOne() | Out-Null
    $result = $Job.Pipe.EndInvoke($Job.Result)
    $Job.Pipe.Dispose()

    if ($result) {
        $devices += $result
        $escapedHost = '"' + ($result.HostName -replace '"', '""') + '"'
        $escapedVendor = '"' + ($result.Vendor -replace '"', '""') + '"'
        "$($result.IPAddress),$escapedHost,$($result.MAC),$escapedVendor,$($result.DeviceType),$($result.DiscoveryMethod),$($result.IsVdiOrThinClient),$($result.IsInfrastructure)" | Out-File $CSVFile -Append -Encoding UTF8
    }
}

$RunspacePool.Close()
$RunspacePool.Dispose()

# Export structured JSON for downstream Python orchestrator & OpenVAS
$jsonOut = @{
    organization = $OrgName
    generated_at = (Get-Date).ToString("o")
    scan_mode    = if ($IsSafeMode) { "ultra_safe" } else { "active" }
    net_tier     = $NetTier
    targets      = $TargetSpecs
    total        = $devices.Count
    assets       = @($devices | ForEach-Object {
        @{
            ip                   = $_.IPAddress
            hostname             = $_.HostName
            mac                  = $_.MAC
            vendor               = $_.Vendor
            device_type          = $_.DeviceType
            discovery_method     = $_.DiscoveryMethod
            open_ports           = @($_.OpenPorts)
            is_vdi_or_thinclient = [bool]$_.IsVdiOrThinClient
            is_infrastructure    = [bool]$_.IsInfrastructure
        }
    })
}
$jsonOut | ConvertTo-Json -Depth 5 | Out-File $JSONFile -Encoding UTF8

# TXT Summary
$report = @(
    "=========================================",
    "   DXSO ENTERPRISE HOST DISCOVERY REPORT ",
    "=========================================",
    "Organization : $OrgName",
    "Date         : $(Get-Date)",
    "Targets      : $($TargetSpecs -join ', ')",
    "Scan Mode    : $(if ($IsSafeMode) { 'Ultra-Safe (Zero Port Probing)' } else { 'Active Service Probing' })",
    "Network Tier : $NetTier",
    "Total Hosts  : $($devices.Count)",
    "",
    "========== DEVICE SUMMARY =========="
)
foreach ($s in ($devices | Group-Object DeviceType)) {
    $report += ("{0,-32} : {1}" -f $s.Name, $s.Count)
}
$report += ""
$report += "========== DEVICE DETAILS =========="
$report += ("{0,-15} {1,-26} {2,-18} {3,-24} {4,-26} {5}" -f "IP Address", "HostName", "MAC", "Vendor", "Device Type", "Method")
$report += ("-" * 125)
foreach ($d in $devices) {
    $report += ("{0,-15} {1,-26} {2,-18} {3,-24} {4,-26} {5}" -f $d.IPAddress, $d.HostName, $d.MAC, $d.Vendor, $d.DeviceType, $d.DiscoveryMethod)
}
$report | Out-File $TXTFile -Encoding UTF8

Write-Host "[+] Discovery complete. Found $($devices.Count) hosts." -ForegroundColor Green
Write-Host "[+] Reports saved to: $OutputDir" -ForegroundColor Yellow
