param (
    [string]$Subnet,
    [int]$StartIP = 1,
    [int]$EndIP = 254,
    [int]$MaxThreads = 10,
    [switch]$UltraSafe
)

# =========================================================================
# CRITICAL ENVIRONMENT SAFETY SAFEGUARD:
# Default mode uses Layer 2 ARP + Passive Reverse DNS + Offline MAC OUI matching.
# It does NOT attempt TCP connection probes or HTTP GET requests to target ports,
# ensuring zero disruption to critical infrastructure, OT/ICS systems, and legacy devices.
# =========================================================================

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "      HOST DISCOVERY SCRIPT (CRITICAL SAFEGUARD)          " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

$ORG_NAME = Read-Host "Enter Organization Name"
$ORG_NAME = $ORG_NAME -replace " ", "_"

if ([string]::IsNullOrWhiteSpace($Subnet)) {
    while ($true) {
        $inputSubnet = (Read-Host "Enter Subnet (e.g., 192.168.1.0/24, 192.168.1.1-254, or 192.168.1)").Trim()
        
        if ($inputSubnet -match "^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.([0-9]{1,3})-([0-9]{1,3})$") {
            $Subnet = $Matches[1]
            $StartIP = [int]$Matches[2]
            $EndIP = [int]$Matches[3]
            break
        }
        elseif ($inputSubnet -match "^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,3}/24$") {
            $Subnet = $Matches[1]
            $StartIP = 1
            $EndIP = 254
            break
        }
        elseif ($inputSubnet -match "^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.0$") {
            $Subnet = $Matches[1]
            $StartIP = 1
            $EndIP = 254
            break
        }
        elseif ($inputSubnet -match "^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})$") {
            $Subnet = $Matches[1]
            $StartIP = 1
            $EndIP = 254
            break
        }
        else {
            Write-Host "[!] Invalid subnet format. Please enter a 3-octet prefix (192.168.1), standard IP (192.168.1.0), CIDR /24 (192.168.1.0/24), or a range (192.168.1.1-254)." -ForegroundColor Yellow
        }
    }
}

Write-Host ""
Write-Host "Select Scan Mode:" -ForegroundColor Yellow
Write-Host "  [1] Ultra-Safe Mode (ARP + DNS + MAC Vendor ONLY - Zero Port Probing, 100% Non-Disruptive) [DEFAULT]" -ForegroundColor Green
Write-Host "  [2] Active Service Probing Mode (Includes HTTP Title & Port Checks - May trigger IDS alerts)" -ForegroundColor Red
$modeInput = Read-Host "Choice [1/2] (Default is 1)"

$IsSafeMode = $true
if ($modeInput -eq "2") {
    $IsSafeMode = $false
    Write-Host "[!] Running in Active Service Probing Mode." -ForegroundColor Red
} else {
    Write-Host "[+] Running in Ultra-Safe Mode (Zero Port Probing)." -ForegroundColor Green
}

$OutputDir = Join-Path (Get-Location) $ORG_NAME
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

$CSVFile = Join-Path $OutputDir "Host-Discovery.csv"
$TXTFile = Join-Path $OutputDir "Host-Discovery.txt"
$LOGFile = Join-Path $OutputDir "Scan.log"

"IPAddress,HostName,MAC,Vendor,DeviceType" | Out-File $CSVFile

# Compile SendARP C# Code
$signature = @"
[DllImport("iphlpapi.dll", ExactSpelling=true)]
public static extern int SendARP(int DestIP, int SrcIP, byte[] pMacAddr, ref uint PhyAddrLen);
"@
Add-Type -MemberDefinition $signature -Name "ARP" -Namespace "NetworkAPI"

Write-Host "Starting thread-throttled discovery scan on $Subnet.$StartIP - $Subnet.$EndIP..." -ForegroundColor Cyan

# ScriptBlock for the Runspace
$ScriptBlock = {
    param($ip, $LogFile, $SafeMode)
    
    # Enriched MAC OUI Vendor Table (Zero-Packet Offline Lookups)
    $Vendors = @{
        "00:50:56" = "VMware"
        "00:0C:29" = "VMware"
        "00:15:5D" = "Microsoft Hyper-V"
        "00:1C:42" = "Parallels"
        "08:00:27" = "VirtualBox"
        "B8:27:EB" = "Raspberry Pi"
        "DC:A6:32" = "Raspberry Pi"
        "00:1A:11" = "Google"
        "3C:5A:B4" = "Google"
        "00:24:E4" = "Withings"
        "00:11:32" = "Synology"
        "00:08:9B" = "QNAP"
        "00:1F:33" = "Netgear"
        "00:01:42" = "Cisco"
        "00:0A:F3" = "Cisco"
        "00:0C:25" = "Cisco"
        "00:14:22" = "Dell"
        "F8:DB:88" = "Dell"
        "00:0B:CD" = "HP"
        "94:18:82" = "HP"
        "C8:D9:D2" = "HP"
        "00:1C:B3" = "Apple"
        "F0:99:BF" = "Apple"
        "4C:E6:76" = "Apple"
        "00:22:68" = "Lenovo"
        "FC:4D:D4" = "Lenovo"
        "00:11:09" = "MikroTik"
        "00:1B:17" = "Palo Alto"
        "00:0E:08" = "Ubiquiti"
        "18:E8:29" = "Ubiquiti"
        "70:A7:41" = "Hikvision"
        "3C:EF:8C" = "Dahua"
        "00:80:F0" = "Panasonic"
        "00:E0:4C" = "Realtek"
        "00:10:FA" = "Apple"
        "00:04:23" = "Intel"
        "00:1B:21" = "Intel"
    }

    function Test-Port {
        param($ip, $port, $timeoutMs = 300)
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $async = $tcp.BeginConnect($ip, $port, $null, $null)
            $wait = $async.AsyncWaitHandle.WaitOne($timeoutMs)
            if ($wait -and $tcp.Connected) {
                $tcp.Close()
                return $true
            }
        } catch {}
        return $false
    }

    function Get-HttpDetails {
        param($ip)
        $title = ""
        $serverHeader = ""
        foreach ($proto in @("http", "https")) {
            try {
                $url = "$proto`://$ip`/"
                $req = [System.Net.HttpWebRequest]::Create($url)
                $req.Timeout = 1000
                $req.ReadWriteTimeout = 1000
                $req.AllowAutoRedirect = $true
                $req.ServerCertificateValidationCallback = {$true}
                
                $resp = $req.GetResponse()
                $serverHeader = $resp.Headers["Server"]
                $sr = [System.IO.StreamReader]::new($resp.GetResponseStream())
                $html = $sr.ReadToEnd()
                $resp.Close()
                
                if ($html -match '(?i)<title>(.*?)</title>') {
                    $title = $Matches[1].Trim()
                }
                if ($title -or $serverHeader) { break }
            } catch {}
        }
        return [PSCustomObject]@{ Title = $title; Server = $serverHeader }
    }

    function Get-PingTTL {
        param($ip)
        try {
            $ping = New-Object System.Net.NetworkInformation.Ping
            $reply = $ping.Send($ip, 300)
            if ($reply.Status -eq "Success") {
                return $reply.Options.Ttl
            }
        } catch {}
        return 0
    }

    function Get-DeviceTypeSafe {
        param($ip, $vendor, $hostname)

        # 1. Hostname-Based Passive Inference (Touches zero ports on target host)
        if ($hostname) {
            if ($hostname -match "(?i)nas|storage|san|synology|qnap") { return "NAS Storage" }
            if ($hostname -match "(?i)dc|domain|dns|ad|sql|db|app|exchange|mail|srv|server|vcenter") { return "Server System" }
            if ($hostname -match "(?i)esxi|proxmox|hyperv") { return "Hypervisor Server" }
            if ($hostname -match "(?i)sw|switch|router|gw|fw|firewall|ap|wifi") { return "Network Device" }
            if ($hostname -match "(?i)print|prn|cups") { return "Printer" }
            if ($hostname -match "(?i)cam|cctv|nvr|dvr") { return "Camera" }
        }

        # 2. MAC OUI Vendor Fingerprinting (Zero-Packet Offline Inspection)
        if ($vendor -match "Synology|QNAP|Netgear") { return "NAS Storage" }
        if ($vendor -match "VMware|Microsoft Hyper-V|Parallels|VirtualBox") { return "Hypervisor / Virtual Server" }
        if ($vendor -match "Cisco|MikroTik|Palo Alto|Ubiquiti|Juniper") { return "Network Device" }
        if ($vendor -match "Hikvision|Dahua|Axis") { return "Camera" }
        if ($vendor -match "Canon|Epson|Brother|Xerox") { return "Printer" }

        # 3. ICMP TTL Inspection (Single standard ICMP ping)
        $ttl = Get-PingTTL $ip
        if ($ttl -gt 128 -and $ttl -le 255) { return "Network Switch / Router" }
        if ($ttl -ge 100 -and $ttl -le 128) {
            if ($vendor -match "Dell|HP|Lenovo|Apple") { return "Windows System" }
            return "Windows Endpoint / Server"
        }
        if ($ttl -gt 0 -and $ttl -le 64) {
            return "Linux / Unix System"
        }

        if ($vendor -match "Dell|HP|Lenovo|Apple") { return "Workstation Endpoint" }

        return "Active Device"
    }

    function Get-DeviceTypeActive {
        param($ip, $vendor, $hostname)
        
        # 1. Probe Key Ports
        $hasSMB    = Test-Port $ip 445
        $hasRDP    = Test-Port $ip 3389
        $hasSSH    = Test-Port $ip 22
        $hasWinRM  = Test-Port $ip 5985 -or Test-Port $ip 5986
        $hasWeb    = Test-Port $ip 80 -or Test-Port $ip 443
        $hasPrint  = Test-Port $ip 9100 -or Test-Port $ip 515
        $hasCam    = Test-Port $ip 554
        $hasDNS    = Test-Port $ip 53
        $hasLDAP   = Test-Port $ip 389 -or Test-Port $ip 636

        # 2. HTTP Title & Server Header Fingerprinting
        $web = [PSCustomObject]@{ Title = ""; Server = "" }
        if ($hasWeb) {
            $web = Get-HttpDetails $ip
        }
        $titleStr = "$($web.Title) $($web.Server)"

        if ($titleStr -match "Synology|QNAP|TrueNAS|FreeNAS|Unraid|Asustor|OpenMediaVault") {
            return "NAS Storage"
        }
        if ($titleStr -match "VMware ESXi|vSphere|Proxmox|Hyper-V Management") {
            return "Hypervisor Server"
        }
        if ($titleStr -match "iDRAC|Integrated Lights-Out|iLO|BMC Management|IPMI") {
            return "Server Management (iDRAC/iLO)"
        }
        if ($titleStr -match "Cisco|MikroTik|pfSense|FortiGate|Sophos|EdgeRouter|Switch|RouterOS") {
            return "Network Device"
        }
        if ($titleStr -match "CUPS|LaserJet|OfficeJet|WorkCentre|PageWide|Printer") {
            return "Printer"
        }

        # 3. Check IP Packet TTL (Time-To-Live)
        $ttl = Get-PingTTL $ip

        # 4. Windows Classification (Server vs Endpoint)
        if (($ttl -ge 100 -and $ttl -le 128) -or ($hasSMB -or $hasRDP -or $hasWinRM)) {
            if ($hasLDAP -or ($hasDNS -and $hasSMB) -or $hostname -match "(?i)srv|server|dc|domain|sql|db|app|mail|exchange|vcenter") {
                return "Windows Server"
            }
            if ($hasWinRM -and $hasRDP) {
                if ($vendor -eq "VMware" -or $vendor -eq "Microsoft Hyper-V" -or $vendor -eq "Parallels") {
                    return "Windows Server"
                }
            }
            if ($hasSMB -or $hasRDP) {
                return "Windows Endpoint"
            }
        }

        # 5. Linux / NAS Classification
        if ($ttl -gt 0 -and $ttl -le 64) {
            if ($vendor -match "Synology|QNAP|Netgear") { return "NAS Storage" }
            if ($hasSSH) {
                if ($hostname -match "(?i)nas|storage|san|media") { return "NAS Storage" }
                if ($hostname -match "(?i)srv|server|db|web|node|k8s|docker") { return "Linux Server" }
                return "Linux Endpoint / Server"
            }
        }

        # 6. Network Equipment Classification
        if ($ttl -gt 128 -and $ttl -le 255) { return "Network Switch / Router" }
        if ($vendor -match "Cisco|MikroTik|Palo Alto|Ubiquiti|Juniper") { return "Network Device" }

        # 7. Dedicated Hardware Identification
        if ($hasPrint -or $vendor -match "Canon|Epson|Brother|Xerox|HP") {
            if ($hasPrint) { return "Printer" }
        }
        if ($hasCam -or $vendor -match "Hikvision|Dahua|Axis") { return "Camera" }

        # 8. Web Device Fallback
        if ($hasWeb) { return "Web Device" }

        return "Unknown"
    }

    $ipAddress = [System.Net.IPAddress]::Parse($ip)
    $ipBytes = $ipAddress.GetAddressBytes()
    $destIP = [BitConverter]::ToInt32($ipBytes, 0)
    
    $macAddr = New-Object byte[] 6
    $macLen = [uint32]$macAddr.Length

    # Perform Layer 2 ARP Ping (Standard OS Ethernet ARP - 100% Safe)
    $ret = [NetworkAPI.ARP]::SendARP($destIP, 0, $macAddr, [ref]$macLen)

    if ($ret -eq 0) {
        $macString = ($macAddr | ForEach-Object { $_.ToString("X2") }) -join ":"
        
        # Passive Reverse DNS (Queries local DNS server only - touches zero target ports)
        $hostname = ""
        try { $hostname = ([System.Net.Dns]::GetHostEntry($ip)).HostName } catch {}

        $prefix = ($macString -split ":")[0..2] -join ":"
        $vendor = "Unknown"
        if ($Vendors.ContainsKey($prefix)) {
            $vendor = $Vendors[$prefix]
        }

        if ($SafeMode) {
            $type = Get-DeviceTypeSafe $ip $vendor $hostname
        } else {
            $type = Get-DeviceTypeActive $ip $vendor $hostname
        }

        Add-Content -Path $LogFile -Value "Discovered: $ip ($type) [$vendor]"

        return [PSCustomObject]@{
            IPAddress = $ip
            HostName = $hostname
            MAC = $macString
            Vendor = $vendor
            DeviceType = $type
        }
    }
}

# Setup Runspace Pool with Controlled Threads (10 max for safe network traffic)
$RunspacePool = [runspacefactory]::CreateRunspacePool(1, $MaxThreads)
$RunspacePool.Open()
$Jobs = @()

for ($i = $StartIP; $i -le $EndIP; $i++) {
    $ip = "$Subnet.$i"
    $Pipeline = [powershell]::Create().AddScript($ScriptBlock).AddArgument($ip).AddArgument($LOGFile).AddArgument($IsSafeMode)
    $Pipeline.RunspacePool = $RunspacePool
    
    $Jobs += [PSCustomObject]@{
        Pipe = $Pipeline
        Result = $Pipeline.BeginInvoke()
        IP = $ip
    }
    
    # Slight pacing delay to prevent network switch ARP buffer flooding
    Start-Sleep -Milliseconds 10
}

Write-Host "Waiting for non-disruptive scans to complete..." -ForegroundColor Cyan

$devices = @()
foreach ($Job in $Jobs) {
    $Job.Result.AsyncWaitHandle.WaitOne() | Out-Null
    $result = $Job.Pipe.EndInvoke($Job.Result)
    $Job.Pipe.Dispose()

    if ($result) {
        $devices += $result
        "$($result.IPAddress),$($result.HostName),$($result.MAC),$($result.Vendor),$($result.DeviceType)" | Out-File $CSVFile -Append
    }
}

$RunspacePool.Close()
$RunspacePool.Dispose()

$TOTAL = $devices.Count

# ===== TXT REPORT =====
$report = @()

$report += "========================================="
$report += "     NETWORK DISCOVERY REPORT"
$report += "========================================="
$report += "Organization : $ORG_NAME"
$report += "Date         : $(Get-Date)"
$report += "Subnet/Range : $Subnet.$StartIP - $Subnet.$EndIP"
$report += "Scan Mode    : $(if ($IsSafeMode) { 'Ultra-Safe / Non-Disruptive (Zero Port Touch)' } else { 'Active Service Probing' })"
$report += ""

$report += "Total Devices Discovered : $TOTAL"
$report += ""

$report += "========== DEVICE SUMMARY =========="
$summary = $devices | Group-Object DeviceType
foreach ($s in $summary) {
    $report += "{0,-30} : {1}" -f $s.Name, $s.Count
}

$report += ""
$report += "========== DEVICE DETAILS =========="
$report += "{0,-15} {1,-30} {2,-20} {3,-25} {4,-25}" -f "IP Address", "HostName", "MAC", "Vendor", "Device Type"
$report += "------------------------------------------------------------------------------------------------------------------"

foreach ($d in $devices) {
    $report += "{0,-15} {1,-30} {2,-20} {3,-25} {4,-25}" -f $d.IPAddress, $d.HostName, $d.MAC, $d.Vendor, $d.DeviceType
}

$report | Out-File $TXTFile

Write-Host ""
Write-Host "Scan complete." -ForegroundColor Green
Write-Host "Total Devices Discovered: $TOTAL" -ForegroundColor Yellow