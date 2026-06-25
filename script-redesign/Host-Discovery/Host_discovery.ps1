param (
    [string]$Subnet,
    [int]$StartIP = 1,
    [int]$EndIP = 254
)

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

Write-Host "Starting multithreaded ARP scan on $Subnet.$StartIP - $Subnet.$EndIP..." -ForegroundColor Cyan

# ScriptBlock for the Runspace
$ScriptBlock = {
    param($ip, $LogFile)
    
    # Static Vendor List (Common OUIs)
    $Vendors = @{
        "00:50:56" = "VMware"
        "00:0C:29" = "VMware"
        "00:15:5D" = "Microsoft"
        "00:1C:42" = "Parallels"
        "08:00:27" = "VirtualBox"
        "B8:27:EB" = "Raspberry Pi"
        "DC:A6:32" = "Raspberry Pi"
        "00:1A:11" = "Google"
        "3C:5A:B4" = "Google"
        "00:24:E4" = "Withings"
        "00:11:32" = "Synology"
        "00:01:42" = "Cisco"
        "00:0A:F3" = "Cisco"
        "00:14:22" = "Dell"
        "F8:DB:88" = "Dell"
        "00:0B:CD" = "HP"
        "94:18:82" = "HP"
        "00:1C:B3" = "Apple"
        "F0:99:BF" = "Apple"
        "4C:E6:76" = "Apple"
        "00:22:68" = "Lenovo"
        "FC:4D:D4" = "Lenovo"
        "C8:D9:D2" = "HP"
    }

    function Test-Port {
        param($ip, $port)
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $async = $tcp.BeginConnect($ip, $port, $null, $null)
            $wait = $async.AsyncWaitHandle.WaitOne(300)
            if ($wait -and $tcp.Connected) {
                $tcp.Close()
                return $true
            }
        } catch {}
        return $false
    }

    function Get-DeviceType {
        param($ip)
        if (Test-Port $ip 445) { return "Windows Endpoint" }
        elseif (Test-Port $ip 3389) { return "Windows Endpoint" }
        elseif (Test-Port $ip 22) { return "Linux Endpoint" }
        elseif (Test-Port $ip 9100) { return "Printer" }
        elseif (Test-Port $ip 554) { return "Camera" }
        elseif (Test-Port $ip 80 -or Test-Port $ip 443) { return "Web Device" }
        return "Unknown"
    }

    $ipAddress = [System.Net.IPAddress]::Parse($ip)
    $ipBytes = $ipAddress.GetAddressBytes()
    $destIP = [BitConverter]::ToInt32($ipBytes, 0)
    
    $macAddr = New-Object byte[] 6
    $macLen = [uint32]$macAddr.Length

    # Perform ARP Ping (SendARP)
    $ret = [NetworkAPI.ARP]::SendARP($destIP, 0, $macAddr, [ref]$macLen)

    if ($ret -eq 0) {
        $macString = ($macAddr | ForEach-Object { $_.ToString("X2") }) -join ":"
        
        $hostname = ""
        try { $hostname = ([System.Net.Dns]::GetHostEntry($ip)).HostName } catch {}

        $prefix = ($macString -split ":")[0..2] -join ":"
        $vendor = "Unknown"
        if ($Vendors.ContainsKey($prefix)) {
            $vendor = $Vendors[$prefix]
        }

        $type = Get-DeviceType $ip

        Add-Content -Path $LogFile -Value "Discovered: $ip ($type)"

        return [PSCustomObject]@{
            IPAddress = $ip
            HostName = $hostname
            MAC = $macString
            Vendor = $vendor
            DeviceType = $type
        }
    }
}

# Setup Runspace Pool
$MaxThreads = 50
$RunspacePool = [runspacefactory]::CreateRunspacePool(1, $MaxThreads)
$RunspacePool.Open()
$Jobs = @()

for ($i = $StartIP; $i -le $EndIP; $i++) {
    $ip = "$Subnet.$i"
    $Pipeline = [powershell]::Create().AddScript($ScriptBlock).AddArgument($ip).AddArgument($LOGFile)
    $Pipeline.RunspacePool = $RunspacePool
    
    $Jobs += [PSCustomObject]@{
        Pipe = $Pipeline
        Result = $Pipeline.BeginInvoke()
        IP = $ip
    }
}

Write-Host "Waiting for scans to complete..." -ForegroundColor Cyan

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
$report += ""

$report += "Total Devices Discovered : $TOTAL"
$report += ""

$report += "========== DEVICE SUMMARY =========="
$summary = $devices | Group-Object DeviceType
foreach ($s in $summary) {
    $report += "{0,-20} : {1}" -f $s.Name, $s.Count
}

$report += ""
$report += "========== DEVICE DETAILS =========="
$report += "{0,-15} {1,-30} {2,-20} {3,-25} {4,-20}" -f "IP Address", "HostName", "MAC", "Vendor", "Device Type"
$report += "------------------------------------------------------------------------------------------------------------------"

foreach ($d in $devices) {
    $report += "{0,-15} {1,-30} {2,-20} {3,-25} {4,-20}" -f $d.IPAddress, $d.HostName, $d.MAC, $d.Vendor, $d.DeviceType
}

$report | Out-File $TXTFile

Write-Host ""
Write-Host "Scan complete." -ForegroundColor Green
Write-Host "Total Devices: $TOTAL" -ForegroundColor Yellow