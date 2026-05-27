# ================= CONFIG =================

$hostname = $env:COMPUTERNAME

# Central share + output folder
$baseShare = "D:\Intern DXSO\vuln\assess V1\script-redesign\audit script\output"

# Ensure output folder exists
try {
    if (!(Test-Path $baseShare)) {
        New-Item -ItemType Directory -Path $baseShare -Force | Out-Null
    }
}
catch {
    exit
}

# Output file (ONLY file per system)
$outputFile = Join-Path $baseShare "$hostname.txt"

# ================= START =================

"==== VULNERABILITY AUDIT START ====" | Out-File $outputFile -Encoding UTF8
"Hostname: $hostname" | Out-File $outputFile -Append -Encoding UTF8
"Date: $(Get-Date)" | Out-File $outputFile -Append -Encoding UTF8

# ================= SYSTEM =================

"==== SYSTEM INFO ====" | Out-File $outputFile -Append -Encoding UTF8
Get-ComputerInfo | Format-List | Out-String -Width 300 | Out-File $outputFile -Append -Encoding UTF8

# ================= ACTIVATION STATUS =================

"==== ACTIVATION STATUS ====" | Out-File $outputFile -Append -Encoding UTF8

try {
    $winProduct = Get-CimInstance SoftwareLicensingProduct | Where-Object { $_.PartialProductKey -and $_.Name -like "*Windows*" } | Select-Object -First 1
    $kmsServer = (Get-CimInstance -ClassName SoftwareLicensingService).KeyManagementServiceMachine
    
    $windowsStatus = "Unknown"
    $windowsDetails = ""
    
    if ($winProduct) {
        $licenseStatus = $winProduct.LicenseStatus
        $isKMS = $false
        if (![string]::IsNullOrEmpty($kmsServer)) {
            $isKMS = $true
        }
        if ($winProduct.Description -like "*KMS*" -or $winProduct.Description -like "*VOLUME_KMS*") {
            $isKMS = $true
        }
        
        if ($licenseStatus -eq 1) {
            if ($isKMS) {
                $windowsStatus = "Pirated / Unofficial (KMS Activated)"
            }
            else {
                $channel = "Original / Official"
                if ($winProduct.Description -like "*OEM*") {
                    $channel += " (OEM Channel)"
                }
                elseif ($winProduct.Description -like "*RETAIL*") {
                    $channel += " (Retail Channel)"
                }
                elseif ($winProduct.Description -like "*VOLUME_MAK*") {
                    $channel += " (Volume MAK Channel)"
                }
                else {
                    $channel += " (Official Channel)"
                }
                $windowsStatus = $channel
            }
        }
        else {
            $statusStr = switch ($licenseStatus) {
                0 { "Unlicensed" }
                2 { "OOB Grace Period" }
                3 { "OOT Grace Period" }
                4 { "Non-Genuine Grace Period" }
                5 { "Notification / Action Required" }
                default { "Unlicensed / Unactivated (Status: $licenseStatus)" }
            }
            if ($isKMS) {
                $windowsStatus = "Pirated / Unofficial ($statusStr - KMS Configured)"
            }
            else {
                $windowsStatus = "Unlicensed / Unactivated ($statusStr)"
            }
        }
        
        $windowsDetails = "Name: $($winProduct.Name)`r`nDescription: $($winProduct.Description)`r`nKMS Server: $(if ($kmsServer) { $kmsServer } else { 'None Detected' })`r`nPartial Product Key: $($winProduct.PartialProductKey)"
    }
    else {
        $windowsStatus = "Not Found / Unable to retrieve"
    }
    
    "Windows Activation Status:" | Out-File $outputFile -Append -Encoding UTF8
    "Status: $windowsStatus" | Out-File $outputFile -Append -Encoding UTF8
    if ($windowsDetails) {
        "Details:`r`n$windowsDetails" | Out-File $outputFile -Append -Encoding UTF8
    }
}
catch {
    "Error retrieving Windows activation details: $_" | Out-File $outputFile -Append -Encoding UTF8
}

"----------------------------------------" | Out-File $outputFile -Append -Encoding UTF8

"Office Activation Status:" | Out-File $outputFile -Append -Encoding UTF8

try {
    $candidates = @(
        "$env:ProgramFiles\Microsoft Office\Office16",
        "$env:ProgramFiles(x86)\Microsoft Office\Office16",
        "$env:ProgramFiles\Microsoft Office\root\Office16",
        "$env:ProgramFiles(x86)\Microsoft Office\root\Office16",
        "$env:ProgramFiles\Microsoft Office\Office15",
        "$env:ProgramFiles(x86)\Microsoft Office\Office15",
        "$env:ProgramFiles\Microsoft Office\Office14",
        "$env:ProgramFiles(x86)\Microsoft Office\Office14"
    )
    
    $officeFound = $false
    $officeStatusList = @()
    
    foreach ($path in $candidates) {
        $osppPath = Join-Path $path "OSPP.VBS"
        if (Test-Path $osppPath) {
            $officeFound = $true
            $output = & cscript.exe //NoLogo "$osppPath" /dstatus 2>&1
            $outputStr = $output -join "`n"
            $licenses = $outputStr -split "---------------------------------------"
            
            foreach ($lic in $licenses) {
                if ($lic -match "LICENSE NAME:" -or $lic -match "PRODUCT ID:") {
                    $prodId = ""
                    $licName = ""
                    $licDesc = ""
                    $licStatus = ""
                    
                    if ($lic -match "PRODUCT ID:\s*(.*)") { $prodId = $Matches[1].Trim() }
                    if ($lic -match "LICENSE NAME:\s*(.*)") { $licName = $Matches[1].Trim() }
                    if ($lic -match "LICENSE DESCRIPTION:\s*(.*)") { $licDesc = $Matches[1].Trim() }
                    if ($lic -match "LICENSE STATUS:\s*(.*)") { $licStatus = $Matches[1].Trim() }
                    
                    if ([string]::IsNullOrEmpty($licName) -and [string]::IsNullOrEmpty($licDesc)) {
                        continue
                    }
                    
                    $isKMS = $false
                    if ($licName -like "*KMS*" -or $licDesc -like "*KMS*" -or $lic -match "KMS machine" -or $lic -match "Key Management Service") {
                        $isKMS = $true
                    }
                    
                    $statusSummary = "Unknown"
                    if ($licStatus -like "*---LICENSED---*") {
                        if ($isKMS) {
                            $statusSummary = "Pirated / Unofficial (KMS Activated)"
                        }
                        else {
                            if ($licDesc -like "*RETAIL*" -or $licDesc -like "*OEM*") {
                                $statusSummary = "Original / Official (Retail/OEM Channel)"
                            }
                            elseif ($licDesc -like "*MAK*") {
                                $statusSummary = "Original / Official (Volume MAK Channel)"
                            }
                            else {
                                $statusSummary = "Original / Official"
                            }
                        }
                    }
                    elseif ($licStatus -like "*---UNLICENSED---*") {
                        $statusSummary = "Unlicensed"
                    }
                    elseif ($licStatus -like "*---NOTIFICATIONS---*") {
                        $statusSummary = "Grace Period / Notification Required"
                    }
                    else {
                        $statusSummary = "Not Activated (Status: $licStatus)"
                    }
                    
                    $officeStatusList += [PSCustomObject]@{
                        ProductName = $licName
                        Description = $licDesc
                        ProductId   = $prodId
                        Status      = $statusSummary
                        RawStatus   = $licStatus
                    }
                }
            }
        }
    }
    
    if ($officeFound) {
        if ($officeStatusList.Count -eq 0) {
            "No Office licenses found." | Out-File $outputFile -Append -Encoding UTF8
        }
        else {
            foreach ($off in $officeStatusList) {
                "Product: $($off.ProductName)" | Out-File $outputFile -Append -Encoding UTF8
                "Description: $($off.Description)" | Out-File $outputFile -Append -Encoding UTF8
                "Product ID: $($off.ProductId)" | Out-File $outputFile -Append -Encoding UTF8
                "Status: $($off.Status)" | Out-File $outputFile -Append -Encoding UTF8
                "Raw Status: $($off.RawStatus)" | Out-File $outputFile -Append -Encoding UTF8
                "---" | Out-File $outputFile -Append -Encoding UTF8
            }
        }
    }
    else {
        "No MS Office installation folder with OSPP.VBS detected." | Out-File $outputFile -Append -Encoding UTF8
    }
}
catch {
    "Error retrieving Office activation details: $_" | Out-File $outputFile -Append -Encoding UTF8
}

"----------------------------------------" | Out-File $outputFile -Append -Encoding UTF8


# ================= PATCHES =================

"==== PATCHES ====" | Out-File $outputFile -Append -Encoding UTF8
Get-HotFix | Out-File $outputFile -Append -Encoding UTF8

# ================= USERS =================

"==== USERS ====" | Out-File $outputFile -Append -Encoding UTF8
Get-LocalUser | Out-File $outputFile -Append -Encoding UTF8

"==== ADMINISTRATORS ====" | Out-File $outputFile -Append -Encoding UTF8
Get-LocalGroupMember -Group "Administrators" | Out-File $outputFile -Append -Encoding UTF8

# ================= FIREWALL =================

"==== FIREWALL ====" | Out-File $outputFile -Append -Encoding UTF8
Get-NetFirewallProfile | Out-File $outputFile -Append -Encoding UTF8

# ================= DEFENDER =================

"==== DEFENDER ====" | Out-File $outputFile -Append -Encoding UTF8
Get-MpComputerStatus | Out-File $outputFile -Append -Encoding UTF8

# ================= SOFTWARE =================

"==== INSTALLED PROGRAMS ====" | Out-File $outputFile -Append -Encoding UTF8

function Get-InstalledPrograms {
    param($baseKey)

    $results = @()

    try {
        foreach ($subKeyName in $baseKey.GetSubKeyNames()) {
            try {
                $subKey = $baseKey.OpenSubKey($subKeyName)
                if ($subKey) {
                    $name = $subKey.GetValue("DisplayName")
                    if ($name -and $name.Trim() -ne "") {
                        $results += [PSCustomObject]@{
                            Name      = $name
                            Version   = $subKey.GetValue("DisplayVersion")
                            Publisher = $subKey.GetValue("Publisher")
                        }
                    }
                }
            }
            catch {}
        }
    }
    catch {}

    return $results
}

$apps = @()

$reg1 = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine,
    [Microsoft.Win32.RegistryView]::Registry64
).OpenSubKey("SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")

if ($reg1) { $apps += Get-InstalledPrograms $reg1 }

$reg2 = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine,
    [Microsoft.Win32.RegistryView]::Registry32
).OpenSubKey("SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")

if ($reg2) { $apps += Get-InstalledPrograms $reg2 }

$reg3 = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(
    "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
)

if ($reg3) { $apps += Get-InstalledPrograms $reg3 }

$apps = $apps | Sort-Object Name -Unique

foreach ($app in $apps) {
    "$($app.Name) | Version: $($app.Version) | Publisher: $($app.Publisher)" |
    Out-File $outputFile -Append -Encoding UTF8
}

# ================= NETWORK =================

"==== NETWORK CONFIG ====" | Out-File $outputFile -Append -Encoding UTF8
Get-NetIPConfiguration | Out-File $outputFile -Append -Encoding UTF8

"==== ACTIVE CONNECTIONS ====" | Out-File $outputFile -Append -Encoding UTF8
Get-NetTCPConnection | Out-File $outputFile -Append -Encoding UTF8

"==== WIFI PROFILES ====" | Out-File $outputFile -Append -Encoding UTF8
try {
    netsh wlan show profiles 2>&1 | Out-File $outputFile -Append -Encoding UTF8
}
catch {
    "Error retrieving WiFi profiles: $_" | Out-File $outputFile -Append -Encoding UTF8
}

"==== NETWORK CONNECTION PROFILES ====" | Out-File $outputFile -Append -Encoding UTF8
try {
    Get-NetConnectionProfile | Format-Table Name, InterfaceAlias, NetworkCategory, IPv4Connectivity 2>&1 | Out-File $outputFile -Append -Encoding UTF8
}
catch {
    "Error retrieving connection profiles: $_" | Out-File $outputFile -Append -Encoding UTF8
}

"==== ACTIVE NETWORK ADAPTERS ====" | Out-File $outputFile -Append -Encoding UTF8
try {
    Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Format-Table Name, InterfaceDescription, Status, LinkSpeed, MacAddress 2>&1 | Out-File $outputFile -Append -Encoding UTF8
}
catch {
    "Error retrieving active network adapters: $_" | Out-File $outputFile -Append -Encoding UTF8
}

# ================= SERVICES =================

"==== SERVICES ====" | Out-File $outputFile -Append -Encoding UTF8
Get-Service | Out-File $outputFile -Append -Encoding UTF8

# ================= STARTUP =================

"==== STARTUP PROGRAMS ====" | Out-File $outputFile -Append -Encoding UTF8
Get-CimInstance Win32_StartupCommand | Out-File $outputFile -Append -Encoding UTF8

# ================= TASKS =================

"==== SCHEDULED TASKS ====" | Out-File $outputFile -Append -Encoding UTF8
Get-ScheduledTask | Out-File $outputFile -Append -Encoding UTF8

# ================= SHARES =================

"==== SHARED FOLDERS ====" | Out-File $outputFile -Append -Encoding UTF8
Get-SmbShare | Out-File $outputFile -Append -Encoding UTF8

# ================= RDP =================

"==== RDP STATUS ====" | Out-File $outputFile -Append -Encoding UTF8
(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server").fDenyTSConnections |
Out-File $outputFile -Append -Encoding UTF8

# ================= AUDIT POLICY =================

"==== AUDIT POLICY ====" | Out-File $outputFile -Append -Encoding UTF8
auditpol /get /category:* | Out-File $outputFile -Append -Encoding UTF8

# ================= DOMAIN USAGE COUNT =================

"==== DOMAIN USAGE COUNT ====" | Out-File $outputFile -Append -Encoding UTF8

try {
    $sqliteExe = Join-Path $PSScriptRoot "sqlite3.exe"
    if (!(Test-Path $sqliteExe)) {
        "sqlite3.exe not found. Domain analysis skipped." | Out-File $outputFile -Append -Encoding UTF8
    }
    else {
        $Browsers = @(
            @{
                Name = "Chrome"
                Path = "$env:LOCALAPPDATA\Google\Chrome\User Data"
            },
            @{
                Name = "Edge"
                Path = "$env:LOCALAPPDATA\Microsoft\Edge\User Data"
            },
            @{
                Name = "Brave"
                Path = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"
            }
        )

        $DomainCounts = @{}

        foreach ($browser in $Browsers) {
            if (Test-Path $browser.Path) {
                $profileDirs = Get-ChildItem $browser.Path -Directory -ErrorAction SilentlyContinue | Where-Object {
                    $_.Name -eq "Default" -or $_.Name -like "Profile*"
                }

                foreach ($bProfile in $profileDirs) {
                    $historyPath = Join-Path $bProfile.FullName "History"
                    if (Test-Path $historyPath) {
                        try {
                            $tempDb = Join-Path $env:TEMP "$($browser.Name)_History.db"
                            Copy-Item $historyPath $tempDb -Force

                            $query = @"
SELECT url
FROM urls;
"@

                            $urls = & $sqliteExe $tempDb $query 2>$null

                            foreach ($url in $urls) {
                                try {
                                    if ($url -match "^https?://") {
                                        $domain = ([System.Uri]$url).Host.ToLower()
                                        $domain = $domain -replace "^www\.", ""

                                        if ($DomainCounts.ContainsKey($domain)) {
                                            $DomainCounts[$domain]++
                                        } else {
                                            $DomainCounts[$domain] = 1
                                        }
                                    }
                                }
                                catch {
                                    continue
                                }
                            }

                            Remove-Item $tempDb -Force -ErrorAction SilentlyContinue
                        }
                        catch {
                            continue
                        }
                    }
                }
            }
        }

        if ($DomainCounts.Count -gt 0) {
            $Results = $DomainCounts.GetEnumerator() | Sort-Object Value -Descending | Select-Object `
                @{Name="Domain";Expression={$_.Key}},
                @{Name="VisitCount";Expression={$_.Value}}

            $maxLen = 80
            foreach ($res in $Results) {
                if ($res.Domain.Length -gt $maxLen) {
                    $maxLen = $res.Domain.Length
                }
            }
            $tableWidth = $maxLen + 30

            $Results | Format-Table -AutoSize | Out-String -Width $tableWidth | Out-File $outputFile -Append -Encoding UTF8
        }
        else {
            "No domain usage data found." | Out-File $outputFile -Append -Encoding UTF8
        }
    }
}
catch {
    "Error collecting domain usage statistics: $_" | Out-File $outputFile -Append -Encoding UTF8
}

# ================= BROWSER HISTORY =================

"==== BROWSER HISTORY ====" | Out-File $outputFile -Append -Encoding UTF8

try {
    $sqliteExe = Join-Path $PSScriptRoot "sqlite3.exe"
    if (!(Test-Path $sqliteExe)) {
        "sqlite3.exe not found beside script. Browser history collection skipped." | Out-File $outputFile -Append -Encoding UTF8
    }
    else {
        $Browsers = @(
            @{
                Name = "Chrome"
                Path = "$env:LOCALAPPDATA\Google\Chrome\User Data"
            },
            @{
                Name = "Edge"
                Path = "$env:LOCALAPPDATA\Microsoft\Edge\User Data"
            },
            @{
                Name = "Brave"
                Path = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"
            },
            @{
                Name = "Opera"
                Path = "$env:APPDATA\Opera Software\Opera Stable"
            }
        )

        foreach ($browser in $Browsers) {
            if (Test-Path $browser.Path) {
                "----------------------------------------" | Out-File $outputFile -Append -Encoding UTF8
                "Browser: $($browser.Name)" | Out-File $outputFile -Append -Encoding UTF8

                # Detect Profiles
                $profiles = @()
                if ($browser.Name -eq "Opera") {
                    $profiles += @{
                        Name = "Default"
                        History = Join-Path $browser.Path "History"
                    }
                }
                else {
                    $profileDirs = Get-ChildItem $browser.Path -Directory -ErrorAction SilentlyContinue | Where-Object {
                        $_.Name -eq "Default" -or $_.Name -like "Profile*"
                    }
                    foreach ($prof in $profileDirs) {
                        $profiles += @{
                            Name = $prof.Name
                            History = Join-Path $prof.FullName "History"
                        }
                    }
                }

                foreach ($bProfile in $profiles) {
                    if (Test-Path $bProfile.History) {
                        try {
                            $tempDb = Join-Path $env:TEMP "$($browser.Name)_$($bProfile.Name)_History.db"
                            Copy-Item $bProfile.History $tempDb -Force

                            "Profile: $($bProfile.Name)" | Out-File $outputFile -Append -Encoding UTF8

                            $query = @"
SELECT
    url,
    title,
    datetime((last_visit_time/1000000)-11644473600,'unixepoch','localtime') as visit_time
FROM urls
ORDER BY last_visit_time DESC
LIMIT 30;
"@

                            $results = & $sqliteExe $tempDb $query 2>$null

                            if ($results) {
                                foreach ($line in $results) {
                                    $cleanLine = $line -replace '\|', ' | '
                                    $cleanLine | Out-File $outputFile -Append -Encoding UTF8
                                }
                            }
                            else {
                                "No browser history entries found." | Out-File $outputFile -Append -Encoding UTF8
                            }

                            Remove-Item $tempDb -Force -ErrorAction SilentlyContinue
                        }
                        catch {
                            "Failed to process profile: $($bProfile.Name)" | Out-File $outputFile -Append -Encoding UTF8
                        }
                    }
                }
            }
        }
    }
}
catch {
    "Error collecting browser history: $_" | Out-File $outputFile -Append -Encoding UTF8
}

# ================= APPLICATION LAUNCH HISTORY =================

"==== APPLICATION LAUNCH HISTORY ====" | Out-File $outputFile -Append -Encoding UTF8

try {
    $UserAssistPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
    $Results = @()
    $GUIDs = Get-ChildItem $UserAssistPath -ErrorAction SilentlyContinue

    foreach ($guid in $GUIDs) {
        $CountPath = Join-Path $guid.PSPath "Count"
        if (Test-Path $CountPath) {
            $Items = Get-ItemProperty $CountPath -ErrorAction SilentlyContinue
            foreach ($item in $Items.PSObject.Properties) {
                if ($item.Name -notmatch "^PS") {
                    try {
                        # ROT13 Decode
                        $DecodedName = ($item.Name.ToCharArray() | ForEach-Object {
                            if ($_ -match '[A-Za-z]') {
                                $base = if ($_ -cmatch '[A-Z]') {
                                    [byte][char]'A'
                                } else {
                                    [byte][char]'a'
                                }
                                [char]((([byte][char]$_ - $base + 13) % 26) + $base)
                            } else {
                                $_
                            }
                        }) -join ''

                        # Ignore internal Windows telemetry entries
                        if (
                            $DecodedName -match "^UEME_" -or
                            $DecodedName -match "^{.*}$" -or
                            [string]::IsNullOrWhiteSpace($DecodedName)
                        ) {
                            continue
                        }

                        # Keep only useful execution artifacts
                        if (
                            $DecodedName -notmatch "\.exe" -and
                            $DecodedName -notmatch "\.msc" -and
                            $DecodedName -notmatch "\.bat" -and
                            $DecodedName -notmatch "\.ps1" -and
                            $DecodedName -notmatch "\.cmd"
                        ) {
                            continue
                        }

                        $Data = $item.Value
                        if ($Data.Length -ge 68) {
                            $RunCount = [BitConverter]::ToInt32($Data, 4)
                            $LastRun = [DateTime]::FromFileTime([BitConverter]::ToInt64($Data, 60))

                            $Results += [PSCustomObject]@{
                                Application  = $DecodedName
                                LaunchCount  = $RunCount
                                LastRun      = $LastRun
                            }
                        }
                    }
                    catch {
                        continue
                    }
                }
            }
        }
    }

    if ($Results.Count -gt 0) {
        $maxLen = 80
        foreach ($res in $Results) {
            if ($res.Application.Length -gt $maxLen) {
                $maxLen = $res.Application.Length
            }
        }
        $tableWidth = $maxLen + 40
        $Results | Sort-Object LaunchCount -Descending | Format-Table -AutoSize | Out-String -Width $tableWidth | Out-File $outputFile -Append -Encoding UTF8
    }
    else {
        "No application launch history found." | Out-File $outputFile -Append -Encoding UTF8
    }
}
catch {
    "Error collecting application launch history: $_" | Out-File $outputFile -Append -Encoding UTF8
}

# ================= END =================

"==== VULNERABILITY AUDIT END ====" | Out-File $outputFile -Append -Encoding UTF8