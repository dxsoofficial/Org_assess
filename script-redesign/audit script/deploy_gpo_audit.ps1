param (
    [Parameter(Mandatory = $true)]
    [string]$SharePath,
    [string]$StagingDir = ".\gpo_bundle"
)

<#
DXSO GPO / Shared-Folder Deployment Helper
Prepares a clean GPO startup/scheduled-task bundle for Windows Server + AD environments.
#>

$auditScript = Join-Path $PSScriptRoot "audit.ps1"
if (-not (Test-Path $auditScript)) {
    Write-Error "Primary audit.ps1 not found at $auditScript"
    exit 1
}

New-Item -ItemType Directory -Path $StagingDir -Force | Out-Null
Copy-Item $auditScript (Join-Path $StagingDir "audit.ps1") -Force

$gpoCmd = @"
@echo off
powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "%~dp0audit.ps1" -Mode GPO -OutputShare "$SharePath" -InternalKmsExpected
"@
$gpoCmd | Out-File (Join-Path $StagingDir "gpo_run.bat") -Encoding ASCII

Write-Host "[+] GPO deployment bundle prepared in: $StagingDir" -ForegroundColor Green
Write-Host ""
Write-Host "Recommended Central Share ACL (Write-Only Drop):" -ForegroundColor Yellow
Write-Host "  1. Create share '$SharePath' on your Windows File Server."
Write-Host "  2. Share Permissions: Authenticated Users -> Change."
Write-Host "  3. NTFS Permissions: Domain Computers -> Create Files / Write Data (This folder only);"
Write-Host "     remove Read/List permissions for regular users so endpoints cannot inspect sibling reports."
Write-Host "  4. Link GPO -> Computer Configuration -> Policies -> Windows Settings -> Scripts (Startup)"
Write-Host "     pointing to gpo_run.bat (or create an Immediate Scheduled Task running as SYSTEM)."
