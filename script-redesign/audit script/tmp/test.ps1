Write-Host "`n========== WINDOWS ACTIVATION =========="

Get-CimInstance SoftwareLicensingProduct |
Where-Object {
    $_.PartialProductKey -and $_.Name -like "*Windows*"
} |
Format-List Name, Description, LicenseStatus, GracePeriodRemaining, PartialProductKey

Write-Host "`n========== WINDOWS KMS SERVER =========="

(Get-CimInstance -ClassName SoftwareLicensingService).KeyManagementServiceMachine

Write-Host "`n========== OFFICE ACTIVATION =========="

$candidates = @(
    "$env:ProgramFiles\Microsoft Office\Office16",
    "$env:ProgramFiles(x86)\Microsoft Office\Office16",
    "$env:ProgramFiles\Microsoft Office\root\Office16",
    "$env:ProgramFiles(x86)\Microsoft Office\root\Office16"
)

foreach ($path in $candidates) {
    if (Test-Path "$path\OSPP.VBS") {
        cscript.exe "$path\OSPP.VBS" /dstatus
    }
}