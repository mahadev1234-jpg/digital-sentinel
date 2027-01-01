# Removes the program and its automatic start. Your data and backups are kept.
#   powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this from an Administrator PowerShell.' }
foreach ($t in 'Digital Sentinel Collector', 'Digital Sentinel Dashboard') {
    if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) { Stop-ScheduledTask -TaskName $t; Unregister-ScheduledTask -TaskName $t -Confirm:$false }
}
Start-Sleep -Seconds 2
Get-NetFirewallRule -Group DigitalSentinel -ErrorAction SilentlyContinue | Remove-NetFirewallRule
$app = Join-Path $env:ProgramFiles 'DigitalSentinel'
if (Test-Path $app) { Remove-Item $app -Recurse -Force }
$link = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'Digital Sentinel.url'
if (Test-Path $link) { Remove-Item $link }
Write-Host "Removed. Your data is still in $(Join-Path $env:ProgramData 'DigitalSentinel')."
