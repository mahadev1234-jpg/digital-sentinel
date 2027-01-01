# Installs or updates Digital Sentinel in a protected folder and starts it with Windows.
# Run from an Administrator PowerShell, inside the project folder:
#   powershell -ExecutionPolicy Bypass -File .\install.ps1
$ErrorActionPreference = 'Stop'
$source  = $PSScriptRoot
$app     = Join-Path $env:ProgramFiles 'DigitalSentinel'
$data    = Join-Path $env:ProgramData 'DigitalSentinel'
$python  = Join-Path $env:ProgramFiles 'Python313\python.exe'
$venv    = Join-Path $app '.venv'
$run     = Join-Path $venv 'Scripts\python.exe'
$tasks   = 'Digital Sentinel Collector', 'Digital Sentinel Dashboard'

function Step($text) { Write-Host "`n== $text" -ForegroundColor Cyan }
function Check($what) { if ($LASTEXITCODE -ne 0) { throw "$what failed (code $LASTEXITCODE)." } }

$me = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an Administrator PowerShell.'
}
$user = (Get-CimInstance Win32_ComputerSystem).UserName
if (-not $user) { $user = $me.Name }

Step '1 of 7: Python in Program Files'
# Python in your own user folder could be changed by malware running as you, so the collector must not use it.
if (-not (Test-Path $python)) {
    winget install --id Python.Python.3.13 --exact --source winget --scope machine --architecture x64 --accept-package-agreements --accept-source-agreements --override '/quiet InstallAllUsers=1 PrependPath=0 Include_launcher=0 AssociateFiles=0 Shortcuts=0 Include_test=0'
    if (-not (Test-Path $python)) { throw "Python was not installed at $python. Nothing else was changed." }
}
Write-Host "Using $python"

Step '2 of 7: Stop the running version'
foreach ($t in $tasks) {
    if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) { Stop-ScheduledTask -TaskName $t }
}
Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" |
    Where-Object { $_.CommandLine -match 'sentinel\.(collector|server|api)' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 2

Step '3 of 7: Copy the program'
New-Item $app -ItemType Directory -Force | Out-Null
if (Test-Path "$app\sentinel") { Remove-Item "$app\sentinel" -Recurse -Force }
Copy-Item "$source\sentinel" $app -Recurse
Copy-Item "$source\requirements.txt", "$source\README.md", "$source\SECURITY_POLICY.md", "$source\RECOVERY_PLAN.md" $app -Force
if (-not (Test-Path $run)) { & $python -I -m venv $venv; Check 'Creating the Python environment' }
& $run -I -m pip --isolated install --disable-pip-version-check --quiet --only-binary ':all:' -r "$app\requirements.txt"
Check 'Installing the packages'
Set-Content "$venv\Lib\site-packages\sentinel.pth" $app -Encoding ASCII

Step '4 of 7: Move the data'
New-Item $data -ItemType Directory -Force | Out-Null
# Only Windows, administrators and you can open the data.
icacls $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${user}:(OI)(CI)M" | Out-Null
Check 'Protecting the data folder'
$db = Join-Path $data 'sentinel.db'
# Written without a byte order mark, so Python can read it.
[IO.File]::WriteAllText("$app\config.json", (@{ db = $db } | ConvertTo-Json))
if (-not (Test-Path $db) -and (Test-Path "$source\sentinel.db")) {
    & $run -I -c 'import sys; from pathlib import Path; from sentinel import backup; backup.copy(sys.argv[1], sys.argv[2]); print(backup.check(Path(sys.argv[2])))' "$source\sentinel.db" $db
    if ($LASTEXITCODE -ne 0) { Remove-Item "$db*" -Force -ErrorAction SilentlyContinue; throw 'Copying the data failed. Your original data was not changed.' }
}

Step '5 of 7: Firewall log'
$default = Join-Path $env:SystemRoot 'System32\LogFiles\Firewall\pfirewall.log'
$old = Get-NetFirewallProfile | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.LogFileName) } | Select-Object -Unique
Set-NetFirewallProfile -Profile Domain,Private,Public -LogFileName '%systemroot%\system32\LogFiles\Firewall\pfirewall.log' -LogAllowed True -LogBlocked True -LogMaxSizeKilobytes 16384
foreach ($f in $old) {
    if ($f -ne $default -and (Test-Path $f)) { & $run -I -m sentinel.collector --once $f; Check 'Reading the last events from the old log' }
}
# Logons, user account changes and group changes.
foreach ($guid in '{0CCE9215-69AE-11D9-BED3-505054503030}', '{0CCE9235-69AE-11D9-BED3-505054503030}', '{0CCE9237-69AE-11D9-BED3-505054503030}') {
    auditpol /set /subcategory:$guid /success:enable /failure:enable | Out-Null
    Check 'Turning on Windows security records'
}

Step '6 of 7: Start with Windows'
$options = @{ AllowStartIfOnBatteries = $true; DontStopIfGoingOnBatteries = $true; StartWhenAvailable = $true
              RestartCount = 10; RestartInterval = (New-TimeSpan -Minutes 1); ExecutionTimeLimit = [TimeSpan]::Zero }
$settings = New-ScheduledTaskSettingsSet @options
Register-ScheduledTask -TaskName $tasks[0] -Force -Settings $settings -Description 'Collects firewall and logon events and applies blocks.' `
    -Action (New-ScheduledTaskAction -Execute $run -Argument '-I -m sentinel.collector --service' -WorkingDirectory $app) `
    -Trigger (New-ScheduledTaskTrigger -AtStartup) `
    -Principal (New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest) | Out-Null
Register-ScheduledTask -TaskName $tasks[1] -Force -Settings $settings -Description 'Shows the dashboard and notifications.' `
    -Action (New-ScheduledTaskAction -Execute "$venv\Scripts\pythonw.exe" -Argument '-I -m sentinel.server' -WorkingDirectory $app) `
    -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $user) `
    -Principal (New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited) | Out-Null
Set-Content (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'Digital Sentinel.url') "[InternetShortcut]`r`nURL=http://127.0.0.1:8001/" -Encoding ASCII
foreach ($t in $tasks) { Start-ScheduledTask -TaskName $t }

Step '7 of 7: Check'
$ok = $true
foreach ($i in 1..20) {
    Start-Sleep -Seconds 2
    $web = Get-NetTCPConnection -LocalPort 8001 -State Listen -ErrorAction SilentlyContinue
    if ($web) { break }
}
if ($web) { Write-Host 'Dashboard: running' -ForegroundColor Green } else { $ok = $false; Write-Host "Dashboard: NOT running. See $env:LOCALAPPDATA\DigitalSentinel\server.log" -ForegroundColor Red }
if ((Get-ScheduledTask -TaskName $tasks[0]).State -eq 'Running') { Write-Host 'Collector: running' -ForegroundColor Green } else { $ok = $false; Write-Host 'Collector: NOT running. See the log below.' -ForegroundColor Red }
if (Test-Path "$app\logs\collector.log") { Get-Content "$app\logs\collector.log" }
$weak = icacls $app | Select-String -Pattern '(BUILTIN\\Users|Everyone|Authenticated Users):.*\((F|M|W)\)'
if ($weak) { $ok = $false; Write-Host "Program folder: normal users can change it. $weak" -ForegroundColor Red } else { Write-Host 'Program folder: protected' -ForegroundColor Green }
if ($ok) { Write-Host "`nDone. Open the 'Digital Sentinel' shortcut on your desktop." -ForegroundColor Green } else { throw 'Installed, but something needs attention. Send a photo of this window.' }
