# Runs CyberfortSetup.exe silently on this (throwaway CI) machine, checks the consumer install, uninstalls.
param([Parameter(Mandatory)][string]$Setup)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
function Fail($m) { Write-Host "::error::$m"; Get-Content "$env:TEMP\cf-setup*.log" -Tail 80 -ErrorAction SilentlyContinue; exit 1 }
function Run($argList) {
  $p = Start-Process $Setup -ArgumentList $argList -Wait -PassThru
  if ($p.ExitCode -notin 0, 3010) { Fail "setup $argList exited $($p.ExitCode)" }
}
$dir = Join-Path $env:ProgramFiles 'CYBERFORT\Agent'
Run "/quiet /norestart /log `"$env:TEMP\cf-setup.log`""
foreach ($f in 'CyberfortAgent.exe', 'CyberfortTray.exe', 'cyberfort_scan_core.dll', 'consumer.json') {
  if (-not (Test-Path (Join-Path $dir $f))) { Fail "missing $f" }
}
$run = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run').CYBERFORT
if ($run -notlike '*CyberfortTray.exe*') { Fail "tray app is not set to start at sign-in ($run)" }
if (-not (Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\CYBERFORT.lnk")) { Fail 'Start menu shortcut missing' }
Start-Sleep 15
$svc = Get-Service CyberfortSvc -ErrorAction SilentlyContinue
if (-not $svc -or $svc.Status -ne 'Running') { Fail "consumer install must start the service (status: $($svc.Status))" }
# The control pipe answers with the local trial before the backend is reachable.
function Ask($json) {
  $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'CyberfortAgent.v1', [System.IO.Pipes.PipeDirection]::InOut)
  $pipe.Connect(10000)
  $w = New-Object System.IO.StreamWriter($pipe); $w.AutoFlush = $true
  $w.WriteLine($json)
  $r = (New-Object System.IO.StreamReader($pipe)).ReadLine() | ConvertFrom-Json
  $pipe.Dispose()
  return $r
}
$status = Ask '{"cmd":"status"}'
Write-Host "status: $($status | ConvertTo-Json -Compress -Depth 5)"
if (-not $status.ok -or $status.state -ne 'trial' -or -not $status.protected) { Fail 'expected an active trial from the control pipe' }
if (-not $status.settings.realtime -or $status.settings.scheduled_scans -ne $true) { Fail 'expected default settings (real-time and scheduled scans on)' }
$history = Ask '{"cmd":"history"}'
if (-not $history.ok) { Fail "history command failed: $($history.message)" }
$quarantine = Ask '{"cmd":"quarantine_list"}'
if (-not $quarantine.ok) { Fail "quarantine_list failed: $($quarantine.message)" }
# This runner is elevated, so the service accepts a settings change; then put the defaults back.
$set = Ask '{"cmd":"settings_set","realtime":true,"scheduled_scans":true,"exclusions":["C:\\CyberfortSmokeTest"]}'
if (-not $set.ok) { Fail "settings_set failed: $($set.message)" }
$status = Ask '{"cmd":"status"}'
if ($status.settings.exclusions -notcontains 'C:\CyberfortSmokeTest') { Fail 'exclusion was not saved' }
$set = Ask '{"cmd":"settings_set","exclusions":[]}'
if (-not $set.ok) { Fail "settings_set (reset) failed: $($set.message)" }
Write-Host 'Consumer install OK: files, autostart, shortcut, service running, trial active'

# Real data for the screenshots: scan an EICAR test file so Quarantine and History have an entry.
$scanDir = Join-Path $env:TEMP ('cf-shot-' + [guid]::NewGuid())
New-Item -ItemType Directory $scanDir | Out-Null
[IO.File]::WriteAllText((Join-Path $scanDir 'eicar.com'), 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*')
$scan = Ask ('{"cmd":"scan","type":"custom","paths":[' + (ConvertTo-Json $scanDir) + ']}')
Write-Host "custom scan: $($scan | ConvertTo-Json -Compress)"
for ($i = 0; $i -lt 30 -and (Ask '{"cmd":"status"}').scan_running; $i++) { Start-Sleep 1 }
$shots = if ($env:SCREENSHOT_DIR) { $env:SCREENSHOT_DIR } else { Join-Path $env:TEMP 'cf-screens' }
$p = Start-Process (Join-Path $dir 'CyberfortTray.exe') -ArgumentList "--screenshots `"$shots`"" -PassThru
if (-not $p.WaitForExit(120000)) { $p.Kill(); Fail 'dashboard screenshot run did not finish' }
$n = (Get-ChildItem $shots -Filter *.png -ErrorAction SilentlyContinue).Count
if ($n -lt 7) { Fail "expected 7 dashboard screenshots, got $n" }
Write-Host "Saved $n dashboard screenshots to $shots"
$h = (Get-Content (Join-Path $shots 'handles.txt')).Split(' ') | ForEach-Object { [int]$_ }
Write-Host "Window handles before/after 200 re-renders of every page: $($h[0]) / $($h[1])"
if ($h[1] - $h[0] -gt 50) { Fail "dashboard leaks window handles ($($h[0]) -> $($h[1]))" }
Remove-Item (Join-Path $shots 'handles.txt')
Run "/uninstall /quiet /norestart /log `"$env:TEMP\cf-setup-u.log`""
if (Get-Service CyberfortSvc -ErrorAction SilentlyContinue) { Fail 'service still registered after uninstall' }
if (Test-Path (Join-Path $dir 'CyberfortTray.exe')) { Fail 'files left after uninstall' }
Write-Host 'Uninstalled cleanly'
