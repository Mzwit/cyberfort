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
$pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'CyberfortAgent.v1', [System.IO.Pipes.PipeDirection]::InOut)
$pipe.Connect(10000)
$w = New-Object System.IO.StreamWriter($pipe); $w.AutoFlush = $true
$w.WriteLine('{"cmd":"status"}')
$status = (New-Object System.IO.StreamReader($pipe)).ReadLine() | ConvertFrom-Json
$pipe.Dispose()
Write-Host "status: $($status | ConvertTo-Json -Compress)"
if (-not $status.ok -or $status.state -ne 'trial' -or -not $status.protected) { Fail 'expected an active trial from the control pipe' }
Write-Host 'Consumer install OK: files, autostart, shortcut, service running, trial active'
Run "/uninstall /quiet /norestart /log `"$env:TEMP\cf-setup-u.log`""
if (Get-Service CyberfortSvc -ErrorAction SilentlyContinue) { Fail 'service still registered after uninstall' }
if (Test-Path (Join-Path $dir 'CyberfortTray.exe')) { Fail 'files left after uninstall' }
Write-Host 'Uninstalled cleanly'
