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
$shots = if ($env:SCREENSHOT_DIR) { $env:SCREENSHOT_DIR } else { Join-Path $env:TEMP 'cf-screens' }
New-Item -ItemType Directory -Force $shots | Out-Null
# Picture of the setup window as people see it (first page), then close it without installing.
Add-Type -AssemblyName System.Drawing
Add-Type @"
using System; using System.Runtime.InteropServices;
public static class CfWin {
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  public struct RECT { public int Left, Top, Right, Bottom; }
}
"@
$ui = Start-Process $Setup -PassThru
$hwnd = [IntPtr]::Zero
for ($i = 0; $i -lt 40 -and $hwnd -eq [IntPtr]::Zero; $i++) {
  Start-Sleep -Milliseconds 500
  $w = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -eq 'CYBERFORT Antivirus Setup' } | Select-Object -First 1
  if ($w) { $hwnd = $w.MainWindowHandle }
}
if ($hwnd -eq [IntPtr]::Zero) { Fail 'setup window did not open' }
[CfWin]::SetForegroundWindow($hwnd) | Out-Null
Start-Sleep 2
$r = New-Object CfWin+RECT
[CfWin]::GetWindowRect($hwnd, [ref]$r) | Out-Null
$bmp = New-Object System.Drawing.Bitmap ($r.Right - $r.Left), ($r.Bottom - $r.Top)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($r.Left, $r.Top, 0, 0, $bmp.Size)
$bmp.Save((Join-Path $shots '00-setup.png'), [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()
Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -eq 'CYBERFORT Antivirus Setup' } | Stop-Process -Force
$ui | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep 2
Write-Host 'Saved setup window screenshot'
Run "/quiet /norestart /log `"$env:TEMP\cf-setup.log`""
foreach ($f in 'CyberfortAgent.exe', 'CyberfortTray.exe', 'cyberfort_scan_core.dll', 'consumer.json') {
  if (-not (Test-Path (Join-Path $dir $f))) { Fail "missing $f" }
}
$run = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run').CYBERFORT
if ($run -notlike '*CyberfortTray.exe*') { Fail "tray app is not set to start at sign-in ($run)" }
if (-not (Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\CYBERFORT.lnk")) { Fail 'Start menu shortcut missing' }
if (-not (Test-Path "$env:PUBLIC\Desktop\CYBERFORT.lnk")) { Fail 'desktop shortcut missing' }
$arp = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' |
  ForEach-Object { Get-ItemProperty $_.PSPath } | Where-Object { $_.DisplayName -eq 'CYBERFORT Antivirus' }
if (-not $arp) { Fail 'no "CYBERFORT Antivirus" entry in Installed apps' }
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
$v = Ask '{"cmd":"vulnerabilities"}'
if (-not $v.ok) { Fail "vulnerabilities command failed: $($v.message)" }
$vs = Ask '{"cmd":"vuln_scan"}'
Write-Host "vulnerability check: $($vs.message)"
if ($vs.ok) {
  # End to end against the live server (free hosting can take ~50 s to wake). Reported, not fatal.
  for ($i = 0; $i -lt 60; $i++) { Start-Sleep 2; $v = Ask '{"cmd":"vulnerabilities"}'; if ($v.checked_at -and -not $v.running) { break } }
  if ($v.checked_at) { Write-Host "Vulnerability scan: $(@($v.result.items).Count) findings: $(($v.result.items | ForEach-Object { $_.subject }) -join ', ')" }
  elseif ($v.error -like '*(401)*') { Fail "the live server refused this computer's sign-in (401): $($v.error)" }
  else { Write-Host "::warning::vulnerability check did not finish against the live server: $($v.error)" }
}
$st = Ask '{"cmd":"status"}'
Write-Host "web protection: $($st.web_protection | ConvertTo-Json -Compress)"
if ($null -eq $st.web_protection -or $st.web_protection.enabled -ne $true) { Fail 'web protection should be on by default' }
if ($st.web_protection.active) {
  $n = (Select-String -Path "$env:SystemRoot\System32\drivers\etc\hosts" -Pattern '^0\.0\.0\.0 ').Count
  if ($n -lt 1) { Fail 'web protection is active but the hosts file has no entries' }
  Write-Host "hosts file blocks $n sites"
}
Write-Host 'Consumer install OK: files, autostart, shortcut, service running, trial active'
# Ransomware protection on real Windows: a harmless simulation on our own test files in Documents.
if ($null -eq $st.ransomware -or $st.ransomware.enabled -ne $true) { Fail 'ransomware protection should be on by default' }
$rdir = Join-Path ([Environment]::GetFolderPath('MyDocuments')) ('cf-ransom-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory $rdir | Out-Null
for ($i = 0; $i -lt 30 -and -not (Ask '{"cmd":"status"}').ransomware.active; $i++) { Start-Sleep 2 }
if (-not (Ask '{"cmd":"status"}').ransomware.active) { Fail 'ransomware protection did not start' }
$orig = @{}
for ($i = 0; $i -lt 25; $i++) {
  $f = Join-Path $rdir "note$i.txt"; $t = ("Shopping list $i, bread, milk, eggs. " * 100)
  [IO.File]::WriteAllText($f, $t); $orig[$f] = $t
}
$saved = 0
for ($i = 0; $i -lt 30; $i++) {
  Start-Sleep 2
  $saved = @((Ask '{"cmd":"filesafe_recent"}').items | Where-Object { $_.path -like "$rdir*" }).Count
  if ($saved -ge 25) { break }
}
if ($saved -lt 25) { Fail "file safe kept $saved of 25 test documents" }
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
foreach ($f in $orig.Keys) {
  $b = New-Object byte[] 16384; $rng.GetBytes($b); [IO.File]::WriteAllBytes($f, $b); Move-Item $f "$f.locked"
}
$inc = $null
for ($i = 0; $i -lt 20 -and -not $inc; $i++) { Start-Sleep 1; $inc = (Ask '{"cmd":"status"}').ransomware.incident }
if (-not $inc) { Fail 'simulated encrypt-and-rename attack was not detected' }
Write-Host "ransomware alert: $($inc | ConvertTo-Json -Compress)"
$r = Ask ('{"cmd":"ransom_restore","id":"' + $inc.id + '"}')
Write-Host "restore: $($r.message)"
if (-not $r.ok) { Fail "ransom_restore failed: $($r.message)" }
foreach ($f in $orig.Keys) {
  if (-not (Test-Path $f) -or [IO.File]::ReadAllText($f) -ne $orig[$f]) { Fail "$f was not restored to its saved content" }
}
if ((Ask '{"cmd":"status"}').ransomware.incident) { Fail 'incident still open after restore' }
Remove-Item $rdir -Recurse -Force
$acl = (Get-Acl "$env:ProgramData\CYBERFORT\filesafe").Access | Where-Object { $_.IdentityReference -match 'Users|Everyone|Authenticated' }
if ($acl) { Fail "file safe is readable by ordinary users: $($acl.IdentityReference -join ', ')" }
Write-Host 'Ransomware protection OK: 25 documents backed up, simulated attack detected, all restored'
# Firewall and Wi-Fi advisor: status is read from Windows Firewall; block and unblock a copy of a harmless program.
for ($i = 0; $i -lt 30 -and -not (Ask '{"cmd":"status"}').network.checked_at; $i++) { Start-Sleep 2 }
$net = (Ask '{"cmd":"status"}').network
Write-Host "network: $($net | ConvertTo-Json -Compress -Depth 5)"
if ($net.error) { Fail "firewall check failed: $($net.error)" }
if (@($net.profiles).Count -ne 3) { Fail 'expected three firewall profiles' }
$fwOn = -not (Get-NetFirewallProfile | Where-Object { -not $_.Enabled })
if ([bool]$net.firewall_on -ne $fwOn) { Fail "firewall_on=$($net.firewall_on) but Windows reports $fwOn" }
$fwExe = Join-Path $env:TEMP 'cf-fw-test.exe'
Copy-Item "$env:SystemRoot\System32\whoami.exe" $fwExe -Force
# Diagnostic: which rule shape does this Windows accept through the same COM API?
$fwLong = (Get-Item $fwExe).FullName
function TryRule($label, $name, $app, $desc, $group) {
  try {
    $p = New-Object -ComObject HNetCfg.FwPolicy2; $r = New-Object -ComObject HNetCfg.FWRule
    $r.Name = $name; if ($desc) { $r.Description = $desc }; $r.ApplicationName = $app; $r.Direction = 1; $r.Action = 0
    $r.Profiles = 0x7FFFFFFF; if ($group) { $r.Grouping = $group }; $r.Enabled = $true
    $p.Rules.Add($r); $p.Rules.Remove($name); Write-Host "::warning::fw-diag $label OK"
  } catch { Write-Host "::warning::fw-diag $label FAILED: $($_.Exception.Message)" }
}
Write-Host "::warning::fw-diag path=$fwExe long=$fwLong"
TryRule 'same' "CYBERFORT block in: $fwExe" $fwExe 'Added by CYBERFORT at your request. Remove it from CYBERFORT > Firewall & Wi-Fi.' 'CYBERFORT'
TryRule 'longpath' "CYBERFORT block in: $fwLong" $fwLong 'Added by CYBERFORT at your request. Remove it from CYBERFORT > Firewall & Wi-Fi.' 'CYBERFORT'
TryRule 'nodesc' "CYBERFORT block in: $fwExe" $fwExe $null 'CYBERFORT'
TryRule 'nogroup' "CYBERFORT block in: $fwExe" $fwExe $null $null
TryRule 'simplename' 'CYBERFORT diag' $fwExe $null $null
$b = Ask ('{"cmd":"firewall_block","path":' + (ConvertTo-Json $fwExe) + '}')
if (-not $b.ok) { Fail "firewall_block failed: $($b.message)" }
$rules = @(Get-NetFirewallRule -Group CYBERFORT -ErrorAction SilentlyContinue)
if ($rules.Count -ne 2 -or @($rules | Where-Object { $_.Action -ne 'Block' }).Count) { Fail "expected 2 CYBERFORT block rules, got $($rules.Count)" }
for ($i = 0; $i -lt 10 -and -not (@((Ask '{"cmd":"status"}').network.blocked_apps) -contains $fwExe); $i++) { Start-Sleep 1 }
if (-not (@((Ask '{"cmd":"status"}').network.blocked_apps) -contains $fwExe)) { Fail 'blocked program not listed' }
$crit = Ask '{"cmd":"firewall_block","path":"C:\\Windows\\System32\\svchost.exe"}'
if ($crit.ok) { Fail 'svchost.exe must not be blockable' }
$u = Ask ('{"cmd":"firewall_unblock","path":' + (ConvertTo-Json $fwExe) + '}')
if (-not $u.ok -or @(Get-NetFirewallRule -Group CYBERFORT -ErrorAction SilentlyContinue).Count -ne 0) { Fail 'unblock left rules behind' }
$b = Ask ('{"cmd":"firewall_block","path":' + (ConvertTo-Json $fwExe) + '}') # left in place to check uninstall removes it
Write-Host 'Firewall & Wi-Fi OK: profiles read, program blocked and unblocked'
# Webcam & mic: Windows' own usage record (simulated entry for this user: the runner has no camera).
$camKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged\C:#CyberfortSmoke#cam-test.exe'
New-Item -Path $camKey -Force | Out-Null
New-ItemProperty -Path $camKey -Name LastUsedTimeStart -PropertyType QWord -Value ([DateTime]::UtcNow.ToFileTimeUtc()) -Force | Out-Null
New-ItemProperty -Path $camKey -Name LastUsedTimeStop -PropertyType QWord -Value 0 -Force | Out-Null
$seen = $null
for ($i = 0; $i -lt 15 -and -not $seen; $i++) { Start-Sleep 1; $seen = @((Ask '{"cmd":"status"}').privacy.in_use) | Where-Object { $_.app -eq 'C:\CyberfortSmoke\cam-test.exe' } }
Remove-Item $camKey -Recurse -Force
if (-not $seen) { Fail 'camera use recorded by Windows was not reported by the service' }
Write-Host "Webcam & mic OK: $($seen | ConvertTo-Json -Compress)"
# Threat defence: a harmless stand-in (a renamed copy of cmd.exe that only pings localhost) whose
# command line looks like shadow-copy deletion must be stopped and recorded.
for ($i = 0; $i -lt 30 -and -not (Ask '{"cmd":"status"}').behaviour.active; $i++) { Start-Sleep 1 }
$bh = (Ask '{"cmd":"status"}').behaviour
if (-not $bh.active) { Fail "threat defence is not running: $($bh | ConvertTo-Json -Compress)" }
$simDir = Join-Path $env:TEMP ('cf-bh-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory $simDir | Out-Null
$sim = Join-Path $simDir 'vssadmin.exe'
Copy-Item "$env:SystemRoot\System32\cmd.exe" $sim
$sw = [Diagnostics.Stopwatch]::StartNew()
$proc = Start-Process $sim -ArgumentList '/c ping -n 30 127.0.0.1 >nul & rem delete shadows /all /quiet' -PassThru -WindowStyle Hidden
if (-not $proc.WaitForExit(15000)) { $proc.Kill(); Fail 'simulated shadow-copy deletion was not stopped within 15 s' }
Write-Host "stand-in process ended after $($sw.ElapsedMilliseconds) ms"
$hit = $null
for ($i = 0; $i -lt 10 -and -not $hit; $i++) { $hit = @((Ask '{"cmd":"behaviour_recent"}').items) | Where-Object { $_.image -eq $sim }; if (-not $hit) { Start-Sleep 1 } }
if (-not $hit -or $hit[0].action -ne 'stopped' -or $hit[0].rule -ne 'T1490.shadow-delete') { Fail "behaviour alert missing or wrong: $($hit | ConvertTo-Json -Compress)" }
Remove-Item $simDir -Recurse -Force
Write-Host "Threat defence OK: $($hit[0].title), $($hit[0].action)"
# Optimizer: an old temporary file is found and cleaned; a fresh one and anything outside Temp stay.
$junkOld = Join-Path $env:TEMP 'cf-junk-old.tmp'; $junkNew = Join-Path $env:TEMP 'cf-junk-new.tmp'
[IO.File]::WriteAllBytes($junkOld, (New-Object byte[] 4096)); [IO.File]::WriteAllBytes($junkNew, (New-Object byte[] 4096))
(Get-Item $junkOld).LastWriteTime = (Get-Date).AddDays(-3)
$null = Ask '{"cmd":"junk_scan"}'
for ($i = 0; $i -lt 120 -and (Ask '{"cmd":"junk_status"}').running; $i++) { Start-Sleep 1 }
$js = Ask '{"cmd":"junk_status"}'
if (@($js.result.items).Count -lt 6) { Fail "optimizer found $(@($js.result.items).Count) areas" }
Write-Host "junk: $(($js.result.items | ForEach-Object { "$($_.name) $($_.bytes)" }) -join '; ')"
$null = Ask '{"cmd":"junk_clean","ids":["user_temp"]}'
for ($i = 0; $i -lt 120 -and (Ask '{"cmd":"junk_status"}').running; $i++) { Start-Sleep 1 }
if (Test-Path $junkOld) { Fail 'old temporary file was not cleaned' }
if (-not (Test-Path $junkNew)) { Fail 'fresh temporary file was deleted' }
Remove-Item $junkNew
if (-not (Ask '{"cmd":"startup_list"}').ok) { Fail 'startup_list failed' }
# Rescue: scan at restart can be scheduled and cancelled (the offline scan would reboot the runner, so it isn't run).
$null = Ask '{"cmd":"rescue_boot_scan"}'
if (-not (Ask '{"cmd":"status"}').boot_scan_pending) { Fail 'scan at restart was not scheduled' }
$null = Ask '{"cmd":"rescue_boot_scan","cancel":true}'
if ((Ask '{"cmd":"status"}').boot_scan_pending) { Fail 'scan at restart was not cancelled' }
$null = Ask '{"cmd":"profile_busy","busy":true,"reason":"game"}'
if ((Ask '{"cmd":"status"}').profile -ne 'game') { Fail 'game profile not reported' }
$null = Ask '{"cmd":"profile_busy","busy":false}'
Write-Host 'Optimizer, profiles and rescue OK'
# Safe banking: the separate desktop can be created and run a program (the browser itself isn't opened in CI).
$sb = Start-Process (Join-Path $dir 'CyberfortTray.exe') -ArgumentList '--safe-browser-selftest' -PassThru -Wait
if ($sb.ExitCode -ne 0) { Fail "Safe Browser desktop self-test failed (exit $($sb.ExitCode))" }
$at = (Ask '{"cmd":"status"}').anti_tracker
if ($null -eq $at -or $at.enabled -ne $true) { Fail 'anti-tracker should be on by default' }
Write-Host "Safe banking OK; anti-tracker: $($at | ConvertTo-Json -Compress)"

# Real data for the screenshots: scan an EICAR test file so Quarantine and History have an entry.
$scanDir = Join-Path $env:TEMP ('cf-shot-' + [guid]::NewGuid())
New-Item -ItemType Directory $scanDir | Out-Null
[IO.File]::WriteAllText((Join-Path $scanDir 'eicar.com'), 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*')
$scan = Ask ('{"cmd":"scan","type":"custom","paths":[' + (ConvertTo-Json $scanDir) + ']}')
Write-Host "custom scan: $($scan | ConvertTo-Json -Compress)"
for ($i = 0; $i -lt 30 -and (Ask '{"cmd":"status"}').scan_running; $i++) { Start-Sleep 1 }
$p = Start-Process (Join-Path $dir 'CyberfortTray.exe') -ArgumentList "--screenshots `"$shots`"" -PassThru
if (-not $p.WaitForExit(120000)) { $p.Kill(); Fail 'dashboard screenshot run did not finish' }
$n = (Get-ChildItem $shots -Filter *.png -ErrorAction SilentlyContinue).Count
if ($n -lt 15) { Fail "expected 14 dashboard screenshots and the setup window, got $n" }
Write-Host "Saved $n dashboard screenshots to $shots"
$h = (Get-Content (Join-Path $shots 'handles.txt')).Split(' ') | ForEach-Object { [int]$_ }
Write-Host "Window handles before/after 200 re-renders of every page: $($h[0]) / $($h[1])"
if ($h[1] - $h[0] -gt 50) { Fail "dashboard leaks window handles ($($h[0]) -> $($h[1]))" }
Remove-Item (Join-Path $shots 'handles.txt')
Run "/uninstall /quiet /norestart /log `"$env:TEMP\cf-setup-u.log`""
if (Get-Service CyberfortSvc -ErrorAction SilentlyContinue) { Fail 'service still registered after uninstall' }
if (Test-Path (Join-Path $dir 'CyberfortTray.exe')) { Fail 'files left after uninstall' }
if (Test-Path "$env:PUBLIC\Desktop\CYBERFORT.lnk") { Fail 'desktop shortcut left after uninstall' }
if (Select-String -Path "$env:SystemRoot\System32\drivers\etc\hosts" -Pattern 'CYBERFORT WEB PROTECTION' -Quiet) { Fail 'web protection entries left in the hosts file after uninstall' }
if (@(Get-NetFirewallRule -Group CYBERFORT -ErrorAction SilentlyContinue).Count) { Fail 'CYBERFORT firewall rules left after uninstall' }
Write-Host 'Uninstalled cleanly'
