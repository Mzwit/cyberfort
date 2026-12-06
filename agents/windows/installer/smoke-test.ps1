# Installs the MSI on this (throwaway CI) machine, exercises the installed agent, then uninstalls it.
param([Parameter(Mandatory)][string]$Msi, [Parameter(Mandatory)][string]$Fixtures)
$ErrorActionPreference = 'Stop'
# The scan step expects exit code 1 (threat found); do not turn native exit codes into exceptions.
$PSNativeCommandUseErrorActionPreference = $false
trap { Write-Host "::error::smoke test exception at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)"; exit 1 }
function Fail($m) { Write-Host "::error::$m"; exit 1 }
function Msi($argList) {
  $p = Start-Process msiexec.exe -ArgumentList $argList -Wait -PassThru
  if ($p.ExitCode -ne 0) { Get-Content $env:TEMP\cf-msi.log -Tail 60 -ErrorAction SilentlyContinue; Fail "msiexec $argList exited $($p.ExitCode)" }
}

$dir = Join-Path $env:ProgramFiles 'CYBERFORT\Agent'
$data = Join-Path $env:ProgramData 'CYBERFORT'
Msi "/i `"$Msi`" /qn /l*v `"$env:TEMP\cf-msi.log`""

$svc = Get-Service CyberfortSvc -ErrorAction SilentlyContinue
if (-not $svc) { Fail 'service CyberfortSvc was not registered' }
if ($svc.StartType -ne 'Automatic') { Fail "service start type is $($svc.StartType)" }
if ($svc.Status -ne 'Stopped') { Fail 'installer must not start the service before keys are configured' }
foreach ($f in 'CyberfortAgent.exe', 'cyberfort_scan_core.dll', 'appsettings.json') {
  if (-not (Test-Path (Join-Path $dir $f))) { Fail "missing $f" }
}
$acl = Get-Acl $data
if (-not $acl.AreAccessRulesProtected) { Fail 'data folder inherits permissions' }
$who = $acl.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique
if (($who -join ',') -ne 'S-1-5-18,S-1-5-32-544') { Fail "unexpected data folder ACL: $($who -join ',')" }
Write-Host "Installed: service registered (auto, stopped), files present, data ACL = SYSTEM + Administrators"

# Configure with the test signing key and test content, then scan EICAR with the installed binary.
$cfg = Get-Content (Join-Path $dir 'appsettings.json') -Raw | ConvertFrom-Json
$cfg.Agent.TrustedKeys = [pscustomobject]@{ test = (Get-Content (Join-Path $Fixtures 'test-key.pub') -Raw).Trim() }
$cfg | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $dir 'appsettings.json') -Encoding utf8
New-Item -ItemType Directory -Force (Join-Path $data 'content') | Out-Null
Copy-Item (Join-Path $Fixtures 'signatures.pkg'), (Join-Path $Fixtures 'yara.pkg') (Join-Path $data 'content')
$scanDir = Join-Path $env:TEMP ('cf-scan-' + [guid]::NewGuid())
New-Item -ItemType Directory $scanDir | Out-Null
[IO.File]::WriteAllText((Join-Path $scanDir 'eicar.com'), 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*')
Push-Location $env:TEMP
$out = & (Join-Path $dir 'CyberfortAgent.exe') scan $scanDir 2>&1 | Out-String
$code = $LASTEXITCODE
Pop-Location
Write-Host $out
if ($code -ne 1 -or $out -notmatch 'EICAR') { Fail "installed agent did not detect EICAR (exit $code)" }

Start-Service CyberfortSvc
(Get-Service CyberfortSvc).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
Start-Sleep 5
if ((Get-Service CyberfortSvc).Status -ne 'Running') {
  Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = (Get-Date).AddMinutes(-5) } -MaxEvents 20 -ErrorAction SilentlyContinue |
    Where-Object { $_.ProviderName -match 'Cyberfort|\.NET Runtime|Application Error' } |
    ForEach-Object { Write-Host "::error title=event $($_.ProviderName)::$(($_.Message -replace "`r", '' -replace "`n", ' ').Substring(0, [Math]::Min(1500, $_.Message.Length)))" }
  Fail 'service stopped after start'
}
Write-Host "Service runs with configured keys"

# Uninstall.
Msi "/x `"$Msi`" /qn /l*v `"$env:TEMP\cf-msi.log`""
if (Get-Service CyberfortSvc -ErrorAction SilentlyContinue) { Fail 'service still registered after uninstall' }
if (Test-Path (Join-Path $dir 'CyberfortAgent.exe')) { Fail 'binaries left after uninstall' }
Write-Host "Uninstalled cleanly (data folder kept: quarantine and logs are not deleted automatically)"
