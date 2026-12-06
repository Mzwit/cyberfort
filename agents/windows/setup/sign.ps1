# Authenticode-signs files with the certificate in CODESIGN_PFX_B64 / CODESIGN_PASSWORD (CI secrets).
param([Parameter(Mandatory, ValueFromRemainingArguments)][string[]]$Files)
$ErrorActionPreference = 'Stop'
$pfx = Join-Path $env:RUNNER_TEMP 'cs.pfx'
[IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($env:CODESIGN_PFX_B64))
try {
  $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" | Sort-Object FullName | Select-Object -Last 1
  & $signtool.FullName sign /f $pfx /p $env:CODESIGN_PASSWORD /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /d CYBERFORT @Files
  if ($LASTEXITCODE -ne 0) { throw "signtool exited $LASTEXITCODE" }
} finally { Remove-Item $pfx -ErrorAction SilentlyContinue }
