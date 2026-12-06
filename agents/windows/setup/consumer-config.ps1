# Writes consumer.json (consumer edition settings) into a publish folder.
# Release builds pass the real backend URL and content-signing public keys; CI dry runs use the test key.
param(
  [Parameter(Mandatory)][string]$PublishDir,
  [Parameter(Mandatory)][string]$BackendUrl,
  [Parameter(Mandatory)][string]$TrustedKeysJson,
  [string]$SiteUrl = '',
  [int]$TrialDays = 14
)
$ErrorActionPreference = 'Stop'
$keys = $TrustedKeysJson | ConvertFrom-Json
if (-not $keys -or @($keys.PSObject.Properties).Count -eq 0) { throw 'TrustedKeysJson must hold at least one key' }
if ($BackendUrl -notmatch '^https://') { throw 'BackendUrl must be https' }
$cfg = [ordered]@{
  Agent = [ordered]@{
    ConsumerMode = $true
    BackendUrl   = $BackendUrl.TrimEnd('/') + '/'
    TrustedKeys  = $keys
    SiteUrl      = $SiteUrl.TrimEnd('/')
    TrialDays    = $TrialDays
  }
}
$cfg | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $PublishDir 'consumer.json') -Encoding utf8
Write-Host "consumer.json written (backend $BackendUrl)"
