<#
.SYNOPSIS
  Builds the DUnitX test project for one Delphi version/platform and runs it.
.EXAMPLE
  pwsh tools\Test-Quick.ps1 -Platform Win32 -DelphiVersion 23.0 -Run Holon.CSPRNG.Tests.ISAAC
#>
param(
  [string]$Platform = 'Win64',
  [string]$Config = 'Debug',
  [string]$DelphiVersion = '',
  [string]$Run = '',
  [hashtable]$ExtraProperties = @{},
  [switch]$NoRun
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$builder = (Get-Command DelphiBuildDPROJ.ps1 -ErrorAction SilentlyContinue).Source
if (-not $builder) { $builder = 'C:\tools\DelphiBuildDPROJ.ps1' }
$bargs = @{ ProjectFile = (Join-Path $root 'tests\CSPRNG.Tests.dproj'); Config = $Config; Platform = $Platform }
if ($DelphiVersion) { $bargs.DelphiVersion = $DelphiVersion }
if ($ExtraProperties.Count) { $bargs.ExtraProperties = $ExtraProperties }
# Some compilers/platforms rewrite the project's .res file; keep the committed one.
$resFile = Join-Path $root 'tests\CSPRNG.Tests.res'
$resBytes = [System.IO.File]::ReadAllBytes($resFile)
try {
  $out = & $builder @bargs *>&1 | ForEach-Object { "$_" }
} finally {
  [System.IO.File]::WriteAllBytes($resFile, $resBytes)
}
$ok = ($out -match 'BUILD SUCCESSFUL').Count -gt 0
$out | Where-Object { $_ -match '\b(error|warning|hint) [EWHF]\d' -or $_ -match 'Fatal' } |
  Select-Object -Unique -First 40 | ForEach-Object { "$_" }
if (-not $ok) { Write-Host "BUILD FAILED ($Platform $DelphiVersion)"; exit 1 }
Write-Host "Build OK ($Platform $DelphiVersion)"
if ($NoRun) { exit 0 }
$exe = Join-Path $root "bin\$Platform\$Config\Holon.CSPRNG.Tests.exe"
$runArgs = @('--exitbehavior:Continue')
if ($Run) { $runArgs += "--run:$Run" }
$res = & $exe @runArgs 2>&1 | ForEach-Object { "$_" }
$code = $LASTEXITCODE
$res | Where-Object { $_ -match 'FAIL|ERROR|Tests (Found|Passed|Failed|Errored|Leaked)|Message:|Expected' } | ForEach-Object { "$_" }
exit $code
