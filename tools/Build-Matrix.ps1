<#
.SYNOPSIS
  Builds and runs the DUnitX tests for every installed Delphi version and platform.
.DESCRIPTION
  Each version/platform pair compiles into its own lib\matrix\<version>\<platform> and
  bin\matrix\<version>\<platform> folders, so DCUs from one compiler never leak into
  another. Prints a summary table and exits non-zero if anything failed.
.EXAMPLE
  pwsh tools\Build-Matrix.ps1
  pwsh tools\Build-Matrix.ps1 -Versions 20.0,37.0 -Platforms Win64
#>
param(
  [string[]]$Versions = @('20.0', '21.0', '22.0', '23.0', '37.0'),
  [string[]]$Platforms = @('Win32', 'Win64'),
  [string]$Config = 'Debug'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$builder = (Get-Command DelphiBuildDPROJ.ps1 -ErrorAction SilentlyContinue).Source
if (-not $builder) { $builder = 'C:\tools\DelphiBuildDPROJ.ps1' }
$results = @()
# Older compilers rewrite the project's .res file; keep the committed one.
$resFile = Join-Path $root 'tests\CSPRNG.Tests.res'
$resBytes = [System.IO.File]::ReadAllBytes($resFile)
try {

foreach ($v in $Versions) {
  $rsvars = "C:\Program Files (x86)\Embarcadero\Studio\$v\bin\rsvars.bat"
  if (-not (Test-Path $rsvars)) {
    $results += [pscustomobject]@{ Delphi = $v; Platform = '-'; Build = 'not installed'; Tests = '' }
    continue
  }
  foreach ($p in $Platforms) {
    $dcu = Join-Path $root "lib\matrix\$v\$p\$Config"
    $exeDir = Join-Path $root "bin\matrix\$v\$p\$Config"
    New-Item -ItemType Directory -Force $dcu, $exeDir | Out-Null
    $bargs = @{
      ProjectFile     = (Join-Path $root 'tests\CSPRNG.Tests.dproj')
      Config          = $Config
      Platform        = $p
      DelphiVersion   = $v
      ExtraProperties = @{ DCC_DcuOutput = $dcu; DCC_ExeOutput = $exeDir }
    }
    $out = & $builder @bargs *>&1 | ForEach-Object { "$_" }
    if (-not ($out -match 'BUILD SUCCESSFUL')) {
      $first = $out | Where-Object { $_ -match '\b(error) [EF]\d' } | Select-Object -First 3
      $first | ForEach-Object { Write-Host "  [$v $p] $_" }
      $results += [pscustomobject]@{ Delphi = $v; Platform = $p; Build = 'FAILED'; Tests = '' }
      continue
    }
    $exe = Join-Path $exeDir 'Holon.CSPRNG.Tests.exe'
    $res = & $exe '--exitbehavior:Continue' 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $found = ($res | Select-String 'Tests Found\s*:\s*(\d+)').Matches | Select-Object -First 1
    $passed = ($res | Select-String 'Tests Passed\s*:\s*(\d+)').Matches | Select-Object -First 1
    $summary = if ($found -and $passed) { "$($passed.Groups[1].Value)/$($found.Groups[1].Value)" } else { 'no summary' }
    if ($code -ne 0) {
      $summary += ' FAIL'
      $res | Where-Object { $_ -match 'FAIL|ERROR|Message:' } | Select-Object -First 10 |
        ForEach-Object { Write-Host "  [$v $p] $_" }
    }
    $results += [pscustomobject]@{ Delphi = $v; Platform = $p; Build = 'ok'; Tests = $summary }
  }
}

} finally {
  [System.IO.File]::WriteAllBytes($resFile, $resBytes)
}

$results | Format-Table -AutoSize | Out-String | Write-Host
if ($results | Where-Object { $_.Build -eq 'FAILED' -or $_.Tests -match 'FAIL|no summary' }) { exit 1 }
exit 0
