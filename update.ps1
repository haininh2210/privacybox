# by_claude
# Updates an installed PrivacyBox. The vault, the list of apps and the settings stay as they are.
# In the source folder it builds the new version first. Elsewhere it uses the PrivacyBox.exe next to this file.
# Start it with update.cmd.
param([switch]$Check, # only compares the versions; changes nothing
      [switch]$Pull,  # source folder only: first gets the newest source with Git
      [switch]$Yes)   # does not ask before private apps are closed
$ErrorActionPreference = 'Stop'
$installed = "$env:ProgramFiles\PrivacyBox\PrivacyBox.exe"; $project = "$PSScriptRoot\src\PrivacyBox.csproj"

function Get-New { @("$PSScriptRoot\app\PrivacyBox.exe", "$PSScriptRoot\PrivacyBox.exe") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1 }
function Get-Version($file) { [version](Get-Item -LiteralPath $file).VersionInfo.FileVersion }
function Test-Same($file) { (Get-FileHash -LiteralPath $file).Hash -eq (Get-FileHash -LiteralPath $installed).Hash }
function Test-Running { (Get-Service PrivacyBox -ErrorAction SilentlyContinue).Status -eq 'Running' }
function Invoke-Tool($name, $arguments, $problem) {
  # Windows PowerShell turns what a program writes to its error output into an error of its own.
  $ErrorActionPreference = 'Continue'
  & $name @arguments 2>&1 | ForEach-Object { Write-Host "  $_" }
  if ($LASTEXITCODE -ne 0) { throw $problem }
}
# The management window only: the service and its helpers are started with arguments.
function Get-Window {
  Get-CimInstance Win32_Process -Filter "Name='PrivacyBox.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine.Trim().Trim('"') -eq $installed }
}

$code = 1; $reopen = $false
Write-Host "`nPrivacyBox update`n"
try {
  if (-not (Test-Path -LiteralPath $installed)) { throw 'PrivacyBox is not installed on this computer. Run install.cmd instead.' }
  if ($Pull -and -not $Check) {
    Write-Host 'Getting the newest source...'
    Invoke-Tool git @('-C', $PSScriptRoot, 'pull', '--ff-only') 'Git could not get the newest source. Nothing was changed.'
  }
  if ((Test-Path -LiteralPath $project) -and -not $Check) {
    if (-not (Get-Command dotnet -ErrorAction SilentlyContinue) -or -not (dotnet --list-sdks | Where-Object { $_ -match '^11\.' })) { throw 'Building the new version needs the .NET 11 SDK. Nothing was changed.' }
    Write-Host 'Building...'
    Invoke-Tool dotnet @('publish', $project, '-c', 'Release', '-r', 'win-x64', '--no-self-contained', '-p:PublishSingleFile=true', '-p:DebugType=none', '-o', "$PSScriptRoot\app", '--nologo', '-v', 'q') 'The new version could not be built. Nothing was changed.'
  }
  $new = Get-New
  if (-not $new) { throw 'PrivacyBox.exe was not found next to this script.' }
  Write-Host "  Installed    $(Get-Version $installed)"
  Write-Host "  New          $(Get-Version $new)  $new`n"
  if ((Test-Same $new) -and (Test-Running)) { Write-Host 'PrivacyBox is up to date.' -ForegroundColor Green; $code = 0; return }
  if ((Get-Version $new) -lt (Get-Version $installed)) { throw 'The installed version is newer than this one. Nothing was changed.' }
  if ($Check) { Write-Host 'An update is available. Start update.cmd to install it.' -ForegroundColor Yellow; $code = 0; return }
  if (-not $Yes -and (Read-Host 'Private apps will be closed and the vault will be locked. Update now? (y/n)') -ne 'y') { throw 'Stopped. Nothing was changed.' }

  $windows = @(Get-Window); $reopen = $windows.Count -gt 0
  $windows | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  & "$PSScriptRoot\install.ps1" -Update
  if ($LASTEXITCODE -ne 0) { throw "The update did not finish. Details: $env:ProgramFiles\PrivacyBox\setup-log.txt" }
  if (-not (Test-Same $new) -or -not (Test-Running)) { throw 'The update ended, but the new version is not running. Open PrivacyBox and choose Tools > Update or repair.' }
  $reopen = $true
  Write-Host "`nPrivacyBox was updated to $(Get-Version $installed)." -ForegroundColor Green
  $code = 0
}
catch { Write-Host "`n$($_.Exception.Message)" -ForegroundColor Red }
finally {
  if ($reopen) { Start-Process explorer.exe -ArgumentList "`"$installed`"" } # Explorer starts it with ordinary rights, also from an administrator window
  if (-not $Yes -and -not $Check) { [void](Read-Host 'Press Enter to close') }
  exit $code
}
# by_claude
