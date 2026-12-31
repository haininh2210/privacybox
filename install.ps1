# by_claude
# Installs PrivacyBox and what it needs: .NET Desktop Runtime and Sandboxie-Plus. What is already there is left alone.
# Start it with install.cmd. PrivacyBox.exe must be next to this file or in the folder "app".
param([switch]$Check, # only shows what is there and what is missing; changes nothing
      [switch]$Update) # used by update.ps1: waits for the result, also when administrator rights are needed
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$sys = "$env:windir\System32"; $sandboxie = "$env:ProgramFiles\Sandboxie-Plus"

$DotNet = @{ Major = 11; Url = 'https://aka.ms/dotnet/11.0/windowsdesktop-runtime-win-x64.exe' }
# The version PrivacyBox was tested with. Its file is checked against this hash, so a new version needs a new hash.
$Sandbox = @{ Version = '1.19.1'; Url = 'https://github.com/sandboxie-plus/Sandboxie/releases/download/v1.19.1/Sandboxie-Plus-x64-v1.19.1.exe'
  Sha256 = '443b528766f4e6448632fd94afa7df5d9e1c52e13940db79139d4070da3aa384' }

function Get-DotNet {
  Get-ChildItem "$env:ProgramFiles\dotnet\shared\Microsoft.WindowsDesktop.App" -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match "^$($DotNet.Major)\.\d+\.\d+$" } | Sort-Object { [version]$_.Name } | Select-Object -Last 1 -ExpandProperty Name
}
function Get-Sandboxie {
  if (@("Start.exe", "SbieIni.exe", "SandMan.exe" | Where-Object { -not (Test-Path "$sandboxie\$_") }).Count -eq 0) { (Get-Item "$sandboxie\SandMan.exe").VersionInfo.ProductVersion }
}
function Get-Obstacle {
  $os = Get-CimInstance Win32_OperatingSystem
  if (-not [Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { return 'PrivacyBox needs 64-bit Windows on an Intel or AMD processor.' }
  if ([int]$os.BuildNumber -lt 19041) { return 'PrivacyBox needs Windows 10 version 2004 or later.' }
  if ($os.OperatingSystemSKU -in 98, 99, 100, 101) { return 'This is Windows Home. It cannot create the BitLocker vault, so PrivacyBox needs Windows Pro, Enterprise or Education.' }
}
function Get-File($url, $target) {
  & "$sys\curl.exe" --fail --location --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 20 --progress-bar --output $target $url
  if ($LASTEXITCODE -ne 0) { throw "The download failed (curl code $LASTEXITCODE): $url" }
}
function Assert-Microsoft($file) {
  $signature = Get-AuthenticodeSignature -LiteralPath $file
  if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') { throw 'The .NET installer is not signed by Microsoft. It was not started.' }
}
function Assert-Hash($file, $sha256) {
  if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $sha256) { throw 'The Sandboxie-Plus installer is not the expected file. It was not started.' }
}
function Invoke-Program($file, $arguments) {
  $info = New-Object Diagnostics.ProcessStartInfo $file, $arguments
  $info.UseShellExecute = $false
  # User settings that would load other code into a .NET program that runs as administrator.
  foreach ($name in @($info.EnvironmentVariables.Keys)) { if ($name -match '^(CORECLR_|COR_|DOTNET_)') { $info.EnvironmentVariables.Remove($name) } }
  $process = [Diagnostics.Process]::Start($info)
  $process.WaitForExit()
  $process.ExitCode
}

$exe = @("$PSScriptRoot\app\PrivacyBox.exe", "$PSScriptRoot\PrivacyBox.exe") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
$obstacle = Get-Obstacle; $net = Get-DotNet; $sb = Get-Sandboxie
$smart = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue).VerifiedAndReputablePolicyState -eq 1
function Show($name, $found, $missing) { Write-Host ('  {0,-24}{1}' -f $name, $(if ($found) { $found } else { $missing })) -ForegroundColor $(if ($found) { 'Green' } else { 'Yellow' }) }
Write-Host "`nPrivacyBox setup`n"
Show 'Windows' $(if (-not $obstacle) { (Get-CimInstance Win32_OperatingSystem).Caption }) $obstacle
Show ".NET $($DotNet.Major) Desktop Runtime" $net 'missing, will be installed'
Show 'Sandboxie-Plus' $sb 'missing, will be installed'
Show 'PrivacyBox.exe' $exe 'not found next to this script'
if ($smart) { Write-Host "`n  Smart App Control is on. PrivacyBox.exe is not signed, so Windows will probably block it." -ForegroundColor Yellow }
Write-Host ''
if ($Check) { exit $(if ($obstacle -or -not $exe) { 1 } else { 0 }) }

$code = 1; $work = $null
try {
  if ($obstacle) { throw $obstacle }
  if (-not $exe) { throw 'PrivacyBox.exe was not found. Keep it in the same folder as this script.' }
  $risky = @((Get-Item 'HKCU:\Environment').GetValueNames() | Where-Object { $_ -match '^(CORECLR_|COR_|DOTNET_STARTUP|DOTNET_ROOT)' })
  if ($risky) { throw "Not installed: these environment variables can inject code into PrivacyBox: $($risky -join ', '). If you did not set them yourself, delete them in Windows Environment Variables." }
  if ($smart -and (Read-Host 'Continue anyway? (y/n)') -ne 'y') { throw 'Stopped. Nothing was changed.' }
  $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
  if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Answer Yes when Windows asks for administrator rights. Setup continues in a new window.'
    # Now, because the question for administrator rights freezes private apps, and then they can no longer save.
    if ((Get-Service PrivacyBox -ErrorAction SilentlyContinue).Status -eq 'Running') { [void](Start-Process $exe -ArgumentList lock -PassThru).WaitForExit(40000) }
    $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`"" + $(if ($Update) { ' -Update' })
    try { $elevated = Start-Process "$sys\WindowsPowerShell\v1.0\powershell.exe" -Verb RunAs -ArgumentList $arguments -PassThru -Wait:$Update }
    catch { throw 'Administrator rights were not given. Nothing was changed.' }
    exit $(if ($Update) { $elevated.ExitCode } else { 0 })
  }
  # In Program Files, where ordinary programs cannot swap a file between the check and the start.
  $work = "$env:ProgramFiles\PrivacyBox-setup-$([guid]::NewGuid().ToString('N'))"
  [void](New-Item -ItemType Directory $work)
  Copy-Item -LiteralPath $exe "$work\PrivacyBox.exe"

  if (-not $net) {
    Write-Host "Downloading .NET $($DotNet.Major) Desktop Runtime (about 60 MB)..."
    Get-File $DotNet.Url "$work\dotnet.exe"
    Assert-Microsoft "$work\dotnet.exe"
    Write-Host 'Installing it...'
    $result = Invoke-Program "$work\dotnet.exe" '/install /quiet /norestart'
    if ($result -notin 0, 3010, 1641 -or -not (Get-DotNet)) { throw ".NET was not installed (code $result)." }
  }
  if (-not $sb) {
    Write-Host "Downloading Sandboxie-Plus $($Sandbox.Version) (about 25 MB)..."
    Get-File $Sandbox.Url "$work\sandboxie.exe"
    Assert-Hash "$work\sandboxie.exe" $Sandbox.Sha256
    Write-Host 'Installing it...'
    $result = Invoke-Program "$work\sandboxie.exe" '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART'
    if ($result -ne 0 -or -not (Get-Sandboxie)) { throw "Sandboxie-Plus was not installed (code $result)." }
    if ((Get-Service SbieSvc -ErrorAction SilentlyContinue).Status -ne 'Running') { throw 'Sandboxie-Plus is installed, but its service is not running yet. Restart the computer, then run this again.' }
  }
  Write-Host 'Installing PrivacyBox. Private apps that are open will be closed...'
  $result = Invoke-Program "$work\PrivacyBox.exe" 'setup'
  if ($result -ne 0) { throw "PrivacyBox was not installed (code $result). Details: $env:ProgramFiles\PrivacyBox\setup-log.txt" }
  if ($Update) { exit 0 }
  Write-Host "`nDone. Open PrivacyBox with the shortcut on the desktop and create your vault." -ForegroundColor Green
  $code = 0
}
catch { Write-Host "`n$($_.Exception.Message)" -ForegroundColor Red }
finally { if ($work -and (Test-Path -LiteralPath $work)) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue } }
[void](Read-Host 'Press Enter to close')
exit $code
# by_claude
