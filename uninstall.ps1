# by_claude
# Removes PrivacyBox. Asks whether the vault goes too. Leaves the user's own Sandboxie boxes and all other apps alone.
# With the vault kept, installing PrivacyBox again finds it, and the same password opens it.
param([string]$CheckOnly) # path of a copy of Sandboxie.ini: only shows what would be taken out of it
$ErrorActionPreference = 'Stop'
$pf = $env:ProgramFiles; $sb = "$pf\Sandboxie-Plus"; $ini = "$env:windir\Sandboxie.ini"; $box = 'PrivateApps'

function Remove-OurSettings($text) {
  $text = [regex]::Replace($text, "(?ms)^\[$box\]\r?\n.*?(?=^\[|\z)", '')
  [regex]::Replace($text, '(?m)^(EditAdminOnly|EditPassword)=.*(\r?\n|\z)', '')
}
if ($CheckOnly) { Remove-OurSettings ([IO.File]::ReadAllText($CheckOnly, [Text.Encoding]::Unicode)); exit }

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Start-Process "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
  exit
}
Add-Type -AssemblyName System.Windows.Forms
$top = New-Object Windows.Forms.Form -Property @{ TopMost = $true; ShowInTaskbar = $true; Text = 'PrivacyBox' }
function Ask($text, $buttons, $icon, $default) { [Windows.Forms.MessageBox]::Show($top, $text, 'Uninstall PrivacyBox', $buttons, $icon, $default) }
function Remove-All($path) {
  if (-not (Test-Path -LiteralPath $path)) { return }
  # A link is removed itself; what it points to is not touched.
  if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { [IO.Directory]::Delete($path); return }
  for ($n = 0; $n -lt 10 -and (Test-Path -LiteralPath $path); $n++) {
    Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $path) { Start-Sleep -Milliseconds 700 }
  }
  if (Test-Path -LiteralPath $path) { $script:left += $path } else { Write-Host "removed: $path" }
}
$left = @()
try {
  $answer = Ask "Uninstall PrivacyBox. All private apps will be closed.`n`nDelete the vault too?`n`nYes: delete everything, including private apps' data, sign-ins and private files.`nNo: keep the encrypted vault, so it can be used again after a new install.`nCancel: change nothing." 'YesNoCancel' 'Question' 'Button3'
  if ($answer -eq 'Cancel') { exit }
  $all = $answer -eq 'Yes'
  if ($all -and (Ask "The vault will be erased for good. The recovery key cannot bring it back.`n`nDelete it?" 'YesNo' 'Warning' 'Button2') -ne 'Yes') { exit }

  if (Get-Service PrivacyBox -ErrorAction SilentlyContinue) { Stop-Service PrivacyBox -Force; & "$env:windir\System32\sc.exe" delete PrivacyBox | Out-Null; Write-Host 'removed: service' }
  Get-Process PrivacyBox -ErrorAction SilentlyContinue | ? { $_.Path -like "$pf\PrivacyBox\*" } | Stop-Process -Force -ErrorAction SilentlyContinue

  if (Test-Path "$sb\Start.exe") {
    Start-Process "$sb\Start.exe" -ArgumentList "/box:$box", '/silent', '/terminate' -Wait
    # Sandboxie's service keeps the file open while a password is set, and its window starts the service again at once.
    $manager = Get-Process SandMan -ErrorAction SilentlyContinue; if ($manager) { $manager | Stop-Process -Force }
    $start = (Get-Service SbieSvc).StartType
    Set-Service SbieSvc -StartupType Disabled
    try {
      Stop-Service SbieSvc -Force; Get-Process SbieSvc -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 1
      $text = [IO.File]::ReadAllText($ini, [Text.Encoding]::Unicode)
      [IO.File]::WriteAllText($ini, (Remove-OurSettings $text), [Text.Encoding]::Unicode)
      Write-Host 'removed: Sandboxie box and settings password'
    }
    finally {
      Set-Service SbieSvc -StartupType $start; Start-Service SbieSvc
      if ($manager) { Start-Process explorer.exe -ArgumentList "`"$sb\SandMan.exe`"" }
    }
  }

  # Auditing of files and processes, which the installer turned on; it was off on this computer before.
  foreach ($id in '{0cce921d-69ae-11d9-bed3-505054503030}', '{0cce921f-69ae-11d9-bed3-505054503030}') { & "$env:windir\System32\auditpol.exe" /set "/subcategory:$id" /success:disable | Out-Null }
  Remove-All "$pf\PrivacyBox"
  Remove-All "$pf\PrivacyBoxVault\sandboxie-password.txt"
  foreach ($link in "$env:PUBLIC\Desktop\PrivacyBox.lnk", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\PrivacyBox.lnk", "$env:APPDATA\Microsoft\Windows\SendTo\PrivacyBox.lnk") { Remove-All $link }
  if ($all) {
    if (Test-Path "$pf\PrivacyBoxVault\vault.vhdx") { Dismount-DiskImage "$pf\PrivacyBoxVault\vault.vhdx" -ErrorAction SilentlyContinue | Out-Null }
    Remove-All "$pf\PrivacyBoxData\$box"; Remove-All "$pf\PrivacyBoxVault\open"
    Remove-All "$pf\PrivacyBoxData"; Remove-All "$pf\PrivacyBoxVault"
    $user = Get-LocalUser PrivacyBox -ErrorAction SilentlyContinue
    if ($user -and $user.Description -eq 'Private apps (PrivacyBox)') {
      Get-CimInstance Win32_UserProfile | ? SID -eq $user.SID.Value | Remove-CimInstance -ErrorAction SilentlyContinue
      Remove-LocalUser PrivacyBox; Write-Host 'removed: Windows account'
      Remove-All "$env:SystemDrive\Users\PrivacyBox"
    }
  }
  $text = if ($all) { 'PrivacyBox and its vault were removed.' } else { "PrivacyBox was removed. The encrypted vault was kept in:`n$pf\PrivacyBoxVault`n`nKeep the Windows account 'PrivacyBox' as well: the vault belongs to it." }
  if ($left) { $text += "`n`nCould not be deleted, still in use:`n" + ($left -join "`n") }
  [void](Ask $text 'OK' 'Information' 'Button1')
}
catch { [void](Ask "Uninstall did not finish: $($_.Exception.Message)`n`nYou can run it again." 'OK' 'Error' 'Button1') }
# by_claude
