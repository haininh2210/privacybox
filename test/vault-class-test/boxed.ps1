# by_claude
# Unelevated half of the vault test: tries to get in, then runs my test box on the vault.
param([string]$Log)
$sb='C:\Program Files\Sandboxie-Plus\Start.exe'; $root='C:\Sandbox\Admin\PrivacyTest'
function Wait-File($f,$s) { for ($i=0;$i -lt $s*5 -and -not (Test-Path $f);$i++) { Start-Sleep -Milliseconds 200 }; Test-Path $f }
function Stop-Box { Start-Process $sb -ArgumentList '/box:PrivacyTest','/silent','/terminate' -Wait; Start-Sleep 1 }
if (-not (Wait-File "$Log.volume" 90)) { 'test vault did not appear'; exit }
$v=(Get-Content "$Log.volume").Trim(); & "$PSScriptRoot\..\device-access.ps1" -Names $v.TrimEnd('\')
foreach ($p in 'x.txt','box\x.txt','keys\x.txt') { try { [IO.File]::WriteAllText($v+$p,'x'); "ordinary program writes ${p}: ALLOWED" } catch { "ordinary program writes ${p}: blocked" } }
foreach ($p in '','box','keys') { try { [void][IO.Directory]::GetFileSystemEntries($v+$p); "ordinary program lists '$p': ALLOWED" } catch { "ordinary program lists '$p': blocked" } }
Set-Content "$Log.tried" 1
foreach ($n in 1,2) { [void](Wait-File "$Log.stage$n" 20); Stop-Box
  if (Test-Path $root) { if ((Get-Item $root -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { [IO.Directory]::Delete($root) } else { Remove-Item $root -Recurse -Force } }
  cmd /c mklink /J "$root" "${v}box" | Out-Null
  Start-Process $sb -ArgumentList '/box:PrivacyTest','/silent','C:\Windows\System32\charmap.exe'
  for ($i=0;$i -lt 24 -and -not (Get-Process charmap -EA SilentlyContinue);$i++) { Start-Sleep -Milliseconds 500 }; Start-Sleep 1
  "stage ${n}: charmap in the box running = $([bool](Get-Process charmap -EA SilentlyContinue)), RpcSs message = $([bool](& "$PSScriptRoot\..\window-text.ps1" -Ids ((Get-CimInstance Win32_Process | ? Name -eq 'SandboxieRpcSs.exe' | % ProcessId) -join ',') | Select-String 'Could not'))"
  Stop-Box; [IO.Directory]::Delete($root); Set-Content "$Log.did$n" 1 }
# by_claude
