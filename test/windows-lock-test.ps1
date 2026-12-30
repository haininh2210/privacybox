# by_claude
# Waits for the user to unlock, open an app, press Win+L and sign in again; tells what the service did meanwhile.
$ask = "$PSScriptRoot\ask.ps1"; function State { & $ask -Verb list -Seconds 20 | ConvertFrom-Json }
for ($i = 0; $i -lt 100; $i++) { $s = State; if ($s.Unlocked -and @($s.Apps | % { $_.Pids }).Count) { break }; Start-Sleep 3 }
if (-not $s.Unlocked) { 'never unlocked with an app open'; exit }
"ready $(Get-Date -Format HH:mm:ss): when Windows locks = $($s.WhenWindowsLocks)"
for ($i = 0; $i -lt 150; $i++) { if (Get-Process LogonUI -ErrorAction SilentlyContinue) { break }; Start-Sleep 1 }
if ($i -eq 150) { 'Windows was not locked'; exit }
"Windows locked $(Get-Date -Format HH:mm:ss)"; $t = [Diagnostics.Stopwatch]::StartNew()
while ($t.Elapsed.TotalSeconds -lt 40) { $s = State; if ($s.Encrypted -eq 'locked' -or $s.Paused) { break }; Start-Sleep 1 }
"after $([int]$t.Elapsed.TotalSeconds) s: vault=$($s.Encrypted) paused=$($s.Paused) apps running=$(@($s.Apps | % { $_.Pids }).Count)"
# by_claude
