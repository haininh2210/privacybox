# by_claude
# Waits until the user sets auto-pause to 1 minute, then measures when the apps are really paused.
$ask = "$PSScriptRoot\ask.ps1"; function State { & $ask -Verb list -Seconds 20 | ConvertFrom-Json }
for ($i = 0; $i -lt 120; $i++) { $s = State; if ($s.AutoPauseMinutes -eq 1) { break }; Start-Sleep 3 }
if ($s.AutoPauseMinutes -ne 1) { 'auto-pause was not set to 1 minute'; exit }
$t = [Diagnostics.Stopwatch]::StartNew(); "set to 1 minute at $(Get-Date -Format HH:mm:ss); unlocked=$($s.Unlocked)"
while ($t.Elapsed.TotalSeconds -lt 240) { $s = State; if ($s.Paused -or -not $s.Unlocked) { break }; Start-Sleep 2 }
"after $([int]$t.Elapsed.TotalSeconds) s: paused=$($s.Paused) unlocked=$($s.Unlocked) vault=$($s.Encrypted)"
$id = ($s.Apps | % { $_.Pids }) | select -First 1
if ($id) { $p = Get-Process -Id $id; "threads not frozen: $(@($p.Threads | ? { $_.WaitReason -ne 'Suspended' }).Count) of $($p.Threads.Count)"; "visible windows: $(@(& "$PSScriptRoot\window-text.ps1" -Ids $id | Select-String '^visible').Count)" }
# by_claude
