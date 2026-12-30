# by_claude
# On the installed program: the user types the password twice and answers the UAC questions; the rest runs by itself.
param([string]$Access)
$here = $PSScriptRoot; $ask = "$here\ask.ps1"
function State { & $ask -Verb list -Seconds 20 | ConvertFrom-Json }
function Short($s) { "unlocked=$($s.Unlocked) paused=$($s.Paused) vault=$($s.Encrypted) new alerts=$($s.NewAlerts) why='$($s.Message)' guard='$($s.GuardProblem)'" }
function Newest { $a = (Get-Content 'C:\Program Files\PrivacyBox\alerts.json' -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json); $a | sort { $_.Event.Time } | select -Last 6 | % { "    alert kind $($_.Event.Kind) $(Split-Path -Leaf ('x\' + $_.Event.Program)) [$($_.Event.Publisher)] '$($_.Event.Detail)' -> $($_.Action)" } }
"1. unlock: $((& $ask -Verb unlock -Seconds 150 | ConvertFrom-Json).Status)"
"   open Telegram: $((& $ask -Verb open -Arg telegramdesktop -Seconds 60 | ConvertFrom-Json).Status)"; Start-Sleep 5; "   $(Short (State))"
'2. a UAC question must pause'
$t = [Diagnostics.Stopwatch]::StartNew()
$job = Start-Job { try { Start-Process cmd.exe -ArgumentList '/c exit' -Verb RunAs -WindowStyle Hidden; 'answered yes' } catch { 'answered no' } }
while ($t.Elapsed.TotalSeconds -lt 40) { $s = State; if ($s.Paused -or -not $s.Unlocked) { break }; Start-Sleep -Milliseconds 300 }
"   after $([math]::Round($t.Elapsed.TotalSeconds,1)) s: $(Short $s)"; "   $(Receive-Job $job -Wait)"; Start-Sleep 3; Newest
"3. resume: $((& $ask -Verb unlock -Seconds 150 | ConvertFrom-Json).Status); $(Short (State))"
'4. an elevated program reads the decoy: must lock'
$decoy = 'C:\Program Files\PrivacyBoxVault\open\box\user\current\Documents\Passwords and recovery codes.txt'
$log = "$here\intruder.log"; Remove-Item $log -ErrorAction SilentlyContinue
$cmd = "Start-Sleep 20; try { `$x=[IO.File]::ReadAllText('$decoy'); 'read '+`$x.Length+' characters at '+(Get-Date -Format HH:mm:ss.fff) | Set-Content '$log' } catch { 'could not read: '+`$_.Exception.Message | Set-Content '$log' }"
Start-Process powershell -Verb RunAs -WindowStyle Minimized -ArgumentList "-NoProfile -Command `"$cmd`""
"   approved; $(Short (State))"
if ((State).Paused) { "   resume again: $((& $ask -Verb unlock -Seconds 120 | ConvertFrom-Json).Status)" }
for ($i = 0; $i -lt 60; $i++) { $s = State; if ($s.Encrypted -eq 'locked') { "   vault locked, seen at $(Get-Date -Format HH:mm:ss.fff)"; break }; Start-Sleep -Milliseconds 500 }
"   intruder: $(Get-Content $log -ErrorAction SilentlyContinue)"; "   $(Short (State))"; Start-Sleep 2; Newest
# by_claude
