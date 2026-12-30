# by_claude
# After an install: the user types the password once, the rest runs by itself. Ends with the vault locked.
$here = $PSScriptRoot; $ask = "$here\ask.ps1"; $ui = (Get-ChildItem "$here\ui-test\bin\Debug\*\ui-test.exe" | select -First 1).FullName
function State { & $ask -Verb list -Seconds 20 | ConvertFrom-Json }
"unlock: $((& $ask -Verb unlock -Seconds 150 | ConvertFrom-Json).Status)"
$s = State; if (-not $s.Unlocked) { 'not unlocked, stopped'; exit 1 }
"open Telegram without a password: $((& $ask -Verb open -Arg telegramdesktop -Seconds 60 | ConvertFrom-Json).Status)"
Start-Sleep 6; $id = ((State).Apps | % { $_.Pids }) | select -First 1; "private pid $id"
if ($id) { & "$here\outside-access-test.ps1" -Id $id | ? { $_ -match 'test Telegram|: blocked|READABLE|ALLOWED|screen copy|PrintWindow|no window' } }
& "$here\outside-all-volumes.ps1" | ? { $_ -match 'Unauthorized' } | % { "vault or protected disk: $($_ -replace '.*(list=.*)', '$1')" }
# A program that names the private account in its own access list must not keep the vault open.
$fake = Start-Process $ui -ArgumentList "`"$here\ui-test`"", 'attack', '25' -PassThru -WindowStyle Hidden; Start-Sleep 13
$t = [Diagnostics.Stopwatch]::StartNew(); "lock with a fake private app running: $((& $ask -Verb lock -Seconds 60 | ConvertFrom-Json).Status) after $([int]$t.Elapsed.TotalSeconds) s"
$s = State; "after lock: vault=$($s.Encrypted) unlocked=$($s.Unlocked) apps running=$(@($s.Apps | % { $_.Pids }).Count) fake still running=$(-not $fake.HasExited)"
Remove-Item "$here\ui-test\blocked.txt", "$here\ui-test\fake.pid" -ErrorAction SilentlyContinue
# by_claude
