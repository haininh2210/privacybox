# by_claude
# How long can an elevated program go on reading? It copies the decoy again and again until the vault is gone.
# The user types the password once and answers one UAC question.
$here = $PSScriptRoot; $ask = "$here\ask.ps1"; $log = "$here\intruder.log"; Remove-Item $log -ErrorAction SilentlyContinue
$decoy = 'C:\Program Files\PrivacyBoxVault\open\box\user\current\Documents\Passwords and recovery codes.txt'
$cmd = "`$n=0; while (-not (Test-Path '$decoy') -and `$n -lt 600) { Start-Sleep -Milliseconds 300; `$n++ }; Start-Sleep 12; `$t=[Diagnostics.Stopwatch]::StartNew(); `$ok=0; `$last=0; while (`$t.Elapsed.TotalSeconds -lt 15) { try { [void][IO.File]::ReadAllBytes('$decoy'); `$ok++; `$last=`$t.ElapsedMilliseconds } catch { if (`$ok) { break } }; Start-Sleep -Milliseconds 20 }; 'reads that worked: '+`$ok+', the last one '+`$last+' ms after the first' | Set-Content '$log'"
Start-Process powershell -Verb RunAs -WindowStyle Minimized -ArgumentList "-NoProfile -Command `"$cmd`""
"unlock: $((& $ask -Verb unlock -Seconds 150 | ConvertFrom-Json).Status)"; "open Telegram: $((& $ask -Verb open -Arg telegramdesktop -Seconds 60 | ConvertFrom-Json).Status)"
for ($i = 0; $i -lt 60 -and -not (Test-Path $log); $i++) { Start-Sleep 1 }
"intruder: $(Get-Content $log -ErrorAction SilentlyContinue)"; $s = & $ask -Verb list -Seconds 20 | ConvertFrom-Json; "vault=$($s.Encrypted) apps running=$(@($s.Apps | % { $_.Pids }).Count)"
"unlock again: $((& $ask -Verb unlock -Seconds 150 | ConvertFrom-Json).Status)"; "open Telegram again: $((& $ask -Verb open -Arg telegramdesktop -Seconds 60 | ConvertFrom-Json).Status)"
# by_claude
