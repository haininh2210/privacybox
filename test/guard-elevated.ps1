# by_claude
# Starts the two elevated detector tests next to each other. Both end by themselves.
param([string]$Access, [string]$Elevation, [string]$Logs)
$a = Start-Process $Access -ArgumentList 'elevated', "`"$Logs/guard-a.log`"" -PassThru -WindowStyle Minimized
$e = Start-Process $Elevation -ArgumentList 'elevated', "`"$Logs/guard-e.log`"" -PassThru -WindowStyle Minimized
$a.WaitForExit(60000) | Out-Null; $e.WaitForExit(60000) | Out-Null
"access exit $($a.ExitCode), elevation exit $($e.ExitCode)" | Set-Content "$Logs/guard-done.log"
# by_claude
