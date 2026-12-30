# by_claude
# Prints the process ids of the private apps that the service lists.
$r = & "$PSScriptRoot\ask.ps1" -Verb list -Seconds 15 | ConvertFrom-Json; ($r.Apps | % { $_.Pids }) -join ' '
# by_claude
