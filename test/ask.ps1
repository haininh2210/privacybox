# by_claude
# Sends one request to the installed service, exactly as any ordinary program could.
param([string]$Verb, [string]$Arg = '', [int]$Seconds = 60)
$Json = @{ Verb = $Verb; Arg = $Arg } | ConvertTo-Json -Compress
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$p = New-Object IO.Pipes.NamedPipeClientStream '.', 'PrivacyBox.Requests', ([IO.Pipes.PipeAccessRights]::ReadWrite), ([IO.Pipes.PipeOptions]::Asynchronous), ([Security.Principal.TokenImpersonationLevel]::Identification), ([IO.HandleInheritability]::None)
$p.Connect(8000); $b = [Text.Encoding]::UTF8.GetBytes($Json + "`n"); $p.Write($b, 0, $b.Length)
$t = (New-Object IO.StreamReader $p, ([Text.Encoding]::UTF8)).ReadLineAsync(); if ($t.Wait($Seconds * 1000)) { $t.Result } else { 'no answer yet' }; $p.Dispose()
# by_claude
