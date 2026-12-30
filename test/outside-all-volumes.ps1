# by_claude
# As an ordinary program: which disks can be listed, written at the top, or read raw. The vault must allow none of it.
foreach ($d in (mountvol | Select-String '\\\\\?\\Volume\{.*?\}\\' | % { $_.Matches[0].Value })) {
  $l = try { [void][IO.Directory]::GetFileSystemEntries($d); 'ALLOWED' } catch { $_.Exception.InnerException.GetType().Name }
  $k = try { [void][IO.File]::ReadAllBytes($d + 'keys\account.bin'); 'ALLOWED' } catch { $_.Exception.InnerException.GetType().Name }
  $r = try { $f = New-Object IO.FileStream $d.TrimEnd('\'), 'Open', 'Read', 'ReadWrite'; $f.Close(); 'ALLOWED' } catch { 'blocked' }
  $mount = (mountvol $d /L 2>$null | Out-String).Trim()
  "$d mounted as [$mount] list=$l keys=$k raw=$r"
}
# by_claude
