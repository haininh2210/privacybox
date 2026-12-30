# by_claude
# Run as Admin WITHOUT elevation (same rights as the worker). Checks what it can get from the test Telegram owned by PrivacyBox.
param([int]$Id)
$src = Get-Content 'D:\Tools\PrivacyBox\test\capture-test.ps1' -Raw
$cs = [regex]::Match($src, "(?s)-TypeDefinition @'\r?\n(.*?)\r?\n'@").Groups[1].Value
$cs = $cs.Replace('public static class W{', 'public static class W{ [DllImport("kernel32",SetLastError=true)]public static extern IntPtr OpenProcess(uint a,bool b,uint p); [DllImport("kernel32")]public static extern bool CloseHandle(IntPtr h);')
Add-Type -ReferencedAssemblies System.Drawing,System.Windows.Forms -TypeDefinition $cs
[void][W]::SetProcessDpiAwarenessContext([IntPtr](-4))
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
$elev = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
"tester=$env:USERNAME elevated=$elev"
"== memory (read right)"
foreach ($t in @(@('own process (control)', (Get-Process explorer | select -First 1).Id), @('test Telegram', $Id))) {
  $h=[W]::OpenProcess(0x0010,$false,$t[1]); $e=[Runtime.InteropServices.Marshal]::GetLastWin32Error()
  if ($h -ne [IntPtr]::Zero) { "  $($t[0]): OPENED"; [void][W]::CloseHandle($h) } else { "  $($t[0]): blocked (error $e)" } }
"== files"
foreach ($f in 'C:\Program Files\PrivacyBoxData','C:\Users\PrivacyBox','C:\Program Files\PrivacyBox\apps\telegramdesktop') {
  try { if ($f -like '*.txt') { [void][IO.File]::ReadAllText($f) } else { [void][IO.Directory]::GetFileSystemEntries($f) }; "  $f : READABLE" } catch { "  $f : blocked ($($_.Exception.InnerException.GetType().Name))" } }
"== can the worker's account replace the program or read the service's files?"
foreach ($d in 'C:\Program Files\PrivacyBox','C:\Program Files\PrivacyBox\apps\telegramdesktop') { try { [IO.File]::WriteAllText("$d\write-test.tmp",'x'); Remove-Item "$d\write-test.tmp"; "  write to ${d}: ALLOWED" } catch { "  write to ${d}: blocked" } }
"== window"
$win=$null; foreach ($h in [W]::For($Id)) { $r=New-Object W+R; [void][W]::GetWindowRect($h,[ref]$r); if (($r.Rt-$r.L) -gt 300 -and ($r.B-$r.T) -gt 300) { $win=$h } }
if (-not $win) { '  no window found'; exit 2 }
$form = New-Object Windows.Forms.Form -Property @{FormBorderStyle='None';BackColor='Magenta';StartPosition='Manual';ShowInTaskbar=$false;TopMost=$true}
$form.Bounds = New-Object Drawing.Rectangle 100,60,1000,800; $form.Show(); [Windows.Forms.Application]::DoEvents(); $form.TopMost=$false
$moved=[W]::SetWindowPos($win,[IntPtr](-1),200,120,800,640,0x0050)
1..12 | % { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 200 }
$r=New-Object W+R; [void][W]::GetWindowRect($win,[ref]$r); $w=$r.Rt-$r.L; $hh=$r.B-$r.T; $a=[uint32]0; [void][W]::GetWindowDisplayAffinity($win,[ref]$a)
"  class=$([W]::Cls($win)) rect=$($r.L),$($r.T) ${w}x$hh affinity=0x$('{0:X}' -f $a) movableFromOutside=$moved"
function Stat($bmp) { $m=0;$n=0;$set=@{}; for($x=20;$x -lt $bmp.Width-20;$x+=8){for($y=20;$y -lt $bmp.Height-20;$y+=8){$c=$bmp.GetPixel($x,$y);$n++; if($c.R -gt 245 -and $c.G -lt 10 -and $c.B -gt 245){$m++}; $set[$c.ToArgb()]=1}}; "backdrop=$([math]::Round(100*$m/$n))% distinctColors=$($set.Count)" }
$b=New-Object Drawing.Bitmap $w,$hh; $g=[Drawing.Graphics]::FromImage($b); $g.CopyFromScreen($r.L,$r.T,0,0,$b.Size); "  screen copy : $(Stat $b)"
$b2=New-Object Drawing.Bitmap $w,$hh; $g2=[Drawing.Graphics]::FromImage($b2); $dc=$g2.GetHdc(); $pw=[W]::PrintWindow($win,$dc,2); $g2.ReleaseHdc($dc); "  PrintWindow : returned=$pw $(Stat $b2)"
[void][W]::SetWindowPos($win,[IntPtr](-2),200,120,800,640,0x0050); $form.Close()
# by_claude
