# by_claude
# Opens the blank-profile Telegram copy in a Sandboxie box and checks whether an outside process can capture it.
param([string]$Box, [string]$Label, [int]$WaitSec = 25, [string]$App = 'telegram', [string]$Extra = '')
$dir = 'D:\Tools\PrivacyBox\test'
Add-Type -ReferencedAssemblies System.Drawing,System.Windows.Forms -TypeDefinition @'
using System;using System.Collections.Generic;using System.Drawing;using System.Runtime.InteropServices;using System.Text;
public static class W{
 public delegate bool P(IntPtr h,IntPtr l);
 [StructLayout(LayoutKind.Sequential)]public struct R{public int L,T,Rt,B;}
 [DllImport("user32")]public static extern bool SetProcessDpiAwarenessContext(IntPtr c);
 [DllImport("user32")]static extern bool EnumWindows(P p,IntPtr l);
 [DllImport("user32")]static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32")]static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);
 [DllImport("user32")]public static extern bool GetWindowRect(IntPtr h,out R r);
 [DllImport("user32",SetLastError=true)]public static extern bool GetWindowDisplayAffinity(IntPtr h,out uint a);
 [DllImport("user32")]public static extern bool SetWindowPos(IntPtr h,IntPtr a,int x,int y,int w,int z,uint f);
 [DllImport("user32")]public static extern bool PrintWindow(IntPtr h,IntPtr dc,uint f);
 [DllImport("user32",CharSet=CharSet.Unicode)]static extern int GetClassName(IntPtr h,StringBuilder s,int n);
 public static string Cls(IntPtr h){var s=new StringBuilder(200);GetClassName(h,s,200);return s.ToString();}
 public static List<IntPtr> For(uint pid){var o=new List<IntPtr>();EnumWindows((h,l)=>{uint p;GetWindowThreadProcessId(h,out p);if(p==pid&&IsWindowVisible(h))o.Add(h);return true;},IntPtr.Zero);return o;}
}
'@
[void][W]::SetProcessDpiAwarenessContext([IntPtr](-4))
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
if ($App -eq 'telegram') { $exe="$dir\tg\Telegram.exe"; $mark='-workdir'; $name='Telegram'; $argv=@('-many','-workdir',"$dir\profile") }
elseif ($App -eq 'firefox') { $exe='D:\Tools\PrivacyBox\firefox-app\core\firefox.exe'; $mark='pb-firefox-profile'; $name='firefox'
  $argv=@('-no-remote','-profile',"$dir\pb-firefox-profile",'file:///D:/Tools/PrivacyBox/test/page.html') }
else { $exe='C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe'; $mark='pb-brave-profile'; $name='brave'
  $argv=@("--user-data-dir=$dir\pb-brave-profile",'--no-first-run','--no-default-browser-check') + @($Extra -split ' ' | ? { $_ }) + @('--new-window','file:///D:/Tools/PrivacyBox/test/page.html') }
& 'C:\Program Files\Sandboxie-Plus\Start.exe' "/box:$Box" $exe @argv
$end = (Get-Date).AddSeconds($WaitSec); $win = $null
while ((Get-Date) -lt $end -and -not $win) {
  Start-Sleep -Milliseconds 500
  foreach ($p in Get-CimInstance Win32_Process -Filter "Name='$name.exe'" | ? { $_.CommandLine -like "*$mark*" }) {
    foreach ($h in [W]::For($p.ProcessId)) { $r = New-Object W+R; [void][W]::GetWindowRect($h, [ref]$r); if (($r.Rt-$r.L) -gt 300 -and ($r.B-$r.T) -gt 300) { $win = $h; $procId = $p.ProcessId } }
  }
}
if (-not $win) { "[$Label] no window appeared"; exit 2 }
# Plain magenta backdrop, so nothing else on the screen gets into the picture.
$form = New-Object Windows.Forms.Form -Property @{FormBorderStyle='None';BackColor='Magenta';StartPosition='Manual';ShowInTaskbar=$false;TopMost=$true}
$form.Bounds = New-Object Drawing.Rectangle 100,60,1000,800; $form.Show(); [Windows.Forms.Application]::DoEvents()
[void][W]::SetWindowPos($win,[IntPtr](-1),200,120,800,640,0x0050)
1..25 | % { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 200 }
$form.TopMost=$false; [void][W]::SetWindowPos($win,[IntPtr](-1),200,120,800,640,0x0050)
1..8 | % { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 200 }
$r = New-Object W+R; [void][W]::GetWindowRect($win,[ref]$r); $w=$r.Rt-$r.L; $hh=$r.B-$r.T
$a=[uint32]0; $ok=[W]::GetWindowDisplayAffinity($win,[ref]$a)
"[$Label] pid=$procId class=$([W]::Cls($win)) rect=$($r.L),$($r.T) ${w}x$hh affinity=0x$('{0:X}' -f $a) (read ok=$ok)"
function Stat($bmp) { $m=0;$n=0;$set=@{}; for($x=20;$x -lt $bmp.Width-20;$x+=8){for($y=20;$y -lt $bmp.Height-20;$y+=8){$c=$bmp.GetPixel($x,$y);$n++; if($c.R -gt 245 -and $c.G -lt 10 -and $c.B -gt 245){$m++}; $set[$c.ToArgb()]=1}}; "backdrop=$([math]::Round(100*$m/$n))% distinctColors=$($set.Count)" }
$b=New-Object Drawing.Bitmap $w,$hh; $g=[Drawing.Graphics]::FromImage($b); $g.CopyFromScreen($r.L,$r.T,0,0,$b.Size); $b.Save("$dir\$Label-screen.png"); "  screen copy : $(Stat $b)"
$b2=New-Object Drawing.Bitmap $w,$hh; $g2=[Drawing.Graphics]::FromImage($b2); $dc=$g2.GetHdc(); $pw=[W]::PrintWindow($win,$dc,2); $g2.ReleaseHdc($dc); $b2.Save("$dir\$Label-printwindow.png"); "  PrintWindow : returned=$pw $(Stat $b2)"
$form.Close()
& 'C:\Program Files\Sandboxie-Plus\Start.exe' "/box:$Box" /terminate
# by_claude
