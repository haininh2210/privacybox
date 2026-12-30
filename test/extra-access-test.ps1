# by_claude
# Run as Admin WITHOUT elevation. Other ways in: stronger process rights, threads, the account's registry, commands run in the same box.
param([int]$Id, [switch]$ProcessOnly)
Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;
public static class X{
[DllImport("kernel32",SetLastError=true)]public static extern IntPtr OpenProcess(uint a,bool b,int p);
[DllImport("kernel32",SetLastError=true)]public static extern IntPtr OpenThread(uint a,bool b,int t);
[DllImport("kernel32")]public static extern bool CloseHandle(IntPtr h);
[StructLayout(LayoutKind.Sequential)]public struct TE{public int size,usage,tid,pid,bp,dp,fl;}
[DllImport("kernel32")]static extern IntPtr CreateToolhelp32Snapshot(int f,int p);[DllImport("kernel32")]static extern bool Thread32First(IntPtr h,ref TE t);[DllImport("kernel32")]static extern bool Thread32Next(IntPtr h,ref TE t);
public static string Threads(int pid){var h=CreateToolhelp32Snapshot(4,0);var t=new TE();t.size=Marshal.SizeOf(typeof(TE));int n=0,o=0;if(Thread32First(h,ref t))do{if(t.pid==pid){n++;var x=OpenThread(0x10,false,t.tid);if(x!=IntPtr.Zero){o++;CloseHandle(x);}}}while(Thread32Next(h,ref t));CloseHandle(h);return n+" threads, "+o+" opened";}}
'@
"== process rights on $Id"
foreach ($r in @(@('read memory',0x10),@('write memory',0x20),@('copy handles',0x40),@('query',0x400),@('change access list',0x40000),@('take ownership',0x80000),@('terminate',0x1))) {
  $h=[X]::OpenProcess($r[1],$false,$Id); $e=[Runtime.InteropServices.Marshal]::GetLastWin32Error()
  if ($h -ne [IntPtr]::Zero) { "  $($r[0]): OPENED"; [void][X]::CloseHandle($h) } else { "  $($r[0]): blocked ($e)" } }
"  $([X]::Threads($Id))"
if ($ProcessOnly) { return }
"== registry of the account"
$sid = (New-Object Security.Principal.NTAccount 'PrivacyBox').Translate([Security.Principal.SecurityIdentifier]).Value
foreach ($k in $sid, "$sid\Software", "$sid\Volatile Environment", "${sid}_Classes") { try { $x=[Microsoft.Win32.Registry]::Users.OpenSubKey($k); if ($x) { "  ${k}: READABLE"; $x.Close() } else { "  ${k}: not there" } } catch { "  ${k}: blocked" } }
"== command run by Admin in the same box"
$out = "$env:TEMP\pb-box-test.txt"; $sb='C:\Program Files\Sandboxie-Plus\Start.exe'
$p = Start-Process $sb -ArgumentList '/box:PrivateApps','/silent','/hide_window','/wait','cmd.exe','/c','whoami&dir "C:\Program Files\PrivacyBoxData"&dir C:\Users\PrivacyBox&exit 7' -PassThru
if ($p.WaitForExit(20000)) { "  exit $($p.ExitCode)" } else { "  no answer in 20 s"; Stop-Process -Id $p.Id }
$p = Start-Process $sb -ArgumentList '/box:PrivateApps','/silent','/hide_window','/wait','cmd.exe','/c','dir /b "C:\Program Files\PrivacyBoxData" >nul 2>nul && exit 21 || exit 22' -PassThru
if ($p.WaitForExit(20000)) { "  data folder from inside the box: $(@{21='READABLE';22='blocked'}[$p.ExitCode]) (exit $($p.ExitCode))" } else { '  no answer in 20 s'; Stop-Process -Id $p.Id }
$p = Start-Process $sb -ArgumentList '/box:PrivateApps','/silent','/hide_window','/wait','cmd.exe','/c','dir /b C:\Users\PrivacyBox >nul 2>nul && exit 21 || exit 22' -PassThru
if ($p.WaitForExit(20000)) { "  profile from inside the box: $(@{21='READABLE';22='blocked'}[$p.ExitCode]) (exit $($p.ExitCode))" } else { '  no answer in 20 s'; Stop-Process -Id $p.Id }
# by_claude
