# by_claude
# Read-only, needs administrator rights: owner and access list of the processes that name the PrivacyBox account.
$log = "$PSScriptRoot\owner-log.txt"; 'started' | Set-Content $log
Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;using System.Security.AccessControl;
public static class O{
[DllImport("kernel32",SetLastError=true)]static extern IntPtr OpenProcess(uint a,bool b,int p);[DllImport("kernel32")]static extern bool CloseHandle(IntPtr h);[DllImport("kernel32")]static extern IntPtr GetCurrentProcess();
[DllImport("advapi32",SetLastError=true)]static extern bool GetKernelObjectSecurity(IntPtr h,int i,byte[] b,int n,out int r);
[DllImport("advapi32",SetLastError=true)]static extern bool OpenProcessToken(IntPtr p,uint a,out IntPtr t);[DllImport("advapi32",SetLastError=true)]static extern bool LookupPrivilegeValueW([MarshalAs(UnmanagedType.LPWStr)]string s,[MarshalAs(UnmanagedType.LPWStr)]string n,out long l);
[StructLayout(LayoutKind.Sequential,Pack=4)]struct TP{public int n;public long l;public int a;}[DllImport("advapi32",SetLastError=true)]static extern bool AdjustTokenPrivileges(IntPtr t,bool d,ref TP p,int n,IntPtr o,IntPtr r);
public static void Debug(){IntPtr t;OpenProcessToken(GetCurrentProcess(),0x28,out t);var p=new TP{n=1,a=2};LookupPrivilegeValueW(null,"SeDebugPrivilege",out p.l);AdjustTokenPrivileges(t,false,ref p,0,IntPtr.Zero,IntPtr.Zero);}
public static string Show(int pid){var h=OpenProcess(0x20000,false,pid);if(h==IntPtr.Zero)return null;try{var b=new byte[8192];int r;if(!GetKernelObjectSecurity(h,5,b,8192,out r))return null;return new RawSecurityDescriptor(b,0).GetSddlForm(AccessControlSections.Owner|AccessControlSections.Access);}finally{CloseHandle(h);}}}
'@
[O]::Debug(); $sid = (New-Object Security.Principal.NTAccount 'PrivacyBox').Translate([Security.Principal.SecurityIdentifier]).Value; "account $sid" | Add-Content $log
foreach ($p in Get-Process) { $s = [O]::Show($p.Id); if ($s -and $s.Contains($sid)) { "$($p.ProcessName) $($p.Id) $s" | Add-Content $log } }
'finished' | Add-Content $log
# by_claude
