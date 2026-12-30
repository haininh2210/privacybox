# by_claude
# Lists the windows of a process with their texts.
param([string]$Ids)
Add-Type -TypeDefinition @'
using System;using System.Text;using System.Collections.Generic;using System.Runtime.InteropServices;
public static class Q{delegate bool E(IntPtr h,IntPtr d);
[DllImport("user32")]static extern bool EnumWindows(E e,IntPtr d);[DllImport("user32")]static extern bool EnumChildWindows(IntPtr p,E e,IntPtr d);[DllImport("user32")]static extern uint GetWindowThreadProcessId(IntPtr h,out int p);
[DllImport("user32",CharSet=CharSet.Unicode)]static extern IntPtr SendMessageTimeoutW(IntPtr h,uint m,IntPtr a,StringBuilder b,uint f,uint t,out IntPtr r);[DllImport("user32")]static extern bool IsWindowVisible(IntPtr h);[DllImport("user32",CharSet=CharSet.Unicode)]static extern int GetClassNameW(IntPtr h,StringBuilder b,int n);
static string T(IntPtr h){var b=new StringBuilder(2000);IntPtr r;SendMessageTimeoutW(h,13,(IntPtr)2000,b,2,500,out r);var c=new StringBuilder(200);GetClassNameW(h,c,200);return "["+c+"] "+b.ToString().Replace("\r"," ").Replace("\n"," ");}
public static List<string> Of(int pid){var l=new List<string>();EnumWindows((h,d)=>{int p;GetWindowThreadProcessId(h,out p);if(p==pid){l.Add((IsWindowVisible(h)?"visible ":"hidden  ")+T(h));EnumChildWindows(h,(c,x)=>{l.Add("     "+T(c));return true;},IntPtr.Zero);}return true;},IntPtr.Zero);return l;}}
'@
foreach ($i in $Ids -split ',') { "== $i $((Get-Process -Id $i -EA SilentlyContinue).ProcessName)"; [Q]::Of([int]$i) }
# by_claude
