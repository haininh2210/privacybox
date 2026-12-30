// by_claude
// Tries every ordinary way to get the picture of a window that is hidden from capture. `child` shows such a window;
// `probe PID` tries a given process; without arguments it starts its own child and probes that.
using System.Diagnostics;using System.Runtime.InteropServices;
static class P{
 [DllImport("user32")]static extern bool SetWindowDisplayAffinity(IntPtr h,uint a);[DllImport("user32")]static extern bool GetWindowDisplayAffinity(IntPtr h,out uint a);
 [DllImport("user32")]static extern bool PrintWindow(IntPtr h,IntPtr dc,uint f);[DllImport("user32")]static extern bool GetWindowRect(IntPtr h,out R r);[DllImport("user32")]static extern IntPtr GetWindowDC(IntPtr h);[DllImport("user32")]static extern int ReleaseDC(IntPtr h,IntPtr dc);[DllImport("gdi32")]static extern bool BitBlt(IntPtr d,int x,int y,int w,int h,IntPtr s,int a,int b,uint r);
 [DllImport("user32")]static extern IntPtr SendMessageTimeoutW(IntPtr h,uint m,IntPtr a,IntPtr b,uint f,uint t,out IntPtr r);
 delegate bool E(IntPtr h,IntPtr d);[DllImport("user32")]static extern bool EnumWindows(E e,IntPtr d);[DllImport("user32")]static extern uint GetWindowThreadProcessId(IntPtr h,out int p);[DllImport("user32")]static extern bool IsWindowVisible(IntPtr h);
 struct R{public int L,T,Rt,B;}
 static int Colors(Bitmap b){var s=new HashSet<int>();for(var x=4;x<b.Width-4;x+=5)for(var y=34;y<b.Height-4;y+=5)s.Add(b.GetPixel(x,y).ToArgb());return s.Count;}
 static void Probe(int pid){var found=false;EnumWindows((h,_)=>{GetWindowThreadProcessId(h,out var p);if(p!=pid||!IsWindowVisible(h))return true;GetWindowRect(h,out var r);int w=r.Rt-r.L,g=r.B-r.T;if(w<150||g<100)return true;found=true;GetWindowDisplayAffinity(h,out var a);Console.WriteLine($"window {w}x{g} affinity=0x{a:X}");
   foreach(uint f in new uint[]{0,1,2,3}){using var b=new Bitmap(w,g);using var q=Graphics.FromImage(b);var dc=q.GetHdc();var ok=PrintWindow(h,dc,f);q.ReleaseHdc(dc);Console.WriteLine($"  PrintWindow flags {f}: {ok}, colours in the content {Colors(b)}");}
   {using var b=new Bitmap(w,g);using var q=Graphics.FromImage(b);var dc=q.GetHdc();SendMessageTimeoutW(h,0x317,dc,0x3E,2,1500,out var _);q.ReleaseHdc(dc);Console.WriteLine($"  WM_PRINT sent directly: colours {Colors(b)}");}
   {using var b=new Bitmap(w,g);using var q=Graphics.FromImage(b);var dc=q.GetHdc();var s=GetWindowDC(h);BitBlt(dc,0,0,w,g,s,0,0,0xCC0020);ReleaseDC(h,s);q.ReleaseHdc(dc);Console.WriteLine($"  copy from the window's own drawing area: colours {Colors(b)}");}
   return true;},0);if(!found)Console.WriteLine("no window found");}
 [STAThread]static void Main(string[] a){
  if(a is ["child"] or ["open"]){var f=new Form{Text="print-test",ClientSize=new Size(420,260),StartPosition=FormStartPosition.CenterScreen};var l=new ListView{View=View.Details,Dock=DockStyle.Fill};l.Columns.Add("Name",300);foreach(var i in Enumerable.Range(1,8))l.Items.Add($"secret file {i}.txt");f.Controls.Add(l);if(a[0]=="child")f.HandleCreated+=(_,_)=>SetWindowDisplayAffinity(f.Handle,0x11);var t=new System.Windows.Forms.Timer{Interval=12000,Enabled=true};t.Tick+=(_,_)=>f.Close();Application.Run(f);return;}
  if(a is ["probe",var id]){Probe(int.Parse(id));return;}
  foreach(var k in new[]{"open","child"}){Console.WriteLine(k=="open"?"NOT hidden (control)":"hidden");using var c=Process.Start(Environment.ProcessPath!,k);Thread.Sleep(2500);Probe(c.Id);c.Kill();}}
}
// by_claude
