// by_claude
// Runs the real Vault code on a separate test vault, with stand-ins that keep it away from the real account and data. Needs administrator rights.
using System.Diagnostics;using PrivacyBox;
namespace PrivacyBox{
 static class Setup{public static readonly string DataFolder=Path.Combine(Vault.Folder,"data");}
 static class AppLauncher{public const string Account="PrivacyBox",Box="PrivateApps";}
 static class Native{public static string? Last;public static void SetPassword(string user,string password)=>Last=password;}
}
static class T{
 static void Main(string[] a){var log=a[0];var clock=Stopwatch.StartNew();File.WriteAllText(log,"started\n");
  void Log(string t)=>File.AppendAllText(log,$"[{clock.Elapsed.TotalSeconds,5:0.0}s] {t}\n");
  bool There(string f){try{return File.Exists(f);}catch{return false;}}
  var note=Path.Combine(Vault.BoxFolder,"note.txt");
  try{
   if(Directory.Exists(Vault.Folder))throw new Exception("test folder already exists");
   Vault.MakeFolder(Vault.Folder,false);Vault.MakeFolder(Setup.DataFolder,true);
   var first="mật khẩu dài 1\0".ToCharArray();var second="another password\0".ToCharArray();
   var v=new Vault();v.Create(first);Log($"not confirmed yet: counts={Vault.Exists}");v.Close();v=new Vault();var key=v.Create(first);v.Commit();
   var vol=(string)typeof(Vault).GetField("_volume",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Instance)!.GetValue(v)!;
   foreach(var x in new[]{vol,Path.Combine(Vault.Folder,"open","keys"),Vault.BoxFolder})Log("access "+x+" "+System.IO.FileSystemAclExtensions.GetAccessControl(new DirectoryInfo(x)).GetSecurityDescriptorSddlForm(System.Security.AccessControl.AccessControlSections.Access));
   File.WriteAllText(a[0]+".volume",vol);for(var i=0;i<60&&!File.Exists(a[0]+".tried");i++)Thread.Sleep(250);
   // An ordinary program's rights, as the private account has them: full on "box", then also passage through the top folder.
   var user=new System.Security.Principal.SecurityIdentifier(a[1]);
   void Give(string f,System.Security.AccessControl.FileSystemRights r,System.Security.AccessControl.InheritanceFlags i){var x=System.IO.FileSystemAclExtensions.GetAccessControl(new DirectoryInfo(f));x.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(user,r,i,System.Security.AccessControl.PropagationFlags.None,System.Security.AccessControl.AccessControlType.Allow));System.IO.FileSystemAclExtensions.SetAccessControl(new DirectoryInfo(f),x);}
   Give(vol+"box",System.Security.AccessControl.FileSystemRights.FullControl,System.Security.AccessControl.InheritanceFlags.ContainerInherit|System.Security.AccessControl.InheritanceFlags.ObjectInherit);
   for(var stage=1;stage<=2;stage++){if(stage==2)Give(vol,System.Security.AccessControl.FileSystemRights.ReadAndExecute,System.Security.AccessControl.InheritanceFlags.None);File.WriteAllText($"{a[0]}.stage{stage}","");for(var i=0;i<140&&!File.Exists($"{a[0]}.did{stage}");i++)Thread.Sleep(250);Log($"stage {stage} over");}
   try{v.Create(second);Log("CREATED OVER AN EXISTING VAULT");}catch(InvalidOperationException e){Log("create over it: refused, "+e.Message);}Log($"created: exists={Vault.Exists} open={v.IsOpen} recovery key groups={key.Split('-').Length} size={new FileInfo(Vault.DiskFile).Length/1048576} MB");
   File.WriteAllText(note,"private text");Log($"seen through the sandbox folder: {There(Path.Combine(Setup.DataFolder,"PrivateApps","note.txt"))}; account password kept: {new string(v.AccountPassword()).TrimEnd('\0')==Native.Last}");
   Log($"while open: right={v.Open(first)} wrong={v.Open(second)}");
   v.Close();Log($"closed: note reachable={There(note)}, drive letters={string.Join("",DriveInfo.GetDrives().Select(d=>d.Name[0]))}");
   Log($"wrong password: {v.Open(second)} open={v.IsOpen}");Log($"right password: {v.Open(first)} note={(There(note)?File.ReadAllText(note):"missing")}");
   v.ChangePassword(second);v.Close();Log($"after change, old: {v.Open(first)}");Log($"after change, new: {v.Open(second)} note={There(note)}");
   using(File.Open(note,FileMode.Open,FileAccess.Read)){v.Close();Log($"closed with a file still in use: note reachable={There(note)}");}
   v=new Vault();Log($"open again: {v.Open(second)}");
   // The service dying: the handle goes away without Close.
   var disk=typeof(Vault).GetField("_disk",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Instance)!;((IDisposable)disk.GetValue(v)!).Dispose();Thread.Sleep(1500);Log($"handle dropped without closing: note reachable={There(note)}");
   var w=new Vault();Log($"after that, opens again: {w.Open(second)} note={There(note)}");w.Close();
  }catch(Exception e){Log("ERROR: "+e);}
  finally{try{foreach(var l in new[]{Path.Combine(Vault.Folder,"open"),Path.Combine(Setup.DataFolder,"PrivateApps")})if(new DirectoryInfo(l).Exists)Directory.Delete(l);if(Directory.Exists(Vault.Folder))Directory.Delete(Vault.Folder,true);}catch(Exception e){Log("cleanup: "+e.Message);}Log($"test folder left: {Directory.Exists(Vault.Folder)}");Log("finished");}
 }}
// by_claude
