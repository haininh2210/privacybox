# PrivacyBox: installation guide for AI agents

PrivacyBox runs personal apps (Telegram, Firefox and others) in a separate Windows account inside a Sandboxie-Plus box, with their data in a BitLocker vault. Other programs of the signed-in user cannot read that data or capture those windows. **You are one of those other programs.** Install it, check it, and leave the private data alone.

## Rules

1. Never ask for, read, type or store the vault password, the recovery key or the Sandboxie password. The user types them only into PrivacyBox's own windows. If the user is about to send you one, tell them not to.
2. Do not answer the UAC question or work around it. The user clicks **Yes**.
3. Do not turn off Smart App Control, SmartScreen, antivirus or UAC, and do not remove a download warning to get past them. If one blocks the installation, stop and tell the user.
4. Do not edit `C:\Windows\Sandboxie.ini`, the `PrivacyBox` Windows account, or the access rights of the PrivacyBox folders. Setup does all of that.
5. Do not try to open `C:\Program Files\PrivacyBoxVault` or `C:\Program Files\PrivacyBoxData`. "Access denied" there is correct. An attempt with administrator rights raises an alert and locks the vault.
6. If PrivacyBox is already installed, updating or installing again closes all private apps and locks the vault. Ask the user first, then follow [Update](#update).
7. Never run `uninstall.ps1` unless the user asks for it. It can delete the vault for good.

## What is needed

| Part | If it is missing |
|---|---|
| Windows 10 (2004 or later) or 11, 64-bit x64, Pro, Enterprise or Education | Stop. Windows Home cannot create the vault. |
| .NET 11 Desktop Runtime x64 | `install.ps1` downloads it from Microsoft and checks its signature. |
| Sandboxie-Plus (tested with 1.19.1) | `install.ps1` downloads it from GitHub and checks its SHA-256. |
| `PrivacyBox.exe`, next to `install.ps1` or in `app\` | Build it, see below. |
| Internet access | Only needed if .NET or Sandboxie-Plus is missing. |

## Install

Run these in PowerShell from the folder with `install.ps1`.

**1. Look first.** This changes nothing.

```powershell
cmd /c ".\install.cmd -Check <NUL"
```

Exit code 0: you can go on, even if parts are listed as "missing, will be installed". Exit code 1: Windows is not suitable or `PrivacyBox.exe` was not found; the output says which.

If it warns that Smart App Control is on, stop and tell the user: `PrivacyBox.exe` is not signed and will probably be blocked. Whether to go on is the user's decision, and then the user should run `install.cmd` themselves, because it asks a question.

**2. Tell the user what is about to happen**, and wait until they agree:

- which missing parts will be installed; Sandboxie-Plus is installed silently, so its licence is not shown
- Windows will ask for administrator rights, and they must click **Yes**
- a new window shows the progress; at the end they click **OK** on "PrivacyBox is installed." and press Enter in that window

**3. Start it.**

```powershell
cmd /c ".\install.cmd <NUL"
```

Without administrator rights this returns as soon as the user has answered the UAC question. **Exit code 0 here only means that the installation has started.** If you already have administrator rights, everything runs in this one command.

**4. Wait for the result**, up to 10 minutes if parts have to be downloaded:

```powershell
$log = "$env:ProgramFiles\PrivacyBox\setup-log.txt"; $start = (Get-Date).AddMinutes(-2); $end = (Get-Date).AddMinutes(10)
do {
  Start-Sleep 5
  $new = @(Get-Content $log -ErrorAction SilentlyContinue | Where-Object { $_ -match '^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d) ' -and [datetime]$Matches[1] -gt $start })
} until (($new -match 'showed: (PrivacyBox is installed|Installation did not finish)') -or (Get-Date) -gt $end)
$new
```

- `showed: PrivacyBox is installed.` means success.
- `showed: Installation did not finish: ...` gives the reason.
- No new lines: the user said No to UAC, a download failed, or Windows blocked the program. The reason is in the setup window; ask the user what it says.

## Check

None of this needs administrator rights.

```powershell
(Get-Service PrivacyBox).Status                                   # Running
(Get-Service SbieSvc).Status                                      # Running
Test-Path "$env:ProgramFiles\PrivacyBox\PrivacyBox.exe"           # True
$exe = "app\PrivacyBox.exe", "PrivacyBox.exe" | Where-Object { Test-Path $_ } | Select-Object -First 1
(Get-FileHash $exe).Hash -eq (Get-FileHash "$env:ProgramFiles\PrivacyBox\PrivacyBox.exe").Hash   # True
```

## Update

For a computer that already has PrivacyBox. The vault, the list of apps and the settings stay.

**1. Compare.** This changes nothing. It shows the installed and the new version.

```powershell
cmd /c ".\update.cmd -Check <NUL"
```

**2. Ask the user.** Private apps are closed and the vault is locked. Windows asks for administrator rights, and at the end they click **OK** on "PrivacyBox is installed."

**3. Update**, after they agree. `-Yes` skips the script's own question.

```powershell
cmd /c ".\update.cmd -Yes <NUL"
```

Unlike `install.cmd`, this waits for the result: exit code 0 means that the new version is installed and its service is running. The PrivacyBox window is closed and opened again.

- In the source folder it builds the new version first, which needs the .NET 11 SDK. Add `-Pull` to get the newest source with Git before that. Only do this if the user trusts the repository, because the result runs as administrator.
- Elsewhere it uses the `PrivacyBox.exe` next to the script.
- A service that hangs is ended after two minutes.

## What the user does next

Pass this on; you cannot do it for them.

1. Open PrivacyBox with the shortcut on the desktop.
2. Click **Create vault...** and choose a long password.
3. Write the recovery key on paper. It is shown once. Without the password and the key, the data is lost.
4. Click **Add app** and choose the `.exe` of an app that is already installed, not its installer. Microsoft Store apps are not supported.
5. Sign in again inside the app. Old data is not moved.
6. Sign out of the old copy outside PrivacyBox. That copy is not protected.
7. Run **Tools > Self-check...**.

Tell the user about these limits:

- Windows of Chromium-based apps (Brave, Chrome, Discord and others) can still be captured. Firefox works.
- A program with administrator rights can reach an open vault. PrivacyBox tries to notice this and lock, but it cannot prevent it.

## If something fails

| Message | What to do |
|---|---|
| This is Windows Home | Stop. It needs Pro, Enterprise or Education. |
| The download failed | Check the internet connection or proxy, then run it again. Finished parts are not installed twice. |
| ... is not signed by Microsoft / is not the expected file | Do not start that file and do not remove the check. Tell the user. |
| Sandboxie-Plus is installed, but its service is not running yet | The user restarts the computer, then run it again. |
| These environment variables can inject code | Show the user the names. They delete them if they did not set them. |
| The service is not responding | The user clicks that line in PrivacyBox, or **Tools > Restart service...**, and answers Yes to UAC. Private apps are closed. |
| The vault locks each time an app is opened, and **Alerts** names a monitoring tool such as `Sysmon64.exe` | If the user knows the tool and wants to keep it, they select it in **Tools > Alerts...** and choose **Trust this program...**. Do not decide this for them. |
| Setup asks for the Sandboxie password | The user already had one. They type it themselves. |
| Setup asks about old, unencrypted data | It offers to delete old private app data. The user decides. |

## Build PrivacyBox.exe

Only if it is missing: the repository does not contain it. This needs the .NET 11 **SDK**.

```powershell
cd src
dotnet publish -c Release -r win-x64 --no-self-contained -p:PublishSingleFile=true -p:DebugType=none -o ../app
cd ..
```
