## Download

**[SpinykitSetup.exe](https://github.com/spinykit/spinykit-antivirus/releases/latest/download/SpinykitSetup.exe)** for Windows 10 and 11 (64-bit).

1. Download and open `SpinykitSetup.exe`.
2. Windows will probably say "Windows protected your PC", because the installer is not code-signed yet. Click **More info → Run anyway**.
3. Click **Install**. No admin password needed.

**Already have 0.5.0?** Install this version over it. Your settings and quarantine stay. Don't uninstall 0.5.0 first: its uninstaller deletes quarantined files without asking.

## Good to know

- Spinykit runs next to Microsoft Defender and does not replace it. Leave Defender on.
- It checks files right after they are written, so it cannot stop every threat before it runs.
- Spinykit downloads its first signatures by itself. After that it only tells you when new ones are ready, and you choose when to update.
- The first download is about 210 MB, most of it ClamAV's signatures. After that, ClamAV's part is downloaded again about once a week.
- It needs Microsoft Edge WebView2, which Windows 11 and most Windows 10 PCs already have.

## New since 0.5.0

**Memory & apps**
- A page that shows what uses your memory and processor, ends an app with one click and frees up memory

**Detection**
- ClamAV's 3.2 million signatures now come with the signature updates
- Finds code that npm worms hide in a project's own files, script-only .msi installers and spying browser extensions
- A small trained model that judges Windows programs no signature knows yet
- Spots fake Minecraft mods that hide code to steal accounts
- Better detection of new tricks in scripts (VBScript, JavaScript, batch, PowerShell), Office documents, shortcuts, .NET programs and phishing PDFs
- Looks inside cabinet files and .msi installers, and restores UPX-packed programs more completely
- A list of the newest malware hashes, refreshed every hour, in each update you download
- Fewer false alarms in developer folders and on signed Windows components

**App**
- Right-click a file or folder and choose **Scan with Spinykit**
- New settings page: scan speed and memory, scan times, game mode, pause protection, automatic quarantine, more watched folders, folders to skip
- Scans use half the processor by default and give way to your other programs
- Repeat scans skip files that did not change
- An Ignore button for findings that are not files

**Safety**
- Signature updates are signed, and Spinykit refuses any that are changed or not ours
- Uninstalling asks before it deletes quarantined files
- New installs start with Windows, so protection is still on after a restart. You can untick it during setup. If you upgrade, your own choice stays: see **Settings → Schedule → Start with Windows**.
